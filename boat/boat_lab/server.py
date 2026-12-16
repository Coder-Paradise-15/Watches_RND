"""Pure Python stdlib HTTP server for the Android Web Lab, Decoder API, and Mock Watch."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import signal
import sys
import threading
import uuid
import zipfile
from collections import deque
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlsplit

from .btsnoop import extract_att_events, parse_capture_bytes, summarize_att_handles
from .jieli_wf import (
    analyze_flash_dir,
    analyze_resfs_watchface,
    analyze_wmem_bytes,
    build_custom_watchface_from_template,
    inspect_sty_widgets,
)
from .kaha import (
    build_send_image_upload,
    build_watchface_bin_upload,
    decode_kaha_response,
)
from .mock_watch import MockLunarDiscoveryWatch
from .rcsp import (
    decode_rcsp_frame,
    parse_fat16_bpb,
    parse_fat16_entries,
    parse_jieli_res_container,
    trace_fat16_chain,
)
from .protocol import (
    SIM_FLAG_REQ,
    crc16_xmodem,
    diff_packets,
    encode_sim_frame,
    format_hex,
    inspect_packet,
    parse_hex_bytes,
)
from .telemetry import TelemetryStore

MAX_JSON_BODY_BYTES = 32 * 1024 * 1024
MAX_UI_ATT_EVENTS = 500
MAX_DEBUG_EVENTS = 500

_LEVEL_ANSI = {
    "ERR": "\033[91m",
    "ERROR": "\033[91m",
    "WARN": "\033[93m",
    "BLE_RX": "\033[92m",
    "RX": "\033[92m",
    "BLE_TX": "\033[96m",
    "TX": "\033[96m",
    "BLE_EVT": "\033[95m",
    "GATT": "\033[94m",
    "HTTP": "\033[90m",
    "INFO": "\033[37m",
}


def _summarize_debug_hex(hex_text: str) -> Tuple[int, str]:
    """Return (byte_len, concise KaHa/SIM/ASCII summary) for terminal debug output."""
    if not hex_text:
        return 0, ""
    try:
        raw = parse_hex_bytes(hex_text)
    except ValueError:
        return 0, ""
    if not raw:
        return 0, ""
    parts: List[str] = [f"{len(raw)}B"]
    first = raw[0]
    rdec = decode_rcsp_frame(raw)
    if rdec.get("matched") and rdec.get("summary"):
        parts.append(str(rdec["summary"]))
    elif first == 0x7F and len(raw) >= 3:
        parts.append(f"KaHa-chunk hdr=7F {raw[1]:02X} {raw[2]:02X}")
    elif first == 0xAB and len(raw) >= 8:
        dec = inspect_packet(raw)
        sim = dec.get("sim_frame") or {}
        if sim.get("matched"):
            parts.append(f"SIM {sim.get('cmd_name')} ({sim.get('role')})")
    elif len(raw) >= 2 and (first & 0x7F) <= 0x0A:
        kdec = decode_kaha_response(raw)
        if kdec.get("matched") and kdec.get("summary"):
            parts.append(str(kdec["summary"]))
    printable = sum(1 for b in raw if 32 <= b < 127)
    if len(raw) >= 3 and (printable / len(raw)) >= 0.75:
        ascii_text = "".join(chr(b) if 32 <= b < 127 else "." for b in raw[:48])
        parts.append(f'ascii="{ascii_text}"')
    return len(raw), " | ".join(parts)


_SYSTEM_RCSP_BIN_NAMES = {"JL.BIN", "SIDEBAR.BIN", "FONT.BIN", "WMEM.BIN", "JL", "SIDEBAR", "FONT"}


def _extract_and_validate_watchface_bin(
    raw_bytes: bytes,
    source_name: str,
    preferred_entry: str = "",
) -> Dict[str, Any]:
    """Validate a local ResFS `.bin` (or extract the watchface `.bin` from a `.zip`) for safe `/WATCH4` flashing."""
    if not raw_bytes or len(raw_bytes) > 8 * 1024 * 1024:
        raise ValueError("Uploaded file is empty or exceeds 8 MB limit")

    clean_src = Path(source_name or "watchface.bin").name
    from_zip = raw_bytes[:4] == b"PK\x03\x04" or clean_src.lower().endswith(".zip")
    entry_name = clean_src
    available_bins: List[str] = []

    if from_zip:
        try:
            with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
                bins = [
                    info.filename
                    for info in zf.infolist()
                    if not info.is_dir()
                    and not info.filename.startswith("__MACOSX/")
                    and not Path(info.filename).name.startswith("._")
                    and info.filename.lower().endswith(".bin")
                ]
                if not bins:
                    raise ValueError(f"No .bin watchface found inside ZIP '{clean_src}'")
                available_bins = [Path(n).name for n in bins]
                pref = Path(preferred_entry).name.lower() if preferred_entry else ""
                chosen = next((n for n in bins if pref and Path(n).name.lower() == pref), "")
                if not chosen:
                    chosen = next((n for n in bins if "watch" in Path(n).name.lower()), bins[0])
                entry_name = Path(chosen).name
                bin_bytes = zf.read(chosen)
        except (zipfile.BadZipFile, OSError, EOFError, RuntimeError) as exc:
            raise ValueError(f"ZIP archive '{clean_src}' appears corrupted or truncated ({len(raw_bytes)}B): {exc}") from exc
    else:
        bin_bytes = raw_bytes

    upper_name = entry_name.upper()
    if upper_name in _SYSTEM_RCSP_BIN_NAMES or upper_name.startswith("JL"):
        raise ValueError(f"Refusing system/restricted binary '{entry_name}' for watchface slot upload")
    if len(bin_bytes) < 512 or len(bin_bytes) > 2 * 1024 * 1024:
        raise ValueError(f"Watchface '{entry_name}' size ({len(bin_bytes)}B) is outside safe 512B..2MB slot range")

    analysis = analyze_resfs_watchface(bin_bytes, label=entry_name, probe_rle=False)
    if not analysis.get("matched"):
        raise ValueError(f"'{entry_name}' is not a valid JieLi ResFS watchface container")
    if analysis.get("header_crc_self_match") != "crc16_xmodem":
        raise ValueError(f"'{entry_name}' failed ResFS header CRC16 check ({analysis.get('header_crc_self_match')})")
    subfiles = analysis.get("subfiles") or []
    if not subfiles or any(not sf.get("complete") for sf in subfiles):
        raise ValueError(f"'{entry_name}' contains incomplete or truncated ResFS subfiles")

    cont = parse_jieli_res_container(bin_bytes)
    sty_strings: List[str] = []
    for f in cont.get("files") or []:
        if str(f.get("name", "")).lower().endswith(".sty"):
            sty_slice = bin_bytes[f["offset"] : f["offset"] + f["size"]]
            sty_strings = list(inspect_sty_widgets(sty_slice).get("strings") or [])
            break

    resfs_crc = crc16_xmodem(bin_bytes)
    return {
        "ok": True,
        "source_name": clean_src,
        "entry_name": entry_name,
        "from_zip": from_zip,
        "available_bins": available_bins,
        "resfs_size": len(bin_bytes),
        "resfs_crc16": resfs_crc,
        "resfs_crc16_hex": f"0x{resfs_crc:04X}",
        "header_crc_self_match": analysis.get("header_crc_self_match"),
        "header_crc_body_match": analysis.get("header_crc_body_match"),
        "subfiles": [
            {"name": sf["name"], "size": sf["size"], "crc_self_match": sf.get("crc_self_match")}
            for sf in subfiles
        ],
        "sty_strings": sty_strings,
        "bin_b64": base64.b64encode(bin_bytes).decode("ascii"),
    }


class LabContext:
    """Shared state for the HTTP server (mock watch, profile persistence, live debugger)."""

    def __init__(self, project_root: Path, verbose: bool = False) -> None:
        self.project_root = project_root
        self.web_index_path = project_root / "web" / "index.html"
        self.profile_path = project_root / "device_profile.json"
        self.lock = threading.Lock()
        self.debug_lock = threading.Lock()
        self.print_lock = threading.Lock()
        self.watch = MockLunarDiscoveryWatch()
        self.telemetry = TelemetryStore(project_root / "captures")
        self.verbose = bool(verbose)
        self.use_color = bool(self.verbose and sys.stdout.isatty())
        self.debug_seq = 0
        self.debug_events: Deque[Dict[str, Any]] = deque(maxlen=MAX_DEBUG_EVENTS)
        self.build_progress: Dict[str, Any] = {
            "active": False,
            "step": 0,
            "total": 0,
            "label": "Idle",
            "updated_ts": "",
        }
        self.ble_session: Dict[str, Any] = {
            "connected": False,
            "device_name": "",
            "device_id": "",
            "state": "idle",
            "active_operation": "idle",
            "target_path": "",
            "last_event": "server_boot",
            "last_error": "",
            "updated_ts": datetime.now().strftime("%H:%M:%S.%f")[:-3],
            "reload_count": 0,
            "client_id": "",
        }

    def get_ble_session(self) -> Dict[str, Any]:
        """Return a thread-safe snapshot of the last reported browser BLE session."""
        with self.lock:
            return dict(self.ble_session)

    def set_build_progress(self, active: bool, step: int, total: int, label: str) -> None:
        """Update live watchface package build progress visible via GET /api/kaha/build_progress."""
        ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        with self.lock:
            self.build_progress = {
                "active": bool(active),
                "step": int(step),
                "total": int(total),
                "label": str(label or ""),
                "updated_ts": ts,
            }

    def get_build_progress(self) -> Dict[str, Any]:
        """Return a thread-safe snapshot of active watchface build progress."""
        with self.lock:
            return dict(self.build_progress)

    def update_ble_session(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Update server-tracked BLE session state and log lifecycle transitions to Termux."""
        if not isinstance(payload, dict):
            raise ValueError("BLE session payload must be an object")
        ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        ev_name = str(payload.get("event", "")).strip() or "update"
        cid = str(payload.get("client_id", "")).strip()[:40]
        log_msg = ""
        log_level = "BLE_EVT"
        snap: Dict[str, Any]
        with self.lock:
            was_conn = bool(self.ble_session["connected"])
            if "connected" in payload:
                self.ble_session["connected"] = bool(payload["connected"])
            if "device_name" in payload and payload["device_name"] is not None:
                self.ble_session["device_name"] = str(payload["device_name"]).strip()[:64]
            if "device_id" in payload and payload["device_id"] is not None:
                self.ble_session["device_id"] = str(payload["device_id"]).strip()[:96]
            if "state" in payload and payload["state"] is not None:
                self.ble_session["state"] = str(payload["state"]).strip()[:48]
            if "active_operation" in payload and payload["active_operation"] is not None:
                self.ble_session["active_operation"] = str(payload["active_operation"]).strip()[:48]
            if "target_path" in payload and payload["target_path"] is not None:
                self.ble_session["target_path"] = str(payload["target_path"]).strip()[:64]
            if "last_error" in payload and payload["last_error"] is not None:
                self.ble_session["last_error"] = str(payload["last_error"]).strip()[:200]
            if cid:
                self.ble_session["client_id"] = cid
            if ev_name == "page_loaded" and (self.ble_session["device_name"] or self.ble_session["reload_count"] > 0):
                self.ble_session["reload_count"] = int(self.ble_session["reload_count"]) + 1
            self.ble_session["last_event"] = ev_name[:48]
            self.ble_session["updated_ts"] = ts
            snap = dict(self.ble_session)

        dev_label = snap["device_name"] or snap["device_id"] or "no-device"
        if ev_name in ("connected", "reconnected"):
            log_msg = f"Watch connected: {dev_label} (state={snap['state']})"
        elif ev_name in ("disconnected", "page_unloaded"):
            log_level = "WARN" if was_conn or ev_name == "page_unloaded" else "INFO"
            log_msg = f"{ev_name}: {dev_label} (op={snap['active_operation']}, err={snap['last_error'] or 'none'})"
        elif ev_name in ("app_background", "app_resumed"):
            log_level = "INFO"
            log_msg = f"Chrome {ev_name} while watch {'CONNECTED' if snap['connected'] else 'idle'} ({dev_label})"
        elif ev_name in ("transfer_start", "transfer_end", "transfer_error"):
            log_level = "ERR" if ev_name == "transfer_error" else "INFO"
            log_msg = f"{ev_name}: {snap['active_operation']} target={snap['target_path'] or '-'} ({dev_label})"
            if snap["last_error"] and ev_name == "transfer_error":
                log_msg += f" -> {snap['last_error']}"

        if log_msg:
            self.emit_debug(log_level, "SESSION", log_msg, client_id=cid)
        return snap

    def emit_debug(
        self,
        level: str,
        source: str,
        message: str,
        *,
        hex_data: str = "",
        uuid: str = "",
        meta: Any = None,
        client_id: str = "",
    ) -> Dict[str, Any]:
        """Record a structured debug event and print it immediately to terminal if verbose."""
        lvl = str(level or "INFO").strip().upper()[:10]
        src = str(source or "LAB").strip().upper()[:14]
        msg = str(message or "").strip()
        clean_uuid = str(uuid or "").strip()
        clean_hex = str(hex_data or "").strip()
        clean_cid = str(client_id or "").strip()[:40]
        ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        byte_len, annotation = _summarize_debug_hex(clean_hex)
        if clean_hex and byte_len:
            clean_hex = format_hex(parse_hex_bytes(clean_hex))

        with self.debug_lock:
            self.debug_seq += 1
            seq = self.debug_seq
            event: Dict[str, Any] = {
                "seq": seq,
                "ts": ts,
                "level": lvl,
                "source": src,
                "message": msg,
                "uuid": clean_uuid,
                "hex": clean_hex,
                "byte_len": byte_len,
                "annotation": annotation,
                "meta": meta,
                "client_id": clean_cid,
            }
            self.debug_events.append(event)

        if self.verbose:
            tag = f"[{lvl:7s}]"
            if self.use_color:
                color = _LEVEL_ANSI.get(lvl, "")
                reset = "\033[0m" if color else ""
                head = f"\033[90m[{ts}]\033[0m {color}{tag}{reset} [{src}] {msg}"
            else:
                head = f"[{ts}] {tag} [{src}] {msg}"
            lines = [head]
            if clean_uuid or annotation:
                detail_parts = []
                if clean_uuid:
                    detail_parts.append(f"uuid={clean_uuid}")
                if annotation:
                    detail_parts.append(annotation)
                lines.append("  " + " | ".join(detail_parts))
            if clean_hex:
                lines.append(f"  hex: {clean_hex}")
            if meta not in (None, {}, []):
                lines.append(f"  meta: {json.dumps(meta, ensure_ascii=True)}")
            with self.print_lock:
                try:
                    print("\n".join(lines), flush=True)
                except OSError:
                    pass
        return event

    def get_debug_events(self, since: int = 0) -> Dict[str, Any]:
        """Return buffered debug events newer than sequence number `since` plus live BLE session."""
        with self.debug_lock:
            events = [ev for ev in self.debug_events if ev["seq"] > since]
            seq = self.debug_seq
        return {
            "seq": seq,
            "verbose": self.verbose,
            "events": events,
            "ble_session": self.get_ble_session(),
        }

    def clear_debug_events(self) -> int:
        """Clear buffered debug events while keeping sequence counter monotonic."""
        with self.debug_lock:
            self.debug_events.clear()
            return self.debug_seq

    def load_profile(self) -> Dict[str, Any]:
        with self.lock:
            if not self.profile_path.exists():
                return {"device": {}, "gatt_services": [], "confirmed_commands": [], "notes": ""}
            return json.loads(self.profile_path.read_text(encoding="utf-8"))

    def save_profile(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(payload, dict):
            raise ValueError("Profile payload must be a JSON object")
        with self.lock:
            self.profile_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            return payload


def _emit_wmem_debug(ctx: "LabContext", wmem: Optional[Dict[str, Any]]) -> None:
    """Log non-zero WMEM.BIN summary and rows to Termux + Web debugger."""
    if not wmem:
        return
    ctx.emit_debug(
        "INFO",
        "WMEM",
        f"WMEM.BIN size={wmem['size']}B decl={wmem['declared_size']}B "
        f"magic=[{wmem['magic_hex']}] rows={wmem['nonzero_16b_rows']} "
        f"strings={wmem['strings']}",
    )
    for row in wmem["rows"][:24]:
        ctx.emit_debug("INFO", "WMEM", row.strip())


def _make_handler(ctx: LabContext):
    class LabRequestHandler(BaseHTTPRequestHandler):
        server_version = "BoatLunarLab/0.1"

        def setup(self) -> None:
            super().setup()
            self.connection.settimeout(30.0)

        def _safe_write(self, raw: bytes) -> None:
            try:
                self.wfile.write(raw)
            except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
                self.close_connection = True

        def log_message(self, fmt: str, *args: Any) -> None:  # pragma: no cover - structured via emit_debug
            if not ctx.verbose:
                return
            path = getattr(self, "path", "").split("?", 1)[0]
            text = fmt % args if args else fmt
            if not path and "Request timed out" in text:
                return
            is_err = any(
                m in text
                for m in ("400", "404", "500", "BAD_REQUEST", "NOT_FOUND", "INTERNAL_SERVER_ERROR")
            )
            # Avoid duplicating /api/debug & /api/telemetry transport noise on healthy calls
            if path in ("/api/debug", "/api/telemetry", "/api/telemetry/record") and not is_err:
                return
            ctx.emit_debug("WARN" if is_err else "HTTP", "HTTP", text)

        def _send_json(self, status: int, data: Any) -> None:
            raw = json.dumps(data).encode("utf-8")
            self.send_response(int(status))
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self._safe_write(raw)

        def _send_html(self, html_bytes: bytes) -> None:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html_bytes)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self._safe_write(html_bytes)

        def _send_download(self, content_type: str, filename: str, raw: bytes) -> None:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self._safe_write(raw)

        def _read_json(self) -> Dict[str, Any]:
            raw_len = self.headers.get("Content-Length")
            if raw_len is None:
                return {}
            length = int(raw_len)
            if length < 0 or length > MAX_JSON_BODY_BYTES:
                raise ValueError("Request body exceeds maximum allowed size")
            body = self.rfile.read(length) if length else b"{}"
            parsed = json.loads(body.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("JSON body must be an object")
            return parsed

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            try:
                if path in ("/", "/index.html"):
                    if not ctx.web_index_path.exists():
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "web/index.html not found"})
                        return
                    self._send_html(ctx.web_index_path.read_bytes())
                    return
                if path == "/api/health":
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "status": "ok",
                            "server_rev": "telemetry_sync_v1",
                            "python_version": sys.version.split()[0],
                            "platform": sys.platform,
                            "profile_exists": ctx.profile_path.exists(),
                            "ble_session": ctx.get_ble_session(),
                        },
                    )
                    return
                if path == "/api/telemetry":
                    qs = parse_qs(urlsplit(self.path).query)
                    try:
                        since = int((qs.get("since") or ["0"])[0])
                    except ValueError:
                        since = 0
                    try:
                        limit = max(1, min(1000, int((qs.get("limit") or ["250"])[0])))
                    except ValueError:
                        limit = 250
                    dir_f = (qs.get("direction") or [""])[0]
                    cat_f = (qs.get("category") or [""])[0]
                    self._send_json(
                        HTTPStatus.OK,
                        ctx.telemetry.get_snapshot(since=since, limit=limit, direction=dir_f, category=cat_f),
                    )
                    return
                if path == "/api/telemetry/export":
                    qs = parse_qs(urlsplit(self.path).query)
                    fmt = (qs.get("format") or ["jsonl"])[0]
                    ctype, fname, blob = ctx.telemetry.export_data(fmt=fmt)
                    self._send_download(ctype, fname, blob)
                    return
                if path == "/api/ble/session":
                    self._send_json(HTTPStatus.OK, ctx.get_ble_session())
                    return
                if path == "/api/kaha/build_progress":
                    self._send_json(HTTPStatus.OK, ctx.get_build_progress())
                    return
                if path == "/api/profile":
                    self._send_json(HTTPStatus.OK, ctx.load_profile())
                    return
                if path == "/api/mock/state":
                    with ctx.lock:
                        state = ctx.watch.get_state()
                    self._send_json(HTTPStatus.OK, state)
                    return
                if path == "/api/debug":
                    since = 0
                    if "?" in self.path:
                        for pair in self.path.split("?", 1)[1].split("&"):
                            if pair.startswith("since="):
                                try:
                                    since = int(pair.split("=", 1)[1])
                                except ValueError:
                                    since = 0
                    self._send_json(HTTPStatus.OK, ctx.get_debug_events(since=since))
                    return
                if path == "/api/rcsp/cached_fat16":
                    dump_dir = ctx.project_root / "captures" / "watch_flash"
                    boot_p = dump_dir / "boot.bin"
                    fat_p = dump_dir / "fat1.bin"
                    root_p = dump_dir / "root_dir.bin"
                    if not (boot_p.exists() and fat_p.exists() and root_p.exists()):
                        self._send_json(HTTPStatus.OK, {"cached": False})
                        return
                    bpb = parse_fat16_bpb(boot_p.read_bytes())
                    fat_bytes = fat_p.read_bytes()
                    entries = parse_fat16_entries(root_p.read_bytes())
                    for ent in entries:
                        if ent["name"] in (".", ".."):
                            ent["clusters"] = []
                            ent["ranges"] = []
                            continue
                        chain = trace_fat16_chain(fat_bytes, ent["first_cluster"], ent["size"], bpb)
                        ent["clusters"] = chain["clusters"]
                        ent["ranges"] = chain["ranges"]
                        if chain["warnings"]:
                            ent["warnings"] = chain["warnings"]
                    saved = {
                        p.name: p.stat().st_size
                        for p in sorted(dump_dir.iterdir())
                        if p.is_file() and p.name != "summary.txt"
                    }
                    self._send_json(
                        HTTPStatus.OK,
                        {"cached": True, "bpb": bpb, "entries": entries, "saved_files": saved},
                    )
                    return
                if path == "/api/rcsp/dump_file":
                    qs = parse_qs(urlsplit(self.path).query)
                    raw_name = (qs.get("name") or [""])[0].strip()
                    safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(raw_name).name).strip("._")
                    target = ctx.project_root / "captures" / "watch_flash" / safe_name
                    if not safe_name or not target.is_file():
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Saved dump not found: {raw_name}"})
                        return
                    raw_bytes = target.read_bytes()
                    crc = crc16_xmodem(raw_bytes)
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "filename": safe_name,
                            "size": len(raw_bytes),
                            "crc16": crc,
                            "crc16_hex": f"0x{crc:04X}",
                            "content_b64": base64.b64encode(raw_bytes).decode("ascii"),
                        },
                    )
                    return
                if path == "/api/rcsp/analyze_flash":
                    dump_dir = ctx.project_root / "captures" / "watch_flash"
                    res = analyze_flash_dir(dump_dir)
                    ctx.emit_debug(
                        "INFO",
                        "FLASH",
                        f"Analyzed {len(res['summaries'])} watchface file(s) in {dump_dir.name}",
                    )
                    wmem = res.get("wmem")
                    _emit_wmem_debug(ctx, wmem)
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "summaries": res["summaries"],
                            "report": res["report"],
                            "wmem": wmem,
                        },
                    )
                    return
                self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown route: {path}"})
            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True
            except TimeoutError as exc:
                ctx.emit_debug("WARN", "HTTP", f"GET {path} timed out: {exc}")
            except Exception as exc:
                ctx.emit_debug("ERR", "HTTP", f"GET {path} failed: {exc}")
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})

        def do_POST(self) -> None:
            path = self.path.split("?", 1)[0]
            try:
                body = self._read_json()
                if path == "/api/ble/session":
                    snap = ctx.update_ble_session(body)
                    self._send_json(HTTPStatus.OK, snap)
                    return
                if path == "/api/telemetry/record":
                    items = body.get("events") if isinstance(body.get("events"), list) else [body]
                    recorded: List[Dict[str, Any]] = []
                    for item in items[:120]:
                        if not isinstance(item, dict):
                            continue
                        ev = ctx.telemetry.record_event(item)
                        recorded.append(ev)
                        if item.get("emit_debug", False):
                            ctx.emit_debug(
                                "INFO",
                                "TELEMETRY",
                                f"[{ev['direction']}] {ev['channel']}: {ev['summary']}",
                                hex_data=ev.get("hex", ""),
                                uuid=ev.get("uuid", ""),
                            )
                    snap = ctx.telemetry.get_snapshot(since=max(0, ctx.telemetry.seq - len(recorded)), limit=len(recorded) + 10)
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "recorded_count": len(recorded),
                            "seq": ctx.telemetry.seq,
                            "counters": snap["counters"],
                            "summary": snap["summary"],
                            "metrics": snap["metrics"],
                            "recorded": recorded,
                        },
                    )
                    return
                if path == "/api/telemetry/clear":
                    res = ctx.telemetry.clear()
                    ctx.emit_debug("INFO", "TELEMETRY", "Telemetry ledger cleared from UI")
                    self._send_json(HTTPStatus.OK, res)
                    return
                if path == "/api/debug":
                    if body.get("action") == "clear":
                        seq = ctx.clear_debug_events()
                        ctx.emit_debug("INFO", "DEBUG", "Debug buffer cleared from UI")
                        self._send_json(HTTPStatus.OK, {"ok": True, "seq": seq, "logged": 0})
                        return
                    top_cid = str(body.get("client_id", "")).strip()
                    items = body.get("events")
                    if isinstance(items, list):
                        count = 0
                        for item in items[:100]:
                            if not isinstance(item, dict):
                                continue
                            ctx.emit_debug(
                                str(item.get("level", "INFO")),
                                str(item.get("source", "UI")),
                                str(item.get("message", "")),
                                hex_data=str(item.get("hex", "")),
                                uuid=str(item.get("uuid", "")),
                                meta=item.get("meta"),
                                client_id=str(item.get("client_id", "") or top_cid),
                            )
                            count += 1
                        self._send_json(HTTPStatus.OK, {"ok": True, "seq": ctx.debug_seq, "logged": count})
                        return
                    ev = ctx.emit_debug(
                        str(body.get("level", "INFO")),
                        str(body.get("source", "UI")),
                        str(body.get("message", "")),
                        hex_data=str(body.get("hex", "")),
                        uuid=str(body.get("uuid", "")),
                        meta=body.get("meta"),
                        client_id=top_cid,
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "seq": ev["seq"], "logged": 1})
                    return

                if path == "/api/profile":
                    saved = ctx.save_profile(body)
                    svcs = saved.get("gatt_services") or []
                    ctx.emit_debug(
                        "INFO",
                        "PROFILE",
                        f"Saved device_profile.json ({len(svcs)} services)",
                        meta=saved.get("device"),
                    )
                    self._send_json(HTTPStatus.OK, saved)
                    return

                if path == "/api/decode":
                    raw = parse_hex_bytes(str(body.get("hex", "")))
                    if not raw:
                        raise ValueError("Provide at least 1 hex byte")
                    self._send_json(HTTPStatus.OK, inspect_packet(raw))
                    return

                if path == "/api/diff":
                    raw_packets = body.get("packets", [])
                    if not isinstance(raw_packets, list):
                        raise ValueError("packets must be a list of hex strings")
                    parsed = [parse_hex_bytes(str(item)) for item in raw_packets if str(item).strip()]
                    self._send_json(HTTPStatus.OK, diff_packets(parsed))
                    return

                if path == "/api/sim/encode":
                    cmd = int(body.get("cmd", 1))
                    seq = int(body.get("seq", 0))
                    flags = int(body.get("flags", SIM_FLAG_REQ))
                    payload = parse_hex_bytes(str(body.get("payload_hex", "")))
                    frame = encode_sim_frame(cmd, payload=payload, seq=seq, flags=flags)
                    self._send_json(HTTPStatus.OK, {"hex": format_hex(frame), "decoded": inspect_packet(frame)})
                    return

                if path == "/api/btsnoop":
                    filename = str(body.get("filename", "capture.log"))
                    if body.get("use_sample"):
                        if str(ctx.project_root) not in sys.path:
                            sys.path.insert(0, str(ctx.project_root))
                        from samples.sample_generator import build_sample_btsnoop_bytes

                        raw_bytes = build_sample_btsnoop_bytes()
                        filename = "sample_capture.log"
                    elif "content_b64" in body:
                        b64_clean = "".join(str(body["content_b64"]).split())
                        raw_bytes = base64.b64decode(b64_clean, validate=True)
                    elif "content_text" in body:
                        raw_bytes = str(body["content_text"]).encode("utf-8")
                    else:
                        raise ValueError("Provide content_b64, content_text, or use_sample=true")

                    source_kind, records = parse_capture_bytes(raw_bytes, filename=filename)
                    att_events = extract_att_events(records)
                    handle_summary = summarize_att_handles(att_events)
                    truncated = len(att_events) > MAX_UI_ATT_EVENTS
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "source_kind": source_kind,
                            "record_count": len(records),
                            "att_count": len(att_events),
                            "truncated": truncated,
                            "handle_summary": handle_summary,
                            "att_events": att_events[:MAX_UI_ATT_EVENTS],
                        },
                    )
                    return

                if path == "/api/mock/reset":
                    with ctx.lock:
                        state = ctx.watch.reset()
                    self._send_json(HTTPStatus.OK, state)
                    return

                if path == "/api/mock/action":
                    action = str(body.get("action", "")).strip()
                    params = body.get("params") or {}
                    with ctx.lock:
                        result = ctx.watch.run_action(action, params)
                    self._send_json(HTTPStatus.OK, result)
                    return

                if path == "/api/mock/raw":
                    raw = parse_hex_bytes(str(body.get("hex", "")))
                    if not raw:
                        raise ValueError("Provide at least 1 hex byte")
                    with ctx.lock:
                        result = ctx.watch.handle_raw_write(raw)
                    self._send_json(HTTPStatus.OK, result)
                    return

                if path == "/api/kaha/plan_send_image":
                    b64_clean = "".join(str(body.get("pixels_b64", "")).split())
                    if not b64_clean:
                        raise ValueError("Provide pixels_b64")
                    pixels = base64.b64decode(b64_clean, validate=True)
                    plan = build_send_image_upload(
                        pixels,
                        image_id=int(body.get("image_id", 998)),
                        face_id=int(body.get("face_id", 996)),
                        width=int(body.get("width", 240)),
                        height=int(body.get("height", 240)),
                        compression=int(body.get("compression", 0)),
                        transparent=int(body.get("transparent", 0)),
                    )
                    ctx.emit_debug(
                        "INFO",
                        "KAHA",
                        f"Planned 02 94 SendImage: {plan['data_len']}B -> {plan['count']} packets "
                        f"({len(plan['ack_indices'])} ACKs, id={plan['image_id']})",
                    )
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "cmd": plan["cmd"],
                            "ack_prefix_hex": plan["ack_prefix_hex"],
                            "packet_count": plan["count"],
                            "data_len": plan["data_len"],
                            "ck": plan["ck"],
                            "crc16_xmodem": plan["crc16_xmodem"],
                            "ack_indices": plan["ack_indices"],
                            "set_bg_hex": plan["set_bg_hex"],
                            "set_face_hex": plan["set_face_hex"],
                            "packets_b64": [base64.b64encode(p).decode("ascii") for p in plan["packets"]],
                        },
                    )
                    return

                if path == "/api/kaha/plan_watchface_bin":
                    b64_clean = "".join(str(body.get("bin_b64", "")).split())
                    if not b64_clean:
                        raise ValueError("Provide bin_b64")
                    bin_bytes = base64.b64decode(b64_clean, validate=True)
                    plan = build_watchface_bin_upload(bin_bytes, face_id=int(body.get("face_id", 996)))
                    ctx.emit_debug(
                        "INFO",
                        "KAHA",
                        f"Planned 02 8E WatchfaceBin: {plan['data_len']}B -> {plan['count']} packets "
                        f"({len(plan['ack_indices'])} ACKs, faceId={plan['face_id']})",
                        meta=plan["header_info"],
                    )
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "cmd": plan["cmd"],
                            "ack_prefix_hex": plan["ack_prefix_hex"],
                            "packet_count": plan["count"],
                            "data_len": plan["data_len"],
                            "ck": plan["ck"],
                            "ack_indices": plan["ack_indices"],
                            "header_info": plan["header_info"],
                            "set_face_hex": plan["set_face_hex"],
                            "packets_b64": [base64.b64encode(p).decode("ascii") for p in plan["packets"]],
                        },
                    )
                    return

                if path == "/api/kaha/plan_resfs_watchface":
                    rgba_clean = "".join(str(body.get("rgba_240_b64", "")).split())
                    if not rgba_clean:
                        raise ValueError("Provide rgba_240_b64")
                    bg_rgba = base64.b64decode(rgba_clean, validate=True)

                    prev_clean = "".join(str(body.get("rgba_150_b64", "")).split())
                    prev_rgba = base64.b64decode(prev_clean, validate=True) if prev_clean else None

                    tpl_clean = "".join(str(body.get("template_b64", "")).split())
                    tpl_name = Path(str(body.get("template_name", "WATCH.bin")).strip()).name
                    if tpl_clean:
                        tpl_bytes = base64.b64decode(tpl_clean, validate=True)
                        tpl_tag = "custom"
                    else:
                        if tpl_name not in {"WATCH.bin", "WATCH1.bin", "WATCH2.bin", "WATCH3.bin", "WATCH4.bin"}:
                            raise ValueError(f"Invalid template_name: {tpl_name}")
                        tpl_path = ctx.project_root / "captures" / "watch_flash" / tpl_name
                        if not tpl_path.exists():
                            raise ValueError(f"Missing captures/watch_flash/{tpl_name}; dump it first")
                        tpl_bytes = tpl_path.read_bytes()
                        tpl_tag = tpl_name

                    prefix = re.sub(r"[^a-z0-9_]", "", str(body.get("prefix", "watch4")).lower()) or "watch4"
                    face_id = int(body.get("face_id", 8329))
                    raw_uuid = str(body.get("prj_uuid", "")).strip()
                    if not raw_uuid or raw_uuid.lower() == "auto":
                        prj_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"boat-lunar-lab:{prefix}:{tpl_tag}")).upper()
                    else:
                        prj_uuid = raw_uuid
                    circle_mask = bool(body.get("circle_mask", True))
                    quantize_step = max(1, min(64, int(body.get("quantize_step", 1))))
                    anim_mode = str(body.get("anim_mode", "static")).strip() or "static"
                    accent_hex = str(body.get("accent_hex", "#38bdf8")).strip() or "#38bdf8"
                    hide_hands = bool(body.get("hide_hands", False))
                    bezel_span_deg = max(40, min(360, int(body.get("bezel_span_deg", 60))))
                    bezel_style = str(body.get("bezel_style", "boxes")).strip() or "boxes"
                    if bezel_style not in {"boxes", "rail"}:
                        bezel_style = "boxes"
                    bezel_layers = int(body.get("bezel_layers", 6))
                    if bezel_layers not in {6, 10}:
                        bezel_layers = 6
                    raw_segs = body.get("bezel_segs")
                    bezel_segs = int(raw_segs) if raw_segs in (6, 10, "6", "10") else bezel_layers
                    bezel_palette = str(body.get("bezel_palette", "blue_alert")).strip() or "blue_alert"
                    if bezel_palette not in {"blue_alert", "spectrum", "green_charge"}:
                        bezel_palette = "blue_alert"
                    live_numeric = bool(body.get("live_numeric", True))

                    ctx.emit_debug(
                        "INFO",
                        "KAHA",
                        f"Starting {prefix} ResFS package build ({tpl_tag}, {bezel_span_deg}deg, {bezel_layers}L, pal={bezel_palette}, style={bezel_style}, q={quantize_step})...",
                    )
                    ctx.set_build_progress(True, 0, bezel_layers + 4, f"Starting {bezel_span_deg}° build...")

                    def _on_build_progress(step: int, total: int, label: str) -> None:
                        ctx.set_build_progress(True, step, total, label)
                        if step in (1, 2, (total // 2), total - 2, total):
                            ctx.emit_debug("INFO", "KAHA", f"[BUILD {step}/{total}] {label}")

                    try:
                        built = build_custom_watchface_from_template(
                            tpl_bytes,
                            bg_rgba,
                            preview_rgba_150=prev_rgba,
                            prefix=prefix,
                            prj_uuid=prj_uuid,
                            circle_mask=circle_mask,
                            quantize_step=quantize_step,
                            anim_mode=anim_mode,
                            accent_hex=accent_hex,
                            hide_hands=hide_hands,
                            bezel_span_deg=bezel_span_deg,
                            bezel_style=bezel_style,
                            bezel_layers=bezel_layers,
                            bezel_segs=bezel_segs,
                            bezel_palette=bezel_palette,
                            live_numeric=live_numeric,
                            progress_cb=_on_build_progress,
                        )
                    finally:
                        ctx.set_build_progress(False, 0, 0, "Idle")
                    resfs_bin = built["bin"]
                    resfs_crc = crc16_xmodem(resfs_bin)
                    plan = build_watchface_bin_upload(resfs_bin, face_id=face_id)
                    ctx.emit_debug(
                        "INFO",
                        "KAHA",
                        f"Built & planned JieLi ResFS {prefix} from {tpl_tag} ({len(resfs_bin)}B, crc=0x{resfs_crc:04X}, "
                        f"mode={anim_mode}, span={bezel_span_deg}deg, style={bezel_style}, layers={bezel_layers}, pal={bezel_palette}, sprites={built['patched_sprites']}, uuid={prj_uuid}, q={quantize_step}) "
                        f"-> {plan['count']} packets ({len(plan['ack_indices'])} ACKs, faceId={face_id})",
                    )
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "cmd": plan["cmd"],
                            "ack_prefix_hex": plan["ack_prefix_hex"],
                            "packet_count": plan["count"],
                            "data_len": plan["data_len"],
                            "resfs_size": len(resfs_bin),
                            "resfs_crc16": resfs_crc,
                            "resfs_crc16_hex": f"0x{resfs_crc:04X}",
                            "quantize_step": quantize_step,
                            "prefix": prefix,
                            "template_name": tpl_tag,
                            "anim_mode": anim_mode,
                            "bezel_span_deg": built["bezel_span_deg"],
                            "bezel_style": built["bezel_style"],
                            "bezel_layers": built["bezel_layers"],
                            "bezel_palette": built["bezel_palette"],
                            "patched_sprites": built["patched_sprites"],
                            "prj_uuid": prj_uuid,
                            "ck": plan["ck"],
                            "ack_indices": plan["ack_indices"],
                            "set_face_hex": plan["set_face_hex"],
                            "swap_rb": built["swap_rb"],
                            "resfs_b64": base64.b64encode(resfs_bin).decode("ascii"),
                            "packets_b64": [base64.b64encode(p).decode("ascii") for p in plan["packets"]],
                        },
                    )
                    return

                if path == "/api/rcsp/parse_fat16_boot":
                    b64_clean = "".join(str(body.get("boot_b64", "")).split())
                    if not b64_clean:
                        raise ValueError("Provide boot_b64")
                    boot = base64.b64decode(b64_clean, validate=True)
                    bpb = parse_fat16_bpb(boot)
                    ctx.emit_debug(
                        "INFO",
                        "FAT16",
                        f"BPB oem={bpb['oem']} fs={bpb['fs_type']} sec={bpb['bytes_per_sec']}B "
                        f"clus={bpb['cluster_bytes']}B fat=0x{bpb['fat_offset']:X}({bpb['fat_size']}B) "
                        f"root=0x{bpb['root_offset']:X}({bpb['root_size']}B) data=0x{bpb['data_offset']:X}",
                    )
                    self._send_json(HTTPStatus.OK, {"bpb": bpb})
                    return

                if path == "/api/rcsp/parse_fat16_dir":
                    dir_clean = "".join(str(body.get("dir_b64", "")).split())
                    if not dir_clean:
                        raise ValueError("Provide dir_b64")
                    dir_bytes = base64.b64decode(dir_clean, validate=True)
                    include_deleted = bool(body.get("include_deleted", False))
                    dir_label = str(body.get("dir_label", "/"))
                    entries = parse_fat16_entries(dir_bytes, include_deleted=include_deleted)

                    bpb = body.get("bpb")
                    if not bpb and body.get("boot_b64"):
                        boot_clean = "".join(str(body["boot_b64"]).split())
                        bpb = parse_fat16_bpb(base64.b64decode(boot_clean, validate=True))

                    fat_clean = "".join(str(body.get("fat_b64", "")).split())
                    fat_bytes = base64.b64decode(fat_clean, validate=True) if fat_clean else b""
                    if bpb and fat_bytes:
                        for ent in entries:
                            if ent["name"] in (".", ".."):
                                ent["clusters"] = []
                                ent["ranges"] = []
                                continue
                            chain = trace_fat16_chain(fat_bytes, ent["first_cluster"], ent["size"], bpb)
                            ent["clusters"] = chain["clusters"]
                            ent["ranges"] = chain["ranges"]
                            if chain["warnings"]:
                                ent["warnings"] = chain["warnings"]

                    listing = ", ".join(
                        f"{e['name']}({'DIR' if e['is_dir'] else str(e['size']) + 'B'}@c{e['first_cluster']})"
                        for e in entries
                    )
                    ctx.emit_debug("INFO", "FAT16", f"Dir {dir_label} ({len(entries)} entries): {listing or '<empty>'}")
                    self._send_json(HTTPStatus.OK, {"dir_label": dir_label, "entries": entries})
                    return

                if path == "/api/rcsp/save_dump":
                    raw_name = str(body.get("filename", "")).strip()
                    safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(raw_name).name).strip("._")
                    if not safe_name:
                        raise ValueError("Provide a valid filename")
                    b64_clean = "".join(str(body.get("content_b64", "")).split())
                    raw_data = base64.b64decode(b64_clean, validate=True)
                    dump_dir = ctx.project_root / "captures" / "watch_flash"
                    dump_dir.mkdir(parents=True, exist_ok=True)
                    out_path = dump_dir / safe_name
                    summary_path = dump_dir / "summary.txt"

                    head_hex = format_hex(raw_data[:64])
                    tail_hex = format_hex(raw_data[-16:]) if len(raw_data) > 64 else ""
                    ascii_head = "".join(chr(b) if 32 <= b < 127 else "." for b in raw_data[:64])
                    sha256 = hashlib.sha256(raw_data).hexdigest()
                    note = str(body.get("note", "")).strip()
                    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    res_info = parse_jieli_res_container(raw_data)

                    res_lines = ""
                    if res_info.get("matched"):
                        sub_desc = ", ".join(
                            f"{f['name']}({f['size']}B@0x{f['offset']:X}{'' if f['complete'] else ',trunc'})"
                            for f in res_info["files"]
                        )
                        res_lines = f"  resfs({res_info['declared_size']}B): {sub_desc}\n"
                        for f in res_info["files"]:
                            if "text" in f:
                                res_lines += f"  {f['name']}: {f['text']}\n"

                    with ctx.lock:
                        out_path.write_bytes(raw_data)
                        if body.get("reset_summary"):
                            summary_path.write_text("", encoding="utf-8")
                        block = (
                            f"[{stamp}] {safe_name} ({len(raw_data)}B) sha256={sha256[:16]}"
                            + (f" note={note}" if note else "")
                            + f"\n  head64: {head_hex}\n  ascii : {ascii_head}\n"
                            + (f"  tail16: {tail_hex}\n" if tail_hex else "")
                            + res_lines
                        )
                        with summary_path.open("a", encoding="utf-8") as fh:
                            fh.write(block)

                    ctx.emit_debug(
                        "INFO",
                        "DUMP",
                        f"Saved {safe_name} ({len(raw_data)}B) head={format_hex(raw_data[:24])} ascii=\"{ascii_head[:24]}\"",
                    )
                    if res_info.get("matched"):
                        ctx.emit_debug(
                            "INFO",
                            "RESFS",
                            f"{safe_name} declared={res_info['declared_size']}B: "
                            + ", ".join(f"{f['name']}({f['size']}B)" for f in res_info["files"]),
                        )
                        for f in res_info["files"]:
                            if "text" in f:
                                ctx.emit_debug("INFO", "RESFS", f"{f['name']} => {f['text']}")
                    if safe_name.upper() == "WMEM.BIN":
                        _emit_wmem_debug(ctx, analyze_wmem_bytes(raw_data))
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "filename": safe_name,
                            "saved_path": str(out_path),
                            "size": len(raw_data),
                            "sha256": sha256,
                            "head_hex": head_hex,
                            "ascii_head": ascii_head,
                            "resfs": res_info,
                        },
                    )
                    return

                if path == "/api/rcsp/prepare_bin_upload":
                    b64_clean = "".join(str(body.get("file_b64") or body.get("bin_b64") or "").split())
                    if not b64_clean:
                        raise ValueError("Provide file_b64 (.bin or .zip)")
                    raw_file = base64.b64decode(b64_clean, validate=True)
                    src_name = str(body.get("filename", "watchface.bin")).strip() or "watchface.bin"
                    pref_entry = str(body.get("preferred_entry", "")).strip()
                    prepared = _extract_and_validate_watchface_bin(raw_file, src_name, pref_entry)
                    ctx.emit_debug(
                        "INFO",
                        "RCSP_UP",
                        f"Prepared {prepared['entry_name']} ({prepared['resfs_size']}B, crc={prepared['resfs_crc16_hex']}, "
                        f"zip={prepared['from_zip']}, strings={prepared['sty_strings'][:10]})",
                    )
                    self._send_json(HTTPStatus.OK, prepared)
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown route: {path}"})
            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True
            except TimeoutError as exc:
                ctx.emit_debug("WARN", "HTTP", f"POST {path} timed out: {exc}")
            except ValueError as exc:
                ctx.emit_debug("WARN", "HTTP", f"POST {path} bad request: {exc}")
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except Exception as exc:
                ctx.emit_debug("ERR", "HTTP", f"POST {path} error: {exc}")
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})

    return LabRequestHandler


class LabHTTPServer(ThreadingHTTPServer):
    """Non-blocking daemon-thread HTTP server so Ctrl+C/SIGTERM stops cleanly even if sockets stall."""

    daemon_threads = True
    allow_reuse_address = True
    block_on_close = False


def create_server(
    project_root: Optional[Path] = None,
    host: str = "127.0.0.1",
    port: int = 8765,
    verbose: bool = False,
) -> LabHTTPServer:
    """Create a configured LabHTTPServer bound to host:port."""
    root = project_root or Path(__file__).resolve().parent.parent
    ctx = LabContext(root, verbose=verbose)
    httpd = LabHTTPServer((host, port), _make_handler(ctx))
    httpd.lab_ctx = ctx
    return httpd


def serve(
    project_root: Optional[Path] = None,
    host: str = "127.0.0.1",
    port: int = 8765,
    verbose: bool = True,
) -> None:
    """Start the local Web Lab server until interrupted."""
    httpd = create_server(project_root=project_root, host=host, port=port, verbose=verbose)
    actual_host, actual_port = httpd.server_address[:2]
    print(f"boAt Lunar Discovery BLE Lab running at http://{actual_host}:{actual_port}", flush=True)
    print(f"Open http://localhost:{actual_port} (or http://{actual_host}:{actual_port}) in Chrome on Android.", flush=True)
    print("Engine rev: telemetry_sync_v1 (Telemetry Syncer + Auto-Connect + 1% Vernier Ring)", flush=True)
    mode_label = "ENABLED (live BLE + HTTP trace; pass --quiet to disable)" if verbose else "QUIET"
    print(f"Live terminal debugger: {mode_label}", flush=True)
    print("Press Ctrl+C to stop.", flush=True)
    dump_dir = httpd.lab_ctx.project_root / "captures" / "watch_flash"
    if (dump_dir / "WMEM.BIN").exists():
        res = analyze_flash_dir(dump_dir)
        _emit_wmem_debug(httpd.lab_ctx, res.get("wmem"))

    prev_sigterm = None
    if threading.current_thread() is threading.main_thread():
        def _stop_on_term(_signum: int, _frame: Any) -> None:
            raise KeyboardInterrupt
        prev_sigterm = signal.getsignal(signal.SIGTERM)
        signal.signal(signal.SIGTERM, _stop_on_term)

    try:
        httpd.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        print("\nShutting down server...", flush=True)
    finally:
        if prev_sigterm is not None:
            signal.signal(signal.SIGTERM, prev_sigterm)
        httpd.server_close()
