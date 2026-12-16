"""Bidirectional BLE + Phone/Watch telemetry codec and persistent JSONL recorder."""

from __future__ import annotations

import csv
import io
import json
import struct
import threading
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

from .kaha import decode_kaha_response
from .protocol import format_hex, parse_hex_bytes
from .rcsp import decode_rcsp_frame

MAX_TELEMETRY_MEMORY = 800

_SENSOR_LOCATIONS: Dict[int, str] = {
    0: "Other",
    1: "Chest",
    2: "Wrist",
    3: "Finger",
    4: "Hand",
    5: "Ear Lobe",
    6: "Foot",
}

# Master catalog of all watch <-> phone telemetries listed in the Telemetry tab
DEFAULT_TELEMETRY_CATALOG: List[Dict[str, str]] = [
    {
        "key": "watch.battery_pct",
        "label": "Watch Battery Level",
        "direction": "Watch -> Phone",
        "channel": "SIG 0x2A19 / RCSP 0x03",
        "category": "power",
    },
    {
        "key": "phone.battery_pct",
        "label": "Phone Host Battery",
        "direction": "Phone Host",
        "channel": "Android Battery API",
        "category": "power",
    },
    {
        "key": "clock.watch_time",
        "label": "Watch RTC Clock",
        "direction": "Watch -> Phone",
        "channel": "RCSP 0x07 (RTC/BT)",
        "category": "clock",
    },
    {
        "key": "clock.phone_time",
        "label": "Phone Reference Clock",
        "direction": "Phone Host",
        "channel": "Local OS Clock",
        "category": "clock",
    },
    {
        "key": "clock.drift_sec",
        "label": "Phone <-> Watch Clock Drift",
        "direction": "Bidirectional",
        "channel": "Sync Engine",
        "category": "clock",
    },
    {
        "key": "clock.sync_status",
        "label": "Phone -> Watch Time Sync",
        "direction": "Phone -> Watch",
        "channel": "RCSP 0x08 / Custom",
        "category": "clock",
    },
    {
        "key": "health.heart_rate_bpm",
        "label": "Heart Rate (BPM & Contact)",
        "direction": "Watch -> Phone",
        "channel": "SIG 0x2A37",
        "category": "health",
    },
    {
        "key": "health.sensor_location",
        "label": "HR Body Sensor Location",
        "direction": "Watch -> Phone",
        "channel": "SIG 0x2A38",
        "category": "health",
    },
    {
        "key": "health.steps",
        "label": "Steps / Activity Counter",
        "direction": "Watch -> Phone",
        "channel": "RCSP 0xA0..0xA6 / KaHa",
        "category": "health",
    },
    {
        "key": "health.spo2_pct",
        "label": "Blood Oxygen (SpO2 %)",
        "direction": "Watch -> Phone",
        "channel": "RCSP 0xA0..0xA6 / KaHa",
        "category": "health",
    },
    {
        "key": "watchface.active",
        "label": "Active Watchface Slot",
        "direction": "Bidirectional",
        "channel": "RCSP 1A 03 / KaHa 02 0F",
        "category": "watchface",
    },
    {
        "key": "watchface.installed",
        "label": "Installed Watchface List",
        "direction": "Watch -> Phone",
        "channel": "KaHa 02 0D / FAT16",
        "category": "watchface",
    },
    {
        "key": "device.name",
        "label": "Advertised Device Name",
        "direction": "Watch -> Phone",
        "channel": "GAP 0x2A00",
        "category": "device",
    },
    {
        "key": "device.model",
        "label": "Model Number",
        "direction": "Watch -> Phone",
        "channel": "DIS 0x2A24",
        "category": "device",
    },
    {
        "key": "device.firmware",
        "label": "Firmware / Platform Rev",
        "direction": "Watch -> Phone",
        "channel": "DIS 0x2A26 / RCSP 0x03",
        "category": "device",
    },
    {
        "key": "device.hardware",
        "label": "Hardware Revision",
        "direction": "Watch -> Phone",
        "channel": "DIS 0x2A27",
        "category": "device",
    },
    {
        "key": "device.manufacturer",
        "label": "Manufacturer Name",
        "direction": "Watch -> Phone",
        "channel": "DIS 0x2A29",
        "category": "device",
    },
    {
        "key": "device.mac",
        "label": "Watch Bluetooth MAC",
        "direction": "Watch -> Phone",
        "channel": "RCSP 0x03 / 0x09",
        "category": "device",
    },
    {
        "key": "link.gatt_state",
        "label": "Auto-Pair & GATT Link",
        "direction": "Bidirectional",
        "channel": "Web Bluetooth GATT",
        "category": "link",
    },
    {
        "key": "link.rcsp_auth",
        "label": "JieLi RCSP Security Link",
        "direction": "Bidirectional",
        "channel": "0xAE01 / 0xAE02",
        "category": "link",
    },
    {
        "key": "link.kaha_channel",
        "label": "KaHa Control Channel",
        "direction": "Bidirectional",
        "channel": "6E400002 / 6E400003",
        "category": "link",
    },
    {
        "key": "sys.auto_update",
        "label": "Watch Unsolicited Sys Push",
        "direction": "Watch -> Phone",
        "channel": "RCSP 0x09",
        "category": "system",
    },
]


def _normalize_short_uuid(uuid_str: str) -> str:
    low = (uuid_str or "").strip().lower()
    if len(low) == 36 and low.endswith("-0000-1000-8000-00805f9b34fb") and low.startswith("0000"):
        return low[4:8]
    if low.startswith("0x") and len(low) <= 6:
        return low[2:].zfill(4)
    return low


def parse_sig_heart_rate(raw: bytes) -> Optional[Dict[str, Any]]:
    """Decode standard Bluetooth SIG 0x2A37 Heart Rate Measurement characteristic."""
    if len(raw) < 2:
        return None
    flags = raw[0]
    hr_16bit = bool(flags & 0x01)
    contact_bits = (flags >> 1) & 0x03
    has_energy = bool(flags & 0x08)
    has_rr = bool(flags & 0x10)

    pos = 1
    if hr_16bit:
        if pos + 2 > len(raw):
            return None
        bpm = struct.unpack_from("<H", raw, pos)[0]
        pos += 2
    else:
        bpm = raw[pos]
        pos += 1

    energy_kj: Optional[int] = None
    if has_energy and pos + 2 <= len(raw):
        energy_kj = struct.unpack_from("<H", raw, pos)[0]
        pos += 2

    rr_ms: List[float] = []
    if has_rr:
        while pos + 2 <= len(raw):
            rr_raw = struct.unpack_from("<H", raw, pos)[0]
            rr_ms.append(round((rr_raw / 1024.0) * 1000.0, 1))
            pos += 2

    contact_map = {
        0: "not_supported",
        1: "not_supported",
        2: "no_contact",
        3: "skin_contact",
    }
    return {
        "heart_rate_bpm": bpm,
        "sensor_contact": contact_map.get(contact_bits, "unknown"),
        "energy_kj": energy_kj,
        "rr_intervals_ms": rr_ms,
    }


def decode_ble_telemetry_packet(direction: str, uuid_str: str, raw: bytes) -> Dict[str, Any]:
    """Decode any Watch <-> Phone BLE payload into structured telemetry fields and summary."""
    short = _normalize_short_uuid(uuid_str)
    fields: Dict[str, Any] = {}
    channel = uuid_str or "GATT"
    category = "ble"
    summary = f"{len(raw)}B payload"

    if short == "2a19" and raw:
        bat = int(raw[0])
        channel = "SIG 0x2A19"
        category = "power"
        fields["watch.battery_pct"] = f"{bat}%"
        summary = f"Watch Battery = {bat}%"
    elif short == "2a37" and raw:
        channel = "SIG 0x2A37"
        category = "health"
        hr = parse_sig_heart_rate(raw)
        if hr:
            fields["health.heart_rate_bpm"] = f"{hr['heart_rate_bpm']} bpm ({hr['sensor_contact']})"
            summary = f"HR {hr['heart_rate_bpm']} bpm ({hr['sensor_contact']})"
            if hr["rr_intervals_ms"]:
                summary += f" RR={hr['rr_intervals_ms'][0]}ms"
    elif short == "2a38" and raw:
        loc_code = raw[0]
        loc = _SENSOR_LOCATIONS.get(loc_code, f"Unknown({loc_code})")
        channel = "SIG 0x2A38"
        category = "health"
        fields["health.sensor_location"] = loc
        summary = f"Sensor Location = {loc}"
    elif short in ("2a00", "2a24", "2a26", "2a27", "2a29"):
        text = raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
        dis_map = {
            "2a00": ("GAP 0x2A00", "device.name", "Device Name"),
            "2a24": ("DIS 0x2A24", "device.model", "Model"),
            "2a26": ("DIS 0x2A26", "device.firmware", "Firmware"),
            "2a27": ("DIS 0x2A27", "device.hardware", "Hardware"),
            "2a29": ("DIS 0x2A29", "device.manufacturer", "Manufacturer"),
        }
        channel, key_name, label = dis_map[short]
        category = "device"
        if text:
            fields[key_name] = text
        summary = f"{label} = {text or '<empty>'}"
    elif short in ("ae01", "ae02"):
        channel = "RCSP 0xAE01" if short == "ae01" else "RCSP 0xAE02"
        dec = decode_rcsp_frame(raw)
        if dec.get("matched"):
            summary = str(dec.get("summary", summary))
            kind = dec.get("kind", "")
            op = dec.get("opcode")
            if kind in ("AUTH_CHALLENGE", "AUTH_RESPONSE", "AUTH_PASS"):
                category = "link"
                if kind == "AUTH_PASS":
                    fields["link.rcsp_auth"] = "Authenticated (pass)"
            elif op == 0x03:
                category = "device" if not dec.get("is_command") else "link"
                if "battery_pct" in dec:
                    fields["watch.battery_pct"] = f"{dec['battery_pct']}%"
                if "platform" in dec:
                    fields["device.firmware"] = dec["platform"]
                if "mac" in dec:
                    fields["device.mac"] = dec["mac"]
            elif op == 0x07:
                category = "clock"
                if "rtc_time" in dec:
                    fields["clock.watch_time"] = dec["rtc_time"]["iso"]
                if "battery_pct" in dec:
                    fields["watch.battery_pct"] = f"{dec['battery_pct']}%"
            elif op == 0x08:
                category = "clock"
                if dec.get("is_command") and "rtc_time" in dec:
                    fields["clock.sync_status"] = f"TX {dec['rtc_time']['iso']} (func=0x{dec.get('func', 0):02X})"
                elif not dec.get("is_command"):
                    ok = dec.get("status", 1) == 0
                    fields["clock.sync_status"] = "ACK OK" if ok else f"ACK ERR(0x{dec.get('status', 0):02X})"
            elif op == 0x09:
                category = "system"
                fields["sys.auto_update"] = summary
                if "mac" in dec:
                    fields["device.mac"] = dec["mac"]
                if "rtc_time" in dec:
                    fields["clock.watch_time"] = dec["rtc_time"]["iso"]
                if "battery_pct" in dec:
                    fields["watch.battery_pct"] = f"{dec['battery_pct']}%"
            elif op == 0x1A:
                category = "watchface"
                if dec.get("read_ascii"):
                    fields["watchface.active"] = dec["read_ascii"]
            elif op is not None and 0xA0 <= op <= 0xA6:
                category = "health"
    elif "6e400002" in short or "6e400003" in short:
        channel = "KaHa 6E400002" if "6e400002" in short else "KaHa 6E400003"
        category = "watchface"
        kdec = decode_kaha_response(raw)
        if kdec.get("matched"):
            summary = str(kdec.get("summary", summary))
            if kdec.get("cls") == 0x00 and kdec.get("cmd") == 0x02:
                category = "link"
                fields["link.kaha_channel"] = "Ping ACK OK" if kdec.get("is_response") else "ConnectPing TX"
            if "active_watchface_id" in kdec:
                fields["watchface.active"] = f"face#{kdec['active_watchface_id']}"
            if "watchface_ids" in kdec:
                fields["watchface.installed"] = ", ".join(str(x) for x in kdec["watchface_ids"])

    return {
        "direction": direction,
        "channel": channel,
        "category": category,
        "summary": summary,
        "fields": fields,
    }


class TelemetryStore:
    """Thread-safe bidirectional telemetry registry backed by captures/telemetry_log.jsonl."""

    def __init__(self, captures_dir: Path) -> None:
        self.captures_dir = captures_dir
        self.log_path = captures_dir / "telemetry_log.jsonl"
        self.state_path = captures_dir / "telemetry_state.json"
        self.lock = threading.Lock()
        self.seq = 0
        self.counters: Dict[str, int] = {
            "total": 0,
            "tx": 0,
            "rx": 0,
            "sync": 0,
            "host": 0,
        }
        self.metrics: Dict[str, Dict[str, Any]] = {}
        self.events: Deque[Dict[str, Any]] = deque(maxlen=MAX_TELEMETRY_MEMORY)
        self._init_default_metrics()
        self._load_persisted()

    def _init_default_metrics(self) -> None:
        self.metrics = {
            item["key"]: {
                **item,
                "value": "--",
                "status": "waiting",
                "updated_ts": "",
                "source_channel": item["channel"],
                "samples": 0,
            }
            for item in DEFAULT_TELEMETRY_CATALOG
        }

    def _load_persisted(self) -> None:
        if self.state_path.is_file():
            try:
                saved = json.loads(self.state_path.read_text(encoding="utf-8"))
                self.seq = int(saved.get("seq", self.seq))
                c = saved.get("counters") or {}
                for k in self.counters:
                    if k in c:
                        self.counters[k] = int(c[k])
                saved_metrics = saved.get("metrics") or {}
                for key, m in saved_metrics.items():
                    if isinstance(m, dict):
                        if key in self.metrics:
                            self.metrics[key].update(m)
                        else:
                            self.metrics[key] = m
            except (OSError, ValueError, TypeError):
                pass

        if self.log_path.is_file():
            try:
                lines = self.log_path.read_text(encoding="utf-8").splitlines()
                for line in lines[-MAX_TELEMETRY_MEMORY:]:
                    if not line.strip():
                        continue
                    ev = json.loads(line)
                    if isinstance(ev, dict):
                        self.events.append(ev)
                        self.seq = max(self.seq, int(ev.get("seq", 0)))
            except (OSError, ValueError, TypeError):
                pass

    def _persist_locked(self, appended_event: Optional[Dict[str, Any]] = None) -> None:
        self.captures_dir.mkdir(parents=True, exist_ok=True)
        if appended_event is not None:
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(appended_event, ensure_ascii=True) + "\n")
        state_obj = {
            "seq": self.seq,
            "counters": self.counters,
            "metrics": self.metrics,
        }
        self.state_path.write_text(json.dumps(state_obj, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")

    def _update_metric_locked(
        self,
        key: str,
        value: Any,
        *,
        direction: str,
        channel: str,
        ts: str,
        status: str = "live",
        category: str = "custom",
    ) -> None:
        val_str = str(value)
        if key not in self.metrics:
            self.metrics[key] = {
                "key": key,
                "label": key,
                "direction": direction,
                "channel": channel,
                "category": category,
                "value": val_str,
                "status": status,
                "updated_ts": ts,
                "source_channel": channel,
                "samples": 1,
            }
        else:
            ent = self.metrics[key]
            ent["value"] = val_str
            ent["status"] = status
            ent["updated_ts"] = ts
            if channel:
                ent["source_channel"] = channel
            ent["samples"] = int(ent.get("samples", 0)) + 1

    def record_event(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Decode, merge into telemetry catalog, persist to JSONL, and return recorded row."""
        if not isinstance(payload, dict):
            raise ValueError("Telemetry record must be a JSON object")
        now = datetime.now()
        iso_ts = now.strftime("%Y-%m-%d %H:%M:%S")
        short_ts = now.strftime("%H:%M:%S.") + f"{now.microsecond // 1000:03d}"

        direction = str(payload.get("direction", "Watch -> Phone")).strip() or "Watch -> Phone"
        uuid_str = str(payload.get("uuid", "")).strip()
        hex_raw = str(payload.get("hex", "")).strip()
        explicit_channel = str(payload.get("channel", "")).strip()
        explicit_category = str(payload.get("category", "")).strip()
        explicit_summary = str(payload.get("summary", payload.get("message", ""))).strip()
        explicit_fields = payload.get("fields") if isinstance(payload.get("fields"), dict) else {}

        norm_hex = ""
        decoded: Dict[str, Any] = {
            "channel": explicit_channel or uuid_str or "LAB",
            "category": explicit_category or "system",
            "summary": explicit_summary,
            "fields": {},
        }
        if hex_raw:
            raw_bytes = parse_hex_bytes(hex_raw)
            norm_hex = format_hex(raw_bytes)
            if raw_bytes:
                decoded = decode_ble_telemetry_packet(direction, uuid_str, raw_bytes)

        channel = explicit_channel or decoded["channel"]
        category = explicit_category or decoded["category"]
        summary = explicit_summary or decoded["summary"] or norm_hex or "-"
        merged_fields: Dict[str, Any] = dict(decoded.get("fields") or {})
        merged_fields.update(explicit_fields)

        with self.lock:
            self.seq += 1
            seq = self.seq
            self.counters["total"] += 1
            d_low = direction.lower()
            if "phone -> watch" in d_low or d_low == "tx":
                self.counters["tx"] += 1
            elif "watch -> phone" in d_low or d_low == "rx":
                self.counters["rx"] += 1
            elif "sync" in d_low or category == "clock":
                self.counters["sync"] += 1
            else:
                self.counters["host"] += 1

            for k, v in merged_fields.items():
                if v is None or v == "":
                    continue
                self._update_metric_locked(
                    str(k),
                    v,
                    direction=direction,
                    channel=channel,
                    ts=short_ts,
                    status=str(payload.get("metric_status", "live")),
                    category=category,
                )

            event = {
                "seq": seq,
                "iso_ts": iso_ts,
                "ts": short_ts,
                "direction": direction,
                "channel": channel,
                "category": category,
                "uuid": uuid_str,
                "summary": summary,
                "fields": merged_fields,
                "hex": norm_hex,
                "source": str(payload.get("source", "")).strip(),
            }
            self.events.append(event)
            self._persist_locked(appended_event=event)
            return event

    def get_snapshot(
        self,
        *,
        since: int = 0,
        limit: int = 250,
        direction: str = "",
        category: str = "",
    ) -> Dict[str, Any]:
        """Return latest counters, full telemetry metrics list, and filtered log rows."""
        with self.lock:
            dir_f = direction.strip().lower()
            cat_f = category.strip().lower()
            matched: List[Dict[str, Any]] = []
            for ev in self.events:
                if ev["seq"] <= since:
                    continue
                if dir_f and dir_f not in ev["direction"].lower():
                    continue
                if cat_f and ev["category"].lower() != cat_f:
                    continue
                matched.append(ev)
            if limit > 0 and len(matched) > limit:
                matched = matched[-limit:]

            metrics_list = list(self.metrics.values())
            summary = {
                "watch_battery_pct": self.metrics["watch.battery_pct"]["value"],
                "phone_battery_pct": self.metrics["phone.battery_pct"]["value"],
                "heart_rate_bpm": self.metrics["health.heart_rate_bpm"]["value"],
                "watch_time": self.metrics["clock.watch_time"]["value"],
                "phone_time": self.metrics["clock.phone_time"]["value"],
                "clock_drift_sec": self.metrics["clock.drift_sec"]["value"],
                "sync_status": self.metrics["clock.sync_status"]["value"],
                "active_watchface": self.metrics["watchface.active"]["value"],
                "gatt_state": self.metrics["link.gatt_state"]["value"],
            }
            return {
                "seq": self.seq,
                "counters": dict(self.counters),
                "summary": summary,
                "metrics": metrics_list,
                "events": matched,
                "log_path": str(self.log_path),
            }

    def export_data(self, fmt: str = "jsonl") -> Tuple[str, str, bytes]:
        """Export recorded telemetry log from disk (falling back to memory) as jsonl, json, or csv."""
        rows: List[Dict[str, Any]] = []
        with self.lock:
            if self.log_path.is_file():
                for line in self.log_path.read_text(encoding="utf-8").splitlines():
                    if line.strip():
                        try:
                            rows.append(json.loads(line))
                        except ValueError:
                            continue
            else:
                rows = list(self.events)

        kind = fmt.strip().lower()
        if kind == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["seq", "iso_ts", "ts", "direction", "channel", "category", "uuid", "summary", "fields_json", "hex"])
            for r in rows:
                writer.writerow(
                    [
                        r.get("seq", ""),
                        r.get("iso_ts", ""),
                        r.get("ts", ""),
                        r.get("direction", ""),
                        r.get("channel", ""),
                        r.get("category", ""),
                        r.get("uuid", ""),
                        r.get("summary", ""),
                        json.dumps(r.get("fields") or {}, ensure_ascii=True),
                        r.get("hex", ""),
                    ]
                )
            return "text/csv; charset=utf-8", "telemetry_log.csv", buf.getvalue().encode("utf-8")

        if kind == "json":
            return (
                "application/json; charset=utf-8",
                "telemetry_log.json",
                (json.dumps(rows, indent=2, ensure_ascii=True) + "\n").encode("utf-8"),
            )

        lines_out = "\n".join(json.dumps(r, ensure_ascii=True) for r in rows) + ("\n" if rows else "")
        return "application/x-ndjson; charset=utf-8", "telemetry_log.jsonl", lines_out.encode("utf-8")

    def clear(self) -> Dict[str, Any]:
        """Clear recorded telemetry log while keeping monotonic sequence numbering."""
        with self.lock:
            self.events.clear()
            self.counters = {"total": 0, "tx": 0, "rx": 0, "sync": 0, "host": 0}
            self._init_default_metrics()
            self.captures_dir.mkdir(parents=True, exist_ok=True)
            if self.log_path.is_file():
                self.log_path.write_text("", encoding="utf-8")
            self._persist_locked(appended_event=None)
            return {"ok": True, "seq": self.seq}
