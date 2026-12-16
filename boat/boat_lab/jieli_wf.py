"""JieLi ResFS ('res') and RU40 watchface analyzer for JieLi-based BLE smartwatch flash dumps."""

from __future__ import annotations

import math
import re
import struct
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .protocol import crc16_ccitt_false, crc16_modbus, crc16_xmodem, format_hex
from .rcsp import parse_jieli_res_container

_CRC16_ALGOS = {
    "crc16_xmodem": crc16_xmodem,
    "crc16_ccitt_false": crc16_ccitt_false,
    "crc16_modbus": crc16_modbus,
}


def _match_crc16(expected_u16: int, buf: bytes) -> Optional[str]:
    for name, fn in _CRC16_ALGOS.items():
        if fn(buf) == expected_u16:
            return name
    return None


def _printable_strings(data: bytes, min_len: int = 3) -> List[str]:
    out: List[str] = []
    cur: List[str] = []
    for b in data:
        if 32 <= b < 127:
            cur.append(chr(b))
        else:
            if len(cur) >= min_len:
                out.append("".join(cur))
            cur = []
    if len(cur) >= min_len:
        out.append("".join(cur))
    return out


def analyze_tidx(buf: bytes) -> Dict[str, Any]:
    """Analyze a JieLi TIDX ('index.idx') subfile."""
    if len(buf) < 16 or buf[:4] != b"TIDX":
        return {"matched": False, "size": len(buf)}
    hdr_crc_le = struct.unpack_from("<H", buf, 4)[0]
    hdr_algo = _match_crc16(hdr_crc_le, buf[6:16])
    count = struct.unpack_from("<I", buf, 12)[0]
    items: List[Dict[str, Any]] = []
    pos = 16
    for _ in range(min(count, 64)):
        if pos + 4 > len(buf):
            break
        item_crc_le = struct.unpack_from("<H", buf, pos)[0]
        rec_len = buf[pos + 2]
        item_id = buf[pos + 3]
        name_end = min(len(buf), pos + 3 + rec_len - 1) if rec_len >= 1 else len(buf)
        raw_rec = buf[pos + 2 : pos + 3 + rec_len - 1] if pos + 2 + rec_len <= len(buf) else buf[pos + 2 :]
        nul = buf.find(b"\x00", pos + 4)
        if nul != -1:
            name = buf[pos + 4 : nul].decode("ascii", errors="replace")
            next_pos = nul + 1
        else:
            name = buf[pos + 4 : name_end].decode("ascii", errors="replace")
            next_pos = max(pos + 4, name_end)
        item_algo = _match_crc16(item_crc_le, buf[pos + 2 : next_pos])
        items.append(
            {
                "id": item_id,
                "rec_len": rec_len,
                "name": name,
                "crc_le": f"0x{item_crc_le:04X}",
                "crc_match": item_algo or _match_crc16(item_crc_le, raw_rec),
            }
        )
        pos = next_pos
    return {
        "matched": True,
        "size": len(buf),
        "header_crc_le": f"0x{hdr_crc_le:04X}",
        "header_crc_match": hdr_algo,
        "count": count,
        "items": items,
    }


def _probe_rle_rows(pix: bytes, w: int, h: int) -> Dict[str, Any]:
    """Check if pix begins with h u32 scanline descriptors and test RLE encodings."""
    if h <= 0 or w <= 0 or len(pix) < h * 4:
        return {"row_table": False}
    table = [struct.unpack_from("<I", pix, y * 4)[0] for y in range(h)]
    rows = [(v & 0x1FFFFF, v >> 21) for v in table]
    if rows[0][0] != h * 4:
        return {"row_table": False, "first_off": rows[0][0], "expected_off": h * 4}
    valid_bounds = all(off + rlen <= len(pix) for off, rlen in rows)
    last_end = rows[-1][0] + rows[-1][1]

    best: Optional[Dict[str, Any]] = None
    best_partial: Optional[Dict[str, Any]] = None
    for bpp in (2, 3, 4, 1):
        for rle_bias in (0, 1):
            for lit_bias in (0, 1):
                exact_rows = 0
                clean_rows = 0
                for off, rlen in rows:
                    row = pix[off : off + rlen]
                    pos = 0
                    px = 0
                    ok = True
                    while pos < len(row):
                        tok = row[pos]
                        pos += 1
                        if tok & 0x80:
                            cnt = (tok & 0x7F) + rle_bias
                            if cnt == 0 or pos + bpp > len(row):
                                ok = False
                                break
                            pos += bpp
                            px += cnt
                        else:
                            cnt = tok + lit_bias
                            if cnt == 0 or pos + cnt * bpp > len(row):
                                ok = False
                                break
                            pos += cnt * bpp
                            px += cnt
                    if ok and pos == len(row):
                        clean_rows += 1
                        if px == w:
                            exact_rows += 1
                cand = {
                    "bpp": bpp,
                    "rle_bias": rle_bias,
                    "lit_bias": lit_bias,
                    "clean_rows": clean_rows,
                    "exact_rows": exact_rows,
                }
                if exact_rows == h and clean_rows == h:
                    if best is None or bpp > best["bpp"]:
                        best = cand
                if best_partial is None or (exact_rows, clean_rows) > (
                    best_partial["exact_rows"],
                    best_partial["clean_rows"],
                ):
                    best_partial = cand

    mid = h // 2
    return {
        "row_table": True,
        "valid_bounds": valid_bounds,
        "last_end": last_end,
        "pix_len": len(pix),
        "row0": f"off=0x{rows[0][0]:X} len={rows[0][1]} hex={format_hex(pix[rows[0][0] : rows[0][0] + min(24, rows[0][1])])}",
        "row_mid": f"y={mid} off=0x{rows[mid][0]:X} len={rows[mid][1]} hex={format_hex(pix[rows[mid][0] : rows[mid][0] + min(24, rows[mid][1])])}",
        "rle_match": best or best_partial,
    }


def analyze_ru40(buf: bytes, *, probe_rle: bool = True) -> Dict[str, Any]:
    """Inspect a JieLi RU40 resource/view subfile and find embedded image descriptors."""
    if len(buf) < 60 or buf[:4] not in (b"RU40", b"RU50"):
        return {"matched": False, "size": len(buf), "head": format_hex(buf[:64])}
    magic = buf[:4].decode("ascii")
    ver, count = struct.unpack_from("<HH", buf, 4)

    # Scan candidate 20-byte image records: crc_hdr(2), crc_pix(2), fmt(4), w(2), h(2), size(4), off(4)
    verified_images: List[Dict[str, Any]] = []
    seen_offs = set()
    for off in range(0x38, min(len(buf) - 19, 0x4000), 2):
        crc_hdr, crc_pix = struct.unpack_from("<HH", buf, off)
        fmt_bytes = buf[off + 4 : off + 8]
        w, h, pix_size, pix_off = struct.unpack_from("<HHII", buf, off + 8)
        if not (1 <= w <= 512 and 1 <= h <= 512 and 1 <= pix_size <= len(buf)):
            continue
        if pix_off < 0x3C or pix_off + pix_size > len(buf):
            continue
        pix_algo = _match_crc16(crc_pix, buf[pix_off : pix_off + pix_size])
        hdr_algo = _match_crc16(crc_hdr, buf[off + 2 : off + 20])
        if not pix_algo and not hdr_algo:
            continue
        if off in seen_offs:
            continue
        seen_offs.add(off)
        pix_blob = buf[pix_off : pix_off + pix_size]
        verified_images.append(
            {
                "desc_offset": f"0x{off:X}",
                "format_hex": format_hex(fmt_bytes),
                "width": w,
                "height": h,
                "pix_size": pix_size,
                "pix_offset": f"0x{pix_off:X}",
                "crc_hdr": f"0x{crc_hdr:04X}",
                "crc_hdr_match": hdr_algo,
                "crc_pix": f"0x{crc_pix:04X}",
                "crc_pix_match": pix_algo,
                "pix_head32": format_hex(pix_blob[:32]),
                "probe": _probe_rle_rows(pix_blob, w, h) if probe_rle else {},
            }
        )

    return {
        "matched": True,
        "magic": magic,
        "size": len(buf),
        "field_u16_04": f"0x{ver:04X}",
        "field_u16_06": count,
        "header_hex_96": format_hex(buf[:96]),
        "header_hex_256": format_hex(buf[:256]),
        "tail_hex_64": format_hex(buf[-64:]) if len(buf) > 96 else "",
        "sec1_offset": f"0x{struct.unpack_from('<I', buf, 0x1C)[0]:X}" if struct.unpack_from("<I", buf, 8)[0] >= 2 and struct.unpack_from("<I", buf, 0x1C)[0] < len(buf) else None,
        "sec1_head64": (
            format_hex(buf[struct.unpack_from("<I", buf, 0x1C)[0] : struct.unpack_from("<I", buf, 0x1C)[0] + 64])
            if struct.unpack_from("<I", buf, 8)[0] >= 2 and struct.unpack_from("<I", buf, 0x1C)[0] < len(buf)
            else ""
        ),
        "images": verified_images,
    }


def analyze_resfs_watchface(data: bytes, label: str = "WATCH", *, probe_rle: bool = True) -> Dict[str, Any]:
    """Deeply analyze a JieLi ResFS watchface binary and verify its CRCs."""
    parsed = parse_jieli_res_container(data)
    if not parsed.get("matched"):
        return {"matched": False, "label": label, "size": len(data)}

    hdr_self_le, hdr_body_le = struct.unpack_from("<HH", data, 0)
    hdr_self_algo = _match_crc16(hdr_self_le, data[2:32])
    hdr_body_algo = _match_crc16(hdr_body_le, data[32:])

    subfiles: List[Dict[str, Any]] = []
    child_off = int(parsed["child_offset"])
    for idx, f in enumerate(parsed["files"]):
        rec_off = child_off + idx * 32
        rec_self_le, rec_data_le = struct.unpack_from("<HH", data, rec_off)
        rec_self_algo = _match_crc16(rec_self_le, data[rec_off + 2 : rec_off + 32])
        payload = data[f["offset"] : f["offset"] + f["size"]] if f["complete"] else b""
        rec_data_algo = _match_crc16(rec_data_le, payload) if f["complete"] else None

        detail: Dict[str, Any] = {}
        name_low = f["name"].lower()
        if f["complete"]:
            if name_low == "index.idx":
                detail = analyze_tidx(payload)
            elif name_low.endswith((".res", ".view", ".str")):
                detail = analyze_ru40(payload, probe_rle=probe_rle)
            elif name_low.endswith(".json"):
                detail = {"json_text": payload.decode("utf-8", errors="replace")}
            elif name_low.endswith(".sty"):
                detail = inspect_sty_widgets(payload)

        subfiles.append(
            {
                "name": f["name"],
                "offset": f["offset"],
                "size": f["size"],
                "complete": f["complete"],
                "crc_self_le": f"0x{rec_self_le:04X}",
                "crc_self_match": rec_self_algo,
                "crc_data_le": f"0x{rec_data_le:04X}",
                "crc_data_match": rec_data_algo,
                "detail": detail,
            }
        )

    return {
        "matched": True,
        "label": label,
        "actual_size": len(data),
        "declared_size": parsed["declared_size"],
        "header_crc_self_le": f"0x{hdr_self_le:04X}",
        "header_crc_self_match": hdr_self_algo,
        "header_crc_body_le": f"0x{hdr_body_le:04X}",
        "header_crc_body_match": hdr_body_algo,
        "subfiles": subfiles,
    }


def format_watchface_report(analysis: Dict[str, Any]) -> str:
    """Format a compact human-readable report for terminal / saved analysis file."""
    if not analysis.get("matched"):
        return f"=== {analysis.get('label', '?')} ({analysis.get('size', 0)}B): NOT JieLi ResFS ==="

    lines: List[str] = [
        f"=== {analysis['label']} ({analysis['actual_size']}B / declared={analysis['declared_size']}B) ===",
        f"Header CRC: self={analysis['header_crc_self_le']}({analysis['header_crc_self_match']}) "
        f"body={analysis['header_crc_body_le']}({analysis['header_crc_body_match']})",
    ]
    for sf in analysis["subfiles"]:
        lines.append(
            f"  - {sf['name']:12s} off=0x{sf['offset']:05X} size={sf['size']:6d}B "
            f"self={sf['crc_self_le']}({sf['crc_self_match']}) "
            f"data={sf['crc_data_le']}({sf['crc_data_match']})"
        )
        d = sf["detail"]
        if sf["name"].lower() == "index.idx" and d.get("matched"):
            lines.append(
                f"      TIDX hdr_crc={d['header_crc_le']}({d['header_crc_match']}) count={d['count']} "
                + ", ".join(f"{it['id']}:{it['name']}({it['crc_match']})" for it in d["items"])
            )
        elif sf["name"].lower().endswith(".json") and "json_text" in d:
            lines.append("      JSON: " + " ".join(d["json_text"].split()))
        elif sf["name"].lower().endswith(".sty") and "head96" in d:
            lines.append(f"      STY strings={d['strings']}")
            if d.get("rects_240"):
                rects_txt = ", ".join(
                    f"({r['x']},{r['y']} {r['w']}x{r['h']})" for r in d["rects_240"]
                )
                lines.append(f"      STY rects_240px=[{rects_txt}]")
            lines.append(f"      STY all: {d['hex']}")
        elif sf["name"].lower().endswith((".res", ".view", ".str")) and d.get("matched"):
            lines.append(
                f"      {d['magic']} u16[4]={d['field_u16_04']} u16[6]={d['field_u16_06']} "
                f"verified_imgs={len(d['images'])}"
            )
            lines.append(f"      hdr96: {d['header_hex_96']}")
            if d.get("sec1_offset"):
                lines.append(f"      sec1@{d['sec1_offset']}: {d['sec1_head64']}")
            if d.get("tail_hex_64"):
                lines.append(f"      tail64: {d['tail_hex_64']}")
            if not d["images"]:
                lines.append(f"      hdr[96:256]: {d['header_hex_256'][288:]}")
            for idx_im, im in enumerate(d["images"], start=1):
                pr = im.get("probe") or {}
                rle_s = f"bpp={pr['rle_match']['bpp']}" if pr.get("rle_match") else "no_rle"
                if idx_im <= 4:
                    lines.append(
                        f"        img#{idx_im}@{im['desc_offset']} {im['width']}x{im['height']} fmt=[{im['format_hex']}] "
                        f"pix_off={im['pix_offset']} pix_sz={im['pix_size']}B "
                        f"crc=({im['crc_hdr_match']}/{im['crc_pix_match']})"
                    )
                    if pr.get("row_table"):
                        lines.append(
                            f"          row_table: end={pr['last_end']}/{pr['pix_len']} valid={pr['valid_bounds']} rle={pr['rle_match']}"
                        )
                    else:
                        lines.append(f"          no_row_table: {pr} head={im['pix_head32']}")
                else:
                    lines.append(
                        f"        img#{idx_im:02d}@{im['desc_offset']} {im['width']}x{im['height']} fmt=[{im['format_hex']}] "
                        f"pix_sz={im['pix_size']}B {rle_s}"
                    )
        elif sf["name"].lower().endswith(".sty") and "head96" in d:
            lines.append(f"      STY strings={d['strings']}")
            if d.get("rects_240"):
                rects_txt = ", ".join(
                    f"({r['x']},{r['y']} {r['w']}x{r['h']})" for r in d["rects_240"]
                )
                lines.append(f"      STY rects_240px=[{rects_txt}]")
            lines.append(f"      STY all: {d['hex']}")
    return "\n".join(lines)


def inspect_sty_widgets(payload: bytes) -> Dict[str, Any]:
    """Inspect a JieLi .sty layout file for header fields, printable widget tags, and 240x240 rects."""
    strings = _printable_strings(payload, min_len=2)[:32]
    hdr_info: Dict[str, Any] = {}
    if len(payload) >= 16:
        u0, u2, u8, u12 = struct.unpack_from("<HHII", payload, 0)
        hdr_info = {
            "u16_00": f"0x{u0:04X}",
            "u16_02": f"0x{u2:04X}",
            "u32_08": u8,
            "u32_0c": u12,
        }

    # Scan normalized 0..10000 widget rects preceding FF FF FF 64 markers
    rects_240: List[Dict[str, int]] = []
    marker = b"\xff\xff\xff\x64"
    pos = 16
    while True:
        idx = payload.find(marker, pos)
        if idx == -1:
            break
        if idx >= 16:
            x_n, y_n, w_n, h_n = struct.unpack_from("<IIII", payload, idx - 16)
            if (
                0 <= x_n <= 10000
                and 0 <= y_n <= 10000
                and 0 < w_n <= 10000
                and 0 < h_n <= 10000
                and not (x_n == 0 and y_n == 0 and w_n == 10000 and h_n == 10000)
            ):
                rects_240.append(
                    {
                        "x": round(x_n * 240 / 10000),
                        "y": round(y_n * 240 / 10000),
                        "w": round(w_n * 240 / 10000),
                        "h": round(h_n * 240 / 10000),
                    }
                )
        pos = idx + 4

    return {
        "size": len(payload),
        "header": hdr_info,
        "rects_240": rects_240,
        "hex": format_hex(payload),
        "head96": format_hex(payload[:96]),
        "strings": strings,
    }


def summarize_watchface_capabilities(analyses: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Summarize each analyzed watchface's completeness, image inventory, and .sty tags."""
    out: List[Dict[str, Any]] = []
    for a in analyses:
        if not a.get("matched"):
            out.append(
                {
                    "label": a.get("label", "?"),
                    "matched": False,
                    "actual_size": a.get("size", 0),
                    "declared_size": 0,
                    "complete": False,
                    "image_count": 0,
                    "image_dims": [],
                    "sty_size": 0,
                    "sty_strings": [],
                    "role_hint": "Not JieLi ResFS",
                }
            )
            continue

        actual_sz = int(a.get("actual_size", 0))
        decl_sz = int(a.get("declared_size", 0))
        subfiles = a.get("subfiles") or []
        all_complete = actual_sz >= decl_sz and all(sf.get("complete") for sf in subfiles)

        sty_size = 0
        sty_strings: List[str] = []
        image_dims: List[str] = []
        for sf in subfiles:
            nm = str(sf.get("name", "")).lower()
            d = sf.get("detail") or {}
            if nm.endswith(".sty"):
                sty_size = int(sf.get("size", 0))
                sty_strings = list(d.get("strings") or [])
            elif nm.endswith(".res") and d.get("matched"):
                for im in d.get("images") or []:
                    image_dims.append(f"{im['width']}x{im['height']}")

        if not all_complete:
            hint = f"Header-only ({actual_sz}B / {decl_sz}B) — dump full file to inspect widgets"
        elif len(image_dims) > 6:
            hint = f"Rich multi-sprite template ({len(image_dims)} imgs) — candidate for animations/widgets"
        elif len(image_dims) == 4:
            hint = "Analog dial template (BG + 3 hands)"
        elif len(image_dims) == 0:
            hint = "Minimal / builtin reference slot (no custom .res images)"
        else:
            hint = f"Complete ({len(image_dims)} imgs)"

        out.append(
            {
                "label": a.get("label", "?"),
                "matched": True,
                "actual_size": actual_sz,
                "declared_size": decl_sz,
                "complete": all_complete,
                "image_count": len(image_dims),
                "image_dims": image_dims,
                "sty_size": sty_size,
                "sty_strings": sty_strings,
                "role_hint": hint,
            }
        )
    return out


def analyze_wmem_bytes(data: bytes) -> Dict[str, Any]:
    """Summarize non-zero records and metadata inside JieLi WMEM.BIN."""
    declared_size = struct.unpack_from("<I", data, 0)[0] if len(data) >= 4 else 0
    magic_hex = format_hex(data[4:8]) if len(data) >= 8 else ""
    rows: List[str] = []
    nonzero_offsets: List[int] = []
    for off in range(0, len(data), 16):
        chunk = data[off : off + 16]
        if any(b != 0 for b in chunk):
            nonzero_offsets.append(off)
            if len(rows) < 64:
                asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
                rows.append(f"  0x{off:04X}: {format_hex(chunk):<47s} | {asc}")
    return {
        "size": len(data),
        "declared_size": declared_size,
        "magic_hex": magic_hex,
        "strings": _printable_strings(data, min_len=3)[:40],
        "nonzero_16b_rows": len(nonzero_offsets),
        "rows": rows,
    }


def analyze_flash_dir(flash_dir: Path) -> Dict[str, Any]:
    """Analyze dumped WATCH*.bin files inside captures/watch_flash."""
    targets: List[str] = []
    preferred_bases = ["WATCH", "WATCH1", "WATCH2", "WATCH3", "WATCH4", "WATCH5", "SIDEBAR"]
    for base in preferred_bases:
        full_name = f"{base}.bin"
        head_name = f"{base}_head.bin"
        if (flash_dir / full_name).exists():
            targets.append(full_name)
        elif (flash_dir / head_name).exists():
            targets.append(head_name)

    if flash_dir.exists():
        skip_lower = {"boot.bin", "fat1.bin", "root_dir.bin", "wmem.bin"}
        for p in sorted(flash_dir.glob("*.bin")):
            if p.name.lower() in skip_lower or p.name.endswith("_head.bin") or p.name in targets:
                continue
            targets.append(p.name)

    analyses: List[Dict[str, Any]] = []
    report_blocks: List[str] = []
    for name in targets:
        p = flash_dir / name
        if not p.exists():
            continue
        res = analyze_resfs_watchface(p.read_bytes(), label=name)
        analyses.append(res)
        report_blocks.append(format_watchface_report(res))
    report_text = "\n\n".join(report_blocks) if report_blocks else f"No WATCH*.bin files found in {flash_dir}"
    watch_p = flash_dir / "WATCH.bin"
    if watch_p.exists():
        diag = detect_watch_bin_0x20_order(watch_p.read_bytes())
        report_text += (
            f"\n\n=== 0x20 Pixel Channel Calibration (WATCH.bin res#0 vs view) ===\n"
            f"samples={diag['samples']} l1_argb={diag['l1_argb']} l1_abgr={diag['l1_abgr']} "
            f"=> swap_rb={diag['swap_rb']}"
        )
    wmem_info: Optional[Dict[str, Any]] = None
    wmem_p = next((p for p in (flash_dir / "WMEM.BIN", flash_dir / "wmem.bin") if p.exists()), None)
    if wmem_p is not None:
        wmem_info = analyze_wmem_bytes(wmem_p.read_bytes())
        wmem_lines = [
            f"\n\n=== {wmem_p.name} ({wmem_info['size']}B, declared={wmem_info['declared_size']}B, magic={wmem_info['magic_hex']}, nonzero_rows={wmem_info['nonzero_16b_rows']}) ==="
        ]
        if wmem_info["strings"]:
            wmem_lines.append("strings: " + ", ".join(wmem_info["strings"]))
        wmem_lines.extend(wmem_info["rows"])
        report_text += "\n".join(wmem_lines)
    if flash_dir.exists():
        (flash_dir / "analysis_report.txt").write_text(report_text + "\n", encoding="utf-8")
    return {
        "analyses": analyses,
        "summaries": summarize_watchface_capabilities(analyses),
        "report": report_text,
        "wmem": wmem_info,
    }


def decode_ru40_rle_to_rgba(pix: bytes, w: int, h: int, bpp: int, *, swap_rb: bool = False) -> bytes:
    """Decode an RU40 row-table RLE blob (bpp=3 or bpp=4) into flat RGBA [R,G,B,A] bytes."""
    if len(pix) < h * 4:
        raise ValueError(f"Pixel buffer too short for {h} rows")
    out = bytearray(w * h * 4)
    for y in range(h):
        val = struct.unpack_from("<I", pix, y * 4)[0]
        off = val & 0x1FFFFF
        rlen = val >> 21
        row = pix[off : off + rlen]
        pos = 0
        x = 0
        while pos < len(row) and x < w:
            tok = row[pos]
            pos += 1
            if tok & 0x80:
                cnt = tok & 0x7F
                px = row[pos : pos + bpp]
                pos += bpp
                reps = cnt
            else:
                cnt = tok
                reps = cnt
                px = b""
            for k in range(reps):
                if x >= w:
                    break
                cur = px if (tok & 0x80) else row[pos + k * bpp : pos + (k + 1) * bpp]
                if bpp == 4:
                    a, c1, c2, c3 = cur[0], cur[1], cur[2], cur[3]
                    r, g, b = (c3, c2, c1) if swap_rb else (c1, c2, c3)
                elif bpp == 3:
                    a = cur[0]
                    c565 = (cur[1] << 8) | cur[2]
                    r = ((c565 >> 11) & 0x1F) * 255 // 31
                    g = ((c565 >> 5) & 0x3F) * 255 // 63
                    b = (c565 & 0x1F) * 255 // 31
                else:
                    a, r, g, b = 255, cur[0], cur[0], cur[0]
                di = (y * w + x) * 4
                out[di] = r
                out[di + 1] = g
                out[di + 2] = b
                out[di + 3] = a
                x += 1
            if not (tok & 0x80):
                pos += cnt * bpp
    return bytes(out)


def detect_watch_bin_0x20_order(watch_bin: bytes) -> Dict[str, Any]:
    """Compare WATCH.bin img#0 (fmt 0x20) against watch.view (fmt 0x30 RGB565_BE) to verify R/B order."""
    parsed = parse_jieli_res_container(watch_bin)
    if not parsed.get("matched"):
        return {"samples": 0, "l1_argb": 0, "l1_abgr": 0, "swap_rb": False}
    files = {f["name"]: watch_bin[f["offset"] : f["offset"] + f["size"]] for f in parsed["files"] if f["complete"]}
    res_buf = next((v for k, v in files.items() if k.endswith(".res")), b"")
    view_buf = next((v for k, v in files.items() if k.endswith(".view")), b"")
    res_ru = analyze_ru40(res_buf)
    view_ru = analyze_ru40(view_buf)
    if not res_ru.get("images") or not view_ru.get("images"):
        return {"samples": 0, "l1_argb": 0, "l1_abgr": 0, "swap_rb": False}

    im0 = res_ru["images"][0]
    iv0 = view_ru["images"][0]
    w0, h0 = int(im0["width"]), int(im0["height"])
    wv, hv = int(iv0["width"]), int(iv0["height"])
    if w0 <= 0 or h0 <= 0 or wv <= 0 or hv <= 0:
        return {"samples": 0, "l1_argb": 0, "l1_abgr": 0, "swap_rb": False}

    pix0 = res_buf[int(im0["pix_offset"], 16) : int(im0["pix_offset"], 16) + int(im0["pix_size"])]
    pixv = view_buf[int(iv0["pix_offset"], 16) : int(iv0["pix_offset"], 16) + int(iv0["pix_size"])]
    rgba0 = decode_ru40_rle_to_rgba(pix0, w0, h0, 4, swap_rb=False)
    rgbav = decode_ru40_rle_to_rgba(pixv, wv, hv, 3)

    samples = 0
    l1_argb = 0
    l1_abgr = 0
    for yv in range(0, hv, 2):
        y0 = min(h0 - 1, (yv * h0) // hv)
        for xv in range(0, wv, 2):
            iv = (yv * wv + xv) * 4
            if rgbav[iv + 3] < 200:
                continue
            x0 = min(w0 - 1, (xv * w0) // wv)
            i0 = (y0 * w0 + x0) * 4
            if rgba0[i0 + 3] < 200:
                continue
            r0, g0, b0 = rgba0[i0], rgba0[i0 + 1], rgba0[i0 + 2]
            rv, gv, bv = rgbav[iv], rgbav[iv + 1], rgbav[iv + 2]
            if abs(rv - bv) <= 12 and abs(r0 - b0) <= 12:
                continue
            samples += 1
            l1_argb += abs(r0 - rv) + abs(g0 - gv) + abs(b0 - bv)
            l1_abgr += abs(b0 - rv) + abs(g0 - gv) + abs(r0 - bv)
    return {
        "samples": samples,
        "l1_argb": l1_argb,
        "l1_abgr": l1_abgr,
        "swap_rb": samples > 0 and l1_abgr < l1_argb,
    }


def _encode_rle_row(tokens: List[bytes], bpp: int) -> bytes:
    """Encode a single scanline of w bpp-byte pixel tokens using RLE (bias=0)."""
    out = bytearray()
    n = len(tokens)
    i = 0
    while i < n:
        # Check run length of identical pixels
        run = 1
        while i + run < n and run < 127 and tokens[i + run] == tokens[i]:
            run += 1
        if run >= 2:
            out.append(0x80 | run)
            out.extend(tokens[i])
            i += run
        else:
            lit_start = i
            lit = 0
            while i + lit < n and lit < 127:
                if i + lit + 1 < n and tokens[i + lit] == tokens[i + lit + 1]:
                    if i + lit + 2 < n and tokens[i + lit] == tokens[i + lit + 2]:
                        break
                lit += 1
            if lit == 0:
                lit = 1
            out.append(lit)
            for k in range(lit):
                out.extend(tokens[lit_start + k])
            i += lit
    return bytes(out)


def _quantize_channel(val: int, step: int) -> int:
    """Snap a 0..255 color channel to step multiples to maximize RLE runs."""
    if step <= 1:
        return val
    half = step // 2
    q = ((val + half) // step) * step
    return 255 if q > 255 else q


def encode_ru40_rle_blob(
    rgba: bytes,
    w: int,
    h: int,
    *,
    bpp: int = 3,
    swap_rb: bool = False,
    quantize_step: int = 1,
) -> bytes:
    """Encode flat RGBA [R,G,B,A] pixels into an RU40 row-table RLE blob (bpp=3 or bpp=4)."""
    if len(rgba) != w * h * 4:
        raise ValueError(f"Expected {w * h * 4} RGBA bytes, got {len(rgba)}")
    if bpp not in (3, 4):
        raise ValueError("bpp must be 3 (fmt 0x30) or 4 (fmt 0x20)")
    if quantize_step < 1:
        raise ValueError("quantize_step must be >= 1")

    rgb_lut = [_quantize_channel(v, quantize_step) if quantize_step > 1 else v for v in range(256)]
    if quantize_step >= 8:
        a_lut = [0 if v < 16 else (255 if v >= 240 else _quantize_channel(v, quantize_step)) for v in range(256)]
    else:
        a_lut = list(range(256))

    empty_tok = b"\x00" * bpp
    empty_row = b"\x00" * (w * 4)
    empty_rle = _encode_rle_row([empty_tok] * w, bpp)
    row_stride = w * 4
    tok_cache: Dict[Tuple[int, int, int, int], bytes] = {}

    encoded_rows: List[bytes] = []
    for y in range(h):
        base = y * row_stride
        if rgba[base : base + row_stride] == empty_row:
            encoded_rows.append(empty_rle)
            continue
        row_tokens: List[bytes] = []
        for off in range(base, base + row_stride, 4):
            a = a_lut[rgba[off + 3]]
            if a == 0:
                row_tokens.append(empty_tok)
                continue
            r = rgb_lut[rgba[off]]
            g = rgb_lut[rgba[off + 1]]
            b = rgb_lut[rgba[off + 2]]
            key = (a, r, g, b)
            tok = tok_cache.get(key)
            if tok is None:
                if bpp == 4:
                    tok = bytes((a, b, g, r) if swap_rb else (a, r, g, b))
                else:
                    c565 = ((r & 0xF8) << 8) | ((g & 0xFC) << 3) | (b >> 3)
                    tok = struct.pack(">BH", a, c565)
                tok_cache[key] = tok
            row_tokens.append(tok)
        encoded_rows.append(_encode_rle_row(row_tokens, bpp))

    table = bytearray()
    cur_off = h * 4
    for rbytes in encoded_rows:
        if cur_off > 0x1FFFFF or len(rbytes) > 0x7FF:
            raise ValueError(f"Row exceeds RU40 21/11-bit limits (off={cur_off}, len={len(rbytes)})")
        table.extend(struct.pack("<I", (cur_off & 0x1FFFFF) | ((len(rbytes) & 0x7FF) << 21)))
        cur_off += len(rbytes)
    return bytes(table) + b"".join(encoded_rows)


def apply_circle_mask_rgba(rgba: bytes, w: int, h: int) -> bytes:
    """Apply smooth anti-aliased circular dial mask (keeps bezel corners alpha=0)."""
    out = bytearray(rgba)
    cx = (w - 1) / 2.0
    cy = (h - 1) / 2.0
    rad = min(w, h) / 2.0 - 0.5
    for y in range(h):
        dy = y - cy
        for x in range(w):
            dx = x - cx
            dist = (dx * dx + dy * dy) ** 0.5
            off = (y * w + x) * 4
            if dist > rad + 0.75:
                out[off] = 0
                out[off + 1] = 0
                out[off + 2] = 0
                out[off + 3] = 0
            elif dist > rad - 0.75:
                cov = max(0.0, min(1.0, (rad + 0.75 - dist) / 1.5))
                out[off + 3] = int(out[off + 3] * cov)
    return bytes(out)


def downsample_rgba_240_to_150(rgba_240: bytes) -> bytes:
    """Downsample 240x240 RGBA to 150x150 RGBA with circular preview mask."""
    if len(rgba_240) != 240 * 240 * 4:
        raise ValueError(f"Expected 230400 RGBA bytes, got {len(rgba_240)}")
    out = bytearray(150 * 150 * 4)
    scale = 240.0 / 150.0
    for y in range(150):
        y0 = int(y * scale)
        y1 = min(240, max(y0 + 1, int((y + 1) * scale)))
        for x in range(150):
            x0 = int(x * scale)
            x1 = min(240, max(x0 + 1, int((x + 1) * scale)))
            sr = sg = sb = sa = cnt = 0
            for sy in range(y0, y1):
                row_base = sy * 240 * 4
                for sx in range(x0, x1):
                    idx = row_base + sx * 4
                    sr += rgba_240[idx]
                    sg += rgba_240[idx + 1]
                    sb += rgba_240[idx + 2]
                    sa += rgba_240[idx + 3]
                    cnt += 1
            di = (y * 150 + x) * 4
            out[di] = sr // cnt
            out[di + 1] = sg // cnt
            out[di + 2] = sb // cnt
            out[di + 3] = sa // cnt
    return apply_circle_mask_rgba(bytes(out), 150, 150)


def pack_ru40_single(pix_blob: bytes, w: int, h: int, fmt_bytes: bytes = b"\x00\x00\x01\x30") -> bytes:
    """Pack a single-image 1-section RU40 container matching watch.view/watch4.view."""
    buf = bytearray(0x450 + len(pix_blob))
    buf[0:4] = b"RU40"
    struct.pack_into("<HHII", buf, 4, 0x0300, 1, 1, 0)
    struct.pack_into("<II", buf, 0x10, 0, 0x18)
    struct.pack_into("<IHH", buf, 0x18, 0x30, 1, 0x54)
    struct.pack_into("<II", buf, 0x20, 0, 0x3C)
    struct.pack_into("<HHIIII", buf, 0x28, 1, 0x50, 0, 256, 0x50, 0x400)
    desc_off = 0x3C
    buf[desc_off + 4 : desc_off + 8] = fmt_bytes
    struct.pack_into("<HHII", buf, desc_off + 8, w, h, len(pix_blob), 0x450)
    struct.pack_into("<H", buf, desc_off + 2, crc16_xmodem(pix_blob))
    struct.pack_into("<H", buf, desc_off, crc16_xmodem(bytes(buf[desc_off + 2 : desc_off + 20])))
    buf[0x450:] = pix_blob
    return bytes(buf)


def build_tidx_bytes(names: List[str]) -> bytes:
    """Build a JieLi TIDX index.idx file matching WATCH/WATCH4 verbatim."""
    hdr = bytearray(16)
    hdr[0:4] = b"TIDX"
    hdr[6:12] = b"\xff" * 6
    struct.pack_into("<I", hdr, 12, len(names))
    struct.pack_into("<H", hdr, 4, crc16_xmodem(bytes(hdr[6:16])))
    out = bytearray(hdr)
    for idx, name in enumerate(names, start=1):
        enc = name.encode("ascii")
        rec_len = len(enc) + 5
        rec_body = bytes([rec_len, idx]) + enc + b"\x00"
        crc = crc16_xmodem(rec_body)
        out.extend(struct.pack("<H", crc) + rec_body)
    return bytes(out)


def pack_resfs_container(named_files: List[tuple], root_name: str = "res") -> bytes:
    """Pack a JieLi ResFS container ('res') with 32B alignment and CRC-16/XMODEM checksums."""
    n = len(named_files)
    if n == 0:
        raise ValueError("ResFS requires at least 1 file")
    toc_size = 32 * (1 + n)
    cur_off = (toc_size + 31) & ~31

    body = bytearray(b"\xff" * (cur_off - toc_size))
    records = bytearray()
    for idx, (fname, data) in enumerate(named_files):
        fname_b = fname.encode("ascii")
        if len(fname_b) > 15:
            raise ValueError(f"ResFS filename too long (max 15): {fname}")
        off = cur_off
        size = len(data)
        padded = size if size % 32 == 0 else (size + 31) & ~31
        body.extend(data)
        if padded > size:
            body.extend(b"\xff" * (padded - size))
        cur_off += padded

        rec = bytearray(32)
        last_flag = 1 if idx == n - 1 else 0
        struct.pack_into("<HIIHH", rec, 2, crc16_xmodem(data), off, size, 0xFF02, last_flag)
        rec[16 : 16 + len(fname_b) + 1] = fname_b + b"\x00"
        if 16 + len(fname_b) + 1 < 32:
            rec[16 + len(fname_b) + 1 :] = b"\xff" * (32 - (16 + len(fname_b) + 1))
        struct.pack_into("<H", rec, 0, crc16_xmodem(bytes(rec[2:])))
        records.extend(rec)

    full_body = bytes(records) + bytes(body)
    total_size = 32 + len(full_body)
    hdr = bytearray(32)
    root_b = root_name.encode("ascii")
    struct.pack_into("<HIIHH", hdr, 2, crc16_xmodem(full_body), 0x20, total_size, 0xFF03, 0)
    hdr[16 : 16 + len(root_b) + 1] = root_b + b"\x00"
    if 16 + len(root_b) + 1 < 32:
        hdr[16 + len(root_b) + 1 :] = b"\xff" * (32 - (16 + len(root_b) + 1))
    struct.pack_into("<H", hdr, 0, crc16_xmodem(bytes(hdr[2:])))
    return bytes(hdr) + full_body


def _parse_hex_rgb(hex_color: str, fallback: Tuple[int, int, int] = (56, 189, 248)) -> Tuple[int, int, int]:
    """Parse #RRGGBB hex into an (R, G, B) tuple."""
    clean = (hex_color or "").strip().lstrip("#")
    if len(clean) != 6:
        return fallback
    try:
        v = int(clean, 16)
        return (v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF
    except ValueError:
        return fallback


def _norm_rect_bytes(x: int, y: int, w: int, h: int, base: int = 240) -> bytes:
    """Encode a JieLi .sty widget rect (4 x int32 LE normalized to 0..10000 for 240x240, signed/wide when needed)."""
    return struct.pack(
        "<iiii",
        max(-100000, min(100000, round(x * 10000 / base))),
        max(-100000, min(100000, round(y * 10000 / base))),
        max(1, min(100000, round(w * 10000 / base))),
        max(1, min(100000, round(h * 10000 / base))),
    )


def compute_arch_bounds(
    span_deg: int = 60,
    *,
    r_inner: float = 107.6,
    r_outer: float = 114.2,
    canvas_w: int = 240,
    canvas_h: int = 240,
) -> Tuple[int, int, int, int]:
    """Return tight (x, y, w, h) bounding box for a top bezel arch or 360-deg full ring on 240x240."""
    clamped_span = max(40, min(360, int(span_deg)))
    if clamped_span == 60 and canvas_w == 240 and canvas_h == 240:
        return (56, 4, 128, 24)
    cx = (canvas_w - 1) / 2.0
    cy = (canvas_h - 1) / 2.0
    r_pad_out = r_outer + 1.5
    r_pad_in = max(0.0, r_inner - 1.5)
    y0 = max(0, int(math.floor(cy - r_pad_out)))
    if clamped_span >= 355:
        dx_max = r_pad_out
        y1 = min(canvas_h, int(math.ceil(cy + r_pad_out)) + 1)
    else:
        half_rad = math.radians(clamped_span / 2.0)
        dx_max = math.sin(half_rad) * r_pad_out if half_rad < math.pi / 2 else r_pad_out
        if clamped_span >= 170:
            y_bot = max(cy + 5.0, cy - math.cos(half_rad) * r_pad_out)
        else:
            y_bot = cy - math.cos(half_rad) * r_pad_in
        y1 = min(canvas_h, int(math.ceil(y_bot)) + 1)
    x0 = max(0, int(math.floor(cx - dx_max)))
    x1 = min(canvas_w, int(math.ceil(cx + dx_max)) + 1)
    return (x0, y0, max(8, x1 - x0), max(8, y1 - y0))


BEZEL_10_LAYER_PALETTE: List[Tuple[Tuple[int, int, int], Tuple[int, int, int], str]] = [
    ((239, 68, 68), (255, 96, 96), "#ef4444"),      # 1/10 Crimson Red (0-10%)
    ((249, 115, 22), (255, 148, 56), "#f97316"),    # 2/10 Blaze Orange (11-20%)
    ((245, 158, 11), (252, 200, 36), "#f59e0b"),    # 3/10 Solar Amber (21-30%)
    ((234, 218, 18), (250, 240, 80), "#eada12"),    # 4/10 Electric Gold (31-40%)
    ((132, 235, 32), (168, 255, 84), "#84eb20"),    # 5/10 Neon Lime (41-50%)
    ((16, 212, 128), (52, 245, 168), "#10d480"),    # 6/10 Emerald Mint (51-60%)
    ((20, 216, 198), (80, 244, 228), "#14d8c6"),    # 7/10 Aqua Teal (61-70%)
    ((14, 196, 248), (96, 232, 255), "#0ec4f8"),    # 8/10 Cyber Cyan (71-80%)
    ((59, 130, 246), (112, 168, 255), "#3b82f6"),   # 9/10 Cobalt Blue (81-90%)
    ((168, 85, 247), (232, 121, 249), "#a855f7"),   # 10/10 Neon Violet (91-100%)
]

NEON_ELECTRIC_BLUE_A = (0, 204, 255)
NEON_ELECTRIC_BLUE_B = (16, 212, 255)

PASTEL_CHARGE_GREEN: Tuple[int, int, int] = (96, 240, 144)        # #60F090 Bright Futuristic Pastel Mint-Green
PASTEL_CHARGE_GREEN_TRACK: Tuple[int, int, int] = (20, 52, 34)   # #143422 Muted Sage Track Groove


def green_charge_rgb_at(_pct: float = 100.0) -> Tuple[int, int, int]:
    """Return the single bright futuristic pastel charging green (#60F090) across all 1..100% levels."""
    return PASTEL_CHARGE_GREEN


def _rgb_hex(rgb: Tuple[int, int, int]) -> str:
    return f"#{rgb[0]:02x}{rgb[1]:02x}{rgb[2]:02x}"


BEZEL_10_GREEN_CHARGE_PALETTE: List[Tuple[Tuple[int, int, int], Tuple[int, int, int], str]] = [
    (PASTEL_CHARGE_GREEN, PASTEL_CHARGE_GREEN, _rgb_hex(PASTEL_CHARGE_GREEN))
    for _ in range(10)
]

# On-battery discharging alert suite: single neon electric light blue >30%, yellow 21-30%, orange 11-20%, critical red 0-10%
BEZEL_10_BLUE_DISCHARGE_PALETTE: List[Tuple[Tuple[int, int, int], Tuple[int, int, int], str]] = [
    ((239, 68, 68), (255, 88, 88), "#ef4444"),      # 1/10 (0-10%)   Critical Red (<10%)
    ((249, 115, 22), (255, 148, 56), "#f97316"),    # 2/10 (11-20%)  Warning Orange (<20%)
    ((250, 204, 21), (254, 240, 96), "#facc15"),    # 3/10 (21-30%)  Caution Yellow (<25%)
    (NEON_ELECTRIC_BLUE_A, NEON_ELECTRIC_BLUE_B, "#00d4ff"),  # 4/10 (31-40%)  Neon Electric Blue
    (NEON_ELECTRIC_BLUE_A, NEON_ELECTRIC_BLUE_B, "#00d4ff"),  # 5/10 (41-50%)  Neon Electric Blue
    (NEON_ELECTRIC_BLUE_A, NEON_ELECTRIC_BLUE_B, "#00d4ff"),  # 6/10 (51-60%)  Neon Electric Blue
    (NEON_ELECTRIC_BLUE_A, NEON_ELECTRIC_BLUE_B, "#00d4ff"),  # 7/10 (61-70%)  Neon Electric Blue
    (NEON_ELECTRIC_BLUE_A, NEON_ELECTRIC_BLUE_B, "#00d4ff"),  # 8/10 (71-80%)  Neon Electric Blue
    (NEON_ELECTRIC_BLUE_A, NEON_ELECTRIC_BLUE_B, "#00d4ff"),  # 9/10 (81-90%)  Neon Electric Blue
    (NEON_ELECTRIC_BLUE_A, NEON_ELECTRIC_BLUE_B, "#00d4ff"),  # 10/10 (91-100%) Neon Electric Blue
]


def _annulus_row_ranges(
    cx: float,
    dy: float,
    w: int,
    x0: int,
    r_min: float,
    r_max: float,
) -> Tuple[range, ...]:
    """Return exact x-index range(s) in [0, w) whose radius from (cx, dy) falls in [r_min, r_max]."""
    dy2 = dy * dy
    max2 = r_max * r_max - dy2
    if max2 < 0.0:
        return ()
    dx_out = math.sqrt(max2) + 1.0
    p_left = max(0, int(math.floor(cx - dx_out - x0)))
    p_right = min(w, int(math.ceil(cx + dx_out - x0)) + 1)
    if p_left >= p_right:
        return ()
    min2 = r_min * r_min - dy2
    if min2 <= 4.0:
        return (range(p_left, p_right),)
    dx_in = math.sqrt(min2) - 1.0
    if dx_in <= 0.0:
        return (range(p_left, p_right),)
    in_left = min(p_right, max(p_left, int(math.ceil(cx - dx_in - x0))))
    in_right = max(in_left, min(p_right, int(math.floor(cx + dx_in - x0))))
    if in_left >= in_right:
        return (range(p_left, p_right),)
    return (range(p_left, in_left), range(in_right, p_right))


def _sd_triangle(
    px: float,
    py: float,
    ax: float,
    ay: float,
    bx: float,
    by: float,
    cx: float,
    cy: float,
) -> float:
    """Return signed Euclidean distance to triangle (negative inside, positive outside)."""
    verts = ((ax, ay), (bx, by), (cx, cy))
    e0x, e0y = bx - ax, by - ay
    e2x, e2y = ax - cx, ay - cy
    orient = 1.0 if (e0x * e2y - e0y * e2x) >= 0.0 else -1.0
    min_d2 = 1e12
    inside = True
    for i in range(3):
        x1, y1 = verts[i]
        x2, y2 = verts[(i + 1) % 3]
        ex, ey = x2 - x1, y2 - y1
        vx, vy = px - x1, py - y1
        denom = ex * ex + ey * ey
        t = max(0.0, min(1.0, (vx * ex + vy * ey) / denom)) if denom > 0.0 else 0.0
        dx = vx - ex * t
        dy = vy - ey * t
        d2 = dx * dx + dy * dy
        if d2 < min_d2:
            min_d2 = d2
        if orient * (vx * ey - vy * ex) < 0.0:
            inside = False
    dist = math.sqrt(min_d2)
    return -dist if inside else dist


def _stamp_pill_bolt_badge(
    out: bytearray,
    w: int,
    h: int,
    x0: int,
    y0: int,
    *,
    lit_segs: int,
    segs_total: int,
    color_a: Tuple[int, int, int],
    color_b: Tuple[int, int, int],
    show_bars: bool = True,
) -> None:
    """Stamp live palette-matched capsule rim, lightning bolt, and rated charge cells into full-dial sprites."""
    gy_start = max(y0, 139)
    gy_end = min(y0 + h, 164)
    gx_start = max(x0, 52)
    gx_end = min(x0 + w, 189)
    if gy_start >= gy_end or gx_start >= gx_end:
        return

    slot_x0 = 73.0
    slot_w = 38.5 / max(1, segs_total)
    half_gap = 0.8 if segs_total <= 6 else 0.5
    bar_x1 = slot_x0 + segs_total * slot_w

    for gy in range(gy_start, gy_end):
        py = gy - y0
        row_off = py * w * 4
        dy_cap = float(gy) - 151.0
        t_v = max(0.0, min(1.0, (float(gy) - 144.2) / 13.6))
        for gx in range(gx_start, gx_end):
            px = gx - x0
            fgx = float(gx)
            fgy = float(gy)
            wrote = False
            rr = gg = bb = aa = 0

            # 1. Crisp lightning bolt on left pill wing (gx in 57..71, gy in 143..159)
            if 57 <= gx <= 71 and 143 <= gy <= 159:
                sd_bolt = min(
                    _sd_triangle(fgx, fgy, 65.8, 144.2, 58.6, 151.7, 64.2, 151.7),
                    _sd_triangle(fgx, fgy, 61.2, 157.8, 68.4, 150.3, 62.8, 150.3),
                )
                if sd_bolt <= 0.75:
                    cov = max(0.0, min(1.0, (0.75 - sd_bolt) / 1.05))
                    blend = 1.0 - t_v if sd_bolt <= -0.25 else 0.25
                    rr = int(color_a[0] + (color_b[0] - color_a[0]) * blend)
                    gg = int(color_a[1] + (color_b[1] - color_a[1]) * blend)
                    bb = int(color_a[2] + (color_b[2] - color_a[2]) * blend)
                    aa = int(round(255 * cov))
                    wrote = aa > 0

            # 2. Rated charge cells matched to active layer palette (only when live_numeric %d digits are off)
            if not wrote and show_bars and 72 <= gx <= 113 and 146 <= gy <= 156 and slot_x0 - 0.6 <= fgx <= bar_x1 + 0.6:
                rel_x = fgx - slot_x0
                idx = max(0, min(segs_total - 1, int(rel_x / slot_w)))
                bx0 = idx * slot_w + half_gap
                bx1 = (idx + 1) * slot_w - half_gap
                dx_cov = min(rel_x - (bx0 - 0.5), (bx1 + 0.5) - rel_x)
                dy_cov = min(fgy - 146.5, 155.5 - fgy)
                box_cov = max(0.0, min(1.0, min(dx_cov, dy_cov)))
                if box_cov > 0.05:
                    if idx < lit_segs:
                        t_bar = idx / max(1, segs_total - 1)
                        rr = int(color_a[0] + (color_b[0] - color_a[0]) * t_bar)
                        gg = int(color_a[1] + (color_b[1] - color_a[1]) * t_bar)
                        bb = int(color_a[2] + (color_b[2] - color_a[2]) * t_bar)
                        aa = int(round(255 * box_cov))
                    else:
                        rr, gg, bb = 66, 78, 96
                        aa = int(round(165 * box_cov))
                    wrote = aa > 0

            # 3. Capsule perimeter highlight rim (disjoint from right-side HUD tag label)
            if not wrote:
                cx_cap = 64.0 if fgx < 64.0 else (176.0 if fgx > 176.0 else fgx)
                d_rim = abs(math.hypot(fgx - cx_cap, dy_cap) - 11.0)
                if d_rim <= 1.25:
                    cov_rim = max(0.0, min(1.0, (1.25 - d_rim) / 0.85))
                    t_cap = max(0.0, min(1.0, (fgx - 53.0) / 134.0))
                    rr = int(color_a[0] + (color_b[0] - color_a[0]) * t_cap)
                    gg = int(color_a[1] + (color_b[1] - color_a[1]) * t_cap)
                    bb = int(color_a[2] + (color_b[2] - color_a[2]) * t_cap)
                    aa = int(round(215 * cov_rim))
                    wrote = aa > 0

            if wrote:
                off = row_off + px * 4
                out[off] = max(0, min(255, rr))
                out[off + 1] = max(0, min(255, gg))
                out[off + 2] = max(0, min(255, bb))
                out[off + 3] = aa


def _render_power_ring_arch_rgba(
    w: int = 128,
    h: int = 24,
    *,
    lit_segs: int,
    segs_total: int = 6,
    color_a: Tuple[int, int, int] = (56, 189, 248),
    color_b: Tuple[int, int, int] = (34, 211, 238),
    x0: int = 56,
    y0: int = 4,
    canvas_w: int = 240,
    canvas_h: int = 240,
    span_deg: int = 60,
    bezel_style: str = "boxes",
    draw_pill_bars: bool = True,
    draw_pill_badge: bool = True,
    track_only: bool = False,
    active_sector: Optional[int] = None,
) -> bytes:
    """Render one state (1..6 or 1..10) of boxes, continuous rail, or a single highlighted sector."""
    out = bytearray(w * h * 4)
    cx = (canvas_w - 1) / 2.0
    cy = (canvas_h - 1) / 2.0
    r_inner, r_outer = 107.6, 114.2
    clamped_span = max(40, min(360, int(span_deg)))
    is_full_circle = clamped_span >= 355
    half_span = math.pi if is_full_circle else math.radians(clamped_span / 2.0)
    is_rail = bezel_style == "rail"
    lit_clamped = 0 if track_only else max(1, min(segs_total, int(lit_segs)))
    covers_pill = draw_pill_badge and x0 <= 52 and (x0 + w) >= 188 and y0 <= 139 and (y0 + h) >= 163

    if is_rail:
        r_mid = (r_inner + r_outer) / 2.0
        half_fill = 1.8
        half_trail = 1.1
        if is_full_circle:
            fill_cw = 2.0 * math.pi * (lit_clamped / float(segs_total))
            start_x, start_y = cx, cy - r_mid
            tip_x = cx + math.sin(fill_cw) * r_mid
            tip_y = cy - math.cos(fill_cw) * r_mid
        else:
            fill_end = -half_span + (2.0 * half_span) * (lit_clamped / float(segs_total))
            start_x = cx + math.sin(-half_span) * r_mid
            start_y = cy - math.cos(-half_span) * r_mid
            tip_x = cx + math.sin(fill_end) * r_mid
            tip_y = cy - math.cos(fill_end) * r_mid
            end_x = cx + math.sin(half_span) * r_mid
            end_y = cy - math.cos(half_span) * r_mid

        for py in range(h):
            gy = y0 + py
            dy = gy - cy
            if half_span < math.pi * 0.45 and dy > 4.0:
                continue
            x_ranges = _annulus_row_ranges(cx, dy, w, x0, r_inner - 2.6, r_outer + 2.6)
            if not x_ranges:
                continue
            dy2 = dy * dy
            row_off = py * w * 4
            for x_rng in x_ranges:
                for px in x_rng:
                    gx = x0 + px
                    dx = gx - cx
                    r = math.sqrt(dx * dx + dy2)
                    if r < r_inner - 2.5 or r > r_outer + 2.5:
                        continue
                    theta = math.atan2(dx, -dy)

                    if is_full_circle:
                        ang_cw = theta if theta >= 0.0 else (theta + 2.0 * math.pi)
                        cov_trail = max(0.0, min(1.0, (half_trail + 0.65) - abs(r - r_mid)))
                        if track_only:
                            cov_fill = 0.0
                            t_norm = 0.0
                            d_tip = 999.0
                        elif lit_clamped >= segs_total:
                            cov_fill = max(0.0, min(1.0, (half_fill + 0.65) - abs(r - r_mid)))
                            t_norm = ang_cw / (2.0 * math.pi)
                            d_tip = 999.0
                        else:
                            in_fill = ang_cw <= fill_cw
                            cov_fill = max(0.0, min(1.0, (half_fill + 0.65) - abs(r - r_mid))) if in_fill else 0.0
                            d_start = math.hypot(gx - start_x, gy - start_y)
                            d_tip = math.hypot(gx - tip_x, gy - tip_y)
                            if d_start <= half_fill + 0.65:
                                cov_fill = max(cov_fill, max(0.0, min(1.0, (half_fill + 0.65) - d_start)))
                            if d_tip <= half_fill + 0.7:
                                cov_fill = max(cov_fill, max(0.0, min(1.0, (half_fill + 0.7) - d_tip)))
                            ang_for_t = 0.0 if (not in_fill and d_start <= half_fill + 0.65) else ang_cw
                            t_norm = max(0.0, min(1.0, ang_for_t / max(1e-4, fill_cw)))
                    else:
                        # Gray recessed empty trail across full [-half_span, +half_span] (rounded caps)
                        in_span = abs(theta) <= half_span
                        cov_trail = max(0.0, min(1.0, (half_trail + 0.65) - abs(r - r_mid))) if in_span else 0.0
                        d_end = math.hypot(gx - end_x, gy - end_y)
                        if d_end <= half_trail + 0.65:
                            cov_trail = max(cov_trail, max(0.0, min(1.0, (half_trail + 0.65) - d_end)))

                        # Active continuous progress rail from -half_span to fill_end (rounded caps + glowing tip)
                        in_fill = (not track_only) and (-half_span <= theta <= fill_end)
                        cov_fill = max(0.0, min(1.0, (half_fill + 0.65) - abs(r - r_mid))) if in_fill else 0.0
                        d_start = math.hypot(gx - start_x, gy - start_y)
                        d_tip = math.hypot(gx - tip_x, gy - tip_y)
                        if (not track_only) and d_start <= half_fill + 0.65:
                            cov_fill = max(cov_fill, max(0.0, min(1.0, (half_fill + 0.65) - d_start)))
                        if (not track_only) and d_tip <= half_fill + 0.7:
                            cov_fill = max(cov_fill, max(0.0, min(1.0, (half_fill + 0.7) - d_tip)))
                        t_norm = max(0.0, min(1.0, (theta + half_span) / max(1e-4, fill_end + half_span)))

                    if cov_fill > 0.05:
                        spine = max(0.0, 1.0 - abs(r - r_mid) / 1.4)
                        rr = int(color_a[0] + (color_b[0] - color_a[0]) * t_norm + (235 - color_b[0]) * 0.35 * spine)
                        gg = int(color_a[1] + (color_b[1] - color_a[1]) * t_norm + (250 - color_b[1]) * 0.35 * spine)
                        bb = int(color_a[2] + (color_b[2] - color_a[2]) * t_norm + (255 - color_b[2]) * 0.35 * spine)
                        if d_tip <= 1.6 and lit_clamped < segs_total:
                            rr, gg, bb = 224, 247, 255
                        aa = int(round(255 * cov_fill))
                    elif cov_trail > 0.05:
                        # Gray empty trail underneath uncharged portion
                        rr, gg, bb = 96, 112, 132
                        aa = int(round(225 * cov_trail))
                    else:
                        continue

                    off = row_off + px * 4
                    out[off] = max(0, min(255, rr))
                    out[off + 1] = max(0, min(255, gg))
                    out[off + 2] = max(0, min(255, bb))
                    out[off + 3] = aa
        if covers_pill:
            _stamp_pill_bolt_badge(
                out,
                w,
                h,
                x0,
                y0,
                lit_segs=lit_clamped,
                segs_total=segs_total,
                color_a=color_a,
                color_b=color_b,
                show_bars=draw_pill_bars,
            )
        return bytes(out)

    seg_span = (2.0 * half_span) / segs_total
    half_gap = (0.013 if segs_total >= 10 else 0.018) if clamped_span <= 75 else 0.020
    box_r_in, box_r_out = 109.1, 112.9

    for py in range(h):
        gy = y0 + py
        dy = gy - cy
        if half_span < math.pi * 0.45 and dy > 4.0:
            continue
        x_ranges = _annulus_row_ranges(cx, dy, w, x0, box_r_in - 1.0, box_r_out + 1.0)
        if not x_ranges:
            continue
        dy2 = dy * dy
        row_off = py * w * 4
        for x_rng in x_ranges:
            for px in x_rng:
                gx = x0 + px
                dx = gx - cx
                r = math.sqrt(dx * dx + dy2)
                rcov = min(r - (box_r_in - 0.65), (box_r_out + 0.65) - r)
                if rcov <= 0.0:
                    continue
                theta = math.atan2(dx, -dy)
                if is_full_circle:
                    ang_pos = theta if theta >= 0.0 else (theta + 2.0 * math.pi)
                else:
                    if abs(theta) > half_span:
                        continue
                    ang_pos = theta + half_span
                seg_idx = min(segs_total - 1, int(ang_pos / seg_span))
                local_a = ang_pos - seg_idx * seg_span
                if local_a < half_gap or local_a > (seg_span - half_gap):
                    continue
                acov = min((local_a - half_gap) * r, ((seg_span - half_gap) - local_a) * r, 1.0)
                cov = max(0.0, min(1.0, min(rcov, 1.0) * acov))
                lit = (seg_idx == active_sector) if active_sector is not None else (seg_idx < lit_clamped)
                rr, gg, bb = (color_a if (seg_idx % 2 == 0) else color_b) if lit else (66, 78, 96)
                aa = int(round((255 if lit else 185) * cov))
                if aa <= 0:
                    continue
                off = row_off + px * 4
                out[off] = rr
                out[off + 1] = gg
                out[off + 2] = bb
                out[off + 3] = aa
    if covers_pill:
        _stamp_pill_bolt_badge(
            out,
            w,
            h,
            x0,
            y0,
            lit_segs=lit_clamped,
            segs_total=segs_total,
            color_a=color_a,
            color_b=color_b,
            show_bars=draw_pill_bars,
        )
    return bytes(out)


def _resolve_bezel_10_palette(palette: str) -> List[Tuple[Tuple[int, int, int], Tuple[int, int, int], str]]:
    """Return the 10-band bezel color table for 'blue_alert', 'green_charge', or 'spectrum'."""
    if palette == "blue_alert":
        return BEZEL_10_BLUE_DISCHARGE_PALETTE
    if palette == "green_charge":
        return BEZEL_10_GREEN_CHARGE_PALETTE
    return BEZEL_10_LAYER_PALETTE


def _vernier_sector_colors(sec_idx: int, palette: str, *, active_tens: Optional[int] = None) -> Tuple[Tuple[int, int, int], Tuple[int, int, int]]:
    """Return (color_a, color_b) for a 10% vernier sector under blue_alert, green_charge, or spectrum."""
    if palette == "blue_alert":
        idx = active_tens if active_tens is not None else sec_idx
        if idx <= 0:
            return (239, 68, 68), (255, 88, 88)
        if idx == 1:
            return (249, 115, 22), (253, 160, 64)
        if idx == 2:
            return (250, 204, 21), (254, 232, 96)
        return NEON_ELECTRIC_BLUE_A, NEON_ELECTRIC_BLUE_B
    if palette == "green_charge":
        return PASTEL_CHARGE_GREEN, PASTEL_CHARGE_GREEN
    return _resolve_bezel_10_palette(palette)[max(0, min(9, sec_idx))][:2]


def _vernier_track_color(sec_idx: int, palette: str, *, active_tens: Optional[int] = None) -> Tuple[int, int, int]:
    """Return dark muted same-hue groove color so slim active rail sits cleanly inside a subtle compact track."""
    if palette == "spectrum":
        return (56, 60, 68)
    if palette == "green_charge":
        return PASTEL_CHARGE_GREEN_TRACK
    idx = active_tens if active_tens is not None else sec_idx
    if idx <= 0:
        return (76, 24, 24)
    if idx == 1:
        return (84, 40, 12)
    if idx == 2:
        return (76, 64, 16)
    return (16, 60, 76)


def _render_vernier_1pct_layer_rgba(
    w: int = 240,
    h: int = 240,
    *,
    role: str,
    digit: int,
    palette: str = "blue_alert",
    bezel_style: str = "rail",
) -> bytes:
    """Render one layer ('ones' 0..9, 'tens' mask 0..9, or 'full100' 360-deg cap) as a compact 2.1px rail inside a 2.9px track."""
    out = bytearray(w * h * 4)
    cx = (w - 1) / 2.0
    cy = (h - 1) / 2.0
    r_mid = 110.2
    half_track = 1.45
    half_fill = 1.05
    half_mask = 2.15
    sector_rad = (2.0 * math.pi) / 10.0
    step_rad = (2.0 * math.pi) / 100.0
    bg_r, bg_g, bg_b = 3, 8, 18
    d_clamped = max(0, min(9, int(digit)))
    is_ones = role == "ones"
    is_full100 = role == "full100"
    is_boxes = bezel_style == "boxes"

    win_lo = d_clamped * sector_rad
    win_hi = (d_clamped + 1) * sector_rad
    start_x, start_y = cx, cy - r_mid
    tip_points = [
        (
            cx + math.sin(s * sector_rad + d_clamped * step_rad) * r_mid,
            cy - math.cos(s * sector_rad + d_clamped * step_rad) * r_mid,
        )
        for s in range(10)
    ] if (is_ones and d_clamped > 0) else []

    for py in range(h):
        dy = py - cy
        x_ranges = _annulus_row_ranges(cx, dy, w, 0, r_mid - half_mask - 0.5, r_mid + half_mask + 0.5)
        if not x_ranges:
            continue
        dy2 = dy * dy
        row_off = py * w * 4
        for x_rng in x_ranges:
            for px in x_rng:
                dx = px - cx
                r = math.sqrt(dx * dx + dy2)
                dr = abs(r - r_mid)
                if dr > half_mask:
                    continue
                theta = math.atan2(dx, -dy)
                ang_cw = theta if theta >= 0.0 else (theta + 2.0 * math.pi)
                sec_idx = min(9, int(ang_cw / sector_rad))
                cov_track = max(0.0, min(1.0, (half_track + 0.55) - dr))
                cov_inner = max(0.0, min(1.0, (half_fill + 0.55) - dr))

                if is_ones:
                    ang_local = ang_cw - sec_idx * sector_rad
                    cov_fill = 0.0
                    if d_clamped > 0:
                        fill_local = d_clamped * step_rad
                        if ang_local <= fill_local:
                            cov_fill = cov_inner
                        tx, ty = tip_points[sec_idx]
                        d_tip = math.hypot(px - tx, py - ty)
                        if d_tip <= half_fill + 0.55:
                            cov_fill = max(cov_fill, max(0.0, min(1.0, (half_fill + 0.55) - d_tip)))
                        if is_boxes and cov_fill > 0.0 and ((ang_local % step_rad) < 0.008 or (step_rad - (ang_local % step_rad)) < 0.008):
                            cov_fill = 0.0
                    ca, cb = _vernier_sector_colors(sec_idx, palette)
                    tr, tg, tb = _vernier_track_color(sec_idx, palette)
                    t_loc = max(0.0, min(1.0, ang_local / max(1e-4, d_clamped * step_rad))) if d_clamped > 0 else 0.0
                elif is_full100:
                    # 100% 3-digit cap: full 360-deg lit active rail around the entire perimeter
                    cov_fill = cov_inner
                    if is_boxes and cov_fill > 0.0 and ((ang_cw % step_rad) < 0.008 or (step_rad - (ang_cw % step_rad)) < 0.008):
                        cov_fill = 0.0
                    act_t = 9 if palette == "blue_alert" else None
                    ca, cb = _vernier_sector_colors(sec_idx, palette, active_tens=act_t)
                    tr, tg, tb = _vernier_track_color(sec_idx, palette, active_tens=act_t)
                    t_loc = ((ang_cw - sec_idx * sector_rad) / sector_rad) if palette == "spectrum" else (ang_cw / (2.0 * math.pi))
                else:
                    # Top tens mask: transparent inside active [win_lo, win_hi) window; uniform muted track + inner rail outside
                    if win_lo <= ang_cw < win_hi:
                        continue
                    cov_fill = 0.0
                    if ang_cw < win_lo:
                        cov_fill = cov_inner
                    elif d_clamped >= 1:
                        d_start = math.hypot(px - start_x, py - start_y)
                        if d_start <= half_fill + 0.55:
                            cov_fill = max(0.0, min(1.0, (half_fill + 0.55) - d_start))
                    if is_boxes and cov_fill > 0.0 and ((ang_cw % step_rad) < 0.008 or (step_rad - (ang_cw % step_rad)) < 0.008):
                        cov_fill = 0.0
                    act_t = d_clamped if palette == "blue_alert" else None
                    ca, cb = _vernier_sector_colors(sec_idx, palette, active_tens=act_t)
                    tr, tg, tb = _vernier_track_color(sec_idx, palette, active_tens=act_t)
                    t_loc = (ang_cw / max(1e-4, win_lo)) if ang_cw < win_lo else 0.0

                base_r = bg_r * (1.0 - cov_track) + tr * cov_track
                base_g = bg_g * (1.0 - cov_track) + tg * cov_track
                base_b = bg_b * (1.0 - cov_track) + tb * cov_track
                if cov_fill > 0.0:
                    spine = max(0.0, 1.0 - dr / 1.1)
                    spine_gain = 0.14 if palette == "green_charge" else 0.22
                    fr = min(255.0, ca[0] + (cb[0] - ca[0]) * t_loc + (235 - cb[0]) * spine_gain * spine)
                    fg = min(255.0, ca[1] + (cb[1] - ca[1]) * t_loc + (250 - cb[1]) * spine_gain * spine)
                    fb = min(255.0, ca[2] + (cb[2] - ca[2]) * t_loc + (255 - cb[2]) * spine_gain * spine)
                    rr = int(base_r * (1.0 - cov_fill) + fr * cov_fill)
                    gg = int(base_g * (1.0 - cov_fill) + fg * cov_fill)
                    bb = int(base_b * (1.0 - cov_fill) + fb * cov_fill)
                else:
                    rr = int(base_r)
                    gg = int(base_g)
                    bb = int(base_b)

                off = row_off + px * 4
                out[off] = max(0, min(255, rr))
                out[off + 1] = max(0, min(255, gg))
                out[off + 2] = max(0, min(255, bb))
                out[off + 3] = 255

    return bytes(out)


def _render_orbital_ring_rgba(w: int = 34, h: int = 114, accent_rgb: Tuple[int, int, int] = (56, 189, 248)) -> bytes:
    """Render hands-free 34x114 curved orbital scanner arcs + satellites (transparent center over globe)."""
    out = bytearray(w * h * 4)
    cx = (w - 1) / 2.0
    cy = (h - 1) / 2.0
    ar, ag, ab = accent_rgb
    top_bx, top_by = cx, 3.8
    bot_bx, bot_by = cx, h - 4.8

    for py in range(h):
        dy = py - cy
        dy2 = dy * dy
        row_off = py * w * 4
        for px in range(w):
            dx = px - cx
            r = math.sqrt(dx * dx + dy2)
            # 1. Twin orbital satellite beacons at outer r~53px
            d_top = math.hypot(px - top_bx, py - top_by)
            d_bot = math.hypot(px - bot_bx, py - bot_by)
            rr = gg = bb = aa = 0
            if d_top <= 3.8:
                if d_top <= 1.7:
                    rr, gg, bb, aa = 255, 255, 255, 255
                else:
                    fade = max(0.0, 1.0 - (d_top - 1.7) / 2.1)
                    rr, gg, bb, aa = ar, ag, ab, int(245 * fade)
            elif d_bot <= 3.0:
                if d_bot <= 1.3:
                    rr, gg, bb, aa = 224, 242, 254, 250
                else:
                    fade = max(0.0, 1.0 - (d_bot - 1.3) / 1.7)
                    rr, gg, bb, aa = 45, 212, 191, int(225 * fade)
            # 2. Curved top & bottom outer orbital wings (r=50.5..54.5, zero line over globe interior)
            elif 50.2 <= r <= 54.6 and abs(dx) <= 15.2:
                edge_fade = max(0.0, 1.0 - abs(dx) / 15.8)
                rr, gg, bb, aa = ar, ag, ab, int(235 * (0.35 + 0.65 * edge_fade))
            # 3. Concentric outer spinning meridian arcs (r=44..46) around globe rim without touching center
            elif 43.8 <= r <= 46.2 and abs(dx) <= 12.5:
                rr, gg, bb, aa = 125, 211, 252, 130
            if aa > 0:
                off = row_off + px * 4
                out[off] = rr
                out[off + 1] = gg
                out[off + 2] = bb
                out[off + 3] = aa
    return bytes(out)


def _render_cyber_hand_rgba(w: int, h: int, accent_rgb: Tuple[int, int, int], visible: bool = True) -> bytes:
    """Render a sleek tapered cyber analog hand or tiny transparent placeholder."""
    if not visible:
        return b"\x00" * (w * h * 4)
    out = bytearray(w * h * 4)
    cx = (w - 1) / 2.0
    ar, ag, ab = accent_rgb
    for py in range(h):
        # Taper towards tip (py=0), narrow base near pivot
        t = py / max(1, h - 1)
        half_w = max(0.8, (w * 0.42) * (0.28 + 0.72 * math.sin(min(1.0, t * 1.1) * math.pi * 0.65)))
        for px in range(w):
            dist = abs(px - cx)
            if dist <= half_w:
                core = dist <= max(0.6, half_w * 0.42) and 3 <= py <= h - 4
                off = (py * w + px) * 4
                out[off] = 240 if core else ar
                out[off + 1] = 249 if core else ag
                out[off + 2] = 255 if core else ab
                out[off + 3] = 245 if dist <= half_w - 0.5 else 150
    return bytes(out)


def patch_watch3_sty_for_battery_ring(
    sty: bytes,
    *,
    x: int = 56,
    y: int = 4,
    w: int = 128,
    h: int = 24,
    count: int = 6,
    start_img_id: int = 0x29,
) -> bytes:
    """Relocate WATCH3.sty's 'battery' UI_PIC node and optionally expand even layer counts (6 -> 10)."""
    if count not in (6, 8, 10, 12):
        raise ValueError(f"Unsupported battery layer count {count}; expected even count in (6, 8, 10, 12)")

    tree_base = struct.unpack_from("<I", sty, 0x18)[0]
    reloc_off = struct.unpack_from("<I", sty, 0x20)[0]
    reloc_len = struct.unpack_from("<H", sty, 0x24)[0]
    if tree_base != 44 or reloc_off + reloc_len != len(sty) or reloc_len % 2 != 0:
        raise ValueError("Unexpected WATCH3.sty header layout")

    bat_ctrl_sig = b"\x08\x00\x01\x34\x00\xff\xff\xff\x02\x20\x00\x04"
    ctrl_rel = sty.find(bat_ctrl_sig, tree_base, reloc_off)
    if ctrl_rel < 0 or sty[ctrl_rel + 16 : ctrl_rel + 24] != b"battery\x00":
        raise ValueError("WATCH3.sty 'battery' 52B control record not found")
    split_abs = ctrl_rel + 52

    data_sig = (
        b"\x94\x11\x00\x00\xf4\x01\x00\x00\x12\x04\x00\x00\x48\x02\x00\x00"
        b"\xff\xff\xff\x64\xff\xff\xff\xff\x00\x00\x00\x00\xff\xff\xff\x64"
        b"\x06\x00\x29\x00\x2a\x00\x2b\x00\x2c\x00\x2d\x00\x2e\x00"
    )
    data_sig_off = sty.find(data_sig, split_abs, reloc_off)
    if data_sig_off < split_abs + 4 or data_sig_off - 4 != split_abs:
        raise ValueError("WATCH3.sty 'battery' 64B data sub-block not found")

    out = bytearray(sty)
    out[split_abs + 4 : split_abs + 20] = _norm_rect_bytes(x, y, w, h)
    if count == 6:
        return bytes(out)

    # Expand 6 -> count even IDs in-place while preserving 4-byte alignment and relocating all tree pointers.
    delta = (count - 6) * 2
    img_list_abs = split_abs + 36
    insert_abs = img_list_abs + 14  # Immediately after 06 00 + 6 x u16 image IDs, before FF FF pad
    img_list_rel = img_list_abs - tree_base
    insert_rel = insert_abs - tree_base

    u32_0c = struct.unpack_from("<I", out, 0x0C)[0]
    u32_1c = struct.unpack_from("<I", out, 0x1C)[0]
    expected_len = len(sty) - tree_base
    if u32_0c != expected_len or u32_1c != expected_len:
        raise ValueError("WATCH3.sty multi-page expansion not supported; expected single-page sizes")

    reloc_count = reloc_len // 2
    relocs = list(struct.unpack_from(f"<{reloc_count}H", out, reloc_off))
    for r_rel in relocs:
        if r_rel < insert_rel < r_rel + 4:
            raise ValueError(f"Reloc offset 0x{r_rel:X} straddles insertion point 0x{insert_rel:X}")

    tree_part = bytearray(out[tree_base:reloc_off])
    for r_rel in relocs:
        if r_rel + 4 > len(tree_part):
            raise ValueError(f"Reloc offset 0x{r_rel:X} outside tree payload")
        val = struct.unpack_from("<I", tree_part, r_rel)[0]
        tag = val >> 24
        target_rel = val & 0x00FFFFFF
        if target_rel >= insert_rel:
            target_rel += delta
            struct.pack_into("<I", tree_part, r_rel, (tag << 24) | target_rel)

    struct.pack_into("<H", tree_part, img_list_rel, count)
    extra_ids = struct.pack(
        f"<{count - 6}H",
        *(start_img_id + i for i in range(6, count)),
    )
    tree_part[insert_rel:insert_rel] = extra_ids

    hdr = bytearray(out[:tree_base])
    new_payload_len = expected_len + delta
    struct.pack_into("<I", hdr, 0x0C, new_payload_len)
    struct.pack_into("<I", hdr, 0x1C, new_payload_len)
    struct.pack_into("<I", hdr, 0x20, reloc_off + delta)
    new_relocs = [r + (delta if r >= insert_rel else 0) for r in relocs]
    reloc_bytes = struct.pack(f"<{reloc_count}H", *new_relocs) if reloc_count else b""
    return bytes(hdr) + bytes(tree_part) + reloc_bytes


def patch_watch_sty_for_orbital(
    sty: bytes,
    *,
    pivot_x: int = 120,
    pivot_y: int = 104,
    orbital_size: Tuple[int, int] = (34, 114),
    hide_hands: bool = True,
    min_size: Tuple[int, int] = (8, 72),
    hour_size: Tuple[int, int] = (10, 52),
) -> bytes:
    """Patch WATCH.sty in-place so UI_WATCH 1B spins a compact orbital scanner beam around the 3D globe."""
    out = bytearray(sty)
    ow, oh = orbital_size
    ax_orb, ay_orb = ow // 2, oh // 2

    # 1. Patch UI_WATCH hands: 1B (sec), 19 (hour), 1A (min)
    specs = [
        (b"\x20\x01\x00\x04\x03\x00\x25\x00\x78\x00\x78\x00", (ax_orb, ay_orb, pivot_x, pivot_y)),
        (
            b"\xf8\x00\x00\x04\x04\x00\x00\x00\x78\x00\x78\x00",
            (2, 0, pivot_x, pivot_y) if hide_hands else (hour_size[0] // 2, 8, pivot_x, pivot_y),
        ),
        (
            b"\xd0\x00\x00\x04\x03\x00\x00\x00\x78\x00\x78\x00",
            (2, 0, pivot_x, pivot_y) if hide_hands else (min_size[0] // 2, 8, pivot_x, pivot_y),
        ),
    ]
    for sig, vals in specs:
        idx = out.find(sig)
        if idx < 0:
            raise ValueError(f"WATCH.sty hand signature missing: {sig.hex()}")
        struct.pack_into("<HHHH", out, idx + 4, *vals)

    # 2. Patch PIC rects for img#3 (1B sec orbital), img#2 (1A min), img#4 (19 hour)
    mw, mh = (4, 4) if hide_hands else min_size
    hw, hh = (4, 4) if hide_hands else hour_size
    rect_specs = [
        (
            b"\x0b\x13\x00\x00\x59\x06\x00\x00\xfa\x00\x00\x00\x35\x13\x00\x00",
            b"\x01\x00\x03\x00",
            (pivot_x - ax_orb, pivot_y - ay_orb, ow, oh),
        ),
        (
            b"\x0b\x13\x00\x00\x2a\x07\x00\x00\xfa\x00\x00\x00\x5f\x0c\x00\x00",
            b"\x01\x00\x02\x00",
            (pivot_x - mw // 2, max(0, pivot_y - mh + (0 if hide_hands else 8)), mw, mh),
        ),
        (
            b"\xe2\x12\x00\x00\x9b\x09\x00\x00\x4e\x01\x00\x00\xee\x09\x00\x00",
            b"\x01\x00\x04\x00",
            (pivot_x - hw // 2, max(0, pivot_y - hh + (0 if hide_hands else 8)), hw, hh),
        ),
    ]
    for r_bytes, pic_tail, new_xywh in rect_specs:
        r_idx = out.find(r_bytes)
        if r_idx < 0 or pic_tail not in out[r_idx : r_idx + 40]:
            raise ValueError(f"WATCH.sty PIC rect missing for {pic_tail.hex()}")
        out[r_idx : r_idx + 16] = _norm_rect_bytes(*new_xywh)

    return bytes(out)


def _splice_sty_sibling(
    sty: bytes,
    anchor_finder: Any,
    build_parts: Any,
    *,
    parent_layout: bool = False,
    label: str = "WATCH.sty",
) -> bytes:
    """Splice a sibling ctrl inside 0x18 Watch (after anchor) or 0x03 Layout (after 0x18), relocating all pointers."""
    tree_base = struct.unpack_from("<I", sty, 0x18)[0]
    reloc_off = struct.unpack_from("<I", sty, 0x20)[0]
    reloc_len = struct.unpack_from("<H", sty, 0x24)[0]
    if tree_base != 44 or reloc_off + reloc_len != len(sty) or reloc_len % 2 != 0:
        raise ValueError(f"Unexpected {label} header layout")

    u32_0c = struct.unpack_from("<I", sty, 0x0C)[0]
    u32_1c = struct.unpack_from("<I", sty, 0x1C)[0]
    expected_len = len(sty) - tree_base
    if u32_0c != expected_len or u32_1c != expected_len:
        raise ValueError(f"{label} multi-page expansion not supported; expected single-page sizes")

    tree_part = bytearray(sty[tree_base:reloc_off])
    hdr_rel = -1
    sig_tail = b"\x01\x24\x00\xff\xff\xff"
    scan_pos = 0
    while True:
        idx = tree_part.find(sig_tail, scan_pos)
        if idx < 0:
            break
        if idx >= 2 and tree_part[idx - 2] == 0x18 and 0x01 <= tree_part[idx - 1] <= 0x40:
            hdr_rel = idx - 2
            break
        scan_pos = idx + 1
    if hdr_rel < 0:
        raise ValueError(f"{label} container header not found")

    ctrl_rel, ctrl_len = anchor_finder(tree_part)

    reloc_count = reloc_len // 2
    relocs = list(struct.unpack_from(f"<{reloc_count}H", sty, reloc_off))

    def _insert_tree_slice(insert_at: int, chunk: bytes) -> None:
        nonlocal relocs
        delta = len(chunk)
        if delta == 0:
            return
        if delta % 4 != 0:
            raise ValueError(f"Inserted .sty block must be 4-byte aligned (got {delta}B)")
        for r_rel in relocs:
            if r_rel < insert_at < r_rel + 4:
                raise ValueError(f"Reloc offset 0x{r_rel:X} straddles insertion point 0x{insert_at:X}")
            val = struct.unpack_from("<I", tree_part, r_rel)[0]
            if val != 0:
                tag = val >> 24
                target_rel = val & 0x00FFFFFF
                if target_rel >= insert_at:
                    struct.pack_into("<I", tree_part, r_rel, (tag << 24) | (target_rel + delta))
        tree_part[insert_at:insert_at] = chunk
        relocs = [r + (delta if r >= insert_at else 0) for r in relocs]

    sibling_ctrl_len, finalize = build_parts()
    if sibling_ctrl_len <= 0 or sibling_ctrl_len % 4 != 0:
        raise ValueError(f"Sibling ctrl length must be positive and 4-byte aligned (got {sibling_ctrl_len}B)")

    layout_rel = -1
    if parent_layout:
        layout_rel = hdr_rel - 28
        if (
            layout_rel < 0
            or tree_part[layout_rel] != 0x03
            or tree_part[layout_rel + 3] != 28
            or (struct.unpack_from("<I", tree_part, layout_rel + 24)[0] & 0x00FFFFFF) != hdr_rel
        ):
            raise ValueError(f"{label} parent 0x03 Layout record not found before 0x18")
        sibling_pos = hdr_rel + 36
    else:
        # Keep all sibling ctrls contiguous before any child data blocks so firmware linear walk stays intact.
        sibling_pos = ctrl_rel + ctrl_len
    _insert_tree_slice(sibling_pos, bytes(sibling_ctrl_len))

    adj_ctrl_rel = ctrl_rel + (sibling_ctrl_len if ctrl_rel >= sibling_pos else 0)
    tail_pos = struct.unpack_from("<I", tree_part, adj_ctrl_rel + 12)[0] & 0x00FFFFFF
    if tail_pos < sibling_pos + sibling_ctrl_len:
        raise ValueError(f"Unexpected battery data offset 0x{tail_pos:X} before sibling end")

    ctrl_bytes, tail_bytes, new_relocs = finalize(sibling_pos, tail_pos)
    if len(ctrl_bytes) != sibling_ctrl_len:
        raise ValueError(f"Sibling ctrl length mismatch: expected {sibling_ctrl_len}B, got {len(ctrl_bytes)}B")

    _insert_tree_slice(tail_pos, tail_bytes)
    tree_part[sibling_pos : sibling_pos + sibling_ctrl_len] = ctrl_bytes

    count_rel = layout_rel if parent_layout else hdr_rel
    tree_part[count_rel + 1] = min(255, tree_part[count_rel + 1] + 1)
    relocs.extend(new_relocs)
    relocs.sort(reverse=True)
    reloc_bytes = struct.pack(f"<{len(relocs)}H", *relocs)

    hdr = bytearray(sty[:tree_base])
    new_payload_len = len(tree_part) + len(reloc_bytes)
    struct.pack_into("<I", hdr, 0x0C, new_payload_len)
    struct.pack_into("<I", hdr, 0x1C, new_payload_len)
    struct.pack_into("<I", hdr, 0x20, tree_base + len(tree_part))
    struct.pack_into("<H", hdr, 0x24, len(reloc_bytes))
    return bytes(hdr) + bytes(tree_part) + reloc_bytes


def _splice_watch3_sty_sibling(
    sty: bytes,
    build_parts: Any,
    *,
    parent_layout: bool = False,
) -> bytes:
    """Splice a sibling ctrl inside WATCH3.sty 0x18 Watch (after 0x08 'battery') or inside 0x03 Layout."""
    def _find_w3_bat(tree_part: bytearray) -> Tuple[int, int]:
        bat_ctrl_sig = b"\x08\x00\x01\x34\x00\xff\xff\xff\x02\x20\x00\x04"
        ctrl_rel = tree_part.find(bat_ctrl_sig)
        if ctrl_rel < 0 or tree_part[ctrl_rel + 16 : ctrl_rel + 24] != b"battery\x00":
            raise ValueError("WATCH3.sty 'battery' 52B control record not found")
        return ctrl_rel, 52

    return _splice_sty_sibling(sty, _find_w3_bat, build_parts, parent_layout=parent_layout, label="WATCH3.sty")


def _clear_watch3_battery_pic_action(sty: bytes) -> bytes:
    """Rename WATCH3.sty's 0x08 'battery' node to 'none' so sibling battery widgets run unblocked."""
    out = bytearray(sty)
    bat_ctrl_sig = b"\x08\x00\x01\x34\x00\xff\xff\xff\x02\x20\x00\x04"
    idx = out.find(bat_ctrl_sig)
    if idx >= 0 and out[idx + 16 : idx + 24] == b"battery\x00":
        out[idx + 16 : idx + 24] = b"none\x00\x00\x00\x00"
    return bytes(out)


def patch_watch3_sty_add_battery_percent_number(
    sty: bytes,
    *,
    x: int = 74,
    y: int = 143,
    w: int = 28,
    h: int = 17,
    digit_start_img_id: int = 2,
    clear_battery_pic: bool = False,
) -> bytes:
    """Insert a live UI_NUMBER ('battery', '%d') node into WATCH3.sty using existing 8x17 digits (img#2..11)."""
    def _build() -> Tuple[int, Any]:
        def _finalize(sibling_rel: int, data_rel: int) -> Tuple[bytes, bytes, List[int]]:
            ctrl_100 = bytearray(100)
            ctrl_100[0:12] = b"\x0f\x00\x01\x64\x00\xff\xff\xff\x00\x3c\x00\x04"
            struct.pack_into("<I", ctrl_100, 12, 0x04000000 | data_rel)
            ctrl_100[16:24] = b"battery\x00"
            ctrl_100[24:28] = b"%d\x00\x00"
            struct.pack_into("<III", ctrl_100, 28, 3, 0x03C2A800, 0x00F4BB68)
            ctrl_100[40:48] = b"\xff\xff\x00\x64\xff\xff\x00\x64"
            struct.pack_into("<10H", ctrl_100, 48, *range(digit_start_img_id, digit_start_img_id + 10))
            ctrl_100[68:92] = b"\xff" * 24
            struct.pack_into("<II", ctrl_100, 92, 0x04000000 | (data_rel + 36), 0x04000000 | (data_rel + 40))

            data_44 = bytearray(44)
            data_44[0:4] = b"\x01\x00\x00\xff"
            data_44[4:20] = _norm_rect_bytes(x, y, w, h)
            data_44[20:36] = b"\xff\xff\xff\x64\xff\xff\xff\xff\x00\x00\x00\x00\xff\xff\xff\x64"
            data_44[36:44] = b"\x00\x00\xff\xff\x00\x00\xff\xff"
            return bytes(ctrl_100), bytes(data_44), [sibling_rel + 96, sibling_rel + 92, sibling_rel + 12]

        return 100, _finalize

    spliced = _splice_watch3_sty_sibling(sty, _build)
    return _clear_watch3_battery_pic_action(spliced) if clear_battery_pic else spliced


CHARGE_PROBE_SPECS: Tuple[Tuple[str, int, int, int, int, int], ...] = (
    ("charge", 52, 44, 22, 22, 2),
    ("chg", 88, 44, 22, 22, 2),
    ("power", 126, 44, 22, 22, 2),
    ("bat_chg", 162, 44, 22, 22, 2),
    ("bcharge", 52, 84, 22, 22, 2),
    ("vbat", 88, 84, 22, 22, 2),
    ("bstat", 126, 84, 22, 22, 2),
    ("charging", 162, 84, 22, 22, 2),
    ("battery", 102, 126, 36, 24, 7),
)


def _render_solid_probe_box_rgba(
    w: int,
    h: int,
    fill_rgb: Tuple[int, int, int],
    *,
    border_rgb: Tuple[int, int, int] = (241, 245, 249),
) -> bytes:
    """Render a crisp bordered solid probe rectangle so every frame state reads unambiguously."""
    out = bytearray(w * h * 4)
    fr, fg, fb = fill_rgb
    br, bg, bb = border_rgb
    for py in range(h):
        is_edge_y = py == 0 or py == h - 1
        row_off = py * w * 4
        for px in range(w):
            off = row_off + px * 4
            if is_edge_y or px == 0 or px == w - 1:
                out[off], out[off + 1], out[off + 2], out[off + 3] = br, bg, bb, 255
            else:
                out[off], out[off + 1], out[off + 2], out[off + 3] = fr, fg, fb, 255
    return bytes(out)


def _build_ui_pic_sibling_parts(
    ctrl_id_u32: int,
    *,
    action: str,
    x: int,
    y: int,
    w: int,
    h: int,
    img_ids: Tuple[int, ...],
    hidden: bool = False,
) -> Tuple[int, Any]:
    """Return (52, finalize_cb) for a 0x08 UI_PIC control with explicit 32-bit UI ID and optional hidden flag."""
    act_b = action.encode("ascii")[:8].ljust(8, b"\x00")
    cnt = len(img_ids)

    def _finalize(sibling_rel: int, tail_rel: int) -> Tuple[bytes, bytes, List[int]]:
        list_rel = tail_rel + 36
        ids_packed = struct.pack(f"<H{cnt}H", cnt, *img_ids)
        pad_term = b"\xff\xff\x00\x00\xff\xff" if len(ids_packed) % 4 == 2 else b"\x00\x00\xff\xff"
        tail0_rel = list_rel + len(ids_packed) + len(pad_term)
        tail1_rel = tail0_rel + 4

        ctrl_52 = bytearray(52)
        ctrl_52[0:8] = b"\x08\x00\x01\x34\x00\xff\xff\xff"
        struct.pack_into("<I", ctrl_52, 8, int(ctrl_id_u32) & 0xFFFFFFFF)
        struct.pack_into("<I", ctrl_52, 12, 0x04000000 | tail_rel)
        ctrl_52[16:24] = act_b
        ctrl_52[24:36] = b"\x00\xff\x00\x00\x00\x00\x00\xff\x64\x00\xff\xff"
        struct.pack_into("<I", ctrl_52, 36, 0x04000000 | list_rel)
        struct.pack_into("<II", ctrl_52, 44, 0x04000000 | tail0_rel, 0x04000000 | tail1_rel)

        data_36 = bytearray(36)
        data_36[0:4] = bytes((0x01, 0x01 if hidden else 0x00, 0x00, 0xFF))
        data_36[4:20] = _norm_rect_bytes(x, y, w, h)
        data_36[20:36] = b"\xff\xff\xff\x64\xff\xff\xff\xff\x00\x00\x00\x00\xff\xff\xff\x64"

        tail_bytes = bytes(data_36) + ids_packed + pad_term + b"\x00\x00\xff\xff\x00\x00\xff\xff"
        new_relocs = [sibling_rel + 12, sibling_rel + 36, sibling_rel + 44, sibling_rel + 48]
        return bytes(ctrl_52), tail_bytes, new_relocs

    return 52, _finalize


def _splice_watch3_ui_pic_probe(
    sty: bytes,
    *,
    inst_id: int,
    action: str,
    x: int,
    y: int,
    w: int,
    h: int,
    img_ids: Tuple[int, ...],
) -> bytes:
    """Append one 52B UI_PIC (0x08) widget right after WATCH3.sty's battery record."""
    ctrl_id_u32 = 0x04002000 | (inst_id & 0xFF)
    return _splice_watch3_sty_sibling(
        sty,
        lambda: _build_ui_pic_sibling_parts(
            ctrl_id_u32,
            action=action,
            x=x,
            y=y,
            w=w,
            h=h,
            img_ids=img_ids,
        ),
    )


def patch_watch3_sty_for_charge_probe(
    sty: bytes,
    *,
    rg_start_img_id: int = 47,
    bat7_start_img_id: int = 49,
) -> bytes:
    """Inject 8 x 2-frame SDK charge-source UI_PIC probes + 1 x 7-frame 'battery' UI_PIC into WATCH3.sty."""
    out = sty
    for idx in range(len(CHARGE_PROBE_SPECS) - 1, -1, -1):
        action, x, y, w, h, frames = CHARGE_PROBE_SPECS[idx]
        if frames == 2:
            img_ids: Tuple[int, ...] = (rg_start_img_id, rg_start_img_id + 1)
        else:
            img_ids = tuple(bat7_start_img_id + k for k in range(frames))
        out = _splice_watch3_ui_pic_probe(
            out,
            inst_id=3 + idx,
            action=action,
            x=x,
            y=y,
            w=w,
            h=h,
            img_ids=img_ids,
        )
    return _clear_watch3_battery_pic_action(out)


def patch_watch3_sty_for_progress_arc(
    sty: bytes,
    *,
    x: int = 6,
    y: int = 6,
    w: int = 228,
    h: int = 228,
    color_rgb: Tuple[int, int, int] = NEON_ELECTRIC_BLUE_A,
    action: str = "battery",
    start_deg: int = 0,
    end_deg: int = 360,
    r_outer_454: int = 228,
    r_inner_454: int = 216,
    bg_img_id: int = -1,
    fg_img_id: int = -1,
    parent_layout: bool = False,
    solo: bool = False,
) -> bytes:
    """Graft JL.sty native UI_PROGRESS (0x14 + 0x15) 360-deg arc widget (Pg2 bitmap or Pg11 vector) into WATCH3.sty."""
    act_b = action.encode("ascii")[:7].ljust(8, b"\x00")
    c565 = ((color_rgb[0] & 0xF8) << 8) | ((color_rgb[1] & 0xFC) << 3) | (color_rgb[2] >> 3)
    use_fg = int(fg_img_id) > 0
    bg_u32 = (int(bg_img_id) & 0xFFFFFFFF) if int(bg_img_id) > 0 else 0xFFFFFFFF
    ctrl15_flg = 0x00 if use_fg else 0xFF

    def _build() -> Tuple[int, Any]:
        def _finalize(sibling_rel: int, tail_rel: int) -> Tuple[bytes, bytes, List[int]]:
            child_rel = tail_rel
            data14_rel = tail_rel + 36
            data15_rel = tail_rel + 80

            ctrl14 = bytearray(36)
            ctrl14[0:12] = b"\x14\x01\x01\x24\x00\xff\xff\xff\x00\x50\x00\x04"
            struct.pack_into("<I", ctrl14, 12, 0x04000000 | data14_rel)
            ctrl14[16:24] = act_b
            struct.pack_into("<III", ctrl14, 24, 0x04000000 | (data14_rel + 36), 0x04000000 | (data14_rel + 40), 0x04000000 | child_rel)

            ctrl15 = bytearray(36)
            ctrl15[0:12] = b"\x15\x00\x01\x24\x00\xff\xff\xff\x00\x54\x00\x04"
            struct.pack_into("<I", ctrl15, 12, 0x04000000 | data15_rel)
            struct.pack_into("<HHHH", ctrl15, 16, 227, 227, r_outer_454, r_inner_454)
            struct.pack_into("<HBB", ctrl15, 24, c565, ctrl15_flg, 0x64)
            struct.pack_into("<HH", ctrl15, 28, start_deg, end_deg)
            struct.pack_into("<I", ctrl15, 32, (0x04000000 | (data15_rel + 36)) if use_fg else 0)

            data14 = bytearray(44)
            data14[0:4] = b"\x01\x00\x00\xff"
            data14[4:20] = _norm_rect_bytes(x, y, w, h)
            data14[20:24] = b"\xff\xff\xff\x64"
            struct.pack_into("<I", data14, 24, bg_u32)
            data14[28:36] = b"\x00\x00\x00\x00\xff\xff\xff\x64"
            data14[36:44] = b"\x00\x00\xff\xff\x00\x00\xff\xff"

            data15 = bytearray(40)
            data15[0:4] = b"\x01\x00\x00\xff"
            data15[4:20] = _norm_rect_bytes(0, 0, 240, 240)
            data15[20:36] = b"\xff\xff\xff\x64\xff\xff\xff\xff\x00\x00\x00\x00\xff\xff\xff\x64"
            data15[36:40] = struct.pack("<HH", 1, int(fg_img_id)) if use_fg else b"\x00\x00\xff\xff"

            new_rels = [
                sibling_rel + 12,
                sibling_rel + 24,
                sibling_rel + 28,
                sibling_rel + 32,
                child_rel + 12,
                child_rel + 32,
            ]
            return bytes(ctrl14), bytes(ctrl15) + bytes(data14) + bytes(data15), new_rels

        return 36, _finalize

    spliced = _splice_watch3_sty_sibling(sty, _build, parent_layout=parent_layout)
    return _clear_watch3_battery_pic_action(spliced) if solo else spliced


def _locate_watch2_battery_ctrl(sty: bytes, *, last: bool = False) -> Tuple[int, int]:
    """Return (ctrl_abs, data_abs) for a native 0x0F ('battery') UI_NUMBER node (WATCH1/WATCH2)."""
    tree_base = struct.unpack_from("<I", sty, 0x18)[0]
    reloc_off = struct.unpack_from("<I", sty, 0x20)[0]
    if tree_base != 44 or reloc_off > len(sty):
        raise ValueError("Unexpected WATCH2.sty header layout")
    marker = b"battery\x00"
    idx = -1
    scan = tree_base
    while True:
        hit = sty.find(marker, scan, reloc_off)
        if hit < 0:
            break
        cand = hit - 16
        if (
            cand >= tree_base
            and sty[cand] == 0x0F
            and sty[cand + 2 : cand + 8] == b"\x01\x64\x00\xff\xff\xff"
        ):
            idx = cand
            if not last:
                break
        scan = hit + 1
    if idx < 0:
        raise ValueError("WATCH2.sty native 'battery' UI_NUMBER record not found")
    dptr = struct.unpack_from("<I", sty, idx + 12)[0] & 0x00FFFFFF
    data_abs = tree_base + dptr
    if data_abs + 20 > reloc_off or sty[data_abs : data_abs + 4] not in (b"\x00\x00\x00\xff", b"\x01\x00\x00\xff", b"\x02\x00\x00\xff"):
        raise ValueError(f"WATCH2.sty 'battery' data block invalid at 0x{data_abs:X}")
    return idx, data_abs


def patch_watch2_sty_for_live_1pct(
    sty: bytes,
    *,
    bat_xywh: Tuple[int, int, int, int] = (76, 178, 36, 21),
) -> bytes:
    """Relocate WATCH2.sty's native UI_NUMBER ('battery', '%d') box without altering tree offsets."""
    _idx, data_abs = _locate_watch2_battery_ctrl(sty)
    out = bytearray(sty)
    out[data_abs + 4 : data_abs + 20] = _norm_rect_bytes(*bat_xywh)
    return bytes(out)


def patch_watch2_sty_for_10seg_ring(
    sty: bytes,
    *,
    ring_start_img_id: int = 40,
    left_align: bool = True,
) -> bytes:
    """Repurpose WATCH2.sty's native 0x0F ('battery', '%d') into a 10-sprite 240x240 ring gauge."""
    idx, data_abs = _locate_watch2_battery_ctrl(sty)
    out = bytearray(sty)
    struct.pack_into("<10H", out, idx + 48, *range(ring_start_img_id, ring_start_img_id + 10))
    out[data_abs] = 0x00 if left_align else 0x01
    out[data_abs + 4 : data_abs + 20] = _norm_rect_bytes(0, 0, 240, 240)
    return bytes(out)


def _splice_watch2_battery_clones(
    sty: bytes,
    *,
    inst1_align: int,
    inst1_xywh: Tuple[int, int, int, int],
    specs: List[Tuple[int, int, bytes, Tuple[int, int, int, int], Optional[Tuple[int, ...]]]],
) -> bytes:
    """Update primary WATCH2 0x0F 'battery' node and append contiguous sibling 0x0F 'battery' clones."""
    idx0, data_abs0 = _locate_watch2_battery_ctrl(sty)
    tpl_ctrl = bytes(sty[idx0 : idx0 + 100])
    tpl_data = bytes(sty[data_abs0 : data_abs0 + 44])
    work = bytearray(sty)
    work[data_abs0] = inst1_align & 0xFF
    work[data_abs0 + 4 : data_abs0 + 20] = _norm_rect_bytes(*inst1_xywh)
    cur = bytes(work)

    for inst_id, align_b, fmt_b, xywh, img_ids in specs:
        def _find_last_w2_bat(tree_part: bytearray) -> Tuple[int, int]:
            marker = b"battery\x00"
            hit_rel = -1
            scan = 0
            while True:
                h = tree_part.find(marker, scan)
                if h < 0:
                    break
                c = h - 16
                if c >= 0 and tree_part[c] == 0x0F and tree_part[c + 2 : c + 8] == b"\x01\x64\x00\xff\xff\xff":
                    hit_rel = c
                scan = h + 1
            if hit_rel < 0:
                raise ValueError("WATCH2.sty 'battery' UI_NUMBER anchor not found")
            return hit_rel, 100

        def _make_builder(
            i_id: int = inst_id,
            al: int = align_b,
            fm: bytes = fmt_b,
            box: Tuple[int, int, int, int] = xywh,
            g_ids: Optional[Tuple[int, ...]] = img_ids,
        ) -> Tuple[int, Any]:
            def _finalize(sibling_rel: int, data_rel: int) -> Tuple[bytes, bytes, List[int]]:
                ctrl = bytearray(tpl_ctrl)
                ctrl[8] = i_id & 0xFF
                struct.pack_into("<I", ctrl, 12, 0x04000000 | data_rel)
                # Write full 8-byte NUL-padded format[8] field so stale bytes (e.g. 0x03 at +28) never bleed into %02d
                ctrl[24:32] = fm[:7].ljust(8, b"\x00")
                if g_ids is not None:
                    struct.pack_into("<10H", ctrl, 48, *g_ids)
                struct.pack_into("<II", ctrl, 92, 0x04000000 | (data_rel + 36), 0x04000000 | (data_rel + 40))

                data = bytearray(tpl_data)
                data[0] = al & 0xFF
                data[4:20] = _norm_rect_bytes(*box)
                return bytes(ctrl), bytes(data), [sibling_rel + 96, sibling_rel + 92, sibling_rel + 12]

            return 100, _finalize

        cur = _splice_sty_sibling(cur, _find_last_w2_bat, _make_builder, parent_layout=False, label="WATCH2.sty")

    return cur


def patch_watch2_sty_for_1pct_probe(
    sty: bytes,
    *,
    ring_start_img_id: int = 40,
) -> bytes:
    """Keep WATCH2.sty left-aligned 0x0F + splice 3 sibling 0x0F 'battery' probes (Right, %3d, 240x240 Right-Ones)."""
    return _splice_watch2_battery_clones(
        sty,
        inst1_align=0x00,
        inst1_xywh=(24, 58, 36, 21),
        specs=[
            (2, 0x01, b"%3d\x00", (66, 58, 36, 21), None),
            (3, 0x02, b"%d\x00\x00", (108, 58, 36, 21), None),
            (4, 0x02, b"%d\x00\x00", (0, 0, 240, 240), tuple(range(ring_start_img_id, ring_start_img_id + 10))),
        ],
    )


def patch_watch2_sty_for_1pct_vernier(
    sty: bytes,
    *,
    ones_start_img_id: int = 40,
    tens_start_img_id: int = 50,
    bat_xywh: Tuple[int, int, int, int] = (76, 178, 36, 21),
    full100_img_id: Optional[int] = None,
    blank_img_id: Optional[int] = None,
) -> bytes:
    """Patch WATCH2.sty with pill %d (inst=1), %02d ONES/TENS 0..99% vernier (inst=2/3), and 3-digit 100% cap (inst=4)."""
    cap_id = (tens_start_img_id + 10) if full100_img_id is None else int(full100_img_id)
    clr_id = (cap_id + 1) if blank_img_id is None else int(blank_img_id)
    # align=0x02 inside (0, 0, 720, 240) puts start_x = 720 - N*240: 1..2 digits draw offscreen (+480/+240), 3-digit '100' draws char[0]='1' at x=0.
    cap_ids = (clr_id, cap_id) + (clr_id,) * 8
    return _splice_watch2_battery_clones(
        sty,
        inst1_align=0x01,
        inst1_xywh=bat_xywh,
        specs=[
            (2, 0x02, b"%02d", (0, 0, 240, 240), tuple(range(ones_start_img_id, ones_start_img_id + 10))),
            (3, 0x00, b"%02d", (0, 0, 240, 240), tuple(range(tens_start_img_id, tens_start_img_id + 10))),
            (4, 0x02, b"%d\x00\x00", (0, 0, 720, 240), cap_ids),
        ],
    )


UI_ID_CHARGE_SPECS: Tuple[Tuple[str, int, str, bool, int, int, int, int, int], ...] = (
    ("0x08", 0x08022003, "S:2003", True, 46, 56, 24, 18, 1),
    ("0x08", 0x08022002, "S:2002", False, 78, 56, 24, 18, 11),
    ("0x08", 0x005C2002, "J:5C02", False, 110, 56, 24, 18, 11),
    ("0x08", 0x00BC2000, "J:BC00", False, 124, 180, 24, 18, 2),
    ("0x0F", 0x08023C00, "S:%", False, 46, 34, 36, 18, 10),
    ("0x0F", 0x00163C00, "J:%", False, 92, 34, 36, 18, 10),
    ("0x14", 0x00165000, "J:14", False, 0, 0, 240, 240, 0),
)


def patch_watch2_sty_for_ui_id_hybrid(
    sty: bytes,
    *,
    ones_start_img_id: int = 40,
    tens_start_img_id: int = 50,
    bat_xywh: Tuple[int, int, int, int] = (76, 178, 36, 21),
    full100_img_id: Optional[int] = None,
    blank_img_id: Optional[int] = None,
    red_img_id: int = 62,
    green_img_id: int = 63,
) -> bytes:
    """Keep WATCH2 live 1% Vernier discharging dial and splice real JL/SIDEBAR C charging UI IDs."""
    cur = patch_watch2_sty_for_1pct_vernier(
        sty,
        ones_start_img_id=ones_start_img_id,
        tens_start_img_id=tens_start_img_id,
        bat_xywh=bat_xywh,
        full100_img_id=full100_img_id,
        blank_img_id=blank_img_id,
    )
    idx0, data_abs0 = _locate_watch2_battery_ctrl(cur)
    tpl_num_ctrl = bytes(cur[idx0 : idx0 + 100])
    tpl_num_data = bytes(cur[data_abs0 : data_abs0 + 44])

    def _find_inst4(tree_part: bytearray) -> Tuple[int, int]:
        marker = b"battery\x00"
        scan = 0
        while True:
            h = tree_part.find(marker, scan)
            if h < 0:
                break
            c = h - 16
            if (
                c >= 0
                and tree_part[c] == 0x0F
                and tree_part[c + 2 : c + 8] == b"\x01\x64\x00\xff\xff\xff"
                and tree_part[c + 8] == 4
            ):
                return c, 100
            scan = h + 1
        raise ValueError("WATCH2.sty Vernier inst=4 anchor not found")

    c565_green = ((PASTEL_CHARGE_GREEN[0] & 0xF8) << 8) | ((PASTEL_CHARGE_GREEN[1] & 0xFC) << 3) | (PASTEL_CHARGE_GREEN[2] >> 3)

    for wtype, ctrl_id_u32, _lbl, hidden, x, y, w, h, frames in reversed(UI_ID_CHARGE_SPECS):
        if wtype == "0x08":
            if frames == 1:
                pic_ids: Tuple[int, ...] = (green_img_id,)
            elif frames == 2:
                pic_ids = (red_img_id, green_img_id)
            else:
                pic_ids = (red_img_id,) + (green_img_id,) * (frames - 1)
            cur = _splice_sty_sibling(
                cur,
                _find_inst4,
                lambda cid=ctrl_id_u32, hid=hidden, px=x, py=y, pw=w, ph=h, ids=pic_ids: _build_ui_pic_sibling_parts(
                    cid,
                    action="none",
                    x=px,
                    y=py,
                    w=pw,
                    h=ph,
                    img_ids=ids,
                    hidden=hid,
                ),
                parent_layout=False,
                label="WATCH2.sty",
            )
        elif wtype == "0x0F":
            def _make_num_builder(cid: int = ctrl_id_u32, px: int = x, py: int = y, pw: int = w, ph: int = h) -> Tuple[int, Any]:
                def _finalize(sibling_rel: int, data_rel: int) -> Tuple[bytes, bytes, List[int]]:
                    ctrl = bytearray(tpl_num_ctrl)
                    struct.pack_into("<I", ctrl, 8, cid & 0xFFFFFFFF)
                    struct.pack_into("<I", ctrl, 12, 0x04000000 | data_rel)
                    ctrl[16:24] = b"none\x00\x00\x00\x00"
                    ctrl[24:32] = b"%d\x00\x00\x00\x00\x00\x00"
                    struct.pack_into("<II", ctrl, 92, 0x04000000 | (data_rel + 36), 0x04000000 | (data_rel + 40))

                    data = bytearray(tpl_num_data)
                    data[0] = 0x00
                    data[4:20] = _norm_rect_bytes(px, py, pw, ph)
                    return bytes(ctrl), bytes(data), [sibling_rel + 96, sibling_rel + 92, sibling_rel + 12]

                return 100, _finalize

            cur = _splice_sty_sibling(cur, _find_inst4, _make_num_builder, parent_layout=False, label="WATCH2.sty")
        elif wtype == "0x14":
            def _make_prog_builder(cid: int = ctrl_id_u32, px: int = x, py: int = y, pw: int = w, ph: int = h) -> Tuple[int, Any]:
                def _finalize(sibling_rel: int, tail_rel: int) -> Tuple[bytes, bytes, List[int]]:
                    child_rel = tail_rel
                    data14_rel = tail_rel + 36
                    data15_rel = tail_rel + 80
                    child_id = (cid & 0xFFFF00FF) | 0x5400

                    ctrl14 = bytearray(36)
                    ctrl14[0:8] = b"\x14\x01\x01\x24\x00\xff\xff\xff"
                    struct.pack_into("<I", ctrl14, 8, cid & 0xFFFFFFFF)
                    struct.pack_into("<I", ctrl14, 12, 0x04000000 | data14_rel)
                    ctrl14[16:24] = b"none\x00\x00\x00\x00"
                    struct.pack_into("<III", ctrl14, 24, 0x04000000 | (data14_rel + 36), 0x04000000 | (data14_rel + 40), 0x04000000 | child_rel)

                    ctrl15 = bytearray(36)
                    ctrl15[0:8] = b"\x15\x00\x01\x24\x00\xff\xff\xff"
                    struct.pack_into("<I", ctrl15, 8, child_id & 0xFFFFFFFF)
                    struct.pack_into("<I", ctrl15, 12, 0x04000000 | data15_rel)
                    struct.pack_into("<HHHH", ctrl15, 16, 227, 227, 200, 190)
                    struct.pack_into("<HBBHH", ctrl15, 24, c565_green, 0xFF, 0x64, 0, 360)

                    data14 = bytearray(44)
                    data14[0:4] = b"\x01\x00\x00\xff"
                    data14[4:20] = _norm_rect_bytes(px, py, pw, ph)
                    data14[20:28] = b"\xff\xff\xff\x64\xff\xff\xff\xff"
                    data14[28:44] = b"\x00\x00\x00\x00\xff\xff\xff\x64\x00\x00\xff\xff\x00\x00\xff\xff"

                    data15 = bytearray(40)
                    data15[0:4] = b"\x01\x00\x00\xff"
                    data15[4:20] = _norm_rect_bytes(0, 0, 240, 240)
                    data15[20:40] = b"\xff\xff\xff\x64\xff\xff\xff\xff\x00\x00\x00\x00\xff\xff\xff\x64\x00\x00\xff\xff"

                    new_rels = [sibling_rel + 12, sibling_rel + 24, sibling_rel + 28, sibling_rel + 32, child_rel + 12]
                    return bytes(ctrl14), bytes(ctrl15) + bytes(data14) + bytes(data15), new_rels

                return 36, _finalize

            cur = _splice_sty_sibling(cur, _find_inst4, _make_prog_builder, parent_layout=False, label="WATCH2.sty")

    return cur


def build_custom_watchface_from_template(
    template_bytes: bytes,
    bg_rgba_240: bytes,
    *,
    preview_rgba_150: Optional[bytes] = None,
    prefix: str = "watch4",
    prj_uuid: str = "EFD63B54-47CF-43F4-88A9-0C61D0F3F489",
    circle_mask: bool = True,
    quantize_step: int = 1,
    anim_mode: str = "static",
    accent_hex: str = "#38bdf8",
    hide_hands: bool = False,
    bezel_span_deg: int = 60,
    bezel_style: str = "boxes",
    bezel_layers: int = 6,
    bezel_segs: Optional[int] = None,
    bezel_palette: str = "spectrum",
    live_numeric: bool = True,
    progress_cb: Optional[Any] = None,
) -> Dict[str, Any]:
    """Build a verified JieLi ResFS 240x240 watchface with optional live battery-ring or 1-Hz orbital animations."""
    if bezel_layers not in (6, 10):
        raise ValueError(f"bezel_layers must be 6 or 10 (got {bezel_layers})")
    segs_total = int(bezel_segs) if bezel_segs in (6, 10) else bezel_layers
    if bezel_palette not in ("spectrum", "blue_alert", "green_charge"):
        raise ValueError(f"bezel_palette must be 'spectrum', 'blue_alert', or 'green_charge' (got {bezel_palette})")
    mode_extra_steps = {
        "live_battery_ring": bezel_layers,
        "progress_arc": 8,
        "progress_arc_solo": 8,
        "progress_arc_layout": 7,
        "watch3_solo_num": 6,
        "watch2_live_1pct": 1,
        "watch2_10seg_ring": 10,
        "watch2_1pct_probe": 10,
        "watch2_1pct_vernier": 22,
        "watch2_ui_id_hybrid": 24,
        "charge_probe": 4,
        "rotating_orbital": 3,
    }.get(anim_mode, 0)
    total_steps = mode_extra_steps + 4

    def _notify(step: int, label: str) -> None:
        if progress_cb is not None:
            progress_cb(step, total_steps, label)

    _notify(0, "Parsing template ResFS...")
    parsed = parse_jieli_res_container(template_bytes)
    if not parsed.get("matched"):
        raise ValueError("Template is not a valid JieLi ResFS container")
    files = {
        f["name"].lower(): template_bytes[f["offset"] : f["offset"] + f["size"]]
        for f in parsed["files"]
        if f["complete"]
    }
    sty = next((v for k, v in files.items() if k.endswith(".sty")), b"")
    res_tpl = next((v for k, v in files.items() if k.endswith(".res")), b"")
    str_tpl = next((v for k, v in files.items() if k.endswith(".str")), b"")
    if not (sty and res_tpl and str_tpl):
        raise ValueError("Template missing .sty/.res/.str subfiles")

    res_info = analyze_ru40(res_tpl, probe_rle=False)
    imgs = res_info.get("images") or []
    if not imgs:
        raise ValueError("Template .res has no verified RU40 image descriptors")

    bg_idx = next((i for i, im in enumerate(imgs) if im["width"] == 240 and im["height"] == 240), 0)
    bg_im = imgs[bg_idx]
    bg_fmt = bytes.fromhex(bg_im["format_hex"])
    bg_bpp = 4 if bg_fmt[3] == 0x20 else 3

    swap_rb = detect_watch_bin_0x20_order(template_bytes).get("swap_rb", False) if bg_bpp == 4 else False
    _notify(1, f"Encoding 240x240 dial wallpaper (Q{quantize_step})...")
    bg_clean = apply_circle_mask_rgba(bg_rgba_240, 240, 240) if circle_mask else bg_rgba_240
    new_bg = encode_ru40_rle_blob(
        bg_clean,
        240,
        240,
        bpp=bg_bpp,
        swap_rb=swap_rb,
        quantize_step=quantize_step,
    )

    accent_rgb = _parse_hex_rgb(accent_hex)
    overrides: Dict[int, Tuple[int, int, bytes]] = {bg_idx: (240, 240, new_bg)}
    patched_sprites = 1

    if anim_mode == "live_battery_ring":
        if len(imgs) < 46:
            raise ValueError("live_battery_ring requires WATCH3.bin (46 images with img#41..46)")
        arch_x, arch_y, arch_w, arch_h = compute_arch_bounds(bezel_span_deg)
        sty = patch_watch3_sty_for_battery_ring(
            sty,
            x=arch_x,
            y=arch_y,
            w=arch_w,
            h=arch_h,
            count=bezel_layers,
        )
        if live_numeric:
            sty = patch_watch3_sty_add_battery_percent_number(sty, x=74, y=143, w=28, h=17)
        ring_q = max(quantize_step, 12 if bezel_span_deg < 150 else 32)
        if bezel_layers == 10:
            pal_src = _resolve_bezel_10_palette(bezel_palette)
            level_palettes = [
                (lvl_idx + 1, ca, cb)
                for lvl_idx, (ca, cb, _hex) in enumerate(pal_src)
            ]
        elif segs_total == 10:
            cal_steps = (1, 2, 4, 6, 8, 10)
            if bezel_palette == "blue_alert":
                level_palettes = [
                    (cal_steps[0], (239, 68, 68), (255, 88, 88)),
                    (cal_steps[1], (249, 115, 22), (250, 204, 21)),
                    (cal_steps[2], NEON_ELECTRIC_BLUE_A, NEON_ELECTRIC_BLUE_B),
                    (cal_steps[3], NEON_ELECTRIC_BLUE_A, NEON_ELECTRIC_BLUE_B),
                    (cal_steps[4], NEON_ELECTRIC_BLUE_A, NEON_ELECTRIC_BLUE_B),
                    (cal_steps[5], NEON_ELECTRIC_BLUE_A, NEON_ELECTRIC_BLUE_B),
                ]
            else:
                pal_src = _resolve_bezel_10_palette(bezel_palette)
                spec_indices = (0, 1, 3, 5, 7, 9)
                level_palettes = [
                    (cal_steps[k], pal_src[spec_indices[k]][0], pal_src[spec_indices[k]][1])
                    for k in range(6)
                ]
        elif bezel_palette == "blue_alert":
            level_palettes = [
                (1, (239, 68, 68), (255, 88, 88)),
                (2, (249, 115, 22), (250, 204, 21)),
                (3, NEON_ELECTRIC_BLUE_A, NEON_ELECTRIC_BLUE_B),
                (4, NEON_ELECTRIC_BLUE_A, NEON_ELECTRIC_BLUE_B),
                (5, NEON_ELECTRIC_BLUE_A, NEON_ELECTRIC_BLUE_B),
                (6, NEON_ELECTRIC_BLUE_A, NEON_ELECTRIC_BLUE_B),
            ]
        elif bezel_palette == "green_charge":
            level_palettes = [(k + 1, PASTEL_CHARGE_GREEN, PASTEL_CHARGE_GREEN) for k in range(6)]
        elif bezel_style == "rail":
            level_palettes = [
                (1, (239, 68, 68), (249, 115, 22)),
                (2, (14, 165, 233), accent_rgb),
                (3, accent_rgb, (34, 211, 238)),
                (4, accent_rgb, (34, 211, 238)),
                (5, (34, 211, 238), (103, 232, 249)),
                (6, (34, 211, 238), (45, 212, 191)),
            ]
        else:
            level_palettes = [
                (1, (239, 68, 68), (248, 113, 113)),
                (2, (249, 115, 22), (251, 146, 60)),
                (3, accent_rgb, (34, 211, 238)),
                (4, accent_rgb, (34, 211, 238)),
                (5, accent_rgb, (34, 211, 238)),
                (6, (34, 197, 94), (45, 212, 191)),
            ]
        for lvl_idx, (lit_segs, ca, cb) in enumerate(level_palettes):
            _notify(2 + lvl_idx, f"Packing {bezel_span_deg}deg ring layer {lvl_idx + 1}/{bezel_layers} ({arch_w}x{arch_h})...")
            rgba = _render_power_ring_arch_rgba(
                arch_w,
                arch_h,
                lit_segs=lit_segs,
                segs_total=segs_total,
                color_a=ca,
                color_b=cb,
                x0=arch_x,
                y0=arch_y,
                span_deg=bezel_span_deg,
                bezel_style=bezel_style,
                draw_pill_bars=not live_numeric,
            )
            blob = encode_ru40_rle_blob(rgba, arch_w, arch_h, bpp=3, quantize_step=ring_q)
            overrides[40 + lvl_idx] = (arch_w, arch_h, blob)
        patched_sprites += bezel_layers
    elif anim_mode in ("progress_arc", "progress_arc_solo", "progress_arc_layout"):
        if len(imgs) < 46:
            raise ValueError(f"{anim_mode} requires WATCH3.bin (46 images with img#41..46)")
        is_layout = anim_mode == "progress_arc_layout"
        is_solo = anim_mode in ("progress_arc_solo", "progress_arc_layout")
        px0, py0, pw, ph = 52, 139, 137, 25
        sty = patch_watch3_sty_for_battery_ring(sty, x=px0, y=py0, w=pw, h=ph, count=6)
        arc_rgb = PASTEL_CHARGE_GREEN if bezel_palette == "green_charge" else (NEON_ELECTRIC_BLUE_A if bezel_palette == "blue_alert" else accent_rgb)
        arc_rgb_b = PASTEL_CHARGE_GREEN if bezel_palette == "green_charge" else (NEON_ELECTRIC_BLUE_B if bezel_palette == "blue_alert" else accent_rgb)
        sty = patch_watch3_sty_for_progress_arc(
            sty,
            x=6,
            y=6,
            w=228,
            h=228,
            color_rgb=arc_rgb,
            bg_img_id=47,
            fg_img_id=(-1 if is_layout else 48),
            parent_layout=is_layout,
            solo=is_solo,
        )
        if live_numeric and not is_solo:
            sty = patch_watch3_sty_add_battery_percent_number(sty, x=74, y=143, w=28, h=17)
        ring_q = max(quantize_step, 16)
        p6 = [
            (6 if is_solo else 1, NEON_ELECTRIC_BLUE_A if is_solo else (239, 68, 68), NEON_ELECTRIC_BLUE_B if is_solo else (255, 88, 88)),
            (6 if is_solo else 2, NEON_ELECTRIC_BLUE_A if is_solo else (249, 115, 22), NEON_ELECTRIC_BLUE_B if is_solo else (250, 204, 21)),
            (6 if is_solo else 3, NEON_ELECTRIC_BLUE_A, NEON_ELECTRIC_BLUE_B),
            (6 if is_solo else 4, NEON_ELECTRIC_BLUE_A, NEON_ELECTRIC_BLUE_B),
            (6 if is_solo else 5, NEON_ELECTRIC_BLUE_A, NEON_ELECTRIC_BLUE_B),
            (6, NEON_ELECTRIC_BLUE_A, NEON_ELECTRIC_BLUE_B),
        ]
        for lvl_idx, (lit_s, ca, cb) in enumerate(p6):
            _notify(2 + lvl_idx, f"Packing {anim_mode} bolt badge {lvl_idx + 1}/6...")
            pill_rgba = bytearray(pw * ph * 4)
            _stamp_pill_bolt_badge(
                pill_rgba,
                pw,
                ph,
                px0,
                py0,
                lit_segs=lit_s,
                segs_total=6,
                color_a=ca,
                color_b=cb,
                show_bars=not (is_solo or live_numeric),
            )
            overrides[40 + lvl_idx] = (pw, ph, encode_ru40_rle_blob(bytes(pill_rgba), pw, ph, bpp=3, quantize_step=ring_q))
        patched_sprites += 6

        _notify(8, "Packing 228x228 empty slate track sprite #47...")
        track_rgba = _render_power_ring_arch_rgba(
            228,
            228,
            lit_segs=10,
            segs_total=10,
            x0=6,
            y0=6,
            span_deg=360,
            bezel_style="rail",
            draw_pill_badge=False,
            track_only=True,
        )
        overrides[46] = (228, 228, encode_ru40_rle_blob(track_rgba, 228, 228, bpp=3, quantize_step=32))
        patched_sprites += 1

        if not is_layout:
            _notify(9, "Packing 228x228 Neon 360deg highlight ring sprite #48...")
            fg_rgba = _render_power_ring_arch_rgba(
                228,
                228,
                lit_segs=10,
                segs_total=10,
                color_a=arc_rgb,
                color_b=arc_rgb_b,
                x0=6,
                y0=6,
                span_deg=360,
                bezel_style="rail",
                draw_pill_badge=False,
            )
            overrides[47] = (228, 228, encode_ru40_rle_blob(fg_rgba, 228, 228, bpp=3, quantize_step=32))
            patched_sprites += 1
    elif anim_mode == "watch3_solo_num":
        if len(imgs) < 46:
            raise ValueError("watch3_solo_num requires WATCH3.bin (46 images with img#41..46)")
        px0, py0, pw, ph = 52, 139, 137, 25
        sty = patch_watch3_sty_for_battery_ring(sty, x=px0, y=py0, w=pw, h=ph, count=6)
        sty = patch_watch3_sty_add_battery_percent_number(sty, x=74, y=143, w=28, h=17, clear_battery_pic=True)
        ring_q = max(quantize_step, 16)
        for lvl_idx in range(6):
            _notify(2 + lvl_idx, f"Packing static pill {lvl_idx + 1}/6...")
            pill_rgba = bytearray(pw * ph * 4)
            _stamp_pill_bolt_badge(
                pill_rgba,
                pw,
                ph,
                px0,
                py0,
                lit_segs=6,
                segs_total=6,
                color_a=NEON_ELECTRIC_BLUE_A,
                color_b=NEON_ELECTRIC_BLUE_B,
                show_bars=False,
            )
            overrides[40 + lvl_idx] = (pw, ph, encode_ru40_rle_blob(bytes(pill_rgba), pw, ph, bpp=3, quantize_step=ring_q))
        patched_sprites += 6
    elif anim_mode == "watch2_live_1pct":
        sty = patch_watch2_sty_for_live_1pct(sty, bat_xywh=(76, 178, 36, 21))
        _notify(2, "Relocated WATCH2 native 0x0F battery %d to pill...")
    elif anim_mode == "watch2_10seg_ring":
        base_count = len(imgs)
        sty = patch_watch2_sty_for_10seg_ring(sty, ring_start_img_id=base_count + 1, left_align=True)
        ring_q = max(quantize_step, 32)
        pal_10 = _resolve_bezel_10_palette(bezel_palette)
        for d_idx in range(10):
            # Left-aligned '%d': d0='2'..'9' maps 20%..99% cleanly (3..10 segs); d0='1' maps 10..19% & 100%; d0='0' maps 0..9%
            lit_segs = 1 if d_idx == 0 else (2 if d_idx == 1 else min(10, d_idx + 1))
            ca, cb, _hex = pal_10[min(9, lit_segs - 1)]
            _notify(2 + d_idx, f"Packing WATCH2 0x0F ring digit '{d_idx}' ({lit_segs}/10)...")
            rgba = _render_power_ring_arch_rgba(
                240,
                240,
                lit_segs=lit_segs,
                segs_total=10,
                color_a=ca,
                color_b=cb,
                x0=0,
                y0=0,
                span_deg=360,
                bezel_style=bezel_style,
                draw_pill_badge=False,
            )
            overrides[base_count + d_idx] = (240, 240, encode_ru40_rle_blob(rgba, 240, 240, bpp=3, quantize_step=ring_q))
        patched_sprites += 10
    elif anim_mode == "watch2_1pct_probe":
        base_count = len(imgs)
        sty = patch_watch2_sty_for_1pct_probe(sty, ring_start_img_id=base_count + 1)
        ring_q = max(quantize_step, 32)
        probe_colors = [
            ((0, 229, 255), (56, 242, 255)),     # 0: Neon Cyan (0..36°)
            ((34, 197, 94), (74, 222, 128)),     # 1: Lime Green (36..72°)
            ((250, 204, 21), (254, 240, 138)),   # 2: Yellow (72..108°)
            ((249, 115, 22), (253, 186, 116)),   # 3: Orange (108..144°)
            ((239, 68, 68), (252, 165, 165)),    # 4: Red (144..180°)
            ((236, 72, 153), (249, 168, 212)),   # 5: Hot Pink (180..216°)
            ((168, 85, 247), (216, 180, 254)),   # 6: Violet (216..252°)
            ((59, 130, 246), (147, 197, 253)),   # 7: Royal Blue (252..288°)
            ((45, 212, 191), (153, 246, 228)),   # 8: Teal (288..324°)
            ((248, 250, 252), (255, 255, 255)),  # 9: White (324..360°)
        ]
        for d_idx in range(10):
            ca, cb = probe_colors[d_idx]
            _notify(2 + d_idx, f"Packing 1% probe sector {d_idx}/9...")
            rgba = _render_power_ring_arch_rgba(
                240,
                240,
                lit_segs=10,
                segs_total=10,
                color_a=ca,
                color_b=cb,
                x0=0,
                y0=0,
                span_deg=360,
                bezel_style="boxes",
                draw_pill_badge=False,
                active_sector=d_idx,
            )
            overrides[base_count + d_idx] = (240, 240, encode_ru40_rle_blob(rgba, 240, 240, bpp=3, quantize_step=ring_q))
        patched_sprites += 10
    elif anim_mode in ("watch2_1pct_vernier", "watch2_ui_id_hybrid"):
        base_count = len(imgs)
        ones_id = base_count + 1
        tens_id = base_count + 11
        full100_id = base_count + 21
        blank_id = base_count + 22
        if anim_mode == "watch2_ui_id_hybrid":
            red_id = base_count + 23
            green_id = base_count + 24
            sty = patch_watch2_sty_for_ui_id_hybrid(
                sty,
                ones_start_img_id=ones_id,
                tens_start_img_id=tens_id,
                bat_xywh=(76, 178, 36, 21),
                full100_img_id=full100_id,
                blank_img_id=blank_id,
                red_img_id=red_id,
                green_img_id=green_id,
            )
        else:
            sty = patch_watch2_sty_for_1pct_vernier(
                sty,
                ones_start_img_id=ones_id,
                tens_start_img_id=tens_id,
                bat_xywh=(76, 178, 36, 21),
                full100_img_id=full100_id,
                blank_img_id=blank_id,
            )
        ring_q = max(quantize_step, 16)
        for d_idx in range(10):
            _notify(2 + d_idx, f"Packing 1% Vernier ONES layer {d_idx}/9...")
            rgba_ones = _render_vernier_1pct_layer_rgba(
                240,
                240,
                role="ones",
                digit=d_idx,
                palette=bezel_palette,
                bezel_style=bezel_style,
            )
            overrides[base_count + d_idx] = (240, 240, encode_ru40_rle_blob(rgba_ones, 240, 240, bpp=3, quantize_step=ring_q))
        for t_idx in range(10):
            _notify(12 + t_idx, f"Packing 1% Vernier TENS mask {t_idx}/9...")
            rgba_tens = _render_vernier_1pct_layer_rgba(
                240,
                240,
                role="tens",
                digit=t_idx,
                palette=bezel_palette,
                bezel_style=bezel_style,
            )
            overrides[base_count + 10 + t_idx] = (240, 240, encode_ru40_rle_blob(rgba_tens, 240, 240, bpp=3, quantize_step=ring_q))
        _notify(22, "Packing 1% Vernier 100% 360° cap...")
        rgba_full100 = _render_vernier_1pct_layer_rgba(
            240,
            240,
            role="full100",
            digit=9,
            palette=bezel_palette,
            bezel_style=bezel_style,
        )
        overrides[base_count + 20] = (240, 240, encode_ru40_rle_blob(rgba_full100, 240, 240, bpp=3, quantize_step=ring_q))
        _notify(23, "Packing 1% Vernier transparent blank sprite...")
        overrides[base_count + 21] = (240, 240, encode_ru40_rle_blob(bytes(240 * 240 * 4), 240, 240, bpp=3, quantize_step=ring_q))
        patched_sprites += 22
        if anim_mode == "watch2_ui_id_hybrid":
            _notify(24, "Packing JL/SIDEBAR UI-ID Pastel Green probe sprites...")
            overrides[base_count + 22] = (
                24,
                18,
                encode_ru40_rle_blob(_render_solid_probe_box_rgba(24, 18, (239, 68, 68)), 24, 18, bpp=3, quantize_step=ring_q),
            )
            overrides[base_count + 23] = (
                24,
                18,
                encode_ru40_rle_blob(_render_solid_probe_box_rgba(24, 18, PASTEL_CHARGE_GREEN), 24, 18, bpp=3, quantize_step=ring_q),
            )
            patched_sprites += 2
    elif anim_mode == "charge_probe":
        if len(imgs) < 46:
            raise ValueError("charge_probe requires WATCH3.bin (46 images with img#41..46)")
        base_count = len(imgs)
        rg_id = base_count + 1
        bat7_id = base_count + 3
        sty = patch_watch3_sty_for_charge_probe(sty, rg_start_img_id=rg_id, bat7_start_img_id=bat7_id)
        probe_q = max(quantize_step, 16)
        # Clear WATCH3 stock top battery pill sprites (img#41..46) cleanly
        blank_4x4 = encode_ru40_rle_blob(bytes(4 * 4 * 4), 4, 4, bpp=3, quantize_step=probe_q)
        for slot in range(40, 46):
            overrides[slot] = (4, 4, blank_4x4)
        _notify(2, "Packing 2-frame Red/Green probe sprites (img#47..48)...")
        overrides[base_count] = (
            22,
            22,
            encode_ru40_rle_blob(_render_solid_probe_box_rgba(22, 22, (239, 68, 68)), 22, 22, bpp=3, quantize_step=probe_q),
        )
        overrides[base_count + 1] = (
            22,
            22,
            encode_ru40_rle_blob(_render_solid_probe_box_rgba(22, 22, (34, 197, 94)), 22, 22, bpp=3, quantize_step=probe_q),
        )
        bat7_palette = (
            (14, 165, 233),   # Frame 0: Deep Sky
            (56, 189, 248),   # Frame 1: Cyan
            (250, 204, 21),   # Frame 2: Yellow
            (249, 115, 22),   # Frame 3: Orange
            (168, 85, 247),   # Frame 4: Violet
            (248, 250, 252),  # Frame 5: White
            (57, 255, 20),    # Frame 6 (7th frame): Neon Lime trigger check
        )
        _notify(3, "Packing 7-frame 'battery' UI_PIC probe (img#49..55)...")
        for k, rgb in enumerate(bat7_palette):
            overrides[base_count + 2 + k] = (
                36,
                24,
                encode_ru40_rle_blob(_render_solid_probe_box_rgba(36, 24, rgb), 36, 24, bpp=3, quantize_step=probe_q),
            )
        patched_sprites += 15
    elif anim_mode == "rotating_orbital":
        orb_sz = (34, 114)
        min_sz = (4, 4) if hide_hands else (8, 72)
        hour_sz = (4, 4) if hide_hands else (10, 52)
        sty = patch_watch_sty_for_orbital(
            sty,
            pivot_x=120,
            pivot_y=104,
            orbital_size=orb_sz,
            hide_hands=hide_hands,
            min_size=min_sz,
            hour_size=hour_sz,
        )
        if len(imgs) < 4:
            raise ValueError("rotating_orbital requires WATCH.bin (4 images with rotating hands)")
        hand_q = max(quantize_step, 8)
        orb_blob = encode_ru40_rle_blob(
            _render_orbital_ring_rgba(orb_sz[0], orb_sz[1], accent_rgb),
            orb_sz[0],
            orb_sz[1],
            bpp=3,
            quantize_step=hand_q,
        )
        min_blob = encode_ru40_rle_blob(
            _render_cyber_hand_rgba(min_sz[0], min_sz[1], accent_rgb, visible=not hide_hands),
            min_sz[0],
            min_sz[1],
            bpp=3,
            quantize_step=hand_q,
        )
        hour_blob = encode_ru40_rle_blob(
            _render_cyber_hand_rgba(hour_sz[0], hour_sz[1], (148, 226, 255), visible=not hide_hands),
            hour_sz[0],
            hour_sz[1],
            bpp=3,
            quantize_step=hand_q,
        )
        overrides[1] = (min_sz[0], min_sz[1], min_blob)
        overrides[2] = (orb_sz[0], orb_sz[1], orb_blob)
        overrides[3] = (hour_sz[0], hour_sz[1], hour_blob)
        patched_sprites += 3
        _notify(4, "Encoded orbital beam sprites")
    elif anim_mode != "static":
        raise ValueError(f"Unsupported anim_mode: {anim_mode}")

    _notify(total_steps - 2, f"Packing {max(len(imgs), max(overrides.keys()) + 1)} RU40 descriptors...")

    # Extract all other sprites untouched and repack .res (expanding descriptor table if new sprites added)
    first_pix_off = min(int(im["pix_offset"], 16) for im in imgs)
    orig_count = len(imgs)
    total_imgs = max(orig_count, max(overrides.keys()) + 1)
    extra_descs = total_imgs - orig_count
    sec_count = struct.unpack_from("<I", res_tpl, 8)[0]
    sec1_off = struct.unpack_from("<I", res_tpl, 0x1C)[0] if sec_count >= 2 else len(res_tpl)
    trailing = res_tpl[sec1_off:] if sec1_off <= len(res_tpl) else b""

    last_desc_end = int(imgs[-1]["desc_offset"], 16) + 20
    if extra_descs > 0:
        first_desc_off = int(imgs[0]["desc_offset"], 16)
        if last_desc_end != first_desc_off + orig_count * 20:
            raise ValueError("Cannot expand non-contiguous RU40 image descriptor table")
        for req_idx in range(orig_count, total_imgs):
            if req_idx not in overrides:
                raise ValueError(f"Missing pixel override for newly appended sprite index {req_idx}")
        res_out = (
            bytearray(res_tpl[:last_desc_end])
            + bytearray(extra_descs * 20)
            + res_tpl[last_desc_end:first_pix_off]
        )
        for new_idx in range(orig_count, total_imgs):
            doff = last_desc_end + (new_idx - orig_count) * 20
            res_out[doff + 4 : doff + 8] = bytes((0, 0, (new_idx + 1) & 0xFF, 0x30))
        if struct.unpack_from("<H", res_out, 0x28)[0] == orig_count:
            struct.pack_into("<H", res_out, 0x28, total_imgs)
        if struct.unpack_from("<I", res_out, 0x34)[0] == last_desc_end:
            struct.pack_into("<I", res_out, 0x34, last_desc_end + extra_descs * 20)
        cur_off = first_pix_off + extra_descs * 20
    else:
        res_out = bytearray(res_tpl[:first_pix_off])
        cur_off = first_pix_off

    for i in range(total_imgs):
        doff = int(imgs[i]["desc_offset"], 16) if i < orig_count else (last_desc_end + (i - orig_count) * 20)
        if i in overrides:
            ow, oh, blob = overrides[i]
            struct.pack_into("<HH", res_out, doff + 8, ow, oh)
        else:
            im = imgs[i]
            p_off = int(im["pix_offset"], 16)
            p_sz = int(im["pix_size"])
            blob = res_tpl[p_off : p_off + p_sz]
        res_out.extend(blob)
        struct.pack_into("<II", res_out, doff + 12, len(blob), cur_off)
        struct.pack_into("<H", res_out, doff + 2, crc16_xmodem(blob))
        struct.pack_into("<H", res_out, doff, crc16_xmodem(bytes(res_out[doff + 2 : doff + 20])))
        cur_off += len(blob)

    if sec_count >= 2 and trailing:
        delta = cur_off - sec1_off
        tr = bytearray(trailing)
        for ptr_off in (0x00, 0x0C, 0x1C):
            if ptr_off + 4 <= len(tr):
                v = struct.unpack_from("<I", tr, ptr_off)[0]
                if sec1_off <= v < sec1_off + len(tr):
                    struct.pack_into("<I", tr, ptr_off, v + delta)
        struct.pack_into("<I", res_out, 0x1C, cur_off)
        res_out.extend(bytes(tr))

    _notify(total_steps - 1, "Packing 150x150 preview & ResFS container...")
    prev_150 = preview_rgba_150 if preview_rgba_150 is not None else downsample_rgba_240_to_150(bg_clean)
    new_view = pack_ru40_single(
        encode_ru40_rle_blob(prev_150, 150, 150, bpp=3, quantize_step=quantize_step),
        150,
        150,
        b"\x00\x00\x01\x30",
    )
    json_bytes = (
        '{\r\n    "prj_uuid": "' + prj_uuid + '",\r\n    "version_id": "W002"\r\n}\r\n'
    ).encode("utf-8")

    ordered_names = [f"{prefix}.sty", f"{prefix}.res", f"{prefix}.str", f"{prefix}.view", f"{prefix}.json"]
    tidx_bytes = build_tidx_bytes(ordered_names)
    resfs_bytes = pack_resfs_container(
        [
            ("index.idx", tidx_bytes),
            (f"{prefix}.sty", sty),
            (f"{prefix}.res", bytes(res_out)),
            (f"{prefix}.str", str_tpl),
            (f"{prefix}.view", new_view),
            (f"{prefix}.json", json_bytes),
        ],
        root_name="res",
    )

    check = analyze_resfs_watchface(resfs_bytes, label=prefix.upper(), probe_rle=False)
    if not check.get("matched") or check.get("header_crc_self_match") != "crc16_xmodem":
        raise ValueError("Generated ResFS failed self-verification")
    _notify(total_steps, f"Ready ({len(resfs_bytes)}B)")
    return {
        "bin": resfs_bytes,
        "size": len(resfs_bytes),
        "swap_rb": swap_rb,
        "quantize_step": quantize_step,
        "anim_mode": anim_mode,
        "bezel_span_deg": int(bezel_span_deg),
        "bezel_style": bezel_style,
        "bezel_layers": int(bezel_layers),
        "bezel_palette": bezel_palette,
        "patched_sprites": patched_sprites,
        "analysis": check,
    }
