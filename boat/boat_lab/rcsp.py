"""Read-only JieLi RCSP (0000ae00 / FE DC BA ... EF) framing and response decoding helpers."""

from __future__ import annotations

import struct
from datetime import datetime
from typing import Any, Dict, List, Optional

from .protocol import crc16_xmodem

RCSP_MAGIC = b"\xfe\xdc\xba"
RCSP_TAIL = 0xEF
RCSP_FLAG_CMD_NO_RSP = 0x80
RCSP_FLAG_CMD_RSP = 0xC0
RCSP_FLAG_RSP = 0x00

RCSP_SYS_INFO_FUNC_BT = 0x00
RCSP_SYS_INFO_FUNC_RTC = 0x02
RCSP_SYS_INFO_FUNC_PUBLIC = 0xFF
RCSP_ATTR_RTC_TIME = 0x00


def encode_rcsp_frame(flag: int, opcode: int, sn: int, data: bytes = b"") -> bytes:
    """Encode an RCSP frame: FE DC BA | flag | opcode | len(u16be) | sn | data | EF."""
    params = bytes([sn & 0xFF]) + data
    return RCSP_MAGIC + bytes([flag & 0xFF, opcode & 0xFF]) + struct.pack(">H", len(params)) + params + bytes([RCSP_TAIL])


def encode_rcsp_response(opcode: int, sn: int, status: int = 0, data: bytes = b"") -> bytes:
    """Encode an RCSP response frame (flag=0x00) carrying status, sn, and optional data."""
    params = bytes([status & 0xFF, sn & 0xFF]) + data
    return (
        RCSP_MAGIC
        + bytes([RCSP_FLAG_RSP, opcode & 0xFF])
        + struct.pack(">H", len(params))
        + params
        + bytes([RCSP_TAIL])
    )


def encode_rcsp_1b_start(file_size: int, file_crc16: int, tmp_name: str = "WATCH5.tmp") -> bytes:
    """Encode opcode 0x1B StartUpload payload: size(u32be) + crc16(u16be) + name + NUL."""
    return struct.pack(">IH", file_size & 0xFFFFFFFF, file_crc16 & 0xFFFF) + tmp_name.encode("ascii") + b"\x00"


def encode_rcsp_01_1d_chunk(idx: int, chunk: bytes) -> bytes:
    """Encode opcode 0x01/0x1D upload data payload: 1D + idx + crc16(u16be) + chunk."""
    return bytes([0x1D, idx & 0xFF]) + struct.pack(">H", crc16_xmodem(chunk)) + chunk


def encode_rcsp_get_sys_info(func: int = RCSP_SYS_INFO_FUNC_RTC, mask: int = 0x00000001, sn: int = 1) -> bytes:
    """Encode opcode 0x07 GET_SYS_INFO payload: func(u8) + mask(u32be)."""
    data = bytes([func & 0xFF]) + struct.pack(">I", mask & 0xFFFFFFFF)
    return encode_rcsp_frame(RCSP_FLAG_CMD_RSP, 0x07, sn, data)


def encode_rcsp_set_rtc_time(
    dt_obj: Optional[datetime] = None,
    *,
    func: int = RCSP_SYS_INFO_FUNC_RTC,
    year_endian: str = "big",
    include_weekday: bool = False,
    sn: int = 1,
) -> bytes:
    """Encode opcode 0x08 SET_SYS_INFO time-sync frame for JieLi RTC (func + TLV attr=0x00)."""
    now = dt_obj or datetime.now()
    yr = now.year & 0xFFFF
    yr_bytes = struct.pack("<H" if year_endian == "little" else ">H", yr)
    tval = bytearray(yr_bytes + bytes([now.month & 0xFF, now.day & 0xFF, now.hour & 0xFF, now.minute & 0xFF, now.second & 0xFF]))
    if include_weekday:
        tval.append((now.weekday() + 1) & 0xFF)
    tlv = bytes([1 + len(tval), RCSP_ATTR_RTC_TIME]) + bytes(tval)
    return encode_rcsp_frame(RCSP_FLAG_CMD_RSP, 0x08, sn, bytes([func & 0xFF]) + tlv)


def parse_rcsp_rtc_time_bytes(val: bytes) -> Optional[Dict[str, Any]]:
    """Parse 7- or 8-byte JieLi RTC payload (big- or little-endian uint16 year) into ISO datetime."""
    if len(val) < 7:
        return None
    mo, da, hr, mi, se = val[2], val[3], val[4], val[5], val[6]
    if not (1 <= mo <= 12 and 1 <= da <= 31 and hr <= 23 and mi <= 59 and se <= 59):
        return None
    yr_be = struct.unpack_from(">H", val, 0)[0]
    yr_le = struct.unpack_from("<H", val, 0)[0]
    if 2000 <= yr_be <= 2099:
        yr, endian = yr_be, "big"
    elif 2000 <= yr_le <= 2099:
        yr, endian = yr_le, "little"
    else:
        return None
    iso = f"{yr:04d}-{mo:02d}-{da:02d} {hr:02d}:{mi:02d}:{se:02d}"
    out: Dict[str, Any] = {
        "year": yr,
        "month": mo,
        "day": da,
        "hour": hr,
        "minute": mi,
        "second": se,
        "iso": iso,
        "endian": endian,
    }
    if len(val) >= 8:
        out["weekday"] = val[7]
    return out


def _parse_rcsp_tlv_stream(data: bytes) -> List[Dict[str, Any]]:
    """Parse sequential JieLi [tlen, ttype, val...] TLVs preserving clean test shape."""
    tlvs: List[Dict[str, Any]] = []
    pos = 0
    while pos < len(data):
        tlen = data[pos]
        if tlen < 1 or pos + 1 + tlen > len(data):
            break
        ttype = data[pos + 1]
        tval = data[pos + 2 : pos + 1 + tlen]
        entry: Dict[str, Any] = {"type": ttype, "hex": tval.hex().upper()}
        if ttype in (0x0B, 0x0C) and tval and all(32 <= c < 127 for c in tval):
            entry["ascii"] = tval.decode("ascii")
        tlvs.append(entry)
        pos += 1 + tlen
    return tlvs


def _enrich_sys_tlvs(out: Dict[str, Any], tlvs: List[Dict[str, Any]], func: Optional[int], opcode: int) -> str:
    """Extract battery, MAC, platform, and RTC datetime hints from parsed TLVs."""
    extras: List[str] = []
    for t in tlvs:
        ttype = t["type"]
        raw_val = bytes.fromhex(t["hex"]) if t["hex"] else b""
        if opcode == 0x03:
            if ttype == 0x01 and raw_val:
                bat = raw_val[0]
                out["battery_pct"] = bat
                extras.append(f"bat={bat}%")
            elif ttype in (0x02, 0x11) and len(raw_val) >= 6:
                mac_bytes = raw_val[1:7] if (ttype == 0x11 and len(raw_val) >= 7) else raw_val[:6]
                out["mac"] = ":".join(f"{b:02X}" for b in mac_bytes)
            elif ttype == 0x04 and raw_val:
                out["function_mask_hex"] = t["hex"]
            elif ttype == 0x0C and "ascii" in t:
                out["platform"] = t["ascii"]
                extras.append(f"plat={t['ascii']}")
        else:
            if func in (RCSP_SYS_INFO_FUNC_RTC, RCSP_SYS_INFO_FUNC_BT, None) and ttype == RCSP_ATTR_RTC_TIME:
                rtc = parse_rcsp_rtc_time_bytes(raw_val)
                if rtc:
                    out["rtc_time"] = rtc
                    extras.append(f"rtc={rtc['iso']}")
            elif func == RCSP_SYS_INFO_FUNC_PUBLIC:
                if ttype == 0x00 and raw_val and raw_val[0] <= 100:
                    out["battery_pct"] = raw_val[0]
                    extras.append(f"bat={raw_val[0]}%")
                elif ttype == 0x0A and len(raw_val) >= 7:
                    mac_str = ":".join(f"{b:02X}" for b in raw_val[1:7])
                    out["mac"] = mac_str
                    extras.append(f"mac={mac_str}")
    return (" " + " ".join(extras)) if extras else ""


def decode_rcsp_frame(raw: bytes) -> Dict[str, Any]:
    """Decode raw JieLi auth packet or FE DC BA ... EF RCSP frame for live debugging."""
    if not raw:
        return {"matched": False}
    if raw[:5] == b"\x02pass" and len(raw) == 5:
        return {"matched": True, "kind": "AUTH_PASS", "summary": 'RCSP Auth: 02 "pass"'}
    if len(raw) == 17 and raw[0] in (0x00, 0x01):
        label = "AUTH_CHALLENGE" if raw[0] == 0x00 else "AUTH_RESPONSE"
        return {"matched": True, "kind": label, "summary": f"RCSP {label} (16B)"}

    if len(raw) < 8 or raw[:3] != RCSP_MAGIC or raw[-1] != RCSP_TAIL:
        return {"matched": False}
    plen = struct.unpack_from(">H", raw, 5)[0]
    if len(raw) != 8 + plen or plen < 1:
        return {"matched": False}

    flag = raw[3]
    opcode = raw[4]
    params = raw[7 : 7 + plen]
    is_cmd = bool(flag & 0x80)
    out: Dict[str, Any] = {
        "matched": True,
        "flag": flag,
        "opcode": opcode,
        "is_command": is_cmd,
        "wants_response": bool(flag & 0x40),
    }

    if is_cmd:
        sn = params[0]
        data = params[1:]
        out["sn"] = sn
        summary = f"RCSP CMD op=0x{opcode:02X} sn=0x{sn:02X} len={plen}"
        if opcode == 0x1A and len(data) >= 2:
            sub = data[0]
            arg = data[1]
            ascii_paths = [s for s in data[2:].split(b"\x00") if s and all(32 <= c < 127 for c in s)]
            if ascii_paths:
                summary += f" sub=0x{sub:02X} arg=0x{arg:02X} path={ascii_paths[0].decode('ascii')}"
            else:
                summary += f" sub=0x{sub:02X} arg=0x{arg:02X}"
        elif opcode == 0x1D and len(data) >= 7:
            wsub = data[0]
            wlen, woff = struct.unpack_from(">HI", data, 1)
            out["window_sub"] = wsub
            out["window_len"] = wlen
            out["window_offset"] = woff
            summary += f" window=0x{woff:X}+{wlen}"
        elif opcode == 0x20:
            summary += " ask_filename"
        elif opcode == 0x1C and data:
            out["upload_end_status"] = data[0]
            summary += f" end_status=0x{data[0]:02X}"
        elif opcode == 0x01 and len(data) >= 4 and data[0] == 0x1D:
            cidx = data[1]
            ccrc = struct.unpack_from(">H", data, 2)[0]
            out["chunk_idx"] = cidx
            out["chunk_crc16"] = f"0x{ccrc:04X}"
            summary += f" data_1d idx={cidx} len={len(data) - 4} crc=0x{ccrc:04X}"
        elif opcode == 0x03 and len(data) >= 4:
            out["mask_hex"] = data[:4].hex().upper()
            summary += f" get_target_info mask=0x{out['mask_hex']}"
        elif opcode == 0x07 and len(data) >= 5:
            func = data[0]
            mask_u32 = struct.unpack_from(">I", data, 1)[0]
            out["func"] = func
            out["mask_hex"] = f"{mask_u32:08X}"
            summary += f" get_sys_info func=0x{func:02X} mask=0x{mask_u32:08X}"
        elif opcode in (0x08, 0x09) and len(data) >= 2:
            func = data[0]
            out["func"] = func
            tlvs = _parse_rcsp_tlv_stream(data[1:])
            out["tlvs"] = tlvs
            kind_lbl = "set_sys_info" if opcode == 0x08 else "sys_auto_update"
            summary += f" {kind_lbl} func=0x{func:02X} tlvs={len(tlvs)}"
            summary += _enrich_sys_tlvs(out, tlvs, func, opcode)
        elif 0xA0 <= opcode <= 0xA6:
            summary += f" health_cmd data={data.hex().upper()}"
        out["summary"] = summary
        return out

    if plen < 2:
        out["summary"] = f"RCSP RSP op=0x{opcode:02X} len={plen}"
        return out
    status = params[0]
    sn = params[1]
    data = params[2:]
    out["status"] = status
    out["sn"] = sn
    summary = f"RCSP RSP op=0x{opcode:02X} status=0x{status:02X} sn=0x{sn:02X} ({len(data)}B)"

    if opcode == 0x03 and status == 0 and data:
        tlvs = _parse_rcsp_tlv_stream(data)
        out["tlvs"] = tlvs
        if tlvs:
            extra = _enrich_sys_tlvs(out, tlvs, None, 0x03)
            summary += f" tlvs={len(tlvs)}{extra}"
    elif opcode == 0x07 and status == 0 and data:
        tlvs = _parse_rcsp_tlv_stream(data)
        func_hint: Optional[int] = RCSP_SYS_INFO_FUNC_RTC
        if not tlvs and len(data) >= 3:
            func_hint = data[0]
            tlvs = _parse_rcsp_tlv_stream(data[1:])
            if tlvs:
                out["func"] = func_hint
        out["tlvs"] = tlvs
        if tlvs:
            extra = _enrich_sys_tlvs(out, tlvs, func_hint, 0x07)
            summary += f" sys_info tlvs={len(tlvs)}{extra}"
    elif opcode == 0x08:
        out["set_sys_ok"] = status == 0
        summary += f" set_sys={'OK' if status == 0 else f'ERR(0x{status:02X})'}"
    elif 0xA0 <= opcode <= 0xA6:
        out["health_payload_hex"] = data.hex().upper()
        summary += f" health_rsp={'OK' if status == 0 else f'ERR(0x{status:02X})'}"
    elif opcode == 0x1A and status == 0 and len(data) == 7 and data[0] == 0x00:
        fsize, fcrc = struct.unpack_from(">IH", data, 1)
        out["file_exists"] = True
        out["file_size"] = fsize
        out["file_crc16"] = f"0x{fcrc:04X}"
        summary += f" file_size={fsize}B crc16=0x{fcrc:04X}"
    elif opcode == 0x1A and status == 0 and len(data) >= 2 and data[0] == 0x00:
        chunk = data[1:]
        out["read_ok"] = True
        out["read_bytes"] = len(chunk)
        out["read_data_hex"] = chunk.hex().upper()
        summary += f" read={len(chunk)}B"
        txt = chunk.split(b"\x00", 1)[0]
        if txt.startswith(b"/") and len(txt) >= 2 and all(32 <= c < 127 for c in txt):
            out["read_ascii"] = txt.decode("ascii")
            summary += f' path="{out["read_ascii"]}"'
    elif opcode == 0x1A and status == 0 and len(data) == 1 and data[0] == 0xFF:
        out["file_exists"] = False
        summary += " file=MISSING"
    elif opcode == 0x1B and status == 0 and len(data) >= 2:
        pkt_sz = struct.unpack_from(">H", data, 0)[0]
        out["packet_size"] = pkt_sz
        summary += f" pkt_size={pkt_sz}"

    out["summary"] = summary
    return out


def parse_fat16_bpb(boot: bytes) -> Dict[str, Any]:
    """Parse a FAT16 BIOS Parameter Block from sector 0 bytes."""
    if len(boot) < 62:
        raise ValueError(f"Need at least 62 bytes for FAT16 BPB, got {len(boot)}")
    (
        bytes_per_sec,
        sec_per_clus,
        rsvd_sec,
        num_fats,
        root_ent_cnt,
        tot_sec16,
        media,
        fat_sz16,
        sec_per_trk,
        num_heads,
        hidd_sec,
        tot_sec32,
    ) = struct.unpack_from("<HBHBHHBHHHII", boot, 11)
    if bytes_per_sec == 0 or sec_per_clus == 0 or fat_sz16 == 0:
        raise ValueError("Invalid FAT16 BPB (zero sector/cluster/FAT size)")
    tot_sec = tot_sec16 or tot_sec32
    cluster_bytes = bytes_per_sec * sec_per_clus
    fat_offset = rsvd_sec * bytes_per_sec
    fat_size = fat_sz16 * bytes_per_sec
    root_offset = (rsvd_sec + num_fats * fat_sz16) * bytes_per_sec
    root_size = ((root_ent_cnt * 32 + bytes_per_sec - 1) // bytes_per_sec) * bytes_per_sec
    data_offset = root_offset + root_size
    vol_label = boot[43:54].decode("ascii", errors="replace").rstrip()
    fs_type = boot[54:62].decode("ascii", errors="replace").rstrip()
    return {
        "oem": boot[3:11].decode("ascii", errors="replace").rstrip(),
        "bytes_per_sec": bytes_per_sec,
        "sec_per_clus": sec_per_clus,
        "cluster_bytes": cluster_bytes,
        "rsvd_sec": rsvd_sec,
        "num_fats": num_fats,
        "root_ent_cnt": root_ent_cnt,
        "tot_sec": tot_sec,
        "total_bytes": tot_sec * bytes_per_sec,
        "media": media,
        "fat_sz16": fat_sz16,
        "fat_offset": fat_offset,
        "fat_size": fat_size,
        "root_offset": root_offset,
        "root_size": root_size,
        "data_offset": data_offset,
        "vol_label": vol_label,
        "fs_type": fs_type,
    }


def parse_fat16_entries(dir_bytes: bytes, include_deleted: bool = False) -> List[Dict[str, Any]]:
    """Parse 32-byte FAT16 short directory entries from a directory buffer."""
    entries: List[Dict[str, Any]] = []
    for off in range(0, len(dir_bytes) - 31, 32):
        rec = dir_bytes[off : off + 32]
        first = rec[0]
        if first == 0x00:
            break
        deleted = first == 0xE5
        if deleted and not include_deleted:
            continue
        attr = rec[11]
        if attr == 0x0F:
            continue
        if attr & 0x08:
            continue
        raw_name = bytearray(rec[0:8])
        if raw_name[0] == 0x05:
            raw_name[0] = 0xE5
        name = bytes(raw_name).decode("ascii", errors="replace").rstrip()
        ext = rec[8:11].decode("ascii", errors="replace").rstrip()
        full_name = f"{name}.{ext}" if ext else name
        first_cluster = struct.unpack_from("<H", rec, 26)[0]
        file_size = struct.unpack_from("<I", rec, 28)[0]
        entries.append(
            {
                "name": full_name,
                "attr": attr,
                "is_dir": bool(attr & 0x10),
                "deleted": deleted,
                "first_cluster": first_cluster,
                "size": file_size,
            }
        )
    return entries


def trace_fat16_chain(
    fat_bytes: bytes,
    first_cluster: int,
    file_size: int,
    bpb: Dict[str, Any],
) -> Dict[str, Any]:
    """Follow a FAT16 cluster chain and compute coalesced flash byte ranges."""
    cluster_bytes = int(bpb["cluster_bytes"])
    data_offset = int(bpb["data_offset"])
    max_entries = len(fat_bytes) // 2
    clusters: List[int] = []
    warnings: List[str] = []
    seen = set()

    cur = int(first_cluster)
    while 2 <= cur < max_entries:
        if cur in seen:
            warnings.append(f"Cycle detected at cluster {cur}")
            break
        seen.add(cur)
        clusters.append(cur)
        nxt = struct.unpack_from("<H", fat_bytes, cur * 2)[0]
        if nxt >= 0xFFF8:
            break
        if nxt == 0xFFF7:
            warnings.append(f"Bad cluster marker after {cur}")
            break
        if nxt < 2 or nxt >= max_entries:
            warnings.append(f"Out-of-range cluster pointer {nxt} from {cur}")
            break
        cur = nxt

    remaining = int(file_size) if int(file_size) > 0 else len(clusters) * cluster_bytes
    ranges: List[Dict[str, int]] = []
    for clus in clusters:
        if remaining <= 0:
            break
        take = min(cluster_bytes, remaining)
        off = data_offset + (clus - 2) * cluster_bytes
        if ranges and ranges[-1]["offset"] + ranges[-1]["length"] == off:
            ranges[-1]["length"] += take
        else:
            ranges.append({"offset": off, "length": take})
        remaining -= take

    if int(file_size) > 0 and remaining > 0:
        warnings.append(f"Chain shorter than file_size by {remaining}B")

    return {
        "clusters": clusters,
        "ranges": ranges,
        "warnings": warnings,
    }


def parse_jieli_res_container(data: bytes) -> Dict[str, Any]:
    """Parse a JieLi ResFS ('res') watchface container header/full binary."""
    if len(data) < 64:
        return {"matched": False}
    root_name = data[16:32].split(b"\x00", 1)[0].split(b"\xff", 1)[0]
    if root_name != b"res":
        return {"matched": False}
    hdr_crc, child_offset, total_size, root_flags, root_idx = struct.unpack_from("<IIIHH", data, 0)
    if child_offset < 32 or child_offset + 32 > len(data):
        return {"matched": False}

    files: List[Dict[str, Any]] = []
    toc_end = len(data)
    off = child_offset
    while off + 32 <= toc_end:
        crc32, foff, fsize, fflags, fidx = struct.unpack_from("<IIIHH", data, off)
        raw_name = data[off + 16 : off + 32].split(b"\x00", 1)[0].split(b"\xff", 1)[0]
        if not raw_name or foff == 0xFFFFFFFF or fsize == 0xFFFFFFFF:
            break
        if not all(32 <= b < 127 for b in raw_name):
            break
        fname = raw_name.decode("ascii")
        if not files and foff > off:
            toc_end = min(len(data), foff)
        complete = foff + fsize <= len(data)
        entry: Dict[str, Any] = {
            "name": fname,
            "offset": foff,
            "size": fsize,
            "crc32": f"0x{crc32:08X}",
            "flags": f"0x{fflags:04X}",
            "index": fidx,
            "complete": complete,
        }
        if complete and fname.lower().endswith(".json") and fsize <= 4096:
            entry["text"] = data[foff : foff + fsize].decode("utf-8", errors="replace").rstrip("\x00")
        files.append(entry)
        off += 32

    if not files:
        return {"matched": False}
    return {
        "matched": True,
        "format": "JieLi ResFS (res)",
        "root_name": "res",
        "header_crc32": f"0x{hdr_crc:08X}",
        "declared_size": total_size,
        "actual_size": len(data),
        "child_offset": child_offset,
        "root_flags": f"0x{root_flags:04X}",
        "root_index": root_idx,
        "files": files,
    }
