"""BLE protocol analysis, checksum detection, packet diffing, and simulated frame codec."""

from __future__ import annotations

import re
import struct
from typing import Any, Dict, List, Optional, Tuple

SIG_BASE_SUFFIX = "-0000-1000-8000-00805f9b34fb"

SIG_SERVICES: Dict[str, str] = {
    "1800": "Generic Access",
    "1801": "Generic Attribute",
    "180a": "Device Information",
    "180d": "Heart Rate",
    "180f": "Battery Service",
    "1812": "Human Interface Device",
    "fee7": "Tencent / Common Wearable Alias",
    "feea": "Swirl / Vendor BLE Service",
}

SIG_CHARACTERISTICS: Dict[str, str] = {
    "2a00": "Device Name",
    "2a01": "Appearance",
    "2a04": "Peripheral Preferred Connection Parameters",
    "2a05": "Service Changed",
    "2a19": "Battery Level",
    "2a23": "System ID",
    "2a24": "Model Number String",
    "2a25": "Serial Number String",
    "2a26": "Firmware Revision String",
    "2a27": "Hardware Revision String",
    "2a28": "Software Revision String",
    "2a29": "Manufacturer Name String",
    "2a37": "Heart Rate Measurement",
    "2a38": "Body Sensor Location",
}

KNOWN_128_UUIDS: Dict[str, str] = {
    "6e400001-b5a3-f393-e0a9-e50e24dcca9e": "Nordic UART Service (NUS) [Template]",
    "6e400002-b5a3-f393-e0a9-e50e24dcca9e": "Nordic UART RX (Write) [Template]",
    "6e400003-b5a3-f393-e0a9-e50e24dcca9e": "Nordic UART TX (Notify) [Template]",
    "00002902-0000-1000-8000-00805f9b34fb": "Client Characteristic Configuration (CCCD)",
}

COMPANY_IDS: Dict[int, str] = {
    0x004C: "Apple, Inc.",
    0x0059: "Nordic Semiconductor ASA",
    0x0075: "Samsung Electronics Co. Ltd.",
    0x00E0: "Google",
    0x0922: "KAHA PTE. LTD. (boAt Crest / CoveIoT)",
}

# Simulated Lab Frame (practice protocol only — NOT real watch firmware)
SIM_SOF = 0xAB
SIM_FLAG_REQ = 0x01
SIM_FLAG_RSP = 0x81
SIM_FLAG_NTF = 0x82

SIM_COMMANDS: Dict[int, str] = {
    0x01: "PING_INFO",
    0x02: "FIND_WATCH",
    0x03: "SET_TIME",
    0x04: "PUSH_NOTIFICATION",
    0x05: "MEASURE_HR",
    0x06: "MEASURE_SPO2",
    0x07: "SYNC_STEPS",
    0x08: "WATCHFACE_HEADER",
    0x7F: "ERROR",
}

_HEX_CLEAN_RE = re.compile(r"[\s,:;\-_]+")


def parse_hex_bytes(text: str) -> bytes:
    """Parse flexible hex text (spaces, commas, colons, 0x prefixes) into bytes."""
    if not isinstance(text, str):
        raise ValueError("Hex input must be a string")
    tokens = [tok for tok in _HEX_CLEAN_RE.split(text.strip()) if tok]
    if not tokens:
        return b""
    cleaned_parts: List[str] = []
    for tok in tokens:
        if tok.lower().startswith("0x"):
            tok = tok[2:]
        if not tok:
            raise ValueError("Empty 0x token in hex input")
        cleaned_parts.append(tok)
    joined = "".join(cleaned_parts)
    if len(joined) % 2 != 0:
        raise ValueError(f"Odd number of hex digits ({len(joined)})")
    try:
        return bytes.fromhex(joined)
    except ValueError as exc:
        raise ValueError(f"Invalid hex string: {exc}") from exc


def format_hex(data: bytes, sep: str = " ") -> str:
    """Format bytes as uppercase hex string."""
    return sep.join(f"{b:02X}" for b in data)


def describe_uuid(uuid_str: str) -> str:
    """Resolve a 16-bit or 128-bit BLE UUID to a human-readable label if known."""
    norm = uuid_str.strip().lower()
    if norm.startswith("0x"):
        norm = norm[2:]
    if norm in KNOWN_128_UUIDS:
        return KNOWN_128_UUIDS[norm]
    short16: Optional[str] = None
    if len(norm) == 4:
        short16 = norm
    elif len(norm) == 36 and norm.endswith(SIG_BASE_SUFFIX) and norm.startswith("0000"):
        short16 = norm[4:8]
    if short16 is not None:
        if short16 in SIG_SERVICES:
            return f"SIG Service: {SIG_SERVICES[short16]}"
        if short16 in SIG_CHARACTERISTICS:
            return f"SIG Characteristic: {SIG_CHARACTERISTICS[short16]}"
        if short16 == "2902":
            return "SIG Descriptor: Client Characteristic Configuration (CCCD)"
        if short16 == "2800":
            return "SIG Declaration: Primary Service"
        if short16 == "2803":
            return "SIG Declaration: Characteristic"
    return "Vendor / Custom UUID"


def _compute_crc(
    data: bytes,
    width: int,
    poly: int,
    init: int,
    reflected: bool,
    xorout: int = 0,
) -> int:
    """Compute a generic 8-bit or 16-bit CRC (reflected or normal)."""
    mask = (1 << width) - 1
    crc = init & mask
    if reflected:
        for b in data:
            crc ^= b
            for _ in range(8):
                if crc & 1:
                    crc = (crc >> 1) ^ poly
                else:
                    crc >>= 1
    else:
        top_bit = 1 << (width - 1)
        shift = width - 8
        for b in data:
            crc ^= b << shift
            for _ in range(8):
                if crc & top_bit:
                    crc = ((crc << 1) ^ poly) & mask
                else:
                    crc = (crc << 1) & mask
    return (crc ^ xorout) & mask


def crc16_modbus(data: bytes) -> int:
    """Standard CRC-16/MODBUS (poly 0x8005 reflected 0xA001, init 0xFFFF)."""
    return _compute_crc(data, width=16, poly=0xA001, init=0xFFFF, reflected=True)


def crc16_ccitt_false(data: bytes) -> int:
    """Standard CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF)."""
    return _compute_crc(data, width=16, poly=0x1021, init=0xFFFF, reflected=False)


def crc16_xmodem(data: bytes) -> int:
    """Standard CRC-16/XMODEM (poly 0x1021, init 0x0000)."""
    return _compute_crc(data, width=16, poly=0x1021, init=0x0000, reflected=False)


def crc8_maxim(data: bytes) -> int:
    """Standard CRC-8/MAXIM (poly 0x31 reflected 0x8C, init 0x00)."""
    return _compute_crc(data, width=8, poly=0x8C, init=0x00, reflected=True)


def crc8_smbus(data: bytes) -> int:
    """Standard CRC-8/SMBUS (poly 0x07, init 0x00)."""
    return _compute_crc(data, width=8, poly=0x07, init=0x00, reflected=False)


def _xor8(data: bytes) -> int:
    val = 0
    for b in data:
        val ^= b
    return val


CHECKSUM_SPECS: List[Tuple[str, int, Any]] = [
    ("SUM-8", 1, lambda d: sum(d) & 0xFF),
    ("SUM-8 Two's Complement", 1, lambda d: (-sum(d)) & 0xFF),
    ("XOR-8", 1, _xor8),
    ("CRC-8/SMBUS", 1, crc8_smbus),
    ("CRC-8/MAXIM", 1, crc8_maxim),
    ("SUM-16", 2, lambda d: sum(d) & 0xFFFF),
    ("CRC-16/MODBUS", 2, crc16_modbus),
    ("CRC-16/CCITT-FALSE", 2, crc16_ccitt_false),
    ("CRC-16/XMODEM", 2, crc16_xmodem),
]


def compute_checksums(data: bytes) -> Dict[str, str]:
    """Compute all supported 8-bit and 16-bit checksums over data."""
    out: Dict[str, str] = {}
    for name, width_bytes, fn in CHECKSUM_SPECS:
        val = fn(data)
        if width_bytes == 1:
            out[name] = f"0x{val:02X}"
        else:
            out[f"{name} (LE)"] = format_hex(struct.pack("<H", val))
            out[f"{name} (BE)"] = format_hex(struct.pack(">H", val))
    return out


def find_matching_checksums(data: bytes) -> List[Dict[str, Any]]:
    """Detect whether trailing 1 or 2 bytes match common checksums over header slices."""
    matches: List[Dict[str, Any]] = []
    n = len(data)
    if n < 2:
        return matches

    for name, width_bytes, fn in CHECKSUM_SPECS:
        if n <= width_bytes:
            continue
        trailer = data[-width_bytes:]
        end = n - width_bytes
        for start in (0, 1, 2):
            if end - start < 1:
                continue
            calc = fn(data[start:end])
            if width_bytes == 1:
                if calc == trailer[0]:
                    matches.append(
                        {
                            "algorithm": name,
                            "width_bytes": 1,
                            "endianness": "N/A",
                            "slice_start": start,
                            "slice_end": end,
                            "trailer_offset": end,
                            "expected_hex": f"{calc:02X}",
                        }
                    )
            else:
                le_val, = struct.unpack("<H", trailer)
                be_val, = struct.unpack(">H", trailer)
                if calc == le_val:
                    matches.append(
                        {
                            "algorithm": name,
                            "width_bytes": 2,
                            "endianness": "LE",
                            "slice_start": start,
                            "slice_end": end,
                            "trailer_offset": end,
                            "expected_hex": format_hex(struct.pack("<H", calc)),
                        }
                    )
                if calc == be_val and be_val != le_val:
                    matches.append(
                        {
                            "algorithm": name,
                            "width_bytes": 2,
                            "endianness": "BE",
                            "slice_start": start,
                            "slice_end": end,
                            "trailer_offset": end,
                            "expected_hex": format_hex(struct.pack(">H", calc)),
                        }
                    )
    return matches


def encode_sim_frame(
    cmd: int,
    payload: bytes = b"",
    seq: int = 0,
    flags: int = SIM_FLAG_REQ,
) -> bytes:
    """Encode a Simulated Lab Frame (practice framing only, not real watch firmware)."""
    if not (0 <= cmd <= 0xFF):
        raise ValueError("cmd must fit in uint8 (0..255)")
    if not (0 <= seq <= 0xFF):
        raise ValueError("seq must fit in uint8 (0..255)")
    if not (0 <= flags <= 0xFF):
        raise ValueError("flags must fit in uint8 (0..255)")
    header = struct.pack("<BBBBH", SIM_SOF, flags, seq, cmd, len(payload))
    body = header + payload
    crc = crc16_modbus(body)
    return body + struct.pack("<H", crc)


def decode_sim_frame(data: bytes) -> Dict[str, Any]:
    """Decode a Simulated Lab Frame and verify length and CRC-16/MODBUS."""
    if len(data) < 8:
        return {"matched": False, "reason": "Too short for SIM frame (< 8 bytes)"}
    sof, flags, seq, cmd, payload_len = struct.unpack_from("<BBBBH", data, 0)
    if sof != SIM_SOF:
        return {"matched": False, "reason": f"SOF 0x{sof:02X} != 0x{SIM_SOF:02X}"}
    expected_total = 6 + payload_len + 2
    if len(data) != expected_total:
        return {
            "matched": False,
            "reason": f"Length mismatch: header declares total {expected_total}B, got {len(data)}B",
        }
    payload = data[6 : 6 + payload_len]
    rx_crc, = struct.unpack_from("<H", data, 6 + payload_len)
    calc_crc = crc16_modbus(data[: 6 + payload_len])
    crc_valid = rx_crc == calc_crc
    decoded_payload = _decode_sim_payload(cmd, flags, payload)
    role = {
        SIM_FLAG_REQ: "Phone -> Watch (Request)",
        SIM_FLAG_RSP: "Watch -> Phone (Response)",
        SIM_FLAG_NTF: "Watch -> Phone (Notification)",
    }.get(flags, f"Flag 0x{flags:02X}")

    return {
        "matched": True,
        "is_simulated_schema": True,
        "role": role,
        "flags": flags,
        "seq": seq,
        "cmd_id": f"0x{cmd:02X}",
        "cmd_name": SIM_COMMANDS.get(cmd, "UNKNOWN"),
        "payload_len": payload_len,
        "payload_hex": format_hex(payload),
        "crc_received": f"0x{rx_crc:04X}",
        "crc_calculated": f"0x{calc_crc:04X}",
        "crc_valid": crc_valid,
        "decoded_payload": decoded_payload,
    }


def _decode_sim_payload(cmd: int, flags: int, payload: bytes) -> Dict[str, Any]:
    """Decode simulated command/response payloads into readable fields."""
    if not payload:
        return {}
    if cmd == 0x01 and flags == SIM_FLAG_RSP and len(payload) >= 3:
        battery = payload[0]
        fw_major, fw_minor = payload[1], payload[2]
        model = payload[3:].decode("utf-8", errors="replace")
        return {"battery_pct": battery, "firmware": f"{fw_major}.{fw_minor}", "model": model}
    if cmd == 0x02:
        if flags == SIM_FLAG_REQ and len(payload) >= 1:
            return {"duration_s": payload[0]}
        if flags == SIM_FLAG_RSP and len(payload) >= 2:
            return {"status": payload[0], "total_alerts": payload[1]}
    if cmd == 0x03 and len(payload) >= 5:
        unix_ts, tz_qh = struct.unpack_from("<Ib", payload, 0)
        return {"unix_ts": unix_ts, "tz_offset_hours": tz_qh / 4.0}
    if cmd == 0x04 and flags == SIM_FLAG_REQ and len(payload) >= 2:
        cat = payload[0]
        tlen = payload[1]
        title = payload[2 : 2 + tlen].decode("utf-8", errors="replace")
        body = payload[2 + tlen :].decode("utf-8", errors="replace")
        return {"category": cat, "title": title, "body": body}
    if cmd == 0x05 and flags in (SIM_FLAG_RSP, SIM_FLAG_NTF) and len(payload) >= 2:
        return {"heart_rate_bpm": payload[0], "quality": payload[1]}
    if cmd == 0x06 and flags in (SIM_FLAG_RSP, SIM_FLAG_NTF) and len(payload) >= 2:
        return {"spo2_pct": payload[0], "confidence": payload[1]}
    if cmd == 0x07 and flags == SIM_FLAG_RSP and len(payload) >= 8:
        steps, meters, kcal = struct.unpack_from("<IHH", payload, 0)
        return {"steps": steps, "distance_m": meters, "calories_kcal": kcal}
    if cmd == 0x08 and len(payload) >= 6:
        w, h, color_fmt = struct.unpack_from("<HHH", payload, 0)
        return {"width_px": w, "height_px": h, "color_format_code": color_fmt}
    return {"raw_utf8_preview": "".join(chr(b) if 32 <= b < 127 else "." for b in payload)}


def inspect_packet(data: bytes) -> Dict[str, Any]:
    """Inspect arbitrary BLE payload bytes: offsets, integer views, lengths, CRCs, SIM decode."""
    bytes_table: List[Dict[str, Any]] = []
    length_candidates: List[Dict[str, Any]] = []
    n = len(data)

    for idx, b in enumerate(data):
        ascii_ch = chr(b) if 32 <= b < 127 else "."
        entry: Dict[str, Any] = {
            "offset": idx,
            "hex": f"{b:02X}",
            "dec": b,
            "bin": f"{b:08b}",
            "ascii": ascii_ch,
        }
        if idx + 1 < n:
            u16_le, = struct.unpack_from("<H", data, idx)
            u16_be, = struct.unpack_from(">H", data, idx)
            entry["u16_le"] = u16_le
            entry["u16_be"] = u16_be
            if u16_le == n or u16_le == (n - idx - 2) or u16_le == (n - idx - 4):
                length_candidates.append(
                    {"offset": idx, "width": 2, "endian": "LE", "value": u16_le}
                )
        if b == n or (b > 0 and b == (n - idx - 1)) or (b > 0 and b == (n - idx - 2)):
            length_candidates.append(
                {"offset": idx, "width": 1, "endian": "N/A", "value": b}
            )
        bytes_table.append(entry)

    ascii_preview = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
    return {
        "length": n,
        "hex": format_hex(data),
        "ascii_preview": ascii_preview,
        "bytes": bytes_table,
        "length_candidates": length_candidates,
        "checksum_matches": find_matching_checksums(data),
        "all_checksums_full": compute_checksums(data),
        "all_checksums_minus1": compute_checksums(data[:-1]) if n > 1 else {},
        "all_checksums_minus2": compute_checksums(data[:-2]) if n > 2 else {},
        "sim_frame": decode_sim_frame(data),
    }


def diff_packets(packets: List[bytes]) -> Dict[str, Any]:
    """Compare 2 or more byte frames to classify constant, incrementing, and varying offsets."""
    if len(packets) < 2:
        raise ValueError("Provide at least 2 packets to diff")
    max_len = max(len(p) for p in packets)
    min_len = min(len(p) for p in packets)

    columns: List[Dict[str, Any]] = []
    constant_offsets: List[int] = []
    incrementing_offsets: List[int] = []
    varying_offsets: List[int] = []

    for idx in range(max_len):
        vals = [p[idx] if idx < len(p) else None for p in packets]
        hex_vals = [f"{v:02X}" if v is not None else "--" for v in vals]
        present = [v for v in vals if v is not None]

        if any(v is None for v in vals):
            status = "length_mismatch"
            varying_offsets.append(idx)
        elif len(set(present)) == 1:
            status = "constant"
            constant_offsets.append(idx)
        elif all(((present[i] - present[i - 1]) & 0xFF) == 1 for i in range(1, len(present))):
            status = "incrementing"
            incrementing_offsets.append(idx)
        else:
            status = "varying"
            varying_offsets.append(idx)

        columns.append({"offset": idx, "values_hex": hex_vals, "status": status})

    return {
        "packet_count": len(packets),
        "min_length": min_len,
        "max_length": max_len,
        "constant_offsets": constant_offsets,
        "incrementing_offsets": incrementing_offsets,
        "varying_offsets": varying_offsets,
        "columns": columns,
    }
