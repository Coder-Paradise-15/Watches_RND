"""Android btsnoop_hci.log, btsnooz bugreport, and HCI/L2CAP/ATT packet parser."""

from __future__ import annotations

import base64
import datetime as dt
import io
import re
import struct
import zipfile
import zlib
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from .protocol import format_hex

BTSNOOP_MAGIC = b"btsnoop\x00"
BTSNOOP_EPOCH_DELTA_US = 0x00DCDDB30F2F8000

DATALINK_H1 = 1001
DATALINK_H4 = 1002
DATALINK_H5 = 1004

HCI_CMD = 0x01
HCI_ACL = 0x02
HCI_SCO = 0x03
HCI_EVT = 0x04

TYPE_IN_EVT = 0x10
TYPE_IN_ACL = 0x11
TYPE_IN_SCO = 0x12
TYPE_OUT_CMD = 0x20
TYPE_OUT_ACL = 0x21
TYPE_OUT_SCO = 0x22

ATT_OPCODES: Dict[int, str] = {
    0x01: "ATT_ERROR_RSP",
    0x02: "ATT_EXCHANGE_MTU_REQ",
    0x03: "ATT_EXCHANGE_MTU_RSP",
    0x04: "ATT_FIND_INFORMATION_REQ",
    0x05: "ATT_FIND_INFORMATION_RSP",
    0x06: "ATT_FIND_BY_TYPE_VALUE_REQ",
    0x07: "ATT_FIND_BY_TYPE_VALUE_RSP",
    0x08: "ATT_READ_BY_TYPE_REQ",
    0x09: "ATT_READ_BY_TYPE_RSP",
    0x0A: "ATT_READ_REQ",
    0x0B: "ATT_READ_RSP",
    0x0C: "ATT_READ_BLOB_REQ",
    0x0D: "ATT_READ_BLOB_RSP",
    0x10: "ATT_READ_BY_GROUP_TYPE_REQ",
    0x11: "ATT_READ_BY_GROUP_TYPE_RSP",
    0x12: "ATT_WRITE_REQ",
    0x13: "ATT_WRITE_RSP",
    0x16: "ATT_PREPARE_WRITE_REQ",
    0x17: "ATT_PREPARE_WRITE_RSP",
    0x18: "ATT_EXECUTE_WRITE_REQ",
    0x19: "ATT_EXECUTE_WRITE_RSP",
    0x1B: "ATT_HANDLE_VALUE_NTF",
    0x1D: "ATT_HANDLE_VALUE_IND",
    0x1E: "ATT_HANDLE_VALUE_CFM",
    0x52: "ATT_WRITE_CMD",
}

# ATT opcodes whose payload begins directly with a 2-byte LE attribute handle
_ATT_HANDLE_PREFIX_OPCODES = {0x0A, 0x0C, 0x12, 0x16, 0x1B, 0x1D, 0x52}

_BTSNOOZ_BEGIN_RE = re.compile(
    r"BEGIN:BTSNOOZ_SECTION[^\r\n]*\r?\n(.*?)\r?\n[^\r\n]*END:BTSNOOZ_SECTION",
    re.DOTALL,
)


@dataclass
class HciRecord:
    """Normalized HCI record parsed from btsnoop or btsnooz."""

    index: int
    timestamp_us: int
    timestamp_iso: str
    direction: str
    packet_type: int
    h4_payload: bytes


def _btsnoop_ts_to_unix_us(ts_raw: int) -> int:
    if ts_raw >= BTSNOOP_EPOCH_DELTA_US:
        return ts_raw - BTSNOOP_EPOCH_DELTA_US
    return ts_raw


def _unix_us_to_iso(unix_us: int) -> str:
    if unix_us <= 0:
        return "1970-01-01T00:00:00.000000Z"
    try:
        sec, rem_us = divmod(unix_us, 1_000_000)
        stamp = dt.datetime.fromtimestamp(sec, tz=dt.timezone.utc).replace(microsecond=rem_us)
        return stamp.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    except (OverflowError, OSError, ValueError):
        return f"ts:{unix_us}"


def _flags_to_direction(flags: int) -> str:
    return "RX" if (flags & 0x01) else "TX"


def _infer_h4_packet(datalink: int, flags: int, raw_pkt: bytes) -> Tuple[int, bytes]:
    if not raw_pkt:
        return 0, b""
    if datalink == DATALINK_H4:
        return raw_pkt[0], raw_pkt
    # H1 (1001) omits the leading H4 packet type byte; infer from btsnoop flags
    is_cmd_or_evt = bool(flags & 0x02)
    is_rx = bool(flags & 0x01)
    if is_cmd_or_evt:
        pkt_type = HCI_EVT if is_rx else HCI_CMD
    else:
        pkt_type = HCI_ACL
    return pkt_type, bytes([pkt_type]) + raw_pkt


def parse_btsnoop_bytes(raw: bytes) -> List[HciRecord]:
    """Parse an RFC 1761 btsnoop binary file into normalized HciRecord items."""
    if len(raw) < 16 or raw[:8] != BTSNOOP_MAGIC:
        raise ValueError("Not a valid btsnoop file (missing 'btsnoop\\0' header)")
    version, datalink = struct.unpack_from(">II", raw, 8)
    if version != 1:
        raise ValueError(f"Unsupported btsnoop version: {version}")
    if datalink not in (DATALINK_H1, DATALINK_H4, DATALINK_H5):
        raise ValueError(f"Unsupported btsnoop datalink type: {datalink}")

    records: List[HciRecord] = []
    offset = 16
    index = 0
    total_len = len(raw)
    while offset + 24 <= total_len:
        _orig_len, incl_len, flags, _drops, ts_raw = struct.unpack_from(">IIIIQ", raw, offset)
        offset += 24
        if offset + incl_len > total_len:
            break
        pkt_bytes = raw[offset : offset + incl_len]
        offset += incl_len
        pkt_type, h4_payload = _infer_h4_packet(datalink, flags, pkt_bytes)
        unix_us = _btsnoop_ts_to_unix_us(ts_raw)
        records.append(
            HciRecord(
                index=index,
                timestamp_us=unix_us,
                timestamp_iso=_unix_us_to_iso(unix_us),
                direction=_flags_to_direction(flags),
                packet_type=pkt_type,
                h4_payload=h4_payload,
            )
        )
        index += 1
    return records


def records_to_btsnoop_bytes(records: List[HciRecord]) -> bytes:
    """Serialize HciRecord objects back into a standard H4 btsnoop_hci.log byte stream."""
    out = bytearray(struct.pack(">8sII", BTSNOOP_MAGIC, 1, DATALINK_H4))
    for rec in records:
        flags = 0
        if rec.direction == "RX":
            flags |= 0x01
        if rec.packet_type in (HCI_CMD, HCI_EVT):
            flags |= 0x02
        ts_raw = rec.timestamp_us + BTSNOOP_EPOCH_DELTA_US if rec.timestamp_us > 0 else 0
        pkt_len = len(rec.h4_payload)
        out.extend(struct.pack(">IIIIQ", pkt_len, pkt_len, flags, 0, ts_raw))
        out.extend(rec.h4_payload)
    return bytes(out)


def _btsnooz_type_info(rec_type: int) -> Tuple[str, int]:
    mapping = {
        TYPE_IN_EVT: ("RX", HCI_EVT),
        TYPE_IN_ACL: ("RX", HCI_ACL),
        TYPE_IN_SCO: ("RX", HCI_SCO),
        TYPE_OUT_CMD: ("TX", HCI_CMD),
        TYPE_OUT_ACL: ("TX", HCI_ACL),
        TYPE_OUT_SCO: ("TX", HCI_SCO),
    }
    if rec_type not in mapping:
        raise ValueError(f"Unknown btsnooz packet type: 0x{rec_type:02X}")
    return mapping[rec_type]


def extract_btsnooz_records(text: str) -> List[HciRecord]:
    """Extract and decompress a BTSNOOZ_SECTION from an Android bugreport text file."""
    match = _BTSNOOZ_BEGIN_RE.search(text)
    if not match:
        raise ValueError("No BEGIN:BTSNOOZ_SECTION found in bugreport text")
    b64_body = "".join(match.group(1).split())
    raw = base64.b64decode(b64_body)
    if len(raw) < 9:
        raise ValueError("Decoded btsnooz section is shorter than 9-byte header")

    version, last_timestamp_ms = struct.unpack_from("<bQ", raw, 0)
    if version not in (1, 2):
        raise ValueError(f"Unsupported btsnooz version: {version}")
    decompressed = zlib.decompress(raw[9:])

    parsed_entries: List[Tuple[int, int, bytes]] = []
    offset = 0
    n = len(decompressed)
    while offset < n:
        if version == 1:
            if offset + 7 > n:
                break
            length, delta_ms, rec_type = struct.unpack_from("<HIb", decompressed, offset)
            offset += 7
        else:
            if offset + 9 > n:
                break
            length, _pkt_len, delta_ms, rec_type = struct.unpack_from("<HHIb", decompressed, offset)
            offset += 9
        payload_len = max(0, length - 1)
        if offset + payload_len > n:
            break
        pkt_data = decompressed[offset : offset + payload_len]
        offset += payload_len
        parsed_entries.append((delta_ms, rec_type, pkt_data))

    total_delta_ms = sum(entry[0] for entry in parsed_entries)
    last_us = _btsnoop_ts_to_unix_us(last_timestamp_ms * 1000)
    cur_us = max(0, last_us - total_delta_ms * 1000)

    records: List[HciRecord] = []
    for idx, (delta_ms, rec_type, pkt_data) in enumerate(parsed_entries):
        cur_us += delta_ms * 1000
        direction, hci_type = _btsnooz_type_info(rec_type)
        records.append(
            HciRecord(
                index=idx,
                timestamp_us=cur_us,
                timestamp_iso=_unix_us_to_iso(cur_us),
                direction=direction,
                packet_type=hci_type,
                h4_payload=bytes([hci_type]) + pkt_data,
            )
        )
    return records


def parse_capture_bytes(raw: bytes, filename: str = "") -> Tuple[str, List[HciRecord]]:
    """Auto-detect raw btsnoop, Android bugreport zip, or bugreport text and return records."""
    if raw[:8] == BTSNOOP_MAGIC:
        return "btsnoop_hci.log", parse_btsnoop_bytes(raw)

    if raw[:4] == b"PK\x03\x04" or filename.lower().endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            names = zf.namelist()
            # Prefer raw FS/data/misc/bluetooth/logs/btsnoop_hci.log when present
            for candidate in names:
                low = candidate.lower()
                if low.endswith("btsnoop_hci.log") or low.endswith("btsnoop_hci.log.last"):
                    data = zf.read(candidate)
                    if data[:8] == BTSNOOP_MAGIC:
                        return f"zip:{candidate}", parse_btsnoop_bytes(data)
            # Fall back to main bugreport text with BTSNOOZ_SECTION
            for candidate in names:
                if candidate.lower().endswith(".txt"):
                    txt = zf.read(candidate).decode("utf-8", errors="replace")
                    if "BEGIN:BTSNOOZ_SECTION" in txt:
                        return f"zip-btsnooz:{candidate}", extract_btsnooz_records(txt)
        raise ValueError("Zip archive contains neither btsnoop_hci.log nor BEGIN:BTSNOOZ_SECTION")

    txt = raw.decode("utf-8", errors="replace")
    if "BEGIN:BTSNOOZ_SECTION" in txt:
        return "bugreport-btsnooz", extract_btsnooz_records(txt)
    raise ValueError("Unrecognized Bluetooth capture format (expected btsnoop, bugreport .txt, or .zip)")


def _decode_att_pdu(pdu: bytes) -> Dict[str, Any]:
    opcode = pdu[0]
    op_name = ATT_OPCODES.get(opcode, f"ATT_OP_0x{opcode:02X}")
    body = pdu[1:]
    info: Dict[str, Any] = {
        "opcode": f"0x{opcode:02X}",
        "opcode_name": op_name,
        "handle": None,
        "value_hex": format_hex(body),
        "summary": op_name,
    }

    if opcode in _ATT_HANDLE_PREFIX_OPCODES and len(body) >= 2:
        handle, = struct.unpack_from("<H", body, 0)
        val = body[2:]
        info["handle"] = f"0x{handle:04X}"
        info["value_hex"] = format_hex(val)
        info["summary"] = f"{op_name} handle=0x{handle:04X} ({len(val)}B)"
    elif opcode == 0x01 and len(body) >= 4:
        req_op, err_handle, err_code = struct.unpack_from("<BHB", body, 0)
        info["handle"] = f"0x{err_handle:04X}"
        info["summary"] = (
            f"ATT_ERROR_RSP req=0x{req_op:02X} handle=0x{err_handle:04X} err=0x{err_code:02X}"
        )
    elif opcode in (0x08, 0x10) and len(body) >= 6:
        start_h, end_h = struct.unpack_from("<HH", body, 0)
        uuid_bytes = body[4:]
        uuid_hex = format_hex(uuid_bytes[::-1], sep="")
        info["summary"] = f"{op_name} range=0x{start_h:04X}..0x{end_h:04X} uuid=0x{uuid_hex}"
    elif opcode in (0x02, 0x03) and len(body) >= 2:
        mtu, = struct.unpack_from("<H", body, 0)
        info["summary"] = f"{op_name} mtu={mtu}"
    return info


def extract_att_events(records: List[HciRecord]) -> List[Dict[str, Any]]:
    """Reassemble L2CAP CID 0x0004 (ATT) PDUs from HCI ACL records and decode ATT opcodes."""
    # Keyed by (conn_handle, direction) -> {"expected": int, "cid": int, "buf": bytearray}
    reassembly: Dict[Tuple[int, str], Dict[str, Any]] = {}
    events: List[Dict[str, Any]] = []

    for rec in records:
        if rec.packet_type != HCI_ACL or len(rec.h4_payload) < 5:
            continue
        handle_flags, acl_len = struct.unpack_from("<HH", rec.h4_payload, 1)
        conn_handle = handle_flags & 0x0FFF
        pb_flag = (handle_flags >> 12) & 0x03
        acl_data = rec.h4_payload[5 : 5 + acl_len]
        key = (conn_handle, rec.direction)

        # PB 0b00 = continuing fragment; 0b01/0b10/0b11 = start of L2CAP PDU
        if pb_flag != 0x00:
            if len(acl_data) < 4:
                continue
            l2cap_len, cid = struct.unpack_from("<HH", acl_data, 0)
            reassembly[key] = {
                "expected": l2cap_len,
                "cid": cid,
                "buf": bytearray(acl_data[4:]),
            }
        else:
            state = reassembly.get(key)
            if state is None:
                continue
            state["buf"].extend(acl_data)

        state = reassembly.get(key)
        if state is None or state["expected"] <= 0:
            continue
        if len(state["buf"]) < state["expected"]:
            continue

        pdu = bytes(state["buf"][: state["expected"]])
        cid = state["cid"]
        reassembly.pop(key, None)

        if cid != 0x0004 or not pdu:
            continue

        decoded = _decode_att_pdu(pdu)
        events.append(
            {
                "record_index": rec.index,
                "timestamp": rec.timestamp_iso,
                "direction": rec.direction,
                "flow": "Phone -> Watch" if rec.direction == "TX" else "Watch -> Phone",
                "conn_handle": f"0x{conn_handle:04X}",
                "raw_att_hex": format_hex(pdu),
                **decoded,
            }
        )
    return events


def summarize_att_handles(att_events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Summarize ATT traffic grouped by attribute handle."""
    summary: Dict[str, Dict[str, Any]] = {}
    for ev in att_events:
        handle = ev.get("handle") or "(no-handle)"
        bucket = summary.setdefault(
            handle,
            {"handle": handle, "count": 0, "opcodes": set(), "directions": set()},
        )
        bucket["count"] += 1
        bucket["opcodes"].add(ev["opcode_name"])
        bucket["directions"].add(ev["flow"])

    result: List[Dict[str, Any]] = []
    for handle in sorted(summary):
        row = summary[handle]
        result.append(
            {
                "handle": row["handle"],
                "count": row["count"],
                "opcodes": sorted(row["opcodes"]),
                "directions": sorted(row["directions"]),
            }
        )
    return result
