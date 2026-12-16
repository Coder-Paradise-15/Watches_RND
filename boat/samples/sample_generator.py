"""Generate synthetic btsnoop_hci.log and Android btsnooz bugreport fixtures."""

from __future__ import annotations

import base64
import struct
import sys
import zlib
from pathlib import Path
from typing import List

from boat_lab.btsnoop import (
    BTSNOOP_EPOCH_DELTA_US,
    HCI_ACL,
    TYPE_IN_ACL,
    TYPE_OUT_ACL,
    HciRecord,
    records_to_btsnoop_bytes,
)
from boat_lab.protocol import SIM_FLAG_NTF, SIM_FLAG_REQ, SIM_FLAG_RSP, encode_sim_frame


def _hci_acl_h4(conn_handle: int, pb_flag: int, acl_payload: bytes) -> bytes:
    handle_flags = (conn_handle & 0x0FFF) | ((pb_flag & 0x03) << 12)
    return struct.pack("<BHH", HCI_ACL, handle_flags, len(acl_payload)) + acl_payload


def _l2cap_att(att_pdu: bytes) -> bytes:
    return struct.pack("<HH", len(att_pdu), 0x0004) + att_pdu


def build_sample_records() -> List[HciRecord]:
    """Build synthetic HCI ACL/ATT records including fragmented L2CAP reassembly."""
    base_unix_us = 1_765_000_000_000_000
    conn = 0x0040
    records: List[HciRecord] = []

    def add_att(direction: str, att_pdu: bytes, offset_ms: int) -> None:
        ts = base_unix_us + offset_ms * 1000
        h4 = _hci_acl_h4(conn, 0x02, _l2cap_att(att_pdu))
        records.append(
            HciRecord(
                index=len(records),
                timestamp_us=ts,
                timestamp_iso="",
                direction=direction,
                packet_type=HCI_ACL,
                h4_payload=h4,
            )
        )

    # 1. GATT Read By Group Type Request/Response (Primary Services)
    add_att("TX", struct.pack("<BHHH", 0x10, 0x0001, 0xFFFF, 0x2800), 10)
    add_att("RX", struct.pack("<BBHHH", 0x11, 6, 0x0020, 0x002A, 0xFEE7), 28)

    # 2. Simulated PING request & response on handle 0x0025 / 0x0028
    ping_req = encode_sim_frame(0x01, b"", seq=0, flags=SIM_FLAG_REQ)
    add_att("TX", struct.pack("<BH", 0x52, 0x0025) + ping_req, 50)

    ping_rsp = encode_sim_frame(0x01, bytes([86, 1, 4]) + b"Lunar Discovery (SIM)", seq=0, flags=SIM_FLAG_RSP)
    add_att("RX", struct.pack("<BH", 0x1B, 0x0028) + ping_rsp, 72)

    # 3. Simulated FIND_WATCH x2 (useful for Packet Diff!)
    find_1 = encode_sim_frame(0x02, b"\x03", seq=1, flags=SIM_FLAG_REQ)
    find_2 = encode_sim_frame(0x02, b"\x03", seq=2, flags=SIM_FLAG_REQ)
    add_att("TX", struct.pack("<BH", 0x12, 0x0025) + find_1, 120)
    add_att("TX", struct.pack("<BH", 0x12, 0x0025) + find_2, 240)

    # 4. Fragmented L2CAP ACL packet (pb_flag=0x02 start + pb_flag=0x00 continuation)
    title = b"Motorola"
    body = b"Fragmented ATT test message!"
    ntf_payload = bytes([1, len(title)]) + title + body
    ntf_frame = encode_sim_frame(0x04, ntf_payload, seq=3, flags=SIM_FLAG_REQ)
    att_pdu = struct.pack("<BH", 0x12, 0x0025) + ntf_frame
    l2cap = _l2cap_att(att_pdu)
    split = 14
    records.append(
        HciRecord(
            index=len(records),
            timestamp_us=base_unix_us + 350_000,
            timestamp_iso="",
            direction="TX",
            packet_type=HCI_ACL,
            h4_payload=_hci_acl_h4(conn, 0x02, l2cap[:split]),
        )
    )
    records.append(
        HciRecord(
            index=len(records),
            timestamp_us=base_unix_us + 358_000,
            timestamp_iso="",
            direction="TX",
            packet_type=HCI_ACL,
            h4_payload=_hci_acl_h4(conn, 0x00, l2cap[split:]),
        )
    )

    # 5. Simulated HR notification
    hr_ntf = encode_sim_frame(0x05, bytes([78, 95]), seq=0, flags=SIM_FLAG_NTF)
    add_att("RX", struct.pack("<BH", 0x1B, 0x0028) + hr_ntf, 500)

    return records


def build_sample_btsnoop_bytes() -> bytes:
    """Return a valid RFC 1761 H4 btsnoop_hci.log sample file."""
    return records_to_btsnoop_bytes(build_sample_records())


def build_sample_btsnooz_text(version: int = 2) -> str:
    """Return synthetic Android bugreport text containing a BTSNOOZ_SECTION."""
    records = build_sample_records()
    stream = bytearray()
    prev_us = records[0].timestamp_us if records else 0
    for rec in records:
        delta_ms = max(0, (rec.timestamp_us - prev_us) // 1000)
        prev_us = rec.timestamp_us
        pkt_body = rec.h4_payload[1:]
        rec_type = TYPE_OUT_ACL if rec.direction == "TX" else TYPE_IN_ACL
        length = len(pkt_body) + 1
        if version == 1:
            stream.extend(struct.pack("<HIb", length, delta_ms, rec_type))
        else:
            stream.extend(struct.pack("<HHIb", length, length, delta_ms, rec_type))
        stream.extend(pkt_body)

    last_ms = ((records[-1].timestamp_us + BTSNOOP_EPOCH_DELTA_US) // 1000) if records else 0
    raw = struct.pack("<bQ", version, last_ms) + zlib.compress(bytes(stream))
    b64 = base64.encodebytes(raw).decode("ascii").strip()
    return (
        "========================================================\n"
        "== dumpstate: synthetic sample\n"
        "--- BEGIN:BTSNOOZ_SECTION ---\n"
        f"{b64}\n"
        "--- END:BTSNOOZ_SECTION ---\n"
    )


def main(argv: List[str]) -> int:
    out_path = Path(argv[1]) if len(argv) > 1 else Path("samples/sample_capture.log")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(build_sample_btsnoop_bytes())
    print(f"Wrote sample btsnoop capture to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
