"""KaHa / CoveIoT Leonardo BLE helpers: packet framing, image/face upload plans, and response decoding."""

from __future__ import annotations

import math
import struct
from typing import Any, Dict, List, Tuple

from .protocol import crc16_xmodem, format_hex

KAHA_MAX_FRAME_BYTES = 150
KAHA_CONT_PAYLOAD_BYTES = 146
KAHA_ACK_BLOCK_BYTES = 2048


def _to_int32(val: int) -> int:
    """Wrap an integer cleanly to signed 32-bit Java int semantics."""
    val &= 0xFFFFFFFF
    return val - 0x100000000 if (val & 0x80000000) else val


def pack_kaha_single(cls_id: int, cmd_id: int, payload: bytes = b"") -> bytes:
    """Build a single-packet KaHa command [cls, cmd, len_lo, len_hi, payload...]."""
    if not (0 <= cls_id <= 0xFF and 0 <= cmd_id <= 0xFF):
        raise ValueError("cls_id and cmd_id must be uint8")
    total_len = 4 + len(payload)
    if total_len > 0xFFFF:
        raise ValueError("Single-packet payload exceeds uint16 length")
    return struct.pack("<BBH", cls_id, cmd_id, total_len) + payload


def build_kaha_legacy_packets(
    cls_id: int,
    cmd_id: int,
    data: bytes,
    extra: bytes = b"",
    *,
    extra_first: bool = False,
    ack_offset: int = 0,
    with_size: bool = True,
) -> Dict[str, Any]:
    """Generate KaHa MultiPacketRequestGenerator (0x7F) frames + 2048B ACK checkpoints."""
    if not (0 <= cls_id <= 0xFF and 0 <= cmd_id <= 0xFF):
        raise ValueError("cls_id and cmd_id must be uint8")
    if not data:
        raise ValueError("Upload data must not be empty")

    size_len = 4 if with_size else 0
    total = len(data) + len(extra) + 8 + size_len
    signed_cmd = cmd_id - 256 if cmd_id > 127 else cmd_id
    ck = _to_int32(cls_id + signed_cmd * total * len(data))
    ck_lo, ck_hi = ck & 0xFF, (ck >> 8) & 0xFF
    count = (total + KAHA_CONT_PAYLOAD_BYTES - 1) // KAHA_CONT_PAYLOAD_BYTES
    if count > 0xFFFF:
        raise ValueError("Payload exceeds uint16 packet count")

    head = bytearray(
        [
            0x7F,
            ck_lo,
            0x00,
            0x00,
            count & 0xFF,
            (count >> 8) & 0xFF,
            ck_lo,
            ck_hi,
            cls_id,
            cmd_id,
            total & 0xFF,
            (total >> 8) & 0xFF,
        ]
    )
    if with_size:
        size_bytes = struct.pack("<I", len(data))
        head.extend((extra + size_bytes) if extra_first else (size_bytes + extra))
    else:
        head.extend(extra)

    if len(head) >= KAHA_MAX_FRAME_BYTES:
        raise ValueError(f"Header + extra ({len(head)}B) leaves no room in {KAHA_MAX_FRAME_BYTES}B frame")

    first_take = KAHA_MAX_FRAME_BYTES - len(head)
    packets: List[bytes] = [bytes(head) + data[:first_take]]

    pos = first_take
    for seq in range(1, count):
        chunk = data[pos : pos + KAHA_CONT_PAYLOAD_BYTES]
        pos += len(chunk)
        packets.append(bytes([0x7F, ck_lo]) + struct.pack("<H", seq & 0xFFFF) + chunk)

    ack_indices: List[int] = []
    sent = 0
    for idx, pkt in enumerate(packets):
        before = sent
        sent += len(pkt) - (12 if idx == 0 else 4)
        crossed = math.trunc((before - ack_offset) / KAHA_ACK_BLOCK_BYTES) != math.trunc(
            (sent - ack_offset) / KAHA_ACK_BLOCK_BYTES
        )
        if crossed or idx == len(packets) - 1:
            ack_indices.append(idx)

    return {
        "packets": packets,
        "ack_indices": ack_indices,
        "ck": ck & 0xFFFF,
        "total": total,
        "count": count,
        "data_len": len(data),
        "first_frame_data_bytes": first_take,
    }


def build_send_image_upload(
    pixels: bytes,
    *,
    image_id: int = 998,
    face_id: int = 996,
    width: int = 240,
    height: int = 240,
    compression: int = 0,
    transparent: int = 0,
) -> Dict[str, Any]:
    """Build 02 94 (SendImage) upload plan plus 02 96 bind and 02 8F switch hex commands."""
    if not (0 <= image_id <= 0xFFFF and 0 <= face_id <= 0xFFFF):
        raise ValueError("image_id and face_id must fit in uint16")
    if width <= 0 or height <= 0:
        raise ValueError("width and height must be positive")
    crc_val = crc16_xmodem(pixels)
    extra = struct.pack("<HBBHH", image_id, compression & 0xFF, transparent & 0xFF, height, width) + bytes(
        [crc_val & 0xFF]
    )
    plan = build_kaha_legacy_packets(
        0x02,
        0x94,
        pixels,
        extra=extra,
        extra_first=False,
        ack_offset=0,
        with_size=True,
    )
    plan["cmd"] = "0x02/0x94"
    plan["ack_prefix_hex"] = "82 94"
    plan["image_id"] = image_id
    plan["face_id"] = face_id
    plan["width"] = width
    plan["height"] = height
    plan["crc16_xmodem"] = f"0x{crc_val:04X}"
    plan["set_bg_hex"] = format_hex(pack_kaha_single(0x02, 0x96, struct.pack("<HH", face_id, image_id)))
    plan["set_face_hex"] = format_hex(pack_kaha_single(0x02, 0x8F, struct.pack("<H", face_id)))
    return plan


def inspect_v3_watchface_bin(data: bytes) -> Dict[str, Any]:
    """Read header summary of a KaHa 03 00 watchface binary if present."""
    if len(data) < 12:
        return {"is_v3": False, "size": len(data)}
    ver, declared_size, face_code, reserved, table_len = struct.unpack_from("<HIHHH", data, 0)
    if ver != 3:
        return {"is_v3": False, "version": ver, "size": len(data)}
    entries: List[Dict[str, Any]] = []
    num_entries = min(table_len // 12, max(0, (len(data) - 12) // 12))
    for i in range(num_entries):
        off, w, h, sz_flags = struct.unpack_from("<IHHI", data, 12 + 12 * i)
        entries.append(
            {
                "index": i,
                "offset": off,
                "width": w,
                "height": h,
                "has_alpha": bool(sz_flags & 0x80000000),
                "size": sz_flags & 0x7FFFFFFF,
            }
        )
    return {
        "is_v3": True,
        "version": ver,
        "declared_size": declared_size,
        "actual_size": len(data),
        "size_matches": declared_size == len(data),
        "face_code": f"0x{face_code:04X}",
        "reserved": reserved,
        "table_len": table_len,
        "entry_count": len(entries),
        "preview": entries[0] if len(entries) >= 1 else None,
        "background": entries[1] if len(entries) >= 2 else None,
    }


def build_watchface_bin_upload(bin_bytes: bytes, *, face_id: int = 996) -> Dict[str, Any]:
    """Build 02 8E (WatchFaceUploadReq) packet plan for a watchface .bin file."""
    if not (0 <= face_id <= 0xFFFF):
        raise ValueError("face_id must fit in uint16")
    extra = struct.pack("<H", face_id)
    plan = build_kaha_legacy_packets(
        0x02,
        0x8E,
        bin_bytes,
        extra=extra,
        extra_first=True,
        ack_offset=6,
        with_size=True,
    )
    plan["cmd"] = "0x02/0x8E"
    plan["ack_prefix_hex"] = "82 8E"
    plan["face_id"] = face_id
    plan["header_info"] = inspect_v3_watchface_bin(bin_bytes)
    plan["set_face_hex"] = format_hex(pack_kaha_single(0x02, 0x8F, struct.pack("<H", face_id)))
    return plan


def decode_kaha_response(data: bytes) -> Dict[str, Any]:
    """Decode known KaHa notification responses (watchface list, image list, ACKs, info)."""
    if len(data) < 2:
        return {"matched": False}
    first, cmd = data[0], data[1]
    if first == 0x7F and len(data) >= 3:
        return {"matched": True, "summary": f"KaHa-chunk hdr=7F {cmd:02X} {data[2]:02X}"}
    if (first & 0x7F) > 0x0A:
        return {"matched": False}

    is_rsp = bool(first & 0x80)
    cls_id = first & 0x7F
    len_hdr = data[2] if len(data) >= 3 else 0
    role = "RSP" if is_rsp else "CMD"
    summary = f"KaHa {role} cls=0x{cls_id:02X} cmd=0x{cmd:02X} len_hdr={len_hdr}"
    decoded: Dict[str, Any] = {"matched": True, "cls": cls_id, "cmd": cmd, "is_response": is_rsp}

    if cls_id == 0x00 and cmd == 0x02:
        decoded["op_name"] = "ConnectPing"
        summary += " | ConnectPing"
    elif not is_rsp and cls_id == 0x02 and len(data) >= 4:
        payload = data[4:]
        cmd_names = {
            0x0D: "GetWatchFaceList",
            0x0F: "GetCurrentWatchFace",
            0x13: "GetImageList",
            0x8E: "UploadWatchFaceReq",
            0x8F: "SetCurrentWatchFace",
            0x94: "SendImage",
            0x96: "BindWatchFaceBG",
        }
        name = cmd_names.get(cmd)
        if name:
            decoded["op_name"] = name
            summary += f" | {name}"
        if cmd == 0x8F and len(payload) >= 2:
            face_id = struct.unpack_from("<H", payload, 0)[0]
            decoded["target_watchface_id"] = face_id
            summary += f"(face={face_id})"
        elif cmd == 0x96 and len(payload) >= 4:
            face_id, image_id = struct.unpack_from("<HH", payload, 0)
            decoded["target_watchface_id"] = face_id
            decoded["target_image_id"] = image_id
            summary += f"(face={face_id}, img={image_id})"
    elif is_rsp and cls_id == 0x02 and len(data) >= 4:
        payload = data[4:]
        if cmd == 0x0D and len(payload) >= 1:
            count = payload[0]
            ids = [
                struct.unpack_from("<H", payload, 1 + 2 * i)[0]
                for i in range(min(count, (len(payload) - 1) // 2))
            ]
            decoded["watchface_count"] = count
            decoded["watchface_ids"] = ids
            summary += f" | faces({count})={ids}"
        elif cmd == 0x0F and len(payload) >= 2:
            active_id = struct.unpack_from("<H", payload, 0)[0]
            decoded["active_watchface_id"] = active_id
            summary += f" | active_face={active_id} (0x{active_id:04X})"
        elif cmd == 0x13 and len(payload) >= 1:
            count = payload[0]
            ids = [
                struct.unpack_from("<H", payload, 1 + 2 * i)[0]
                for i in range(min(count, (len(payload) - 1) // 2))
            ]
            decoded["image_count"] = count
            decoded["image_ids"] = ids
            summary += f" | images({count})={ids}"
        elif cmd in (0x8E, 0x94) and payload:
            code = payload[-1]
            status_name = "OK/CONTINUE" if code == 1 else ("BUSY" if code == 0 else f"ERR(0x{code:02X})")
            decoded["transfer_status_code"] = code
            decoded["transfer_status"] = status_name
            summary += f" | ack={status_name}"
        elif cmd in (0x8F, 0x95, 0x96) and payload:
            decoded["status"] = payload[0]
            summary += f" | status=0x{payload[0]:02X}"

    decoded["summary"] = summary
    return decoded
