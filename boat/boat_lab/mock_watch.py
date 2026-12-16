"""Stateful Mock boAt Lunar Discovery GATT & Protocol Simulator (practice lab only)."""

from __future__ import annotations

import struct
import time
from typing import Any, Dict, List, Optional

from .protocol import (
    SIM_COMMANDS,
    SIM_FLAG_NTF,
    SIM_FLAG_REQ,
    SIM_FLAG_RSP,
    decode_sim_frame,
    encode_sim_frame,
    format_hex,
)

# Standard Bluetooth SIG services + clearly labeled Simulated Lab UART template
MOCK_GATT_TABLE: List[Dict[str, Any]] = [
    {
        "uuid": "00001800-0000-1000-8000-00805f9b34fb",
        "name": "Generic Access",
        "simulated": True,
        "characteristics": [
            {"uuid": "00002a00-0000-1000-8000-00805f9b34fb", "name": "Device Name", "properties": ["read"]},
        ],
    },
    {
        "uuid": "0000180a-0000-1000-8000-00805f9b34fb",
        "name": "Device Information",
        "simulated": True,
        "characteristics": [
            {"uuid": "00002a24-0000-1000-8000-00805f9b34fb", "name": "Model Number", "properties": ["read"]},
            {"uuid": "00002a26-0000-1000-8000-00805f9b34fb", "name": "Firmware Revision", "properties": ["read"]},
            {"uuid": "00002a29-0000-1000-8000-00805f9b34fb", "name": "Manufacturer Name", "properties": ["read"]},
        ],
    },
    {
        "uuid": "0000180f-0000-1000-8000-00805f9b34fb",
        "name": "Battery Service",
        "simulated": True,
        "characteristics": [
            {"uuid": "00002a19-0000-1000-8000-00805f9b34fb", "name": "Battery Level", "properties": ["read", "notify"]},
        ],
    },
    {
        "uuid": "0000180d-0000-1000-8000-00805f9b34fb",
        "name": "Heart Rate",
        "simulated": True,
        "characteristics": [
            {"uuid": "00002a37-0000-1000-8000-00805f9b34fb", "name": "Heart Rate Measurement", "properties": ["notify"]},
        ],
    },
    {
        "uuid": "6e400001-b5a3-f393-e0a9-e50e24dcca9e",
        "name": "Simulated Lab Control UART [PRACTICE TEMPLATE — NOT REAL WATCH]",
        "simulated": True,
        "characteristics": [
            {
                "uuid": "6e400002-b5a3-f393-e0a9-e50e24dcca9e",
                "name": "SIM RX Command Write",
                "properties": ["write", "writeWithoutResponse"],
            },
            {
                "uuid": "6e400003-b5a3-f393-e0a9-e50e24dcca9e",
                "name": "SIM TX Response/Notify",
                "properties": ["notify"],
            },
        ],
    },
]


class MockLunarDiscoveryWatch:
    """Simulated BLE smartwatch state machine for practicing frame encoding/decoding."""

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> Dict[str, Any]:
        """Reset simulated watch metrics and packet trace."""
        self.model = "Lunar Discovery (SIM)"
        self.firmware = (1, 4)
        self.battery_pct = 86
        self.heart_rate_bpm = 74
        self.spo2_pct = 98
        self.steps = 4320
        self.distance_m = 3110
        self.calories_kcal = 195
        self.vibration_count = 0
        self.last_sync_unix_ts = 0
        self.notifications: List[Dict[str, Any]] = []
        self.watchface_slot: Optional[Dict[str, Any]] = None
        self.rx_seq = 0
        self.tx_seq = 0
        self.trace: List[Dict[str, Any]] = []
        return self.get_state()

    def get_state(self) -> Dict[str, Any]:
        """Return current simulated watch telemetry and trace."""
        return {
            "simulated_notice": "Practice simulator only — NOT connected to real watch hardware.",
            "model": self.model,
            "firmware": f"{self.firmware[0]}.{self.firmware[1]}",
            "battery_pct": self.battery_pct,
            "heart_rate_bpm": self.heart_rate_bpm,
            "spo2_pct": self.spo2_pct,
            "steps": self.steps,
            "distance_m": self.distance_m,
            "calories_kcal": self.calories_kcal,
            "vibration_count": self.vibration_count,
            "last_sync_unix_ts": self.last_sync_unix_ts,
            "notifications": list(self.notifications[-10:]),
            "watchface_slot": self.watchface_slot,
            "gatt_table": MOCK_GATT_TABLE,
            "trace": list(self.trace[-40:]),
        }

    def _next_tx_seq(self) -> int:
        val = self.tx_seq
        self.tx_seq = (self.tx_seq + 1) & 0xFF
        return val

    def _append_trace(self, direction: str, raw: bytes, summary: str) -> None:
        self.trace.append(
            {
                "direction": direction,
                "hex": format_hex(raw),
                "length": len(raw),
                "summary": summary,
            }
        )
        if len(self.trace) > 100:
            self.trace = self.trace[-100:]

    def build_action_frame(self, action: str, params: Optional[Dict[str, Any]] = None) -> bytes:
        """Build a simulated request frame for a high-level action name."""
        params = params or {}
        seq = self.rx_seq
        self.rx_seq = (self.rx_seq + 1) & 0xFF

        if action == "ping":
            return encode_sim_frame(0x01, b"", seq=seq, flags=SIM_FLAG_REQ)
        if action == "find":
            duration = max(1, min(30, int(params.get("duration_s", 3))))
            return encode_sim_frame(0x02, bytes([duration]), seq=seq, flags=SIM_FLAG_REQ)
        if action == "time":
            unix_ts = int(params.get("unix_ts", time.time())) & 0xFFFFFFFF
            tz_qh = max(-48, min(56, int(params.get("tz_quarter_hours", 22))))  # +05:30 = 22
            return encode_sim_frame(0x03, struct.pack("<Ib", unix_ts, tz_qh), seq=seq, flags=SIM_FLAG_REQ)
        if action == "notify":
            cat = max(0, min(255, int(params.get("category", 1))))
            title = str(params.get("title", "Termux"))[:24].encode("utf-8")
            body = str(params.get("body", "BLE Lab test alert"))[:64].encode("utf-8")
            payload = bytes([cat, len(title)]) + title + body
            return encode_sim_frame(0x04, payload, seq=seq, flags=SIM_FLAG_REQ)
        if action == "hr":
            return encode_sim_frame(0x05, b"\x01", seq=seq, flags=SIM_FLAG_REQ)
        if action == "spo2":
            return encode_sim_frame(0x06, b"\x01", seq=seq, flags=SIM_FLAG_REQ)
        if action == "steps":
            return encode_sim_frame(0x07, b"", seq=seq, flags=SIM_FLAG_REQ)
        if action == "watchface":
            width = int(params.get("width", 240))
            height = int(params.get("height", 240))
            color_fmt = int(params.get("color_format", 0x0565))  # RGB565
            return encode_sim_frame(
                0x08,
                struct.pack("<HHH", width, height, color_fmt),
                seq=seq,
                flags=SIM_FLAG_REQ,
            )
        raise ValueError(f"Unknown simulator action: {action}")

    def run_action(self, action: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Build and execute a simulated command against the mock watch."""
        req_bytes = self.build_action_frame(action, params)
        return self.handle_raw_write(req_bytes)

    def handle_raw_write(self, raw_bytes: bytes) -> Dict[str, Any]:
        """Process raw bytes written to the simulated RX characteristic."""
        decoded = decode_sim_frame(raw_bytes)
        self._append_trace(
            "Phone -> Watch",
            raw_bytes,
            decoded.get("cmd_name", decoded.get("reason", "RAW")),
        )

        if not decoded.get("matched"):
            err_frame = encode_sim_frame(0x7F, b"\x01", seq=self._next_tx_seq(), flags=SIM_FLAG_RSP)
            self._append_trace("Watch -> Phone", err_frame, "ERROR (Bad Framing)")
            return self._build_result(raw_bytes, decoded, [err_frame])

        if not decoded.get("crc_valid"):
            err_frame = encode_sim_frame(0x7F, b"\x02", seq=decoded["seq"], flags=SIM_FLAG_RSP)
            self._append_trace("Watch -> Phone", err_frame, "ERROR (CRC Mismatch)")
            return self._build_result(raw_bytes, decoded, [err_frame])

        cmd = int(decoded["cmd_id"], 16)
        seq = int(decoded["seq"])
        payload = raw_bytes[6 : 6 + decoded["payload_len"]]
        responses: List[bytes] = []

        if cmd == 0x01:  # PING_INFO
            rsp_payload = bytes([self.battery_pct, self.firmware[0], self.firmware[1]]) + self.model.encode("utf-8")
            responses.append(encode_sim_frame(0x01, rsp_payload, seq=seq, flags=SIM_FLAG_RSP))
        elif cmd == 0x02:  # FIND_WATCH
            self.vibration_count += 1
            responses.append(
                encode_sim_frame(0x02, bytes([0x00, self.vibration_count & 0xFF]), seq=seq, flags=SIM_FLAG_RSP)
            )
        elif cmd == 0x03:  # SET_TIME
            if len(payload) >= 5:
                unix_ts, _tz = struct.unpack_from("<Ib", payload, 0)
                self.last_sync_unix_ts = unix_ts
                responses.append(encode_sim_frame(0x03, b"\x00", seq=seq, flags=SIM_FLAG_RSP))
            else:
                responses.append(encode_sim_frame(0x7F, b"\x03", seq=seq, flags=SIM_FLAG_RSP))
        elif cmd == 0x04:  # PUSH_NOTIFICATION
            info = decoded.get("decoded_payload", {})
            self.notifications.append(
                {"title": info.get("title", ""), "body": info.get("body", ""), "category": info.get("category", 0)}
            )
            responses.append(encode_sim_frame(0x04, b"\x00", seq=seq, flags=SIM_FLAG_RSP))
        elif cmd == 0x05:  # MEASURE_HR
            self.heart_rate_bpm = 68 + ((self.heart_rate_bpm - 68 + 5) % 24)
            responses.append(encode_sim_frame(0x05, b"\x00", seq=seq, flags=SIM_FLAG_RSP))
            responses.append(
                encode_sim_frame(
                    0x05,
                    bytes([self.heart_rate_bpm, 95]),
                    seq=self._next_tx_seq(),
                    flags=SIM_FLAG_NTF,
                )
            )
        elif cmd == 0x06:  # MEASURE_SPO2
            self.spo2_pct = 96 + ((self.spo2_pct - 96 + 1) % 4)
            responses.append(encode_sim_frame(0x06, b"\x00", seq=seq, flags=SIM_FLAG_RSP))
            responses.append(
                encode_sim_frame(
                    0x06,
                    bytes([self.spo2_pct, 92]),
                    seq=self._next_tx_seq(),
                    flags=SIM_FLAG_NTF,
                )
            )
        elif cmd == 0x07:  # SYNC_STEPS
            self.steps += 45
            self.distance_m += 32
            self.calories_kcal += 2
            rsp_payload = struct.pack("<IHH", self.steps, self.distance_m & 0xFFFF, self.calories_kcal & 0xFFFF)
            responses.append(encode_sim_frame(0x07, rsp_payload, seq=seq, flags=SIM_FLAG_RSP))
        elif cmd == 0x08:  # WATCHFACE_HEADER
            info = decoded.get("decoded_payload", {})
            valid_dim = info.get("width_px") == 240 and info.get("height_px") == 240
            self.watchface_slot = {
                "width_px": info.get("width_px"),
                "height_px": info.get("height_px"),
                "color_format_code": info.get("color_format_code"),
                "valid_for_lunar_discovery_240x240": valid_dim,
            }
            responses.append(
                encode_sim_frame(0x08, bytes([0x00 if valid_dim else 0x04]), seq=seq, flags=SIM_FLAG_RSP)
            )
        else:
            responses.append(encode_sim_frame(0x7F, b"\x04", seq=seq, flags=SIM_FLAG_RSP))

        for rsp in responses:
            rsp_dec = decode_sim_frame(rsp)
            self._append_trace(
                "Watch -> Phone",
                rsp,
                f"{rsp_dec.get('cmd_name', SIM_COMMANDS.get(cmd, 'RSP'))}",
            )

        return self._build_result(raw_bytes, decoded, responses)

    def _build_result(
        self,
        req_bytes: bytes,
        req_decoded: Dict[str, Any],
        responses: List[bytes],
    ) -> Dict[str, Any]:
        return {
            "request_hex": format_hex(req_bytes),
            "request_decoded": req_decoded,
            "responses_hex": [format_hex(r) for r in responses],
            "responses_decoded": [decode_sim_frame(r) for r in responses],
            "state": self.get_state(),
        }
