"""Unit tests for boAt Lunar Discovery BLE Protocol Lab."""

from __future__ import annotations

import base64
import io
import json
import struct
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
from datetime import datetime
from pathlib import Path

from boat_lab.btsnoop import (
    extract_att_events,
    parse_btsnoop_bytes,
    parse_capture_bytes,
    summarize_att_handles,
)
from boat_lab.jieli_wf import (
    BEZEL_10_GREEN_CHARGE_PALETTE,
    BEZEL_10_LAYER_PALETTE,
    CHARGE_PROBE_SPECS,
    _probe_rle_rows,
    analyze_flash_dir,
    analyze_resfs_watchface,
    analyze_ru40,
    analyze_tidx,
    analyze_wmem_bytes,
    build_custom_watchface_from_template,
    build_tidx_bytes,
    compute_arch_bounds,
    decode_ru40_rle_to_rgba,
    encode_ru40_rle_blob,
    format_watchface_report,
    green_charge_rgb_at,
    inspect_sty_widgets,
    pack_resfs_container,
    pack_ru40_single,
    patch_watch2_sty_for_live_1pct,
    patch_watch3_sty_for_battery_ring,
    patch_watch3_sty_for_progress_arc,
    patch_watch_sty_for_orbital,
    summarize_watchface_capabilities,
)
from boat_lab.kaha import (
    build_send_image_upload,
    build_watchface_bin_upload,
    decode_kaha_response,
)
from boat_lab.mock_watch import MockLunarDiscoveryWatch
from boat_lab.rcsp import (
    decode_rcsp_frame,
    encode_rcsp_01_1d_chunk,
    encode_rcsp_1b_start,
    encode_rcsp_frame,
    encode_rcsp_get_sys_info,
    encode_rcsp_response,
    encode_rcsp_set_rtc_time,
    parse_fat16_bpb,
    parse_fat16_entries,
    parse_jieli_res_container,
    parse_rcsp_rtc_time_bytes,
    trace_fat16_chain,
)
from boat_lab.telemetry import (
    DEFAULT_TELEMETRY_CATALOG,
    TelemetryStore,
    decode_ble_telemetry_packet,
    parse_sig_heart_rate,
)
from boat_lab.protocol import (
    SIM_FLAG_REQ,
    crc8_maxim,
    crc8_smbus,
    crc16_ccitt_false,
    crc16_modbus,
    crc16_xmodem,
    decode_sim_frame,
    describe_uuid,
    diff_packets,
    encode_sim_frame,
    format_hex,
    inspect_packet,
    parse_hex_bytes,
)
from boat_lab.server import create_server
from samples.sample_generator import build_sample_btsnoop_bytes, build_sample_btsnooz_text


class TestProtocol(unittest.TestCase):
    def test_hex_parsing(self) -> None:
        self.assertEqual(parse_hex_bytes("ab 01, 0x02:ff-10"), b"\xab\x01\x02\xff\x10")
        self.assertEqual(parse_hex_bytes("   "), b"")
        with self.assertRaises(ValueError):
            parse_hex_bytes("abc")
        with self.assertRaises(ValueError):
            parse_hex_bytes("zz")

    def test_standard_crc_check_vectors(self) -> None:
        vec = b"123456789"
        self.assertEqual(crc16_modbus(vec), 0x4B37)
        self.assertEqual(crc16_ccitt_false(vec), 0x29B1)
        self.assertEqual(crc16_xmodem(vec), 0x31C3)
        self.assertEqual(crc8_maxim(vec), 0xA1)
        self.assertEqual(crc8_smbus(vec), 0xF4)

    def test_sim_frame_roundtrip_and_checksum_detection(self) -> None:
        frame = encode_sim_frame(0x02, b"\x03", seq=7, flags=SIM_FLAG_REQ)
        dec = decode_sim_frame(frame)
        self.assertTrue(dec["matched"])
        self.assertTrue(dec["crc_valid"])
        self.assertEqual(dec["cmd_name"], "FIND_WATCH")
        self.assertEqual(dec["seq"], 7)

        insp = inspect_packet(frame)
        algos = [m["algorithm"] for m in insp["checksum_matches"]]
        self.assertIn("CRC-16/MODBUS", algos)

        corrupted = bytearray(frame)
        corrupted[-1] ^= 0xFF
        bad = decode_sim_frame(bytes(corrupted))
        self.assertTrue(bad["matched"])
        self.assertFalse(bad["crc_valid"])

    def test_diff_packets(self) -> None:
        p0 = encode_sim_frame(0x02, b"\x03", seq=0)
        p1 = encode_sim_frame(0x02, b"\x03", seq=1)
        p2 = encode_sim_frame(0x02, b"\x03", seq=2)
        res = diff_packets([p0, p1, p2])
        self.assertIn(0, res["constant_offsets"])
        self.assertIn(1, res["constant_offsets"])
        self.assertIn(2, res["incrementing_offsets"])
        self.assertIn(3, res["constant_offsets"])
        self.assertIn(len(p0) - 1, res["varying_offsets"])

    def test_uuid_description(self) -> None:
        self.assertIn("Battery Service", describe_uuid("180f"))
        self.assertIn("Battery Level", describe_uuid("00002a19-0000-1000-8000-00805f9b34fb"))


class TestBtsnoopAndBtsnooz(unittest.TestCase):
    def test_sample_btsnoop_and_fragmented_reassembly(self) -> None:
        raw = build_sample_btsnoop_bytes()
        records = parse_btsnoop_bytes(raw)
        self.assertGreaterEqual(len(records), 7)

        att = extract_att_events(records)
        self.assertGreaterEqual(len(att), 6)

        # Verify fragmented PUSH_NOTIFICATION packet was reassembled completely
        notif_events = [
            ev for ev in att if ev["opcode_name"] == "ATT_WRITE_REQ" and ev["handle"] == "0x0025"
        ]
        decoded_notif = [
            decode_sim_frame(parse_hex_bytes(ev["value_hex"]))
            for ev in notif_events
        ]
        matched_push = [
            d for d in decoded_notif if d.get("matched") and d.get("cmd_name") == "PUSH_NOTIFICATION"
        ]
        self.assertEqual(len(matched_push), 1)
        self.assertTrue(matched_push[0]["crc_valid"])
        self.assertEqual(matched_push[0]["decoded_payload"]["title"], "Motorola")
        self.assertEqual(matched_push[0]["decoded_payload"]["body"], "Fragmented ATT test message!")

        summary = summarize_att_handles(att)
        handles = {row["handle"] for row in summary}
        self.assertIn("0x0025", handles)
        self.assertIn("0x0028", handles)

    def test_btsnooz_v1_v2_and_zip(self) -> None:
        for version in (1, 2):
            txt = build_sample_btsnooz_text(version=version)
            kind, records = parse_capture_bytes(txt.encode("utf-8"), filename="bugreport.txt")
            self.assertEqual(kind, "bugreport-btsnooz")
            att = extract_att_events(records)
            self.assertGreaterEqual(len(att), 6)

        # Zip containing FS/data/misc/bluetooth/logs/btsnoop_hci.log
        buf1 = io.BytesIO()
        with zipfile.ZipFile(buf1, "w") as zf:
            zf.writestr("FS/data/misc/bluetooth/logs/btsnoop_hci.log", build_sample_btsnoop_bytes())
        kind1, rec1 = parse_capture_bytes(buf1.getvalue(), filename="bugreport.zip")
        self.assertTrue(kind1.startswith("zip:"))
        self.assertGreaterEqual(len(extract_att_events(rec1)), 6)

        # Zip containing only bugreport text with BTSNOOZ_SECTION
        buf2 = io.BytesIO()
        with zipfile.ZipFile(buf2, "w") as zf:
            zf.writestr("bugreport-moto.txt", build_sample_btsnooz_text(version=2))
        kind2, rec2 = parse_capture_bytes(buf2.getvalue(), filename="bugreport-moto.zip")
        self.assertTrue(kind2.startswith("zip-btsnooz:"))
        self.assertGreaterEqual(len(extract_att_events(rec2)), 6)


class TestMockWatchAndServer(unittest.TestCase):
    def test_mock_watch_lifecycle(self) -> None:
        watch = MockLunarDiscoveryWatch()
        r_ping = watch.run_action("ping")
        self.assertEqual(r_ping["responses_decoded"][0]["decoded_payload"]["battery_pct"], 86)

        r_find = watch.run_action("find")
        self.assertEqual(r_find["state"]["vibration_count"], 1)

        r_hr = watch.run_action("hr")
        self.assertEqual(len(r_hr["responses_hex"]), 2)
        self.assertEqual(r_hr["responses_decoded"][1]["role"], "Watch -> Phone (Notification)")

        r_wf = watch.run_action("watchface", {"width": 240, "height": 240})
        self.assertTrue(r_wf["state"]["watchface_slot"]["valid_for_lunar_discovery_240x240"])

        # Bad CRC returns SIM ERROR (0x7F)
        bad_req = bytearray(encode_sim_frame(0x01, b"", seq=5))
        bad_req[-1] ^= 0xAA
        r_err = watch.handle_raw_write(bytes(bad_req))
        self.assertEqual(r_err["responses_decoded"][0]["cmd_name"], "ERROR")

    def test_http_server_endpoints(self) -> None:
        root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            (tmp_root / "web").mkdir(parents=True)
            (tmp_root / "web" / "index.html").write_text(
                (root / "web" / "index.html").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            profile_src = root / "device_profile.json"
            profile_text = (
                profile_src.read_text(encoding="utf-8")
                if profile_src.exists()
                else '{"device": {}, "gatt_services": [], "confirmed_commands": [], "notes": ""}\n'
            )
            (tmp_root / "device_profile.json").write_text(profile_text, encoding="utf-8")

            httpd = create_server(project_root=tmp_root, host="127.0.0.1", port=0)
            self.assertTrue(httpd.daemon_threads)
            self.assertFalse(httpd.block_on_close)
            self.assertTrue(httpd.allow_reuse_address)
            port = httpd.server_address[1]
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                base = f"http://127.0.0.1:{port}"
                with urllib.request.urlopen(f"{base}/api/health") as resp:
                    health = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(health["status"], "ok")
                    self.assertEqual(health["server_rev"], "telemetry_sync_v1")
                    self.assertIn("ble_session", health)
                    self.assertFalse(health["ble_session"]["connected"])

                with urllib.request.urlopen(f"{base}/") as resp:
                    ui_html = resp.read().decode("utf-8")
                    self.assertIn('data-tab="discharge"', ui_html)
                    self.assertIn('id="tab-discharge"', ui_html)
                    self.assertIn('id="btnWfQuickDownload"', ui_html)
                    self.assertIn('id="rcspLocalBinInput"', ui_html)
                    self.assertIn('id="btnRcspUploadLocalBin"', ui_html)
                    self.assertIn('id="btnRcspDeployWatch5Green"', ui_html)
                    self.assertIn('id="btnRcspDeployDualPair"', ui_html)
                    self.assertIn('id="dualPowerRateBadge"', ui_html)
                    self.assertIn('id="telWatchBatRate"', ui_html)
                    self.assertIn('"watch.power_rate"', ui_html)
                    self.assertIn('"watch.charge_state"', ui_html)
                    self.assertIn("updateBatteryPowerRate", ui_html)
                    self.assertIn("formatBatRateCompact", ui_html)
                    self.assertIn('id="chkDualChargeAuto"', ui_html)
                    self.assertIn('id="btnDualSnapUnplugged"', ui_html)
                    self.assertIn('id="btnDualDiffPlugged"', ui_html)
                    self.assertIn("evaluateDualChargeSignals", ui_html)
                    self.assertIn("/api/rcsp/prepare_bin_upload", ui_html)
                    self.assertIn("upgradeCustomThemedDropdowns", ui_html)
                    self.assertIn("cselect-menu", ui_html)
                    self.assertIn('value="green_charge"', ui_html)
                    self.assertIn("greenChargeRgbAt", ui_html)
                    self.assertIn("240 × 240 Watchface Designer (KaHa Ready)", ui_html)
                    for redacted_tok in ("_" + "D3AD", "WA" + "49"):
                        self.assertNotIn(redacted_tok, ui_html)
                    wf_sel = ui_html.split('id="wfAnimMode"', 1)[1].split("</select>", 1)[0]
                    self.assertIn('value="watch2_1pct_vernier"', wf_sel)
                    self.assertIn('value="charge_probe"', wf_sel)
                    self.assertIn("drawChargeProbeScene", ui_html)
                    self.assertNotIn('value="watch2_ui_id_hybrid"', wf_sel)
                    for removed in (
                        "watch2_live_1pct",
                        "watch2_10seg_ring",
                        "watch2_1pct_probe",
                        "watch3_solo_num",
                        "progress_arc_solo",
                        "progress_arc_layout",
                        "progress_arc",
                    ):
                        self.assertNotIn(f'value="{removed}"', wf_sel)

                tel_rec = urllib.request.Request(
                    f"{base}/api/telemetry/record",
                    data=json.dumps(
                        {
                            "events": [
                                {
                                    "direction": "Phone -> Watch",
                                    "uuid": "0000ae01-0000-1000-8000-00805f9b34fb",
                                    "hex": "FE DC BA C0 08 00 0B 05 02 08 00 07 EA 0C 0F 13 28 1E EF",
                                },
                                {
                                    "direction": "Watch -> Phone",
                                    "uuid": "00002a19-0000-1000-8000-00805f9b34fb",
                                    "hex": "23",
                                },
                            ]
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(tel_rec) as resp:
                    tel_res = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(tel_res["ok"])
                    self.assertEqual(tel_res["recorded_count"], 2)
                    self.assertEqual(tel_res["counters"]["tx"], 1)
                    self.assertEqual(tel_res["counters"]["rx"], 1)
                    self.assertEqual(tel_res["summary"]["watch_battery_pct"], "35%")

                with urllib.request.urlopen(f"{base}/api/telemetry") as resp:
                    tel_snap = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(len(tel_snap["metrics"]), len(DEFAULT_TELEMETRY_CATALOG))
                    self.assertEqual(len(tel_snap["events"]), 2)

                with urllib.request.urlopen(f"{base}/api/telemetry/export?format=csv") as resp:
                    csv_txt = resp.read().decode("utf-8")
                    self.assertIn("Phone -> Watch", csv_txt)
                    self.assertIn("Watch Battery = 35%", csv_txt)

                tel_clr = urllib.request.Request(
                    f"{base}/api/telemetry/clear",
                    data=b"{}",
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(tel_clr) as resp:
                    self.assertTrue(json.loads(resp.read().decode("utf-8"))["ok"])

                with urllib.request.urlopen(f"{base}/api/kaha/build_progress") as resp:
                    bp = json.loads(resp.read().decode("utf-8"))
                    self.assertFalse(bp["active"])
                    self.assertIn("step", bp)

                frame_hex = " ".join(f"{b:02X}" for b in encode_sim_frame(0x02, b"\x03", seq=0))
                req = urllib.request.Request(
                    f"{base}/api/decode",
                    data=json.dumps({"hex": frame_hex}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req) as resp:
                    dec = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(dec["sim_frame"]["cmd_name"], "FIND_WATCH")

                b64_log = base64.b64encode(build_sample_btsnoop_bytes()).decode("ascii")
                req2 = urllib.request.Request(
                    f"{base}/api/btsnoop",
                    data=json.dumps({"filename": "sample.log", "content_b64": b64_log}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req2) as resp:
                    snoop = json.loads(resp.read().decode("utf-8"))
                    self.assertGreaterEqual(snoop["att_count"], 6)

                dbg_req = urllib.request.Request(
                    f"{base}/api/debug",
                    data=json.dumps(
                        {
                            "events": [
                                {
                                    "level": "BLE_TX",
                                    "source": "PROBE",
                                    "message": "Read model query",
                                    "uuid": "6e400002-b5a3-f393-e0a9-e50e24dcca9e",
                                    "hex": "00 02 04 00",
                                },
                                {
                                    "level": "BLE_RX",
                                    "source": "READ",
                                    "message": "Model string",
                                    "uuid": "00002a24-0000-1000-8000-00805f9b34fb",
                                    "hex": "42 4F 41 54 4C 42",
                                },
                            ]
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(dbg_req) as resp:
                    dbg_res = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(dbg_res["ok"])
                    self.assertEqual(dbg_res["logged"], 2)

                with urllib.request.urlopen(f"{base}/api/debug?since={dbg_res['seq'] - 1}") as resp:
                    polled = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(len(polled["events"]), 1)
                    self.assertIn('ascii="BOATLB"', polled["events"][0]["annotation"])

                clr_req = urllib.request.Request(
                    f"{base}/api/debug",
                    data=json.dumps({"action": "clear"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(clr_req) as resp:
                    clr_res = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(clr_res["ok"])

                sess_req = urllib.request.Request(
                    f"{base}/api/ble/session",
                    data=json.dumps(
                        {
                            "event": "connected",
                            "connected": True,
                            "device_name": "BOAT_LUNAR_LAB",
                            "device_id": "dev-1",
                            "state": "ready",
                            "client_id": "tab_a",
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(sess_req) as resp:
                    sess_res = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(sess_res["connected"])
                    self.assertEqual(sess_res["device_name"], "BOAT_LUNAR_LAB")

                unload_req = urllib.request.Request(
                    f"{base}/api/ble/session",
                    data=json.dumps(
                        {
                            "event": "page_unloaded",
                            "connected": False,
                            "state": "unloaded",
                            "client_id": "tab_a",
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(unload_req) as resp:
                    unload_res = json.loads(resp.read().decode("utf-8"))
                    self.assertFalse(unload_res["connected"])

                with urllib.request.urlopen(f"{base}/api/ble/session") as resp:
                    got_sess = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(got_sess["last_event"], "page_unloaded")

                with urllib.request.urlopen(f"{base}/api/debug?since=0") as resp:
                    sess_dbg = json.loads(resp.read().decode("utf-8"))
                    self.assertIn("ble_session", sess_dbg)
                    self.assertTrue(
                        any(ev["source"] == "SESSION" and ev["client_id"] == "tab_a" for ev in sess_dbg["events"])
                    )

                plan_req = urllib.request.Request(
                    f"{base}/api/kaha/plan_send_image",
                    data=json.dumps(
                        {
                            "pixels_b64": base64.b64encode(b"\x12\x34" * 240 * 10).decode("ascii"),
                            "image_id": 998,
                            "face_id": 996,
                            "width": 240,
                            "height": 10,
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(plan_req) as resp:
                    plan_res = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(plan_res["cmd"], "0x02/0x94")
                    self.assertGreater(plan_res["packet_count"], 10)
                    self.assertEqual(plan_res["set_bg_hex"], "02 96 08 00 E4 03 E6 03")

                fake_v3 = b"\x03\x00" + (5000).to_bytes(4, "little") + b"\x78\xf3\x00\x00\x18\x00" + (b"\xaa" * 4988)
                bin_req = urllib.request.Request(
                    f"{base}/api/kaha/plan_watchface_bin",
                    data=json.dumps(
                        {"bin_b64": base64.b64encode(fake_v3).decode("ascii"), "face_id": 996}
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(bin_req) as resp:
                    bin_res = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(bin_res["cmd"], "0x02/0x8E")
                    self.assertTrue(bin_res["header_info"]["is_v3"])
                    self.assertEqual(bin_res["header_info"]["face_code"], "0xF378")

                boot_bytes = bytes.fromhex(
                    "EB 3C 90 4D 53 44 4F 53 35 2E 30 00 02 08 28 00 "
                    "01 80 00 00 80 F8 18 00 3F 00 FF 00 00 00 00 00 "
                    "00 00 00 00 80 00 29 EE 8D F2 2C 4E 4F 20 4E 41 "
                    "4D 45 20 20 20 20 46 41 54 31 36 20 20 20 33 C9"
                )
                boot_req = urllib.request.Request(
                    f"{base}/api/rcsp/parse_fat16_boot",
                    data=json.dumps({"boot_b64": base64.b64encode(boot_bytes).decode("ascii")}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(boot_req) as resp:
                    bpb = json.loads(resp.read().decode("utf-8"))["bpb"]
                    self.assertEqual(bpb["root_offset"], 0x8000)
                    self.assertEqual(bpb["data_offset"], 0x9000)

                fat_buf = bytearray(32)
                struct.pack_into("<HHHHH", fat_buf, 0, 0xFFF8, 0xFFFF, 0xFFFF, 5, 0xFFFF)
                dir_buf = bytearray(64)
                dir_buf[0:11] = b"WATCH4     "
                dir_buf[11] = 0x20
                struct.pack_into("<HI", dir_buf, 26, 3, 5000)
                dir_req = urllib.request.Request(
                    f"{base}/api/rcsp/parse_fat16_dir",
                    data=json.dumps(
                        {
                            "bpb": bpb,
                            "dir_b64": base64.b64encode(bytes(dir_buf)).decode("ascii"),
                            "fat_b64": base64.b64encode(bytes(fat_buf)).decode("ascii"),
                            "dir_label": "/",
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(dir_req) as resp:
                    dir_res = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(len(dir_res["entries"]), 1)
                    self.assertEqual(dir_res["entries"][0]["name"], "WATCH4")
                    self.assertEqual(dir_res["entries"][0]["clusters"], [3, 5])

                dump_req = urllib.request.Request(
                    f"{base}/api/rcsp/save_dump",
                    data=json.dumps(
                        {
                            "filename": "../WATCH4.bin",
                            "content_b64": base64.b64encode(b"JLWATCH_TEST").decode("ascii"),
                            "reset_summary": True,
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(dump_req) as resp:
                    dump_res = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(dump_res["filename"], "WATCH4.bin")
                    self.assertTrue((tmp_root / "captures" / "watch_flash" / "WATCH4.bin").exists())
                    self.assertTrue((tmp_root / "captures" / "watch_flash" / "summary.txt").exists())

                with urllib.request.urlopen(f"{base}/api/rcsp/cached_fat16") as resp:
                    c0 = json.loads(resp.read().decode("utf-8"))
                    self.assertFalse(c0["cached"])

                flash_dir = tmp_root / "captures" / "watch_flash"
                (flash_dir / "boot.bin").write_bytes(boot_bytes)
                (flash_dir / "fat1.bin").write_bytes(bytes(fat_buf))
                (flash_dir / "root_dir.bin").write_bytes(bytes(dir_buf))
                with urllib.request.urlopen(f"{base}/api/rcsp/cached_fat16") as resp:
                    c1 = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(c1["cached"])
                    self.assertEqual(c1["entries"][0]["name"], "WATCH4")
                    self.assertIn("WATCH4.bin", c1["saved_files"])

                with urllib.request.urlopen(f"{base}/api/rcsp/dump_file?name=WATCH4.bin") as resp:
                    d4 = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(d4["filename"], "WATCH4.bin")
                    self.assertEqual(base64.b64decode(d4["content_b64"]), b"JLWATCH_TEST")
                    self.assertEqual(d4["size"], len(b"JLWATCH_TEST"))

                # Test ResFS watchface planning against a minimal template WATCH.bin
                bg_tpl = b"\xff\x00\x00\xff" * (240 * 240)
                view_tpl = b"\xff\x00\x00\xff" * (150 * 150)
                tpl_res = pack_ru40_single(encode_ru40_rle_blob(bg_tpl, 240, 240, bpp=4), 240, 240, b"\x00\x00\x01\x20")
                tpl_view = pack_ru40_single(encode_ru40_rle_blob(view_tpl, 150, 150, bpp=3), 150, 150, b"\x00\x00\x01\x30")
                tpl_tidx = build_tidx_bytes(["watch.sty", "watch.res", "watch.str", "watch.view", "watch.json"])
                tpl_bin = pack_resfs_container(
                    [
                        ("index.idx", tpl_tidx),
                        ("watch.sty", b"STY" * 10),
                        ("watch.res", tpl_res),
                        ("watch.str", b"RU40\x00\x03\x01\x00"),
                        ("watch.view", tpl_view),
                        ("watch.json", b'{"version_id":"W002"}'),
                    ]
                )
                (flash_dir / "WATCH.bin").write_bytes(tpl_bin)
                custom_rgba = bytes(([10, 200, 30, 255] * 240) * 240)
                resfs_req = urllib.request.Request(
                    f"{base}/api/kaha/plan_resfs_watchface",
                    data=json.dumps(
                        {
                            "rgba_240_b64": base64.b64encode(custom_rgba).decode("ascii"),
                            "face_id": 8329,
                            "prefix": "watch4",
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(resfs_req) as resp:
                    rplan = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(rplan["cmd"], "0x02/0x8E")
                    self.assertEqual(rplan["set_face_hex"], "02 8F 06 00 89 20")
                    self.assertGreater(rplan["packet_count"], 50)
                    built_bin = base64.b64decode(rplan["resfs_b64"])
                    parsed_built = analyze_resfs_watchface(built_bin)
                    self.assertEqual(parsed_built["header_crc_self_match"], "crc16_xmodem")
                    self.assertEqual(parsed_built["header_crc_body_match"], "crc16_xmodem")

                q16_req = urllib.request.Request(
                    f"{base}/api/kaha/plan_resfs_watchface",
                    data=json.dumps(
                        {
                            "rgba_240_b64": base64.b64encode(custom_rgba).decode("ascii"),
                            "face_id": 996,
                            "prefix": "watch5",
                            "quantize_step": 16,
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(q16_req) as resp:
                    qplan = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(qplan["quantize_step"], 16)
                    self.assertTrue(qplan["resfs_crc16_hex"].startswith("0x"))
                    self.assertEqual(qplan["resfs_size"], len(base64.b64decode(qplan["resfs_b64"])))

                # Validate raw .bin and .zip extraction via /api/rcsp/prepare_bin_upload
                prep_raw = urllib.request.Request(
                    f"{base}/api/rcsp/prepare_bin_upload",
                    data=json.dumps(
                        {
                            "filename": "custom_watch4.bin",
                            "file_b64": base64.b64encode(built_bin).decode("ascii"),
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(prep_raw) as resp:
                    pr_res = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(pr_res["ok"])
                    self.assertFalse(pr_res["from_zip"])
                    self.assertEqual(pr_res["entry_name"], "custom_watch4.bin")
                    self.assertEqual(pr_res["resfs_size"], len(built_bin))
                    self.assertEqual(base64.b64decode(pr_res["bin_b64"]), built_bin)

                z_buf = io.BytesIO()
                with zipfile.ZipFile(z_buf, "w") as zf:
                    zf.writestr("README.txt", "probe readme")
                    zf.writestr("WATCH4_probe_progress.bin", built_bin)
                z_bytes = z_buf.getvalue()
                prep_zip = urllib.request.Request(
                    f"{base}/api/rcsp/prepare_bin_upload",
                    data=json.dumps(
                        {
                            "filename": "watch4_progress_charging_suite.zip",
                            "file_b64": base64.b64encode(z_bytes).decode("ascii"),
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(prep_zip) as resp:
                    pz_res = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(pz_res["ok"])
                    self.assertTrue(pz_res["from_zip"])
                    self.assertEqual(pz_res["entry_name"], "WATCH4_probe_progress.bin")
                    self.assertEqual(base64.b64decode(pz_res["bin_b64"]), built_bin)

                for bad_name, bad_payload in [
                    ("trunc.zip", z_bytes[:-2]),
                    ("JL.bin", built_bin),
                    ("bad.bin", b"NOT_RESFS_" * 100),
                ]:
                    bad_req = urllib.request.Request(
                        f"{base}/api/rcsp/prepare_bin_upload",
                        data=json.dumps(
                            {
                                "filename": bad_name,
                                "file_b64": base64.b64encode(bad_payload).decode("ascii"),
                            }
                        ).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with self.assertRaises(urllib.error.HTTPError) as ctx_err:
                        urllib.request.urlopen(bad_req)
                    self.assertEqual(ctx_err.exception.code, 400)
            finally:
                httpd.shutdown()
                httpd.server_close()


class TestKahaProtocol(unittest.TestCase):
    def test_decode_observed_kaha_responses(self) -> None:
        r_list = decode_kaha_response(parse_hex_bytes("82 0D 0F 00 05 00 00 01 00 02 00 03 00 89 20"))
        self.assertEqual(r_list["watchface_ids"], [0, 1, 2, 3, 8329])

        r_cur = decode_kaha_response(parse_hex_bytes("82 0F 06 00 89 20"))
        self.assertEqual(r_cur["active_watchface_id"], 8329)

        r_img = decode_kaha_response(parse_hex_bytes("82 13 0B 00 03 E5 03 D0 32 0F 35"))
        self.assertEqual(r_img["image_ids"], [997, 13008, 13583])

        r_ack = decode_kaha_response(parse_hex_bytes("82 8E 07 00 00 08 01"))
        self.assertEqual(r_ack["transfer_status"], "OK/CONTINUE")

    def test_upload_plan_framing_and_ack_boundaries(self) -> None:
        wf = build_watchface_bin_upload(b"\x03\x00" + b"\x11" * 4500, face_id=996)
        self.assertEqual(len(wf["packets"][0]), 150)
        self.assertEqual(wf["packets"][0][8:10], b"\x02\x8e")
        self.assertEqual(wf["packets"][0][12:14], b"\xe4\x03")
        self.assertEqual(wf["ack_indices"][0], 14)

        im = build_send_image_upload(b"\x55\x66" * 3000, image_id=998, face_id=8329, width=240, height=25)
        self.assertEqual(len(im["packets"][0]), 150)
        self.assertEqual(im["packets"][0][8:10], b"\x02\x94")
        self.assertEqual(im["set_face_hex"], "02 8F 06 00 89 20")


class TestRcspProtocol(unittest.TestCase):
    def test_encode_and_decode_observed_rcsp_frames(self) -> None:
        encoded = encode_rcsp_frame(0xC0, 0x1A, 0x15, b"\x0b\x00/WATCH\x00")
        self.assertEqual(len(encoded), 18)
        self.assertTrue(encoded.startswith(b"\xfe\xdc\xba\xc0\x1a\x00\x0a\x15"))
        self.assertEqual(encoded[-1], 0xEF)

        cmd = decode_rcsp_frame(encoded)
        self.assertTrue(cmd["matched"])
        self.assertTrue(cmd["is_command"])
        self.assertTrue(cmd["wants_response"])
        self.assertEqual(cmd["opcode"], 0x1A)
        self.assertEqual(cmd["sn"], 0x15)
        self.assertIn("path=/WATCH", cmd["summary"])

        watch4 = decode_rcsp_frame(
            bytes.fromhex("FE DC BA 80 1A 00 0B 04 03 02 2F 57 41 54 43 48 34 00 EF")
        )
        self.assertTrue(watch4["matched"])
        self.assertTrue(watch4["is_command"])
        self.assertFalse(watch4["wants_response"])
        self.assertEqual(watch4["opcode"], 0x1A)
        self.assertEqual(watch4["sn"], 4)
        self.assertIn("/WATCH4", watch4["summary"])

    def test_decode_rcsp_responses_and_auth_packets(self) -> None:
        bat = decode_rcsp_frame(
            bytes.fromhex("FE DC BA 00 03 00 05 00 07 02 01 31 EF")
        )
        self.assertTrue(bat["matched"])
        self.assertFalse(bat["is_command"])
        self.assertEqual(bat["status"], 0)
        self.assertEqual(bat["sn"], 7)
        self.assertEqual(bat["tlvs"], [{"type": 1, "hex": "31"}])
        self.assertIn("bat=49%", bat["summary"])

        file_ok = decode_rcsp_frame(
            bytes.fromhex("FE DC BA 00 1A 00 09 00 15 00 00 01 00 00 12 34 EF")
        )
        self.assertTrue(file_ok["matched"])
        self.assertTrue(file_ok["file_exists"])
        self.assertEqual(file_ok["file_size"], 65536)
        self.assertEqual(file_ok["file_crc16"], "0x1234")

        missing = decode_rcsp_frame(
            bytes.fromhex("FE DC BA 00 1A 00 03 00 16 FF EF")
        )
        self.assertTrue(missing["matched"])
        self.assertFalse(missing["file_exists"])
        self.assertIn("MISSING", missing["summary"])

        self.assertEqual(decode_rcsp_frame(b"\x02pass")["kind"], "AUTH_PASS")
        self.assertEqual(
            decode_rcsp_frame(b"\x00" + b"\x11" * 16)["kind"],
            "AUTH_CHALLENGE",
        )
        self.assertEqual(
            decode_rcsp_frame(b"\x01" + b"\x22" * 16)["kind"],
            "AUTH_RESPONSE",
        )
        self.assertFalse(decode_rcsp_frame(b"\x02\x0d\x04\x00")["matched"])
        self.assertFalse(decode_rcsp_frame(b"\xfe\xdc\xba\x00\x03\x00\x10\x00\xef")["matched"])

    def test_decode_observed_read_flash_and_target_info(self) -> None:
        info = decode_rcsp_frame(
            bytes.fromhex(
                "FE DC BA 00 03 00 6E 00 AC 02 00 20 06 01 2D 00 00 00 1E "
                "09 02 75 DA A0 15 D3 AD 0E 00 07 04 00 00 00 06 00 0E 03 "
                "05 00 00 02 06 09 03 07 1B 34 04 08 00 01 01 04 09 00 00 "
                "00 05 0A 00 02 00 82 11 0B 68 45 39 79 66 73 65 58 36 55 "
                "64 4B 37 72 46 68 06 0C 6A 6C 5F 76 38 05 0D 01 10 02 1C "
                "08 11 00 75 DA A0 15 D3 AD 02 12 00 03 13 34 04 05 15 00 "
                "00 00 07 EF"
            )
        )
        self.assertTrue(info["matched"])
        self.assertEqual(len(info["tlvs"]), 17)
        self.assertIn("bat=45%", info["summary"])
        self.assertIn("plat=jl_v8", info["summary"])

        read_pkt = decode_rcsp_frame(
            bytes.fromhex(
                "FE DC BA 00 1A 00 43 00 AF 00 EB 3C 90 4D 53 44 4F 53 35 2E 30 "
                "00 02 08 28 00 01 80 00 00 80 F8 18 00 3F 00 FF 00 00 00 00 00 "
                "00 00 00 00 80 00 29 EE 8D F2 2C 4E 4F 20 4E 41 4D 45 20 20 20 "
                "20 46 41 54 31 36 20 20 20 33 C9 EF"
            )
        )
        self.assertTrue(read_pkt["matched"])
        self.assertNotIn("file_exists", read_pkt)
        self.assertTrue(read_pkt["read_ok"])
        self.assertEqual(read_pkt["read_bytes"], 64)
        boot = bytes.fromhex(read_pkt["read_data_hex"])
        bpb = parse_fat16_bpb(boot)
        self.assertEqual(bpb["oem"], "MSDOS5.0")
        self.assertEqual(bpb["bytes_per_sec"], 512)
        self.assertEqual(bpb["sec_per_clus"], 8)
        self.assertEqual(bpb["cluster_bytes"], 4096)
        self.assertEqual(bpb["fat_offset"], 0x5000)
        self.assertEqual(bpb["fat_size"], 12288)
        self.assertEqual(bpb["root_offset"], 0x8000)
        self.assertEqual(bpb["root_size"], 4096)
        self.assertEqual(bpb["data_offset"], 0x9000)
        self.assertEqual(bpb["fs_type"], "FAT16")

    def test_parse_fat16_entries_and_chain(self) -> None:
        bpb = {
            "cluster_bytes": 4096,
            "data_offset": 0x9000,
        }
        fat = bytearray(32)
        struct.pack_into("<HHHHHHH", fat, 0, 0xFFF8, 0xFFFF, 4, 5, 0xFFFF, 0xFFFF, 0xFFF8)
        raw_dir = bytearray(128)
        # Entry 0: deleted (should skip)
        raw_dir[0] = 0xE5
        # Entry 1: LFN (attr 0x0F, ordinal 0x41, should skip)
        raw_dir[32] = 0x41
        raw_dir[32 + 11] = 0x0F
        # Entry 2: WATCH file at cluster 2 -> 4, size 5000 (1 full cluster + 904B)
        raw_dir[64 : 64 + 11] = b"WATCH      "
        raw_dir[64 + 11] = 0x20
        struct.pack_into("<HI", raw_dir, 64 + 26, 2, 5000)
        # Entry 3: zero terminator at offset 96

        entries = parse_fat16_entries(bytes(raw_dir))
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["name"], "WATCH")
        self.assertFalse(entries[0]["is_dir"])

        chain = trace_fat16_chain(bytes(fat), 2, 5000, bpb)
        self.assertEqual(chain["clusters"], [2, 4])
        self.assertEqual(
            chain["ranges"],
            [
                {"offset": 0x9000, "length": 4096},
                {"offset": 0xB000, "length": 904},
            ],
        )
        self.assertEqual(chain["warnings"], [])

    def test_parse_observed_watch4_resfs_toc(self) -> None:
        watch4_head = bytes.fromhex(
            "7F 90 27 3B 20 00 00 00 E0 0D 00 00 03 FF 00 00 "
            "72 65 73 00 FF FF FF FF FF FF FF FF FF FF FF FF "
            "5D 3F 90 C2 E0 00 00 00 5D 00 00 00 02 FF 00 00 "
            "69 6E 64 65 78 2E 69 64 78 00 FF FF FF FF FF FF "
            "1A 5A 34 61 40 01 00 00 1E 02 00 00 02 FF 00 00 "
            "77 61 74 63 68 34 2E 73 74 79 00 FF FF FF FF FF "
            "4E 60 C7 52 60 03 00 00 3C 04 00 00 02 FF 00 00 "
            "77 61 74 63 68 34 2E 72 65 73 00 FF FF FF FF FF "
            "67 2B FB 02 A0 07 00 00 1C 00 00 00 02 FF 00 00 "
            "77 61 74 63 68 34 2E 73 74 72 00 FF FF FF FF FF "
            "D7 FC C9 49 C0 07 00 00 B5 05 00 00 02 FF 00 00 "
            "77 61 74 63 68 34 2E 76 69 65 77 00 FF FF FF FF "
            "0C 77 B8 9E 80 0D 00 00 59 00 00 00 02 FF 01 00 "
            "77 61 74 63 68 34 2E 6A 73 6F 6E 00 FF FF FF FF"
        )
        res = parse_jieli_res_container(watch4_head)
        self.assertTrue(res["matched"])
        self.assertEqual(res["declared_size"], 3552)
        self.assertEqual(
            [f["name"] for f in res["files"]],
            ["index.idx", "watch4.sty", "watch4.res", "watch4.str", "watch4.view", "watch4.json"],
        )
        self.assertEqual(res["files"][2]["size"], 1084)
        self.assertFalse(res["files"][5]["complete"])

    def test_analyze_tidx_and_resfs_report(self) -> None:
        tidx = bytes.fromhex(
            "54 49 44 58 52 62 FF FF FF FF FF FF 05 00 00 00 "
            "85 A7 0F 01 77 61 74 63 68 34 2E 73 74 79 00 "
            "36 4F 0F 02 77 61 74 63 68 34 2E 72 65 73 00 "
            "95 7D 0F 03 77 61 74 63 68 34 2E 73 74 72 00 "
            "E3 FB 10 04 77 61 74 63 68 34 2E 76 69 65 77 00 "
            "D7 3C 10 05 77 61 74 63 68 34 2E 6A 73 6F 6E 00"
        )
        parsed = analyze_tidx(tidx)
        self.assertTrue(parsed["matched"])
        self.assertEqual(parsed["count"], 5)
        self.assertEqual(parsed["header_crc_match"], "crc16_xmodem")
        self.assertEqual([it["name"] for it in parsed["items"]], [
            "watch4.sty", "watch4.res", "watch4.str", "watch4.view", "watch4.json"
        ])
        self.assertEqual(parsed["items"][0]["crc_match"], "crc16_xmodem")

        # Build minimal synthetic ResFS container with CRC-16/XMODEM
        body = bytearray(tidx)
        while len(body) % 32 != 0:
            body.append(0xFF)
        entry_off = 0x40
        entry = bytearray(32)
        struct.pack_into("<HIIHH", entry, 2, crc16_xmodem(tidx), entry_off, len(tidx), 0xFF02, 1)
        name = b"index.idx\x00"
        entry[16 : 16 + len(name)] = name
        entry[16 + len(name) :] = b"\xff" * (16 - len(name))
        struct.pack_into("<H", entry, 0, crc16_xmodem(bytes(entry[2:])))

        full_body = bytes(entry) + bytes(body)
        hdr = bytearray(32)
        struct.pack_into("<HIIHH", hdr, 2, crc16_xmodem(full_body), 0x20, 32 + len(full_body), 0xFF03, 0)
        hdr[16:20] = b"res\x00"
        hdr[20:32] = b"\xff" * 12
        struct.pack_into("<H", hdr, 0, crc16_xmodem(bytes(hdr[2:])))

        analysis = analyze_resfs_watchface(bytes(hdr) + full_body, label="SYNTH")
        self.assertTrue(analysis["matched"])
        self.assertEqual(analysis["header_crc_self_match"], "crc16_xmodem")
        self.assertEqual(analysis["header_crc_body_match"], "crc16_xmodem")
        self.assertEqual(analysis["subfiles"][0]["crc_self_match"], "crc16_xmodem")
        self.assertEqual(analysis["subfiles"][0]["crc_data_match"], "crc16_xmodem")
        report = format_watchface_report(analysis)
        self.assertIn("crc16_xmodem", report)

    def test_ru40_and_rle_row_probe(self) -> None:
        # 4x2 image, 3B pixel tokens: row0 = 0x84(4) repeat FF0000 (4B), row1 = 0x02 literal x2 + 0x82 repeat (11B)
        r0 = b"\x84\xff\x00\x00"
        r1 = b"\x02\xff\x11\x22\xff\x33\x44\x82\xff\x55\x66"
        tbl = struct.pack("<II", 8 | (len(r0) << 21), (8 + len(r0)) | (len(r1) << 21))
        pix = tbl + r0 + r1
        pr = _probe_rle_rows(pix, 4, 2)
        self.assertTrue(pr["row_table"])
        self.assertEqual(pr["rle_match"]["bpp"], 3)
        self.assertEqual(pr["rle_match"]["exact_rows"], 2)

        ru = bytearray(0x450 + len(pix))
        ru[0:4] = b"RU40"
        struct.pack_into("<HHII", ru, 0x40 + 4, 4, 2, len(pix), 0x450)
        ru[0x40 : 0x40 + 4] = b"\x00\x00\x01\x30"
        struct.pack_into("<H", ru, 0x3E, crc16_xmodem(pix))
        struct.pack_into("<H", ru, 0x3C, crc16_xmodem(bytes(ru[0x3E:0x50])))
        ru[0x450:] = pix
        parsed_ru = analyze_ru40(bytes(ru))
        self.assertEqual(len(parsed_ru["images"]), 1)
        self.assertEqual(parsed_ru["images"][0]["probe"]["rle_match"]["bpp"], 3)

    def test_ru40_encode_decode_and_template_build(self) -> None:
        # Roundtrip 8x4 mixed runs & literals at bpp=4 (0x20) and bpp=3 (0x30)
        rgba = bytearray(8 * 4 * 4)
        for y in range(4):
            for x in range(8):
                off = (y * 8 + x) * 4
                rgba[off : off + 4] = bytes((x * 31, y * 64, 128, 255 if x > 0 else 0))

        blob20 = encode_ru40_rle_blob(bytes(rgba), 8, 4, bpp=4)
        pr20 = _probe_rle_rows(blob20, 8, 4)
        self.assertEqual(pr20["rle_match"]["bpp"], 4)
        self.assertEqual(pr20["rle_match"]["exact_rows"], 4)
        dec20 = decode_ru40_rle_to_rgba(blob20, 8, 4, 4)
        for i in range(0, len(rgba), 4):
            if rgba[i + 3] == 0:
                self.assertEqual(dec20[i : i + 4], b"\x00\x00\x00\x00")
            else:
                self.assertEqual(dec20[i : i + 4], bytes(rgba[i : i + 4]))

        blob30 = encode_ru40_rle_blob(bytes(rgba), 8, 4, bpp=3)
        pr30 = _probe_rle_rows(blob30, 8, 4)
        self.assertEqual(pr30["rle_match"]["bpp"], 3)
        self.assertEqual(pr30["rle_match"]["exact_rows"], 4)

        # Build template WATCH.bin and verify replacement updates all CRCs & sizes
        tpl_bg = bytes(([12, 34, 56, 255] * 240) * 240)
        tpl_view_rgba = bytes(([12, 34, 56, 255] * 150) * 150)
        tpl_res = pack_ru40_single(encode_ru40_rle_blob(tpl_bg, 240, 240, bpp=4), 240, 240, b"\x00\x00\x01\x20")
        tpl_view = pack_ru40_single(encode_ru40_rle_blob(tpl_view_rgba, 150, 150, bpp=3), 150, 150, b"\x00\x00\x01\x30")
        tpl_bin = pack_resfs_container(
            [
                ("index.idx", build_tidx_bytes(["watch.sty", "watch.res", "watch.str", "watch.view", "watch.json"])),
                ("watch.sty", b"\x01\x02" * 20),
                ("watch.res", tpl_res),
                ("watch.str", b"RU40\x00\x03\x01\x00"),
                ("watch.view", tpl_view),
                ("watch.json", b'{"version_id":"W002"}'),
            ]
        )

        new_bg = bytes(([200, 100, 50, 255] * 240) * 240)
        built = build_custom_watchface_from_template(tpl_bin, new_bg, prefix="watch4")
        rep = built["analysis"]
        self.assertEqual(rep["header_crc_self_match"], "crc16_xmodem")
        self.assertEqual(rep["header_crc_body_match"], "crc16_xmodem")
        names = [sf["name"] for sf in rep["subfiles"]]
        self.assertEqual(names, ["index.idx", "watch4.sty", "watch4.res", "watch4.str", "watch4.view", "watch4.json"])
        for sf in rep["subfiles"]:
            self.assertEqual(sf["crc_self_match"], "crc16_xmodem")
            self.assertEqual(sf["crc_data_match"], "crc16_xmodem")
        rep_full = analyze_resfs_watchface(built["bin"], label="WATCH4")
        res_imgs = rep_full["subfiles"][2]["detail"]["images"]
        self.assertEqual(res_imgs[0]["width"], 240)
        self.assertEqual(res_imgs[0]["probe"]["rle_match"]["exact_rows"], 240)
        view_imgs = rep_full["subfiles"][4]["detail"]["images"]
        self.assertEqual(view_imgs[0]["width"], 150)
        self.assertEqual(view_imgs[0]["probe"]["rle_match"]["exact_rows"], 150)

    def test_quantized_rle_compression_and_rcsp_upload_frames(self) -> None:
        # Smooth gradient collapses cleanly under quantize_step=16 while staying valid RU40
        grad = bytearray(64 * 16 * 4)
        for y in range(16):
            for x in range(64):
                off = (y * 64 + x) * 4
                grad[off : off + 4] = bytes(((x * 2) & 0xFF, 80 + y, 160, 255))
        lossless_blob = encode_ru40_rle_blob(bytes(grad), 64, 16, bpp=4, quantize_step=1)
        q16_blob = encode_ru40_rle_blob(bytes(grad), 64, 16, bpp=4, quantize_step=16)
        self.assertLess(len(q16_blob), len(lossless_blob))
        pr_q = _probe_rle_rows(q16_blob, 64, 16)
        self.assertEqual(pr_q["rle_match"]["bpp"], 4)
        self.assertEqual(pr_q["rle_match"]["exact_rows"], 16)

        # RCSP §13 framing helpers and decoders
        rsp_20 = encode_rcsp_response(0x20, 0x11, 0x00, b"WATCH5\x00\x00")
        self.assertEqual(rsp_20[:7], b"\xfe\xdc\xba\x00\x20\x00\x0a")
        self.assertEqual(rsp_20[-1], 0xEF)

        p1b = encode_rcsp_1b_start(3552, 0x1234, "WATCH5.tmp")
        self.assertEqual(p1b, b"\x00\x00\x0d\xe0\x12\x34WATCH5.tmp\x00")
        dec_1b_rsp = decode_rcsp_frame(encode_rcsp_response(0x1B, 0x22, 0x00, b"\x02\x00"))
        self.assertEqual(dec_1b_rsp["packet_size"], 512)

        win_req = encode_rcsp_frame(0xC0, 0x1D, 0x33, b"\x00\x10\x00\x00\x00\x20\x00")
        dec_win = decode_rcsp_frame(win_req)
        self.assertEqual(dec_win["window_len"], 0x1000)
        self.assertEqual(dec_win["window_offset"], 0x2000)

        dchunk = encode_rcsp_01_1d_chunk(3, b"ABCD")
        dec_dchunk = decode_rcsp_frame(encode_rcsp_frame(0x80, 0x01, 0x34, dchunk))
        self.assertEqual(dec_dchunk["chunk_idx"], 3)
        self.assertIn("data_1d", dec_dchunk["summary"])

        wc_rsp = decode_rcsp_frame(encode_rcsp_response(0x1A, 0x44, 0x00, b"\x00/WATCH\x00"))
        self.assertEqual(wc_rsp["read_ascii"], "/WATCH")

    def test_analyze_flash_dir_prefers_full_watch_and_api(self) -> None:
        root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            (tmp_root / "web").mkdir(parents=True)
            (tmp_root / "web" / "index.html").write_text(
                (root / "web" / "index.html").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            (tmp_root / "device_profile.json").write_text(
                '{"device": {}, "gatt_services": [], "confirmed_commands": [], "notes": ""}\n',
                encoding="utf-8",
            )
            flash_dir = tmp_root / "captures" / "watch_flash"
            flash_dir.mkdir(parents=True)

            # Build a complete synthetic WATCH1.bin and also leave an older WATCH1_head.bin
            pix = encode_ru40_rle_blob(bytes(([10, 20, 30, 255] * 8) * 4), 8, 4, bpp=3)
            res_bin = pack_ru40_single(pix, 8, 4, b"\x00\x00\x01\x30")
            view_bin = pack_ru40_single(pix, 8, 4, b"\x00\x00\x01\x30")
            sty_bin = (
                b"\x00\x01\x02\x03" * 4
                + b"rtc\x00bat\x00gif\x00"
                + struct.pack("<IIII", 4500, 500, 1042, 584)
                + b"\xff\xff\xff\x64"
            )
            watch1_bin = pack_resfs_container(
                [
                    ("index.idx", build_tidx_bytes(["watch1.sty", "watch1.res", "watch1.str", "watch1.view", "watch1.json"])),
                    ("watch1.sty", sty_bin),
                    ("watch1.res", res_bin),
                    ("watch1.str", b"RU40\x00\x03\x01\x00"),
                    ("watch1.view", view_bin),
                    ("watch1.json", b'{"version_id":"W002"}'),
                ]
            )
            (flash_dir / "WATCH1_head.bin").write_bytes(watch1_bin[:576])
            (flash_dir / "WATCH1.bin").write_bytes(watch1_bin)

            sty_info = inspect_sty_widgets(sty_bin)
            self.assertIn("rtc", sty_info["strings"])
            self.assertIn("bat", sty_info["strings"])
            self.assertIn("gif", sty_info["strings"])
            self.assertEqual(sty_info["rects_240"], [{"x": 108, "y": 12, "w": 25, "h": 14}])

            # Also verify non-zero bg_idx template build (img#0=12x14, img#1=240x240 like WATCH1)
            small_blob = encode_ru40_rle_blob(bytes(([1, 2, 3, 255] * 8) * 4), 8, 4, bpp=3)
            bg_blob = encode_ru40_rle_blob(bytes(([10, 20, 30, 255] * 240) * 240), 240, 240, bpp=3)
            res2 = bytearray(0x450 + len(small_blob) + len(bg_blob))
            res2[0:4] = b"RU40"
            struct.pack_into("<HHII", res2, 4, 0x0300, 1, 1, 0)
            struct.pack_into("<II", res2, 0x10, 0, 0x18)
            struct.pack_into("<IHH", res2, 0x18, 0x30, 1, 0x54)
            struct.pack_into("<II", res2, 0x20, 0, 0x3C)
            struct.pack_into("<HHIIII", res2, 0x28, 2, 0x50, 0, 256, 0x50, 0x400)
            # img#0 (8x4) at 0x3C, img#1 (240x240) at 0x50
            d0 = 0x3C
            res2[d0 + 4 : d0 + 8] = b"\x00\x00\x01\x30"
            struct.pack_into("<HHII", res2, d0 + 8, 8, 4, len(small_blob), 0x450)
            struct.pack_into("<H", res2, d0 + 2, crc16_xmodem(small_blob))
            struct.pack_into("<H", res2, d0, crc16_xmodem(bytes(res2[d0 + 2 : d0 + 20])))
            d1 = 0x50
            bg_off = 0x450 + len(small_blob)
            res2[d1 + 4 : d1 + 8] = b"\x00\x00\x02\x30"
            struct.pack_into("<HHII", res2, d1 + 8, 240, 240, len(bg_blob), bg_off)
            struct.pack_into("<H", res2, d1 + 2, crc16_xmodem(bg_blob))
            struct.pack_into("<H", res2, d1, crc16_xmodem(bytes(res2[d1 + 2 : d1 + 20])))
            res2[0x450:bg_off] = small_blob
            res2[bg_off:] = bg_blob
            tpl_watch1 = pack_resfs_container(
                [
                    ("index.idx", build_tidx_bytes(["watch1.sty", "watch1.res", "watch1.str", "watch1.view", "watch1.json"])),
                    ("watch1.sty", sty_bin),
                    ("watch1.res", bytes(res2)),
                    ("watch1.str", b"RU40\x00\x03\x01\x00"),
                    ("watch1.view", view_bin),
                    ("watch1.json", b'{"version_id":"W002"}'),
                ]
            )
            (flash_dir / "WATCH3.bin").write_bytes(tpl_watch1)
            built_w1 = build_custom_watchface_from_template(
                tpl_watch1,
                bytes(([200, 150, 50, 255] * 240) * 240),
                prefix="watch5",
            )
            imgs_w1 = built_w1["analysis"]["subfiles"][2]["detail"]["images"]
            self.assertEqual(len(imgs_w1), 2)
            self.assertEqual((imgs_w1[0]["width"], imgs_w1[0]["height"]), (8, 4))
            self.assertEqual((imgs_w1[1]["width"], imgs_w1[1]["height"]), (240, 240))

            res = analyze_flash_dir(flash_dir)
            labels = [s["label"] for s in res["summaries"]]
            self.assertEqual(labels, ["WATCH1.bin", "WATCH3.bin"])
            self.assertTrue(res["summaries"][0]["complete"])
            self.assertEqual(res["summaries"][0]["image_dims"], ["8x4"])
            self.assertTrue((flash_dir / "analysis_report.txt").exists())

            caps = summarize_watchface_capabilities(res["analyses"])
            self.assertEqual(caps[0]["sty_size"], len(sty_bin))

            httpd = create_server(project_root=tmp_root, host="127.0.0.1", port=0)
            self.assertTrue(httpd.daemon_threads)
            self.assertFalse(httpd.block_on_close)
            self.assertTrue(httpd.allow_reuse_address)
            port = httpd.server_address[1]
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/rcsp/analyze_flash") as resp:
                    api_res = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(api_res["summaries"][0]["label"], "WATCH1.bin")
                    self.assertIn("WATCH1.bin", api_res["report"])

                req_tpl = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/kaha/plan_resfs_watchface",
                    data=json.dumps(
                        {
                            "rgba_240_b64": base64.b64encode(bytes(([0, 128, 255, 255] * 240) * 240)).decode("ascii"),
                            "template_name": "WATCH3.bin",
                            "prefix": "watch5",
                            "face_id": 996,
                            "quantize_step": 32,
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req_tpl) as resp:
                    tpl_plan = json.loads(resp.read().decode("utf-8"))
                    self.assertGreater(tpl_plan["resfs_size"], 1000)
                    self.assertEqual(tpl_plan["template_name"], "WATCH3.bin")
                    self.assertNotEqual(tpl_plan["prj_uuid"], "EFD63B54-47CF-43F4-88A9-0C61D0F3F489")
                    resfs_raw = base64.b64decode(tpl_plan["resfs_b64"])
                    cont = parse_jieli_res_container(resfs_raw)
                    sub = {f["name"]: resfs_raw[f["offset"] : f["offset"] + f["size"]] for f in cont["files"]}
                    view_ru = analyze_ru40(sub["watch5.view"])["images"][0]
                    view_pix = sub["watch5.view"][int(view_ru["pix_offset"], 16) : int(view_ru["pix_offset"], 16) + int(view_ru["pix_size"])]
                    view_rgba = decode_ru40_rle_to_rgba(view_pix, 150, 150, 3)
                    mid_v = (75 * 150 + 75) * 4
                    self.assertGreater(view_rgba[mid_v + 2], 200)
                    self.assertGreater(view_rgba[mid_v + 3], 240)
                    res_ru = analyze_ru40(sub["watch5.res"])["images"][1]
                    res_pix = sub["watch5.res"][int(res_ru["pix_offset"], 16) : int(res_ru["pix_offset"], 16) + int(res_ru["pix_size"])]
                    res_rgba = decode_ru40_rle_to_rgba(res_pix, 240, 240, 3)
                    mid_r = (120 * 240 + 120) * 4
                    self.assertGreater(res_rgba[mid_r + 2], 200)
                    self.assertGreater(res_rgba[mid_r + 3], 240)
            finally:
                httpd.shutdown()
                httpd.server_close()

    def test_live_battery_ring_and_orbital_sty_builders(self) -> None:
        # 1. WATCH3.sty safe in-place 128x24 top battery arch patch + 46-sprite ResFS build (zero node/reloc cloning)
        # Build a realistic synthetic WATCH3.sty matching exact tree_base=44, 18 parent, reloc table, and battery at split_rel
        hdr_w3 = bytearray(44)
        hdr_w3[0:8] = b"\x06\x94\x02\x34\x9f\x0c\xc3\x66"
        struct.pack_into("<I", hdr_w3, 8, 16)
        hdr_w3[16:24] = b"\x01\x01\x1c\x00\x00\x10\xff\xff"
        struct.pack_into("<I", hdr_w3, 24, 44)
        # Tree: 18 container (36B @ rel=0) + 08 battery ctrl (52B @ rel=36, split_rel=88) + 64B battery data (@ rel=88) + 20B tail data (@ rel=152)
        tree_w3 = bytearray(36 + 52 + 64 + 20)
        tree_w3[0:8] = b"\x18\x09\x01\x24\x00\xff\xff\xff"
        struct.pack_into("<II", tree_w3, 28, 0x04000098, 0x04000024)  # parent ref >= split_rel(88) -> reloc shifts it!
        ctrl_off = 36
        tree_w3[ctrl_off : ctrl_off + 12] = b"\x08\x00\x01\x34\x00\xff\xff\xff\x02\x20\x00\x04"
        struct.pack_into("<I", tree_w3, ctrl_off + 12, 0x04000058)  # 0x58 == 88
        tree_w3[ctrl_off + 16 : ctrl_off + 24] = b"battery\x00"
        struct.pack_into("<IIII", tree_w3, ctrl_off + 36, 0x0400007C, 0, 0x04000090, 0x04000094)
        data_off = 88
        tree_w3[data_off : data_off + 4] = b"\x01\x00\x00\xff"
        tree_w3[data_off + 4 : data_off + 50] = (
            b"\x94\x11\x00\x00\xf4\x01\x00\x00\x12\x04\x00\x00\x48\x02\x00\x00"
            b"\xff\xff\xff\x64\xff\xff\xff\xff\x00\x00\x00\x00\xff\xff\xff\x64"
            b"\x06\x00\x29\x00\x2a\x00\x2b\x00\x2c\x00\x2d\x00\x2e\x00"
        )
        old_relocs = [ctrl_off + 48, ctrl_off + 44, ctrl_off + 40, ctrl_off + 36, ctrl_off + 12, 28]
        rel_bytes = struct.pack(f"<{len(old_relocs)}H", *old_relocs)
        struct.pack_into("<IIH", hdr_w3, 0x1C, len(tree_w3) + len(rel_bytes), 44 + len(tree_w3), len(rel_bytes))
        struct.pack_into("<I", hdr_w3, 0x0C, len(tree_w3) + len(rel_bytes))
        w3_sty_sample = bytes(hdr_w3) + bytes(tree_w3) + rel_bytes

        patched_w3 = patch_watch3_sty_for_battery_ring(w3_sty_sample, x=56, y=4, w=128, h=24)
        self.assertEqual(len(patched_w3), len(w3_sty_sample))
        self.assertEqual(patched_w3[45], 9)  # Original 9-child tree preserved intact
        self.assertIn({"x": 56, "y": 4, "w": 128, "h": 24}, inspect_sty_widgets(patched_w3)["rects_240"])
        orig_rel_off = struct.unpack_from("<I", w3_sty_sample, 0x20)[0]
        self.assertEqual(patched_w3[orig_rel_off:], w3_sty_sample[orig_rel_off:])

        # Build 46-image RU40 matching WATCH3 (img#0=240x240 0x30, img#1..39 small, img#40..45 battery)
        pix_bg = encode_ru40_rle_blob(bytes(([8, 16, 32, 255] * 240) * 240), 240, 240, bpp=3, quantize_step=32)
        pix_sm = encode_ru40_rle_blob(bytes(([20, 40, 60, 255] * 8) * 4), 8, 4, bpp=3, quantize_step=32)
        n_imgs = 46
        desc_end = 0x3C + n_imgs * 20
        first_pix = desc_end + 0x400
        w3_res = bytearray(first_pix)
        w3_res[0:4] = b"RU40"
        struct.pack_into("<HHII", w3_res, 4, 0x0300, 1, 1, 0)
        struct.pack_into("<II", w3_res, 0x10, 0, 0x18)
        struct.pack_into("<IHH", w3_res, 0x18, 0x30, 1, 0x54)
        struct.pack_into("<II", w3_res, 0x20, 0, 0x3C)
        struct.pack_into("<HHIIII", w3_res, 0x28, n_imgs, 0x50, 0, 256, desc_end, 0x400)
        cur = first_pix
        for idx in range(n_imgs):
            doff = 0x3C + idx * 20
            bw, bh, bl = (240, 240, pix_bg) if idx == 0 else (8, 4, pix_sm)
            w3_res[doff + 4 : doff + 8] = bytes([0, 0, idx + 1, 0x30])
            struct.pack_into("<HHII", w3_res, doff + 8, bw, bh, len(bl), cur)
            struct.pack_into("<H", w3_res, doff + 2, crc16_xmodem(bl))
            struct.pack_into("<H", w3_res, doff, crc16_xmodem(bytes(w3_res[doff + 2 : doff + 20])))
            w3_res.extend(bl)
            cur += len(bl)
        tpl_w3 = pack_resfs_container(
            [
                ("index.idx", build_tidx_bytes(["watch3.sty", "watch3.res", "watch3.str", "watch3.view", "watch3.json"])),
                ("watch3.sty", w3_sty_sample),
                ("watch3.res", bytes(w3_res)),
                ("watch3.str", b"RU40\x00\x03\x01\x00"),
                ("watch3.view", pack_ru40_single(encode_ru40_rle_blob(bytes(([10, 20, 30, 255] * 8) * 4), 8, 4, bpp=3), 8, 4)),
                ("watch3.json", b'{"version_id":"W002"}'),
            ]
        )
        built_bat = build_custom_watchface_from_template(
            tpl_w3,
            bytes(([10, 25, 45, 255] * 240) * 240),
            prefix="watch4",
            anim_mode="live_battery_ring",
            quantize_step=16,
        )
        self.assertEqual(built_bat["anim_mode"], "live_battery_ring")
        self.assertEqual(built_bat["patched_sprites"], 7)
        bat_imgs = built_bat["analysis"]["subfiles"][2]["detail"]["images"]
        self.assertEqual(len(bat_imgs), 46)
        # All 6 top battery arch sprites fit cleanly in 128x24 (3072 px < watch UI_PIC hardware budget)
        for im in bat_imgs[40:46]:
            self.assertEqual((im["width"], im["height"]), (128, 24))
            self.assertLessEqual(im["width"] * im["height"], 3300)
        cont_b = parse_jieli_res_container(built_bat["bin"])
        sub_b = {f["name"]: built_bat["bin"][f["offset"] : f["offset"] + f["size"]] for f in cont_b["files"]}
        res_imgs = analyze_ru40(sub_b["watch4.res"])["images"]
        lvl0_meta, lvl5_meta = res_imgs[40], res_imgs[45]
        lvl0_pix = sub_b["watch4.res"][int(lvl0_meta["pix_offset"], 16) : int(lvl0_meta["pix_offset"], 16) + int(lvl0_meta["pix_size"])]
        lvl5_pix = sub_b["watch4.res"][int(lvl5_meta["pix_offset"], 16) : int(lvl5_meta["pix_offset"], 16) + int(lvl5_meta["pix_size"])]
        lvl0_rgba = decode_ru40_rle_to_rgba(lvl0_pix, 128, 24, 3)
        lvl5_rgba = decode_ru40_rle_to_rgba(lvl5_pix, 128, 24, 3)
        self.assertEqual(lvl5_rgba[3], 0)  # corner stays transparent
        self.assertGreater(max(lvl5_rgba[3::4]), 200)
        self.assertGreater(sum(lvl5_rgba[1::4]), sum(lvl0_rgba[1::4]))  # full emerald arch brighter than 1-bar low

        # 2. WATCH.sty 1-Hz rotating orbital scanner patch + 4-sprite sec_count=2 build
        w0_sty_sample = (
            b"\x01\xe0\x07\x28\x29\x0c\xc3\x66" + b"\x00" * 56
            + b"\x1b\x00\x01\x1c\x00\xff\xff\xff\x00\x6c\x00\x04\x20\x01\x00\x04\x03\x00\x25\x00\x78\x00\x78\x00"
            + b"\x19\x00\x01\x1c\x00\xff\xff\xff\x00\x64\x00\x04\xf8\x00\x00\x04\x04\x00\x00\x00\x78\x00\x78\x00"
            + b"\x1a\x00\x01\x1c\x00\xff\xff\xff\x00\x68\x00\x04\xd0\x00\x00\x04\x03\x00\x00\x00\x78\x00\x78\x00"
            + b"\x01\x00\x00\xff\x0b\x13\x00\x00\x2a\x07\x00\x00\xfa\x00\x00\x00\x5f\x0c\x00\x00\xff\xff\xff\x64" + b"\x00" * 12 + b"\x01\x00\x02\x00"
            + b"\x01\x00\x00\xff\xe2\x12\x00\x00\x9b\x09\x00\x00\x4e\x01\x00\x00\xee\x09\x00\x00\xff\xff\xff\x64" + b"\x00" * 12 + b"\x01\x00\x04\x00"
            + b"\x01\x00\x00\xff\x0b\x13\x00\x00\x59\x06\x00\x00\xfa\x00\x00\x00\x35\x13\x00\x00\xff\xff\xff\x64" + b"\x00" * 12 + b"\x01\x00\x03\x00"
        )
        patched_w0 = patch_watch_sty_for_orbital(w0_sty_sample, pivot_x=120, pivot_y=104, orbital_size=(34, 114), hide_hands=True)
        self.assertEqual(len(patched_w0), len(w0_sty_sample))
        self.assertIn({"x": 103, "y": 47, "w": 34, "h": 114}, inspect_sty_widgets(patched_w0)["rects_240"])
        self.assertIn(struct.pack("<HHHH", 17, 57, 120, 104), patched_w0)

        w0_res = bytearray(0x494)
        w0_res[0:4] = b"RU40"
        struct.pack_into("<HHII", w0_res, 4, 0x0300, 1, 2, 0)
        struct.pack_into("<II", w0_res, 0x10, 0, 0x20)
        struct.pack_into("<II", w0_res, 0x18, 1, 0)
        struct.pack_into("<II", w0_res, 0x20, 0x38, 0x00540001)
        struct.pack_into("<II", w0_res, 0x2C, 0x44, 0)
        struct.pack_into("<HHIIII", w0_res, 0x30, 4, 0x50, 0, 256, 0x94, 0x400)
        cur0 = 0x494
        specs0 = [(240, 240, 4, 0x20), (8, 10, 3, 0x30), (8, 10, 3, 0x30), (8, 10, 3, 0x30)]
        pix0_bg = encode_ru40_rle_blob(bytes(([8, 16, 32, 255] * 240) * 240), 240, 240, bpp=4, quantize_step=32)
        pix0_sm = encode_ru40_rle_blob(bytes(([200, 220, 255, 255] * 8) * 10), 8, 10, bpp=3, quantize_step=16)
        for idx, (sw, sh, _bpp, fmtb) in enumerate(specs0):
            doff = 0x44 + idx * 20
            bl = pix0_bg if idx == 0 else pix0_sm
            w0_res[doff + 4 : doff + 8] = bytes([0, 0, idx + 1, fmtb])
            struct.pack_into("<HHII", w0_res, doff + 8, sw, sh, len(bl), cur0)
            struct.pack_into("<H", w0_res, doff + 2, crc16_xmodem(bl))
            struct.pack_into("<H", w0_res, doff, crc16_xmodem(bytes(w0_res[doff + 2 : doff + 20])))
            w0_res.extend(bl)
            cur0 += len(bl)
        sec1_off0 = cur0
        struct.pack_into("<I", w0_res, 0x1C, sec1_off0)
        tr0 = bytearray(40)
        struct.pack_into("<I", tr0, 0, sec1_off0 + 16)
        w0_res.extend(tr0)
        tpl_w0 = pack_resfs_container(
            [
                ("index.idx", build_tidx_bytes(["watch.sty", "watch.res", "watch.str", "watch.view", "watch.json"])),
                ("watch.sty", w0_sty_sample),
                ("watch.res", bytes(w0_res)),
                ("watch.str", b"RU40\x00\x03\x01\x00"),
                ("watch.view", pack_ru40_single(encode_ru40_rle_blob(bytes(([8, 16, 32, 255] * 150) * 150), 150, 150, bpp=3, quantize_step=32), 150, 150)),
                ("watch.json", b'{"version_id":"W002"}'),
            ]
        )
        built_orb = build_custom_watchface_from_template(
            tpl_w0,
            bytes(([10, 25, 45, 255] * 240) * 240),
            prefix="watch4",
            anim_mode="rotating_orbital",
            hide_hands=True,
            quantize_step=16,
        )
        self.assertEqual(built_orb["anim_mode"], "rotating_orbital")
        self.assertEqual(built_orb["patched_sprites"], 4)
        orb_imgs = built_orb["analysis"]["subfiles"][2]["detail"]["images"]
        self.assertEqual((orb_imgs[2]["width"], orb_imgs[2]["height"]), (34, 114))
        self.assertEqual((orb_imgs[1]["width"], orb_imgs[1]["height"]), (4, 4))

    def test_analyze_wmem_bytes(self) -> None:
        buf = bytearray(64)
        struct.pack_into("<I", buf, 0, 2624)
        buf[4:8] = b"\xbb\x66\xaa\x55"
        buf[16:23] = b"/WATCH4"
        info = analyze_wmem_bytes(bytes(buf))
        self.assertEqual(info["size"], 64)
        self.assertEqual(info["declared_size"], 2624)
        self.assertEqual(info["magic_hex"], "BB 66 AA 55")
        self.assertEqual(info["nonzero_16b_rows"], 2)
        self.assertIn("/WATCH4", info["strings"])

    def test_wide_120_continuous_rail_and_gray_trail(self) -> None:
        self.assertEqual(compute_arch_bounds(60), (56, 4, 128, 24))
        ax, ay, aw, ah = compute_arch_bounds(120)
        self.assertEqual((ax, ay), (19, 3))
        self.assertGreaterEqual(aw, 200)
        self.assertGreaterEqual(ah, 60)

    def _build_mock_watch3_template(self) -> tuple[bytes, bytes, bytes]:
        """Build a realistic synthetic WATCH3.bin + its component .sty and .res for tests."""
        hdr_w3 = bytearray(44)
        hdr_w3[0:8] = b"\x06\x94\x02\x34\x9f\x0c\xc3\x66"
        struct.pack_into("<I", hdr_w3, 8, 16)
        hdr_w3[16:24] = b"\x01\x01\x1c\x00\x00\x10\xff\xff"
        struct.pack_into("<I", hdr_w3, 24, 44)

        tree_w3 = bytearray(36 + 52 + 64 + 20)
        tree_w3[0:8] = b"\x18\x09\x01\x24\x00\xff\xff\xff"
        struct.pack_into("<II", tree_w3, 28, 0x04000098, 0x04000024)
        ctrl_off = 36
        tree_w3[ctrl_off : ctrl_off + 12] = b"\x08\x00\x01\x34\x00\xff\xff\xff\x02\x20\x00\x04"
        struct.pack_into("<I", tree_w3, ctrl_off + 12, 0x04000058)
        tree_w3[ctrl_off + 16 : ctrl_off + 24] = b"battery\x00"
        struct.pack_into("<IIII", tree_w3, ctrl_off + 36, 0x0400007C, 0, 0x04000090, 0x04000094)

        data_off = 88
        tree_w3[data_off : data_off + 4] = b"\x01\x00\x00\xff"
        tree_w3[data_off + 4 : data_off + 50] = (
            b"\x94\x11\x00\x00\xf4\x01\x00\x00\x12\x04\x00\x00\x48\x02\x00\x00"
            b"\xff\xff\xff\x64\xff\xff\xff\xff\x00\x00\x00\x00\xff\xff\xff\x64"
            b"\x06\x00\x29\x00\x2a\x00\x2b\x00\x2c\x00\x2d\x00\x2e\x00"
        )
        tree_w3[data_off + 50 : data_off + 64] = b"\xff\xff\x00\x00\xff\xff\x00\x00\xff\xff\x00\x00\xff\xff"
        tree_w3[152:156] = b"\x01\x00\x00\xff"
        struct.pack_into("<I", tree_w3, 164, 0x0400009C)

        old_relocs = [164, ctrl_off + 48, ctrl_off + 44, ctrl_off + 36, ctrl_off + 12, 32, 28]
        rel_bytes = struct.pack(f"<{len(old_relocs)}H", *old_relocs)
        payload_len = len(tree_w3) + len(rel_bytes)
        struct.pack_into("<IIH", hdr_w3, 0x1C, payload_len, 44 + len(tree_w3), len(rel_bytes))
        struct.pack_into("<I", hdr_w3, 0x0C, payload_len)
        w3_sty = bytes(hdr_w3) + bytes(tree_w3) + rel_bytes

        n_imgs = 46
        desc_end = 0x3C + n_imgs * 20
        first_pix = desc_end + 0x400
        w3_res = bytearray(first_pix)
        w3_res[0:4] = b"RU40"
        struct.pack_into("<HHII", w3_res, 4, 0x0300, 1, 1, 0)
        struct.pack_into("<II", w3_res, 0x10, 0, 0x18)
        struct.pack_into("<IHH", w3_res, 0x18, 0x30, 1, 0x54)
        struct.pack_into("<II", w3_res, 0x20, 0, 0x3C)
        struct.pack_into("<HHIIII", w3_res, 0x28, n_imgs, 0x50, 0, 256, desc_end, 0x400)
        cur = first_pix
        pix_bg = encode_ru40_rle_blob(bytes(([0, 10, 20, 255] * 240) * 240), 240, 240, bpp=3, quantize_step=32)
        pix_sm = encode_ru40_rle_blob(bytes(([200, 200, 200, 255] * 8) * 4), 8, 4, bpp=3, quantize_step=16)
        for i in range(n_imgs):
            doff = 0x3C + i * 20
            sw, sh, bl = (240, 240, pix_bg) if i == 0 else (8, 4, pix_sm)
            w3_res[doff + 4 : doff + 8] = bytes([0, 0, i + 1, 0x30])
            struct.pack_into("<HHII", w3_res, doff + 8, sw, sh, len(bl), cur)
            struct.pack_into("<H", w3_res, doff + 2, crc16_xmodem(bl))
            struct.pack_into("<H", w3_res, doff, crc16_xmodem(bytes(w3_res[doff + 2 : doff + 20])))
            w3_res.extend(bl)
            cur += len(bl)
        tpl = pack_resfs_container(
            [
                ("index.idx", build_tidx_bytes(["watch3.sty", "watch3.res", "watch3.str", "watch3.view", "watch3.json"])),
                ("watch3.sty", w3_sty),
                ("watch3.res", bytes(w3_res)),
                ("watch3.str", b"RU40\x00\x03\x01\x00"),
                ("watch3.view", pack_ru40_single(encode_ru40_rle_blob(bytes(([0, 10, 20, 255] * 8) * 4), 8, 4, bpp=3), 8, 4)),
                ("watch3.json", b'{"version_id":"W002"}'),
            ]
        )
        return tpl, w3_sty, bytes(w3_res)

    def test_wide_120_continuous_rail_and_gray_trail(self) -> None:
        self.assertEqual(compute_arch_bounds(60), (56, 4, 128, 24))
        ax, ay, aw, ah = compute_arch_bounds(120)
        self.assertEqual((ax, ay), (19, 3))
        self.assertGreaterEqual(aw, 200)
        self.assertGreaterEqual(ah, 60)

        tpl, _w3_sty, _w3_res = self._build_mock_watch3_template()
        built = build_custom_watchface_from_template(
            tpl,
            bytes(([5, 12, 24, 255] * 240) * 240),
            prefix="watch4",
            anim_mode="live_battery_ring",
            bezel_span_deg=120,
            bezel_style="rail",
            quantize_step=16,
        )
        self.assertEqual(built["bezel_span_deg"], 120)
        self.assertEqual(built["bezel_style"], "rail")
        self.assertEqual(built["bezel_layers"], 6)
        cont = parse_jieli_res_container(built["bin"])
        sub = {f["name"]: built["bin"][f["offset"] : f["offset"] + f["size"]] for f in cont["files"]}
        self.assertIn({"x": ax, "y": ay, "w": aw, "h": ah}, inspect_sty_widgets(sub["watch4.sty"])["rects_240"])
        res_imgs = analyze_ru40(sub["watch4.res"])["images"]
        self.assertEqual((res_imgs[40]["width"], res_imgs[40]["height"]), (aw, ah))
        lvl0_pix = sub["watch4.res"][int(res_imgs[40]["pix_offset"], 16) : int(res_imgs[40]["pix_offset"], 16) + int(res_imgs[40]["pix_size"])]
        lvl5_pix = sub["watch4.res"][int(res_imgs[45]["pix_offset"], 16) : int(res_imgs[45]["pix_offset"], 16) + int(res_imgs[45]["pix_size"])]
        lvl0_rgba = decode_ru40_rle_to_rgba(lvl0_pix, aw, ah, 3)
        lvl5_rgba = decode_ru40_rle_to_rgba(lvl5_pix, aw, ah, 3)
        # lvl0 (1/6 lit) includes gray empty trail pixels on right half; lvl5 fills full cyan rail
        self.assertGreater(sum(lvl5_rgba[2::4]), sum(lvl0_rgba[2::4]))
        right_half_alpha = sum(lvl0_rgba[((y * aw + (aw * 3 // 4)) * 4) + 3] for y in range(ah))
        self.assertGreater(right_half_alpha, 0)

    def test_10_layer_spectrum_palette_and_reloc(self) -> None:
        self.assertEqual(len(BEZEL_10_LAYER_PALETTE), 10)
        tpl, w3_sty, _w3_res = self._build_mock_watch3_template()
        ax, ay, aw, ah = compute_arch_bounds(120)

        # 1. Verify .sty reloc expansion 6 -> 10 (+8B, updates headers, shifts rels >= 0x8A cleanly)
        sty10 = patch_watch3_sty_for_battery_ring(w3_sty, x=ax, y=ay, w=aw, h=ah, count=10)
        self.assertEqual(len(sty10), len(w3_sty) + 8)
        self.assertEqual(struct.unpack_from("<I", sty10, 0x0C)[0], len(sty10) - 44)
        self.assertEqual(struct.unpack_from("<I", sty10, 0x1C)[0], len(sty10) - 44)
        rel_off10 = struct.unpack_from("<I", sty10, 0x20)[0]
        self.assertEqual(rel_off10, struct.unpack_from("<I", w3_sty, 0x20)[0] + 8)
        rel10 = list(struct.unpack_from("<7H", sty10, rel_off10))
        self.assertEqual(rel10, [172, 84, 80, 72, 48, 32, 28])
        self.assertEqual(struct.unpack_from("<I", sty10, 44 + 28)[0], 0x040000A0)  # shifted +8
        self.assertEqual(struct.unpack_from("<I", sty10, 44 + 32)[0], 0x04000024)  # unchanged (< insert_rel)
        self.assertEqual(struct.unpack_from("<I", sty10, 44 + 48)[0], 0x04000058)  # battery data unchanged
        self.assertEqual(struct.unpack_from("<I", sty10, 44 + 72)[0], 0x0400007C)  # img list start unchanged
        self.assertEqual(struct.unpack_from("<I", sty10, 44 + 80)[0], 0x04000098)  # pt3 shifted +8
        self.assertEqual(struct.unpack_from("<I", sty10, 44 + 84)[0], 0x0400009C)  # pt4 shifted +8
        self.assertEqual(struct.unpack_from("<I", sty10, 44 + 172)[0], 0x040000A4)  # post-battery reloc & target shifted +8
        self.assertEqual(
            struct.unpack_from("<11H", sty10, 44 + 0x7C),
            (10, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F, 0x30, 0x31, 0x32),
        )

        # 2. Verify full 50-sprite ResFS build (rail + boxes) with 10 distinct layer colors & valid CRCs
        for style in ("rail", "boxes"):
            built10 = build_custom_watchface_from_template(
                tpl,
                bytes(([5, 12, 24, 255] * 240) * 240),
                prefix="watch4",
                anim_mode="live_battery_ring",
                bezel_span_deg=120,
                bezel_style=style,
                bezel_layers=10,
                quantize_step=16,
            )
            self.assertEqual(built10["bezel_layers"], 10)
            self.assertEqual(built10["patched_sprites"], 11)
            cont = parse_jieli_res_container(built10["bin"])
            sub = {f["name"]: built10["bin"][f["offset"] : f["offset"] + f["size"]] for f in cont["files"]}
            res_info = analyze_ru40(sub["watch4.res"])
            imgs = res_info["images"]
            self.assertEqual(struct.unpack_from("<H", sub["watch4.res"], 0x28)[0], 50)
            self.assertEqual(struct.unpack_from("<I", sub["watch4.res"], 0x34)[0], 0x3C + 50 * 20)
            self.assertEqual(len(imgs), 50)
            layer_sigs = set()
            for k in range(10):
                im = imgs[40 + k]
                self.assertEqual((im["width"], im["height"]), (aw, ah))
                self.assertEqual(im["crc_hdr_match"], "crc16_xmodem")
                self.assertEqual(im["crc_pix_match"], "crc16_xmodem")
                self.assertEqual(im["format_hex"], f"00 00 {41 + k:02X} 30")
                pix = sub["watch4.res"][int(im["pix_offset"], 16) : int(im["pix_offset"], 16) + int(im["pix_size"])]
                rgba = decode_ru40_rle_to_rgba(pix, aw, ah, 3)
                mean_rgb = tuple(
                    round(sum(rgba[p + c] for p in range(0, len(rgba), 4) if rgba[p + 3] > 200) / max(1, sum(1 for p in range(0, len(rgba), 4) if rgba[p + 3] > 200)) / 6)
                    for c in range(3)
                )
                layer_sigs.add(mean_rgb)
            self.assertEqual(len(layer_sigs), 10)

    def test_180_half_and_360_full_perimeter_10_layer(self) -> None:
        self.assertEqual(compute_arch_bounds(180), (3, 3, 234, 123))
        self.assertEqual(compute_arch_bounds(360), (3, 3, 234, 234))

        tpl, _w3_sty, _w3_res = self._build_mock_watch3_template()
        for span, style in ((180, "rail"), (360, "rail"), (360, "boxes")):
            ax, ay, aw, ah = compute_arch_bounds(span)
            built = build_custom_watchface_from_template(
                tpl,
                bytes(([5, 12, 24, 255] * 240) * 240),
                prefix="watch4",
                anim_mode="live_battery_ring",
                bezel_span_deg=span,
                bezel_style=style,
                bezel_layers=10,
                quantize_step=16,
            )
            self.assertEqual(built["bezel_span_deg"], span)
            self.assertEqual(built["bezel_layers"], 10)
            self.assertEqual(built["patched_sprites"], 11)
            cont = parse_jieli_res_container(built["bin"])
            sub = {f["name"]: built["bin"][f["offset"] : f["offset"] + f["size"]] for f in cont["files"]}
            self.assertIn({"x": ax, "y": ay, "w": aw, "h": ah}, inspect_sty_widgets(sub["watch4.sty"])["rects_240"])
            imgs = analyze_ru40(sub["watch4.res"])["images"]
            self.assertEqual(len(imgs), 50)
            for k in range(10):
                im = imgs[40 + k]
                self.assertEqual((im["width"], im["height"]), (aw, ah))
                self.assertEqual(im["crc_hdr_match"], "crc16_xmodem")
                self.assertEqual(im["crc_pix_match"], "crc16_xmodem")

            lvl0_rgba = decode_ru40_rle_to_rgba(
                sub["watch4.res"][int(imgs[40]["pix_offset"], 16) : int(imgs[40]["pix_offset"], 16) + int(imgs[40]["pix_size"])],
                aw,
                ah,
                3,
            )
            lvl9_rgba = decode_ru40_rle_to_rgba(
                sub["watch4.res"][int(imgs[49]["pix_offset"], 16) : int(imgs[49]["pix_offset"], 16) + int(imgs[49]["pix_size"])],
                aw,
                ah,
                3,
            )
            if span == 180:
                # 9/3-o'clock rounded cap extends past cy (y=121 -> py=118)
                cap_row_alpha = sum(lvl9_rgba[((121 - ay) * aw + px) * 4 + 3] for px in range(aw))
                self.assertGreater(cap_row_alpha, 0)
            else:
                # Full 360: bottom rim (198 deg -> x=85, y=225) shows gray empty trail on lvl0 and lit Violet on lvl9
                bot_mid_off = ((225 - ay) * aw + (85 - ax)) * 4
                self.assertGreater(lvl0_rgba[bot_mid_off + 3], 150)
                self.assertGreater(lvl9_rgba[bot_mid_off + 3], 220)
                self.assertGreater(lvl9_rgba[bot_mid_off + 2], lvl0_rgba[bot_mid_off + 2] + 60)

                # Left 9-o'clock rim (x=9, y=120) is lit on lvl9 (10/10) and only dim trail on lvl0 (1/10)
                left_off = ((120 - ay) * aw + (9 - ax)) * 4
                self.assertGreater(lvl9_rgba[left_off + 3], 220)
                self.assertLess(lvl0_rgba[left_off + 3], 230)
                # Verify slim beam does not bleed wide inside r=105.5 (x=14, y=120)
                inner_off = ((120 - ay) * aw + (14 - ax)) * 4
                self.assertEqual(lvl9_rgba[inner_off + 3], 0)

    def test_green_charge_suite_spectrum_and_vernier(self) -> None:
        self.assertEqual(len(BEZEL_10_GREEN_CHARGE_PALETTE), 10)
        for ca, cb, hx in BEZEL_10_GREEN_CHARGE_PALETTE:
            self.assertEqual(ca, (96, 240, 144))
            self.assertEqual(cb, (96, 240, 144))
            self.assertEqual(hx, "#60f090")
        self.assertEqual(green_charge_rgb_at(1), (96, 240, 144))
        self.assertEqual(green_charge_rgb_at(50), (96, 240, 144))
        self.assertEqual(green_charge_rgb_at(100), (96, 240, 144))

        tpl_w2 = self._build_mock_watch2_template()
        built_v = build_custom_watchface_from_template(
            tpl_w2,
            bytes(([5, 12, 24, 255] * 240) * 240),
            prefix="watch4",
            anim_mode="watch2_1pct_vernier",
            bezel_palette="green_charge",
            bezel_style="rail",
            quantize_step=16,
        )
        self.assertEqual(built_v["bezel_palette"], "green_charge")
        self.assertEqual(built_v["analysis"]["header_crc_self_match"], "crc16_xmodem")
        cont_v = parse_jieli_res_container(built_v["bin"])
        sub_v = {f["name"]: built_v["bin"][f["offset"] : f["offset"] + f["size"]] for f in cont_v["files"]}
        imgs_v = analyze_ru40(sub_v["watch4.res"])["images"]
        self.assertEqual(len(imgs_v), 68)

        def _dec_w2(img_idx: int) -> bytes:
            im = imgs_v[img_idx]
            pix = sub_v["watch4.res"][int(im["pix_offset"], 16) : int(im["pix_offset"], 16) + int(im["pix_size"])]
            return decode_ru40_rle_to_rgba(pix, 240, 240, 3)

        rgba_o1 = _dec_w2(46 + 1)
        rgba_o5 = _dec_w2(46 + 5)
        rgba_t0 = _dec_w2(56 + 0)
        rgba_t2 = _dec_w2(56 + 2)
        rgba_t5 = _dec_w2(56 + 5)
        rgba_t7 = _dec_w2(56 + 7)
        rgba_100 = _dec_w2(66)

        def _assert_pastel_green(buf: bytes, off: int) -> None:
            self.assertEqual(buf[off + 3], 255)
            self.assertGreaterEqual(buf[off], 90)
            self.assertLessEqual(buf[off], 128)
            self.assertGreaterEqual(buf[off + 1], 224)
            self.assertGreaterEqual(buf[off + 2], 140)
            self.assertLessEqual(buf[off + 2], 176)
            self.assertGreater(buf[off + 1], buf[off] + 100)
            self.assertGreater(buf[off + 1], buf[off + 2] + 60)

        p0 = (10 * 240 + 120) * 4
        p2 = (9 * 240 + 124) * 4
        p30 = (24 * 240 + 174) * 4
        p85 = (110 * 240 + 229) * 4
        p90 = (120 * 240 + 230) * 4
        p150 = (215 * 240 + 175) * 4
        p180 = (230 * 240 + 120) * 4
        p225 = (198 * 240 + 41) * 4
        p261 = (137 * 240 + 10) * 4
        p270 = (120 * 240 + 10) * 4
        p330 = (24 * 240 + 65) * 4

        # Same futuristic pastel charging green (#60F090) across 1%, 25%, 50%, 75%, and 100%
        self.assertEqual(rgba_t0[p2 + 3], 0)
        _assert_pastel_green(rgba_o1, p2)
        self.assertLessEqual(rgba_t0[p90 + 1], 64)

        self.assertEqual(rgba_t2[p85 + 3], 0)
        _assert_pastel_green(rgba_t2, p30)
        _assert_pastel_green(rgba_o5, p85)
        self.assertLessEqual(rgba_t2[p150 + 1], 64)

        for pt in (p30, p90, p150):
            _assert_pastel_green(rgba_t5, pt)
        self.assertLessEqual(rgba_t5[p225 + 1], 64)

        self.assertEqual(rgba_t7[p261 + 3], 0)
        _assert_pastel_green(rgba_t7, p90)
        _assert_pastel_green(rgba_o5, p261)

        for pt in (p0, p90, p180, p270, p330):
            _assert_pastel_green(rgba_100, pt)

        # Also verify live_battery_ring 10-layer mode with bezel_palette="green_charge" uses single #60F090
        tpl_w3, _w3_sty, _w3_res = self._build_mock_watch3_template()
        ax, ay, aw, ah = compute_arch_bounds(360)
        built3 = build_custom_watchface_from_template(
            tpl_w3,
            bytes(([5, 12, 24, 255] * 240) * 240),
            prefix="watch4",
            anim_mode="live_battery_ring",
            bezel_span_deg=360,
            bezel_style="boxes",
            bezel_layers=10,
            bezel_palette="green_charge",
            quantize_step=16,
        )
        self.assertEqual(built3["bezel_palette"], "green_charge")
        cont3 = parse_jieli_res_container(built3["bin"])
        sub3 = {f["name"]: built3["bin"][f["offset"] : f["offset"] + f["size"]] for f in cont3["files"]}
        imgs3 = analyze_ru40(sub3["watch4.res"])["images"]
        self.assertEqual(len(imgs3), 50)
        for k in (0, 9):
            im = imgs3[40 + k]
            pix = sub3["watch4.res"][int(im["pix_offset"], 16) : int(im["pix_offset"], 16) + int(im["pix_size"])]
            rgba = decode_ru40_rle_to_rgba(pix, aw, ah, 3)
            lit = [p for p in range(0, len(rgba), 4) if rgba[p + 3] > 200]
            self.assertGreater(len(lit), 0)
            mr = sum(rgba[p] for p in lit) / len(lit)
            mg = sum(rgba[p + 1] for p in lit) / len(lit)
            mb = sum(rgba[p + 2] for p in lit) / len(lit)
            self.assertGreaterEqual(mr, 88)
            self.assertLessEqual(mr, 125)
            self.assertGreaterEqual(mg, 224)
            self.assertGreaterEqual(mb, 136)
            self.assertLessEqual(mb, 170)

    def test_charge_probe_watch3_build_and_sty_layout(self) -> None:
        tpl, _w3_sty, _w3_res = self._build_mock_watch3_template()
        prog_events = []
        built = build_custom_watchface_from_template(
            tpl,
            bytes(([5, 12, 24, 255] * 240) * 240),
            prefix="watch4",
            anim_mode="charge_probe",
            quantize_step=16,
            progress_cb=lambda s, t, lbl: prog_events.append((s, t, lbl)),
        )
        self.assertEqual(built["anim_mode"], "charge_probe")
        self.assertEqual(built["analysis"]["header_crc_self_match"], "crc16_xmodem")
        self.assertEqual(prog_events[0][0], 0)
        self.assertEqual(prog_events[-1][0], prog_events[-1][1])

        cont = parse_jieli_res_container(built["bin"])
        sub = {f["name"]: built["bin"][f["offset"] : f["offset"] + f["size"]] for f in cont["files"]}
        sty = sub["watch4.sty"]
        self.assertEqual(sty[44 + 1], 18)  # 9 original children + 9 spliced UI_PIC probes

        # Validate reloc table integrity (strictly descending, 0x04xxxxxx targets inside [tree_base, rel_off))
        rel_off = struct.unpack_from("<I", sty, 0x20)[0]
        rel_sz = struct.unpack_from("<H", sty, 0x24)[0]
        self.assertEqual(rel_off + rel_sz, len(sty))
        rels = list(struct.unpack_from(f"<{rel_sz // 2}H", sty, rel_off))
        self.assertEqual(rels, sorted(rels, reverse=True))
        self.assertEqual(len(rels), len(set(rels)))
        for roff in rels:
            ptr_val = struct.unpack_from("<I", sty, 44 + roff)[0]
            self.assertEqual((ptr_val >> 24) & 0xFF, 0x04)
            target_abs = 44 + (ptr_val & 0x00FFFFFF)
            self.assertGreaterEqual(target_abs, 44)
            self.assertLess(target_abs, rel_off)

        # Exactly 1 'battery' UI_PIC remains (the 7-frame probe; original battery slot cleared -> 'none')
        self.assertEqual(sty.count(b"battery\x00"), 1)
        sty_info = inspect_sty_widgets(sty)
        self.assertIn({"x": 102, "y": 126, "w": 36, "h": 24}, sty_info["rects_240"])

        # Scan all 0x08 UI_PIC controls and verify exact inst_id, action, coords, and img_ids
        found_probes = {}
        pos = 44
        while pos + 52 <= rel_off:
            if sty[pos : pos + 4] == b"\x08\x00\x01\x34" and sty[pos + 9 : pos + 12] == b"\x20\x00\x04":
                act = sty[pos + 16 : pos + 24].split(b"\x00", 1)[0].decode("ascii", "replace")
                if act in {spec[0] for spec in CHARGE_PROBE_SPECS}:
                    dptr = 44 + (struct.unpack_from("<I", sty, pos + 12)[0] & 0x00FFFFFF)
                    lptr = 44 + (struct.unpack_from("<I", sty, pos + 36)[0] & 0x00FFFFFF)
                    cnt = struct.unpack_from("<H", sty, lptr)[0]
                    ids = struct.unpack_from(f"<{cnt}H", sty, lptr + 2)
                    xywh = tuple(round(v * 240 / 10000) for v in struct.unpack_from("<IIII", sty, dptr + 4))
                    found_probes[act] = (sty[pos + 8], xywh, ids)
                    pos += 52
                    continue
            pos += 1
        self.assertEqual(len(found_probes), len(CHARGE_PROBE_SPECS))
        for idx, (action, x, y, w, h, frames) in enumerate(CHARGE_PROBE_SPECS):
            inst_id, xywh, ids = found_probes[action]
            self.assertEqual(inst_id, 3 + idx)
            self.assertEqual(xywh, (x, y, w, h))
            if frames == 2:
                self.assertEqual(ids, (47, 48))
            else:
                self.assertEqual(ids, tuple(range(49, 56)))

        # Verify RU40 image inventory (46 base + 9 = 55) and decoded pixel colors
        imgs = analyze_ru40(sub["watch4.res"])["images"]
        self.assertEqual(len(imgs), 55)
        for slot_i in range(40, 46):
            self.assertEqual((imgs[slot_i]["width"], imgs[slot_i]["height"]), (4, 4))
            pix_b = sub["watch4.res"][int(imgs[slot_i]["pix_offset"], 16) : int(imgs[slot_i]["pix_offset"], 16) + int(imgs[slot_i]["pix_size"])]
            rgba_b = decode_ru40_rle_to_rgba(pix_b, 4, 4, 3)
            self.assertEqual(max(rgba_b[3::4]), 0)

        pix_red = sub["watch4.res"][int(imgs[46]["pix_offset"], 16) : int(imgs[46]["pix_offset"], 16) + int(imgs[46]["pix_size"])]
        rgba_red = decode_ru40_rle_to_rgba(pix_red, 22, 22, 3)
        c_off = (11 * 22 + 11) * 4
        self.assertGreaterEqual(rgba_red[c_off], 220)
        self.assertLess(rgba_red[c_off + 1], 90)

        pix_grn = sub["watch4.res"][int(imgs[47]["pix_offset"], 16) : int(imgs[47]["pix_offset"], 16) + int(imgs[47]["pix_size"])]
        rgba_grn = decode_ru40_rle_to_rgba(pix_grn, 22, 22, 3)
        self.assertGreaterEqual(rgba_grn[c_off + 1], 190)
        self.assertLess(rgba_grn[c_off], 60)

        pix_lime = sub["watch4.res"][int(imgs[54]["pix_offset"], 16) : int(imgs[54]["pix_offset"], 16) + int(imgs[54]["pix_size"])]
        rgba_lime = decode_ru40_rle_to_rgba(pix_lime, 36, 24, 3)
        c_bat = (12 * 36 + 18) * 4
        self.assertGreaterEqual(rgba_lime[c_bat + 1], 240)
        self.assertLess(rgba_lime[c_bat], 90)
        self.assertLess(rgba_lime[c_bat + 2], 50)

    def test_blue_alert_discharging_suite_thresholds(self) -> None:
        tpl, _w3_sty, _w3_res = self._build_mock_watch3_template()
        ax, ay, aw, ah = compute_arch_bounds(360)
        for style in ("rail", "boxes"):
            prog_events = []
            built = build_custom_watchface_from_template(
                tpl,
                bytes(([5, 12, 24, 255] * 240) * 240),
                prefix="watch4",
                anim_mode="live_battery_ring",
                bezel_span_deg=360,
                bezel_style=style,
                bezel_layers=10,
                bezel_palette="blue_alert",
                quantize_step=16,
                progress_cb=lambda s, t, lbl: prog_events.append((s, t, lbl)),
            )
            self.assertEqual(prog_events[0][0], 0)
            self.assertEqual(prog_events[-1][0], prog_events[-1][1])
            self.assertGreaterEqual(len(prog_events), 12)
            self.assertEqual(built["bezel_palette"], "blue_alert")
            self.assertEqual(built["bezel_layers"], 10)
            cont = parse_jieli_res_container(built["bin"])
            sub = {f["name"]: built["bin"][f["offset"] : f["offset"] + f["size"]] for f in cont["files"]}
            imgs = analyze_ru40(sub["watch4.res"])["images"]
            self.assertEqual(len(imgs), 50)
            if style == "boxes":
                means = []
                for k in range(10):
                    im = imgs[40 + k]
                    pix = sub["watch4.res"][int(im["pix_offset"], 16) : int(im["pix_offset"], 16) + int(im["pix_size"])]
                    rgba = decode_ru40_rle_to_rgba(pix, aw, ah, 3)
                    lit_offs = [p for p in range(0, len(rgba), 4) if rgba[p + 3] > 200]
                    self.assertGreater(len(lit_offs), 0)
                    mr = sum(rgba[p] for p in lit_offs) / len(lit_offs)
                    mg = sum(rgba[p + 1] for p in lit_offs) / len(lit_offs)
                    mb = sum(rgba[p + 2] for p in lit_offs) / len(lit_offs)
                    means.append((mr, mg, mb))
                # 0-10% (lvl 0) -> Critical Red
                self.assertGreater(means[0][0], means[0][1] + 100)
                self.assertGreater(means[0][0], means[0][2] + 100)
                # 11-20% (lvl 1) -> Orange (<20%)
                self.assertGreater(means[1][0], means[1][1] + 80)
                self.assertGreater(means[1][1], means[1][2] + 50)
                # 21-30% (lvl 2, covers <25%) -> Yellow
                self.assertGreater(means[2][0], 200)
                self.assertGreater(means[2][1], 180)
                self.assertLess(means[2][2], 100)
                # 31-100% (lvl 3..9) -> All Blue Suite
                for b_idx in range(3, 10):
                    mr, mg, mb = means[b_idx]
                    self.assertGreater(mb, mr + 120)
                    self.assertGreater(mb, mg + 30)

    def test_360_pill_bolt_and_rated_meter_live_palette(self) -> None:
        tpl, _w3_sty, _w3_res = self._build_mock_watch3_template()
        ax, ay, aw, ah = compute_arch_bounds(360)

        # 1. live_numeric=True: injects UI_NUMBER ('battery', '%d') into WATCH3.sty + leaves digit zone clean
        built_num = build_custom_watchface_from_template(
            tpl,
            bytes(([5, 12, 24, 255] * 240) * 240),
            prefix="watch4",
            anim_mode="live_battery_ring",
            bezel_span_deg=360,
            bezel_style="rail",
            bezel_layers=6,
            bezel_palette="blue_alert",
            live_numeric=True,
            quantize_step=16,
        )
        cont_num = parse_jieli_res_container(built_num["bin"])
        sub_num = {f["name"]: built_num["bin"][f["offset"] : f["offset"] + f["size"]] for f in cont_num["files"]}
        sty_info = inspect_sty_widgets(sub_num["watch4.sty"])
        self.assertIn("%d", sty_info["strings"])
        self.assertIn({"x": 74, "y": 143, "w": 28, "h": 17}, sty_info["rects_240"])
        self.assertEqual(sub_num["watch4.sty"][44 + 1], 10)  # 9 -> 10 container children

        imgs_num = analyze_ru40(sub_num["watch4.res"])["images"]
        bolt_off = ((151 - ay) * aw + (64 - ax)) * 4
        digit_zone_off = ((151 - ay) * aw + (86 - ax)) * 4
        sys_text_off = ((151 - ay) * aw + (145 - ax)) * 4
        pix5_num = sub_num["watch4.res"][int(imgs_num[45]["pix_offset"], 16) : int(imgs_num[45]["pix_offset"], 16) + int(imgs_num[45]["pix_size"])]
        rgba5_num = decode_ru40_rle_to_rgba(pix5_num, aw, ah, 3)
        self.assertGreater(rgba5_num[bolt_off + 3], 200)
        self.assertGreater(rgba5_num[bolt_off + 2], rgba5_num[bolt_off] + 100)
        self.assertEqual(rgba5_num[digit_zone_off + 3], 0)
        self.assertEqual(rgba5_num[sys_text_off + 3], 0)

        # 1b. 10-layer experimental + live_numeric=True composes cleanly (50 sprites + 10 container children)
        built10_num = build_custom_watchface_from_template(
            tpl,
            bytes(([5, 12, 24, 255] * 240) * 240),
            prefix="watch4",
            anim_mode="live_battery_ring",
            bezel_span_deg=360,
            bezel_style="rail",
            bezel_layers=10,
            bezel_palette="blue_alert",
            live_numeric=True,
            quantize_step=32,
        )
        cont10 = parse_jieli_res_container(built10_num["bin"])
        sub10 = {f["name"]: built10_num["bin"][f["offset"] : f["offset"] + f["size"]] for f in cont10["files"]}
        self.assertEqual(sub10["watch4.sty"][44 + 1], 10)
        self.assertIn("%d", inspect_sty_widgets(sub10["watch4.sty"])["strings"])
        self.assertEqual(len(analyze_ru40(sub10["watch4.res"])["images"]), 50)

        # 2. live_numeric=False: renders 6 rated charge bars in pill instead of %d overlay
        built = build_custom_watchface_from_template(
            tpl,
            bytes(([5, 12, 24, 255] * 240) * 240),
            prefix="watch4",
            anim_mode="live_battery_ring",
            bezel_span_deg=360,
            bezel_style="rail",
            bezel_layers=6,
            bezel_palette="blue_alert",
            live_numeric=False,
            quantize_step=16,
        )
        cont = parse_jieli_res_container(built["bin"])
        sub = {f["name"]: built["bin"][f["offset"] : f["offset"] + f["size"]] for f in cont["files"]}
        imgs = analyze_ru40(sub["watch4.res"])["images"]
        self.assertEqual(len(imgs), 46)

        last_bar_off = ((151 - ay) * aw + (108 - ax)) * 4

        pix0 = sub["watch4.res"][int(imgs[40]["pix_offset"], 16) : int(imgs[40]["pix_offset"], 16) + int(imgs[40]["pix_size"])]
        rgba0 = decode_ru40_rle_to_rgba(pix0, aw, ah, 3)
        self.assertGreater(rgba0[bolt_off + 3], 200)
        self.assertGreater(rgba0[bolt_off], rgba0[bolt_off + 2] + 100)
        self.assertLess(rgba0[last_bar_off + 3], 185)
        self.assertEqual(rgba0[sys_text_off + 3], 0)

        pix5 = sub["watch4.res"][int(imgs[45]["pix_offset"], 16) : int(imgs[45]["pix_offset"], 16) + int(imgs[45]["pix_size"])]
        rgba5 = decode_ru40_rle_to_rgba(pix5, aw, ah, 3)
        self.assertGreater(rgba5[bolt_off + 3], 200)
        self.assertGreater(rgba5[bolt_off + 2], rgba5[bolt_off] + 100)
        self.assertGreater(rgba5[last_bar_off + 3], 200)
        self.assertGreater(rgba5[last_bar_off + 2], rgba5[last_bar_off] + 100)
        self.assertEqual(rgba5[sys_text_off + 3], 0)

    def test_10_segment_calibrated_6_bucket_mapping(self) -> None:
        tpl, _w3_sty, _w3_res = self._build_mock_watch3_template()
        ax, ay, aw, ah = compute_arch_bounds(360)
        built = build_custom_watchface_from_template(
            tpl,
            bytes(([5, 12, 24, 255] * 240) * 240),
            prefix="watch4",
            anim_mode="live_battery_ring",
            bezel_span_deg=360,
            bezel_style="boxes",
            bezel_layers=6,
            bezel_segs=10,
            bezel_palette="blue_alert",
            live_numeric=True,
            quantize_step=16,
        )
        cont = parse_jieli_res_container(built["bin"])
        sub = {f["name"]: built["bin"][f["offset"] : f["offset"] + f["size"]] for f in cont["files"]}
        imgs = analyze_ru40(sub["watch4.res"])["images"]
        self.assertEqual(len(imgs), 46)

        # Left 9-o'clock rim (seg 8/10 at x=9, y=120): unlit on idx 0..3, lit Neon Blue on idx 4 (8/10) and idx 5 (10/10)
        left_off = ((120 - ay) * aw + (9 - ax)) * 4
        # Top-left 11-o'clock rim (seg 10/10 at x=85, y=15): unlit on idx 4 (8/10), lit Neon Blue on idx 5 (10/10 full!)
        top_left_off = ((15 - ay) * aw + (85 - ax)) * 4

        pix4 = sub["watch4.res"][int(imgs[44]["pix_offset"], 16) : int(imgs[44]["pix_offset"], 16) + int(imgs[44]["pix_size"])]
        rgba4 = decode_ru40_rle_to_rgba(pix4, aw, ah, 3)
        self.assertGreater(rgba4[left_off + 3], 200)
        self.assertGreater(rgba4[left_off + 2], rgba4[left_off] + 100)
        self.assertLess(rgba4[top_left_off + 3], 200)

        pix5 = sub["watch4.res"][int(imgs[45]["pix_offset"], 16) : int(imgs[45]["pix_offset"], 16) + int(imgs[45]["pix_size"])]
        rgba5 = decode_ru40_rle_to_rgba(pix5, aw, ah, 3)
        self.assertGreater(rgba5[top_left_off + 3], 200)
        self.assertGreater(rgba5[top_left_off + 2], rgba5[top_left_off] + 100)

    def test_progress_arc_sty_patch_and_resfs_build(self) -> None:
        tpl, _w3_sty, _w3_res = self._build_mock_watch3_template()
        built = build_custom_watchface_from_template(
            tpl,
            bytes(([5, 12, 24, 255] * 240) * 240),
            prefix="watch4",
            anim_mode="progress_arc",
            bezel_palette="blue_alert",
            live_numeric=True,
            quantize_step=16,
        )
        rep = built["analysis"]
        self.assertEqual(rep["header_crc_self_match"], "crc16_xmodem")
        cont = parse_jieli_res_container(built["bin"])
        sub = {f["name"]: built["bin"][f["offset"] : f["offset"] + f["size"]] for f in cont["files"]}
        sty = sub["watch4.sty"]
        self.assertEqual(sty[44 + 1], 11)  # 9 -> 11 children (+0x14 progress, +0x0F %d)
        # Sibling ctrls after 'battery' (rel 36, len 52 -> rel 88) must stay contiguous before data blocks
        self.assertEqual(sty[44 + 88], 0x0F)
        self.assertEqual(sty[44 + 88 + 3], 100)
        self.assertEqual(sty[44 + 188], 0x14)
        self.assertEqual(sty[44 + 188 + 3], 36)
        child15_rel = struct.unpack_from("<I", sty, 44 + 188 + 32)[0] & 0x00FFFFFF
        self.assertEqual(sty[44 + child15_rel : 44 + child15_rel + 12], b"\x15\x00\x01\x24\x00\xff\xff\xff\x00\x54\x00\x04")
        self.assertIn(b"\x14\x01\x01\x24\x00\xff\xff\xff\x00\x50\x00\x04", sty)
        self.assertIn(b"\x15\x00\x01\x24\x00\xff\xff\xff\x00\x54\x00\x04", sty)
        self.assertIn(b"\x00\x00\x68\x01", sty)  # 0..360 deg smooth arc
        imgs = analyze_ru40(sub["watch4.res"])["images"]
        self.assertEqual(len(imgs), 48)
        self.assertEqual((imgs[40]["width"], imgs[40]["height"]), (137, 25))
        self.assertEqual((imgs[46]["width"], imgs[46]["height"]), (228, 228))
        self.assertEqual((imgs[47]["width"], imgs[47]["height"]), (228, 228))

    def test_progress_arc_solo_clears_0x08_battery_and_omits_0x0f(self) -> None:
        tpl, _w3_sty, _w3_res = self._build_mock_watch3_template()
        built = build_custom_watchface_from_template(
            tpl,
            bytes(([5, 12, 24, 255] * 240) * 240),
            prefix="watch4",
            anim_mode="progress_arc_solo",
            bezel_palette="blue_alert",
            live_numeric=True,
            quantize_step=16,
        )
        cont = parse_jieli_res_container(built["bin"])
        sub = {f["name"]: built["bin"][f["offset"] : f["offset"] + f["size"]] for f in cont["files"]}
        sty = sub["watch4.sty"]
        self.assertEqual(sty[44 + 1], 10)  # Only 0x14 added; no 0x0F sibling
        self.assertEqual(sty[44 + 36 + 16 : 44 + 36 + 24], b"none\x00\x00\x00\x00")
        self.assertEqual(sty.count(b"battery\x00"), 1)
        self.assertEqual(sty[44 + 88], 0x14)
        self.assertNotIn(b"%d", sty)
        # Pg2 sprite-backed 0x14/0x15: data14[24:28]=47 (#47 track) & ctrl15 tail->01 00 30 00 (#48 ring)
        d14_rel = struct.unpack_from("<I", sty, 44 + 88 + 12)[0] & 0x00FFFFFF
        self.assertEqual(struct.unpack_from("<I", sty, 44 + d14_rel + 24)[0], 47)
        c15_rel = struct.unpack_from("<I", sty, 44 + 88 + 32)[0] & 0x00FFFFFF
        self.assertEqual(sty[44 + c15_rel + 26], 0x00)
        tail15_rel = struct.unpack_from("<I", sty, 44 + c15_rel + 32)[0] & 0x00FFFFFF
        self.assertEqual(sty[44 + tail15_rel : 44 + tail15_rel + 4], b"\x01\x00\x30\x00")
        imgs = analyze_ru40(sub["watch4.res"])["images"]
        self.assertEqual(len(imgs), 48)
        self.assertEqual((imgs[46]["width"], imgs[46]["height"]), (228, 228))
        self.assertEqual((imgs[47]["width"], imgs[47]["height"]), (228, 228))
        pix0 = sub["watch4.res"][int(imgs[40]["pix_offset"], 16) : int(imgs[40]["pix_offset"], 16) + int(imgs[40]["pix_size"])]
        rgba0 = decode_ru40_rle_to_rgba(pix0, 137, 25, 3)
        bolt_off = ((151 - 139) * 137 + (64 - 52)) * 4
        bar_off = ((151 - 139) * 137 + (92 - 52)) * 4
        self.assertGreater(rgba0[bolt_off + 3], 200)
        self.assertGreater(rgba0[bolt_off + 2], rgba0[bolt_off] + 100)
        self.assertEqual(rgba0[bar_off + 3], 0)

    def test_progress_arc_layout_under_0x03_and_watch2_1pct(self) -> None:
        tpl, _w3_sty, w3_res = self._build_mock_watch3_template()
        cont_tpl = parse_jieli_res_container(tpl)
        sub_tpl = {f["name"]: tpl[f["offset"] : f["offset"] + f["size"]] for f in cont_tpl["files"]}

        # Part A: Synthetic WATCH3.sty with explicit 0x03 Layout parent before 0x18 Watch
        hdr = bytearray(44)
        hdr[0:8] = b"\x06\x94\x02\x34\x9f\x0c\xc3\x66"
        struct.pack_into("<I", hdr, 8, 16)
        hdr[16:24] = b"\x01\x01\x1c\x00\x00\x10\xff\xff"
        struct.pack_into("<I", hdr, 24, 44)

        tree = bytearray(28 + 36 + 52 + 64 + 44)
        # 0x03 Layout @ rel 0 -> child 0x1C (28)
        tree[0:12] = b"\x03\x01\x01\x1c\x00\xff\xff\xff\x00\x0c\x00\x04"
        struct.pack_into("<IIII", tree, 12, 0x040000B4, 0x040000D8, 0x040000DC, 0x0400001C)
        # 0x18 Watch @ rel 28 -> child 0x40 (64)
        tree[28:40] = b"\x18\x09\x01\x24\x00\xff\xff\xff\x00\x60\x00\x04"
        struct.pack_into("<I", tree, 40, 0x040000B4)
        tree[44:52] = b"rtc\x00\x03\x00\x00\x00"
        struct.pack_into("<III", tree, 52, 0x040000D8, 0x040000DC, 0x04000040)
        # 0x08 Battery @ rel 64 -> dptr 0x74 (116)
        tree[64:76] = b"\x08\x00\x01\x34\x00\xff\xff\xff\x02\x20\x00\x04"
        struct.pack_into("<I", tree, 76, 0x04000074)
        tree[80:88] = b"battery\x00"
        struct.pack_into("<IIII", tree, 100, 0x04000098, 0, 0x040000AC, 0x040000B0)
        # data @ 116 (64B)
        tree[116:120] = b"\x01\x00\x00\xff"
        tree[120:166] = (
            b"\x94\x11\x00\x00\xf4\x01\x00\x00\x12\x04\x00\x00\x48\x02\x00\x00"
            b"\xff\xff\xff\x64\xff\xff\xff\xff\x00\x00\x00\x00\xff\xff\xff\x64"
            b"\x06\x00\x29\x00\x2a\x00\x2b\x00\x2c\x00\x2d\x00\x2e\x00"
        )
        tree[166:180] = b"\xff\xff\x00\x00\xff\xff\x00\x00\xff\xff\x00\x00\xff\xff"
        # container data @ 180 (0xB4, 44B)
        tree[180:184] = b"\x01\x00\x00\xff"
        tree[216:224] = b"\x00\x00\xff\xff\x00\x00\xff\xff"

        rels = [112, 108, 100, 76, 60, 56, 52, 40, 24, 20, 16, 12]
        rel_b = struct.pack(f"<{len(rels)}H", *rels)
        plen = len(tree) + len(rel_b)
        struct.pack_into("<IIH", hdr, 0x1C, plen, 44 + len(tree), len(rel_b))
        struct.pack_into("<I", hdr, 0x0C, plen)
        layout_tpl = pack_resfs_container(
            [
                ("index.idx", sub_tpl["index.idx"]),
                ("watch3.sty", bytes(hdr) + bytes(tree) + rel_b),
                ("watch3.res", w3_res),
                ("watch3.str", sub_tpl["watch3.str"]),
                ("watch3.view", sub_tpl["watch3.view"]),
                ("watch3.json", sub_tpl["watch3.json"]),
            ]
        )
        built_lay = build_custom_watchface_from_template(
            layout_tpl,
            bytes(([5, 12, 24, 255] * 240) * 240),
            prefix="watch4",
            anim_mode="progress_arc_layout",
            bezel_palette="blue_alert",
            quantize_step=16,
        )
        cont_lay = parse_jieli_res_container(built_lay["bin"])
        sub_lay = {f["name"]: built_lay["bin"][f["offset"] : f["offset"] + f["size"]] for f in cont_lay["files"]}
        sty_lay = sub_lay["watch4.sty"]
        self.assertEqual(sty_lay[44 + 1], 2)       # 0x03 Layout children 1 -> 2
        self.assertEqual(sty_lay[44 + 28 + 1], 9)  # 0x18 Watch child count untouched
        self.assertEqual(sty_lay[44 + 64], 0x14)   # 0x14 sits directly under 0x03 after 0x18
        c18_child = struct.unpack_from("<I", sty_lay, 44 + 60)[0] & 0x00FFFFFF
        self.assertEqual(c18_child, 100)           # 0x18's child relocated cleanly past 36B 0x14
        self.assertEqual(sty_lay[44 + 100 + 16 : 44 + 100 + 24], b"none\x00\x00\x00\x00")
        c15_lay = struct.unpack_from("<I", sty_lay, 44 + 64 + 32)[0] & 0x00FFFFFF
        self.assertEqual(sty_lay[44 + c15_lay + 26], 0xFF)  # Pg11 vector flg=0xFF
        self.assertEqual(struct.unpack_from("<I", sty_lay, 44 + c15_lay + 32)[0], 0)
        imgs_lay = analyze_ru40(sub_lay["watch4.res"])["images"]
        self.assertEqual(len(imgs_lay), 47)
        self.assertEqual((imgs_lay[46]["width"], imgs_lay[46]["height"]), (228, 228))

        # Part B: Native WATCH2.bin 0x0F battery %d relocation mode (watch2_live_1pct)
        hdr2 = bytearray(44)
        hdr2[0:8] = b"\x04\xcc\x02\x34\x94\x0c\xc3\x66"
        struct.pack_into("<I", hdr2, 8, 16)
        hdr2[16:24] = b"\x01\x01\x1c\x00\x00\x10\xff\xff"
        struct.pack_into("<I", hdr2, 24, 44)
        tree2 = bytearray(144)
        tree2[0:12] = b"\x0f\x00\x01\x64\x00\xff\xff\xff\x01\x3c\x00\x04"
        struct.pack_into("<I", tree2, 12, 0x04000064)
        tree2[16:28] = b"battery\x00%d\x00\x00"
        tree2[100:104] = b"\x01\x00\x00\xff"
        struct.pack_into("<IIII", tree2, 104, 1292, 2417, 2084, 875)  # (31, 58, 50, 21)
        tree2[120:124] = b"\xff\xff\xff\x64"
        rel2 = struct.pack("<H", 12)
        struct.pack_into("<IIH", hdr2, 0x1C, len(tree2) + len(rel2), 44 + len(tree2), len(rel2))
        struct.pack_into("<I", hdr2, 0x0C, len(tree2) + len(rel2))
        w2_sty = bytes(hdr2) + bytes(tree2) + rel2
        tpl_w2 = pack_resfs_container(
            [
                ("index.idx", build_tidx_bytes(["watch2.sty", "watch2.res", "watch2.str", "watch2.view", "watch2.json"])),
                ("watch2.sty", w2_sty),
                ("watch2.res", w3_res),
                ("watch2.str", sub_tpl["watch3.str"]),
                ("watch2.view", sub_tpl["watch3.view"]),
                ("watch2.json", b'{"version_id":"W002"}'),
            ]
        )
        built_w2 = build_custom_watchface_from_template(
            tpl_w2,
            bytes(([5, 12, 24, 255] * 240) * 240),
            prefix="watch4",
            anim_mode="watch2_live_1pct",
            quantize_step=16,
        )
        self.assertEqual(built_w2["analysis"]["header_crc_self_match"], "crc16_xmodem")
        cont_w2 = parse_jieli_res_container(built_w2["bin"])
        sub_w2 = {f["name"]: built_w2["bin"][f["offset"] : f["offset"] + f["size"]] for f in cont_w2["files"]}
        rects_w2 = inspect_sty_widgets(sub_w2["watch4.sty"])["rects_240"]
        self.assertIn({"x": 76, "y": 178, "w": 36, "h": 21}, rects_w2)

    def test_watch3_solo_num_and_watch2_10seg_ring(self) -> None:
        tpl, _w3_sty, w3_res = self._build_mock_watch3_template()
        built_num = build_custom_watchface_from_template(
            tpl,
            bytes(([5, 12, 24, 255] * 240) * 240),
            prefix="watch4",
            anim_mode="watch3_solo_num",
            quantize_step=16,
        )
        self.assertEqual(built_num["analysis"]["header_crc_self_match"], "crc16_xmodem")
        cont_num = parse_jieli_res_container(built_num["bin"])
        sub_num = {f["name"]: built_num["bin"][f["offset"] : f["offset"] + f["size"]] for f in cont_num["files"]}
        sty_num = sub_num["watch4.sty"]
        self.assertEqual(sty_num[44 + 1], 10)
        self.assertEqual(sty_num[44 + 36 + 16 : 44 + 36 + 24], b"none\x00\x00\x00\x00")
        self.assertEqual(sty_num.count(b"battery\x00"), 1)
        self.assertEqual(sty_num[44 + 88], 0x0F)
        self.assertIn(b"%d", sty_num)
        self.assertNotIn(b"\x14\x01\x01\x24", sty_num)

        cont_tpl = parse_jieli_res_container(tpl)
        sub_tpl = {f["name"]: tpl[f["offset"] : f["offset"] + f["size"]] for f in cont_tpl["files"]}
        hdr2 = bytearray(44)
        hdr2[0:8] = b"\x04\xcc\x02\x34\x94\x0c\xc3\x66"
        struct.pack_into("<I", hdr2, 8, 16)
        hdr2[16:24] = b"\x01\x01\x1c\x00\x00\x10\xff\xff"
        struct.pack_into("<I", hdr2, 24, 44)
        tree2 = bytearray(144)
        tree2[0:12] = b"\x0f\x00\x01\x64\x00\xff\xff\xff\x01\x3c\x00\x04"
        struct.pack_into("<I", tree2, 12, 0x04000064)
        tree2[16:28] = b"battery\x00%d\x00\x00"
        tree2[100:104] = b"\x01\x00\x00\xff"
        struct.pack_into("<IIII", tree2, 104, 1292, 2417, 2084, 875)
        rel2 = struct.pack("<H", 12)
        struct.pack_into("<IIH", hdr2, 0x1C, len(tree2) + len(rel2), 44 + len(tree2), len(rel2))
        struct.pack_into("<I", hdr2, 0x0C, len(tree2) + len(rel2))
        tpl_w2 = pack_resfs_container(
            [
                ("index.idx", build_tidx_bytes(["watch2.sty", "watch2.res", "watch2.str", "watch2.view", "watch2.json"])),
                ("watch2.sty", bytes(hdr2) + bytes(tree2) + rel2),
                ("watch2.res", w3_res),
                ("watch2.str", sub_tpl["watch3.str"]),
                ("watch2.view", sub_tpl["watch3.view"]),
                ("watch2.json", b'{"version_id":"W002"}'),
            ]
        )
        built_ring = build_custom_watchface_from_template(
            tpl_w2,
            bytes(([5, 12, 24, 255] * 240) * 240),
            prefix="watch4",
            anim_mode="watch2_10seg_ring",
            bezel_palette="blue_alert",
            bezel_style="rail",
            quantize_step=16,
        )
        self.assertEqual(built_ring["analysis"]["header_crc_self_match"], "crc16_xmodem")
        cont_r = parse_jieli_res_container(built_ring["bin"])
        sub_r = {f["name"]: built_ring["bin"][f["offset"] : f["offset"] + f["size"]] for f in cont_r["files"]}
        sty_r = sub_r["watch4.sty"]
        self.assertEqual(struct.unpack_from("<10H", sty_r, 44 + 48), tuple(range(47, 57)))
        self.assertEqual(sty_r[44 + 100], 0x00)
        self.assertEqual(struct.unpack_from("<IIII", sty_r, 44 + 104), (0, 0, 10000, 10000))
        imgs_r = analyze_ru40(sub_r["watch4.res"])["images"]
        self.assertEqual(len(imgs_r), 56)
        self.assertEqual((imgs_r[55]["width"], imgs_r[55]["height"]), (240, 240))
        left_off = (120 * 240 + 9) * 4
        pix2 = sub_r["watch4.res"][int(imgs_r[48]["pix_offset"], 16) : int(imgs_r[48]["pix_offset"], 16) + int(imgs_r[48]["pix_size"])]
        rgba2 = decode_ru40_rle_to_rgba(pix2, 240, 240, 3)
        pix9 = sub_r["watch4.res"][int(imgs_r[55]["pix_offset"], 16) : int(imgs_r[55]["pix_offset"], 16) + int(imgs_r[55]["pix_size"])]
        rgba9 = decode_ru40_rle_to_rgba(pix9, 240, 240, 3)
        self.assertGreater(rgba9[left_off + 3], 200)
        self.assertGreater(rgba9[left_off + 2], rgba9[left_off] + 100)
        self.assertGreater(rgba2[left_off + 3], 150)
        self.assertLess(rgba2[left_off + 2] - rgba2[left_off], 60)

    def _build_mock_watch2_template(self) -> bytes:
        tpl, _w3_sty, w3_res = self._build_mock_watch3_template()
        cont_tpl = parse_jieli_res_container(tpl)
        sub_tpl = {f["name"]: tpl[f["offset"] : f["offset"] + f["size"]] for f in cont_tpl["files"]}
        hdr2 = bytearray(44)
        hdr2[0:8] = b"\x04\xcc\x02\x34\x94\x0c\xc3\x66"
        struct.pack_into("<I", hdr2, 8, 16)
        hdr2[16:24] = b"\x01\x01\x1c\x00\x00\x10\xff\xff"
        struct.pack_into("<I", hdr2, 24, 44)
        tree2 = bytearray(180)
        tree2[0:12] = b"\x18\x09\x01\x24\x00\xff\xff\xff\x00\x60\x00\x04"
        tree2[16:20] = b"rtc\x00"
        struct.pack_into("<I", tree2, 32, 0x04000024)
        tree2[36:48] = b"\x0f\x00\x01\x64\x00\xff\xff\xff\x01\x3c\x00\x04"
        struct.pack_into("<I", tree2, 48, 0x04000000 | 136)
        tree2[52:64] = b"battery\x00%d\x00\x00"
        struct.pack_into("<I", tree2, 64, 3)
        struct.pack_into("<10H", tree2, 84, *range(12, 22))
        tree2[104:128] = b"\xff" * 24
        struct.pack_into("<II", tree2, 128, 0x04000000 | (136 + 36), 0x04000000 | (136 + 40))
        tree2[136:140] = b"\x01\x00\x00\xff"
        struct.pack_into("<IIII", tree2, 140, 1292, 2417, 2084, 875)
        tree2[156:172] = b"\xff\xff\xff\x64\xff\xff\xff\xff\x00\x00\x00\x00\xff\xff\xff\x64"
        tree2[172:180] = b"\x00\x00\xff\xff\x00\x00\xff\xff"
        rel2 = struct.pack("<4H", 132, 128, 48, 32)
        struct.pack_into("<IIH", hdr2, 0x1C, len(tree2) + len(rel2), 44 + len(tree2), len(rel2))
        struct.pack_into("<I", hdr2, 0x0C, len(tree2) + len(rel2))
        return pack_resfs_container(
            [
                ("index.idx", build_tidx_bytes(["watch2.sty", "watch2.res", "watch2.str", "watch2.view", "watch2.json"])),
                ("watch2.sty", bytes(hdr2) + bytes(tree2) + rel2),
                ("watch2.res", w3_res),
                ("watch2.str", sub_tpl["watch3.str"]),
                ("watch2.view", sub_tpl["watch3.view"]),
                ("watch2.json", b'{"version_id":"W002"}'),
            ]
        )

    def test_watch2_1pct_probe_multi_0x0f_and_relocs(self) -> None:
        tpl_w2 = self._build_mock_watch2_template()
        built_probe = build_custom_watchface_from_template(
            tpl_w2,
            bytes(([5, 12, 24, 255] * 240) * 240),
            prefix="watch4",
            anim_mode="watch2_1pct_probe",
            quantize_step=16,
        )
        self.assertEqual(built_probe["analysis"]["header_crc_self_match"], "crc16_xmodem")
        cont_p = parse_jieli_res_container(built_probe["bin"])
        sub_p = {f["name"]: built_probe["bin"][f["offset"] : f["offset"] + f["size"]] for f in cont_p["files"]}
        sty_p = sub_p["watch4.sty"]
        self.assertEqual(sty_p[44 + 1], 12)
        self.assertEqual(sty_p.count(b"battery\x00"), 4)
        self.assertIn(b"%3d\x00", sty_p)
        for slot_i, (exp_inst, exp_align, exp_fmt, exp_xywh) in enumerate(
            [
                (1, 0x00, b"%d\x00\x00", (24, 58, 36, 21)),
                (2, 0x01, b"%3d\x00", (66, 58, 36, 21)),
                (3, 0x02, b"%d\x00\x00", (108, 58, 36, 21)),
                (4, 0x02, b"%d\x00\x00", (0, 0, 240, 240)),
            ]
        ):
            ctrl_off = 44 + 36 + slot_i * 100
            self.assertEqual(sty_p[ctrl_off], 0x0F)
            self.assertEqual(sty_p[ctrl_off + 8], exp_inst)
            self.assertEqual(sty_p[ctrl_off + 24 : ctrl_off + 28], exp_fmt)
            dptr = struct.unpack_from("<I", sty_p, ctrl_off + 12)[0] & 0x00FFFFFF
            d_abs = 44 + dptr
            self.assertEqual(sty_p[d_abs], exp_align)
            exp_norm = tuple(round(v * 10000 / 240) for v in exp_xywh)
            self.assertEqual(struct.unpack_from("<IIII", sty_p, d_abs + 4), exp_norm)
            if slot_i == 3:
                self.assertEqual(struct.unpack_from("<10H", sty_p, ctrl_off + 48), tuple(range(47, 57)))
            else:
                self.assertEqual(struct.unpack_from("<10H", sty_p, ctrl_off + 48), tuple(range(12, 22)))

        imgs_p = analyze_ru40(sub_p["watch4.res"])["images"]
        self.assertEqual(len(imgs_p), 56)
        pix0 = sub_p["watch4.res"][int(imgs_p[46]["pix_offset"], 16) : int(imgs_p[46]["pix_offset"], 16) + int(imgs_p[46]["pix_size"])]
        rgba0 = decode_ru40_rle_to_rgba(pix0, 240, 240, 3)
        pix5 = sub_p["watch4.res"][int(imgs_p[51]["pix_offset"], 16) : int(imgs_p[51]["pix_offset"], 16) + int(imgs_p[51]["pix_size"])]
        rgba5 = decode_ru40_rle_to_rgba(pix5, 240, 240, 3)
        s0_off = (14 * 240 + 154) * 4
        s5_off = (225 * 240 + 85) * 4
        self.assertGreater(rgba0[s0_off + 2], 200)
        self.assertLess(rgba0[s5_off + 2] - rgba0[s5_off], 50)
        self.assertGreater(rgba5[s5_off], 180)
        self.assertLess(rgba5[s0_off + 2] - rgba5[s0_off], 50)

    def test_watch2_1pct_vernier_dual_layer_1pct(self) -> None:
        tpl_w2 = self._build_mock_watch2_template()
        built_v = build_custom_watchface_from_template(
            tpl_w2,
            bytes(([5, 12, 24, 255] * 240) * 240),
            prefix="watch4",
            anim_mode="watch2_1pct_vernier",
            bezel_palette="blue_alert",
            bezel_style="rail",
            quantize_step=16,
        )
        self.assertEqual(built_v["analysis"]["header_crc_self_match"], "crc16_xmodem")
        cont_v = parse_jieli_res_container(built_v["bin"])
        sub_v = {f["name"]: built_v["bin"][f["offset"] : f["offset"] + f["size"]] for f in cont_v["files"]}
        sty_v = sub_v["watch4.sty"]
        self.assertEqual(sty_v[44 + 1], 12)
        self.assertEqual(sty_v.count(b"battery\x00"), 4)
        for slot_i, (exp_inst, exp_align, exp_fmt, exp_xywh, exp_ids) in enumerate(
            [
                (1, 0x01, b"%d\x00\x00", (76, 178, 36, 21), tuple(range(12, 22))),
                (2, 0x02, b"%02d", (0, 0, 240, 240), tuple(range(47, 57))),
                (3, 0x00, b"%02d", (0, 0, 240, 240), tuple(range(57, 67))),
                (4, 0x02, b"%d\x00\x00", (0, 0, 720, 240), (68, 67, 68, 68, 68, 68, 68, 68, 68, 68)),
            ]
        ):
            ctrl_off = 44 + 36 + slot_i * 100
            self.assertEqual(sty_v[ctrl_off], 0x0F)
            self.assertEqual(sty_v[ctrl_off + 8], exp_inst)
            self.assertEqual(sty_v[ctrl_off + 24 : ctrl_off + 28], exp_fmt)
            if slot_i >= 1:
                self.assertEqual(sty_v[ctrl_off + 24 : ctrl_off + 32], exp_fmt.ljust(8, b"\x00"))
            self.assertEqual(struct.unpack_from("<10H", sty_v, ctrl_off + 48), exp_ids)
            dptr = struct.unpack_from("<I", sty_v, ctrl_off + 12)[0] & 0x00FFFFFF
            d_abs = 44 + dptr
            self.assertEqual(sty_v[d_abs], exp_align)
            exp_norm = tuple(round(v * 10000 / 240) for v in exp_xywh)
            self.assertEqual(struct.unpack_from("<iiii", sty_v, d_abs + 4), exp_norm)

        imgs_v = analyze_ru40(sub_v["watch4.res"])["images"]
        self.assertEqual(len(imgs_v), 68)

        def _dec(img_idx: int) -> bytes:
            im = imgs_v[img_idx]
            pix = sub_v["watch4.res"][int(im["pix_offset"], 16) : int(im["pix_offset"], 16) + int(im["pix_size"])]
            return decode_ru40_rle_to_rgba(pix, 240, 240, 3)

        rgba_o5 = _dec(46 + 5)   # bottom ONES='5'
        rgba_o7 = _dec(46 + 7)   # bottom ONES='7' (for 17% parity check)
        rgba_t6 = _dec(56 + 6)   # top TENS='6' mask
        rgba_t1 = _dec(56 + 1)   # top TENS='1' mask (Orange)
        rgba_100 = _dec(66)      # 100% 360-deg Neon Cyan cap (img#67)
        rgba_blk = _dec(67)      # blank transparent sprite (img#68)
        self.assertEqual(max(rgba_blk[3::4]), 0)
        for pt in (
            (10 * 240 + 120) * 4,    # 0deg top
            (120 * 240 + 230) * 4,   # 90deg right
            (230 * 240 + 120) * 4,   # 180deg bottom
            (120 * 240 + 10) * 4,    # 270deg left
            (24 * 240 + 65) * 4,     # ~330deg upper-left
        ):
            self.assertEqual(rgba_100[pt + 3], 255)
            self.assertGreater(rgba_100[pt + 2], rgba_100[pt] + 140)

        # At 90deg (3:00): TENS=6 passed sector is opaque Neon Blue
        p90 = (120 * 240 + 230) * 4
        self.assertEqual(rgba_t6[p90 + 3], 255)
        self.assertGreater(rgba_t6[p90 + 2], rgba_t6[p90] + 150)

        # Inside 216..252deg window: TENS=6 is transparent; ONES=5 lights 225deg bright & 245deg equal-width muted track
        p225 = (198 * 240 + 41) * 4
        p245 = (166 * 240 + 19) * 4
        self.assertEqual(rgba_t6[p225 + 3], 0)
        self.assertEqual(rgba_t6[p245 + 3], 0)
        self.assertEqual(rgba_o5[p245 + 3], 255)
        self.assertGreater(rgba_o5[p225 + 2], rgba_o5[p225] + 120)
        self.assertLess(rgba_o5[p245 + 2], 140)
        self.assertGreater(rgba_o5[p225 + 2] - rgba_o5[p245 + 2], 100)

        # At 261deg (future sector 252..288deg): TENS=6 hides ONES=5 with identical muted track pixels
        p261 = (137 * 240 + 10) * 4
        self.assertGreater(rgba_o5[p261 + 2], rgba_o5[p261] + 120)
        self.assertEqual(rgba_t6[p261 + 3], 255)
        self.assertEqual(list(rgba_t6[p261 : p261 + 4]), list(rgba_o5[p245 : p245 + 4]))

        # At 17%: active Orange (30deg) + outer track wall (p30_wall) + identical muted amber track at 68deg vs 76deg
        p30 = (24 * 240 + 174) * 4
        p30_wall = (23 * 240 + 175) * 4
        p68 = (78 * 240 + 222) * 4
        p76 = (93 * 240 + 227) * 4
        self.assertEqual(rgba_t1[p30 + 3], 255)
        self.assertGreater(rgba_t1[p30], rgba_t1[p30 + 2] + 90)
        self.assertGreater(rgba_t1[p30_wall], 40)
        self.assertGreater(rgba_t1[p30] - rgba_t1[p30_wall], 40)
        self.assertEqual(rgba_o7[p68 + 3], 255)
        self.assertEqual(rgba_t1[p76 + 3], 255)
        self.assertEqual(list(rgba_o7[p68 : p68 + 4]), list(rgba_t1[p76 : p76 + 4]))
        self.assertGreater(rgba_t1[p30] - rgba_t1[p76], 90)

    def test_watch5_green_charge_vernier_slot_build(self) -> None:
        tpl_w2 = self._build_mock_watch2_template()
        built_w5 = build_custom_watchface_from_template(
            tpl_w2,
            bytes(([5, 12, 24, 255] * 240) * 240),
            prefix="watch5",
            anim_mode="watch2_1pct_vernier",
            bezel_palette="green_charge",
            bezel_style="rail",
            quantize_step=16,
        )
        self.assertEqual(built_w5["anim_mode"], "watch2_1pct_vernier")
        self.assertEqual(built_w5["bezel_palette"], "green_charge")
        self.assertEqual(built_w5["analysis"]["header_crc_self_match"], "crc16_xmodem")
        cont = parse_jieli_res_container(built_w5["bin"])
        names = [f["name"] for f in cont["files"]]
        self.assertEqual(names, ["index.idx", "watch5.sty", "watch5.res", "watch5.str", "watch5.view", "watch5.json"])
        sub = {f["name"]: built_w5["bin"][f["offset"] : f["offset"] + f["size"]] for f in cont["files"]}
        sty = sub["watch5.sty"]
        self.assertEqual(sty[44 + 1], 12)  # safe 9 base + 3 Vernier only
        rel_off = struct.unpack_from("<I", sty, 0x20)[0]
        for slot_i in range(4):
            ctrl_off = 44 + 36 + slot_i * 100
            self.assertEqual((struct.unpack_from("<I", sty, ctrl_off + 8)[0] >> 24) & 0xFF, 0x04)
            self.assertLess(ctrl_off + 100, rel_off)
        imgs = analyze_ru40(sub["watch5.res"])["images"]
        pix_100 = sub["watch5.res"][int(imgs[66]["pix_offset"], 16) : int(imgs[66]["pix_offset"], 16) + int(imgs[66]["pix_size"])]
        rgba_100 = decode_ru40_rle_to_rgba(pix_100, 240, 240, 3)
        pt = (10 * 240 + 120) * 4
        self.assertEqual(rgba_100[pt + 3], 255)
        self.assertGreaterEqual(rgba_100[pt + 1], 220)
        self.assertLess(rgba_100[pt], 120)

    def test_rcsp_rtc_time_sync_and_observed_sys_auto_update(self) -> None:
        dt = datetime(2026, 12, 15, 19, 40, 30)
        set_be = encode_rcsp_set_rtc_time(dt, func=0x02, year_endian="big", sn=0x12)
        dec_be = decode_rcsp_frame(set_be)
        self.assertTrue(dec_be["matched"])
        self.assertEqual(dec_be["opcode"], 0x08)
        self.assertEqual(dec_be["func"], 0x02)
        self.assertEqual(dec_be["rtc_time"]["iso"], "2026-12-15 19:40:30")
        self.assertEqual(dec_be["rtc_time"]["endian"], "big")

        set_le = encode_rcsp_set_rtc_time(dt, func=0x00, year_endian="little", sn=0x13)
        dec_le = decode_rcsp_frame(set_le)
        self.assertEqual(dec_le["func"], 0x00)
        self.assertEqual(dec_le["rtc_time"]["iso"], "2026-12-15 19:40:30")
        self.assertEqual(dec_le["rtc_time"]["endian"], "little")

        get_rtc = encode_rcsp_get_sys_info(func=0x02, mask=0x00000007, sn=0x14)
        dec_get = decode_rcsp_frame(get_rtc)
        self.assertEqual(dec_get["opcode"], 0x07)
        self.assertEqual(dec_get["func"], 0x02)
        self.assertEqual(dec_get["mask_hex"], "00000007")

        # Synthetic RCSP 0x09 unsolicited SYS_INFO_AUTO_UPDATE MAC frame
        obs_mac = decode_rcsp_frame(bytes.fromhex("FE DC BA 80 09 00 0B 4D FF 08 0A 00 AA BB CC 11 22 33 EF"))
        self.assertEqual(obs_mac["opcode"], 0x09)
        self.assertEqual(obs_mac["func"], 0xFF)
        self.assertEqual(obs_mac["mac"], "AA:BB:CC:11:22:33")

        # KaHa TX command decoding
        k_ping = decode_kaha_response(parse_hex_bytes("00 02 04 00"))
        self.assertEqual(k_ping["op_name"], "ConnectPing")
        k_face = decode_kaha_response(parse_hex_bytes("02 8F 06 00 89 20"))
        self.assertEqual(k_face["op_name"], "SetCurrentWatchFace")
        self.assertEqual(k_face["target_watchface_id"], 8329)

    def test_telemetry_decoder_and_persistent_jsonl_store(self) -> None:
        hr8 = parse_sig_heart_rate(bytes([0x06, 78]))
        self.assertEqual(hr8["heart_rate_bpm"], 78)
        self.assertEqual(hr8["sensor_contact"], "skin_contact")

        hr16 = parse_sig_heart_rate(bytes([0x17, 0x7C, 0x00, 0x00, 0x04]))
        self.assertEqual(hr16["heart_rate_bpm"], 124)
        self.assertEqual(hr16["rr_intervals_ms"], [1000.0])

        bat_pkt = decode_ble_telemetry_packet("Watch -> Phone", "00002a19-0000-1000-8000-00805f9b34fb", b"\x40")
        self.assertEqual(bat_pkt["fields"]["watch.battery_pct"], "64%")

        hr_pkt = decode_ble_telemetry_packet("Watch -> Phone", "00002a37-0000-1000-8000-00805f9b34fb", bytes([0x06, 72]))
        self.assertEqual(hr_pkt["fields"]["health.heart_rate_bpm"], "72 bpm (skin_contact)")

        with tempfile.TemporaryDirectory() as tmpdir:
            cap_dir = Path(tmpdir) / "captures"
            store = TelemetryStore(cap_dir)
            store.record_event({
                "direction": "Phone -> Watch",
                "uuid": "0000ae01-0000-1000-8000-00805f9b34fb",
                "hex": format_hex(encode_rcsp_set_rtc_time(datetime(2026, 12, 15, 20, 0, 0), sn=9)),
            })
            store.record_event({
                "direction": "Watch -> Phone",
                "uuid": "00002a37-0000-1000-8000-00805f9b34fb",
                "hex": "06 48",
            })
            snap1 = store.get_snapshot()
            self.assertEqual(snap1["counters"]["tx"], 1)
            self.assertEqual(snap1["counters"]["rx"], 1)
            self.assertEqual(len(snap1["metrics"]), len(DEFAULT_TELEMETRY_CATALOG))

            # Reload from persistent telemetry_log.jsonl & telemetry_state.json
            reloaded = TelemetryStore(cap_dir)
            snap2 = reloaded.get_snapshot()
            self.assertEqual(snap2["seq"], 2)
            self.assertEqual(snap2["summary"]["heart_rate_bpm"], "72 bpm (skin_contact)")
            self.assertEqual(len(snap2["events"]), 2)
            _ctype, fname, csv_bytes = reloaded.export_data("csv")
            self.assertEqual(fname, "telemetry_log.csv")
            self.assertIn("2026-12-15 20:00:00", csv_bytes.decode("utf-8"))

    def test_dual_switcher_hardening_and_mono_green_theme(self) -> None:
        html = (Path(__file__).resolve().parents[1] / "web" / "index.html").read_text(encoding="utf-8")
        # 1. Deadlock-free pending switch queue + flush in poll finally
        self.assertIn("dualChargePendingSwitch", html)
        self.assertIn("function requestOrQueueDualSwitch(", html)
        self.assertIn("function flushPendingDualSwitch()", html)
        # 2. Active-slot sync/verify + persistence + new buttons
        self.assertIn("function syncDualActiveSlot(", html)
        self.assertIn("btnDualSyncActive", html)
        self.assertIn("btnDualClearRule", html)
        self.assertIn("boat_lab_dual_rule", html)
        self.assertIn("boat_lab_dual_target", html)
        self.assertIn("boat_lab_dual_auto", html)
        self.assertIn("dualChargeCooldownMs", html)
        self.assertIn("evaluateDualChargeSignals({ batNum: rcspBatNum, op: 0x03, tlvs: tlvs03 })", html)
        self.assertIn("evaluateDualChargeSignals({ op: 0x07, func: state.dualChargeLast07Func, tlvs })", html)
        self.assertIn("dualChargeDeploying", html)
        self.assertIn("Charging → /WATCH3 Mono Green", html)
        self.assertIn("const nonVolatile = diffs.filter((d) => !isVolatile(d));", html)
        self.assertIn("WATCH([3-9]|[1-9]\\d+)", html)
        # 3. Full Charging Mono Green (#60F090) theme tokens + quick toggle + % chips
        self.assertIn("const isMonoGreen = (opts.bezelPalette || \"blue_alert\") === \"green_charge\";", html)
        self.assertIn("btnWfQuickBlue", html)
        self.assertIn("btnWfQuickMonoGreen", html)
        self.assertIn("wf-pct-chip", html)
        self.assertIn("#072417", html)
        self.assertIn("#bbf7d0", html)
        self.assertIn("applyStudioThemePreset", html)


if __name__ == "__main__":
    unittest.main()
