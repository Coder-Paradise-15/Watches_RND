"""Command-line interface for Termux and desktop terminals."""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path
from typing import List, Optional

from .btsnoop import (
    extract_att_events,
    parse_capture_bytes,
    records_to_btsnoop_bytes,
    summarize_att_handles,
)
from .jieli_wf import (
    _printable_strings,
    analyze_flash_dir,
    analyze_ru40,
    inspect_sty_widgets,
    parse_jieli_res_container,
)
from .mock_watch import MockLunarDiscoveryWatch
from .protocol import diff_packets, inspect_packet, parse_hex_bytes
from .server import serve


def _cmd_decode(args: argparse.Namespace) -> int:
    data = parse_hex_bytes(" ".join(args.hex))
    if not data:
        print("Error: empty hex input", file=sys.stderr)
        return 1
    result = inspect_packet(data)
    print(f"Length: {result['length']} bytes | Hex: {result['hex']}")
    print(f"ASCII : {result['ascii_preview']}")
    if result["length_candidates"]:
        print("Length field candidates:")
        for cand in result["length_candidates"]:
            print(f"  - offset {cand['offset']} (width={cand['width']}, {cand['endian']}): {cand['value']}")
    if result["checksum_matches"]:
        print("Detected trailing checksums:")
        for m in result["checksum_matches"]:
            print(
                f"  - {m['algorithm']} ({m['endianness']}) over bytes [{m['slice_start']}:{m['slice_end']}] "
                f"== {m['expected_hex']}"
            )
    else:
        print("Detected trailing checksums: none matched standard 8/16-bit algorithms")
    sim = result["sim_frame"]
    if sim.get("matched"):
        print(f"SIM Frame: {sim['cmd_name']} ({sim['cmd_id']}) | {sim['role']} | CRC valid={sim['crc_valid']}")
        if sim.get("decoded_payload"):
            print(f"SIM Payload: {json.dumps(sim['decoded_payload'])}")
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    packets = [parse_hex_bytes(item) for item in args.packets]
    result = diff_packets(packets)
    print(f"Compared {result['packet_count']} packets (lengths {result['min_length']}..{result['max_length']}B)")
    print(f"Constant offsets    : {result['constant_offsets']}")
    print(f"Incrementing offsets: {result['incrementing_offsets']}")
    print(f"Varying offsets     : {result['varying_offsets']}")
    for col in result["columns"]:
        vals = " ".join(col["values_hex"])
        print(f"  [{col['offset']:02d}] {col['status']:15s} | {vals}")
    return 0


def _cmd_snoop(args: argparse.Namespace) -> int:
    in_path = Path(args.path)
    raw = in_path.read_bytes()
    source_kind, records = parse_capture_bytes(raw, filename=in_path.name)
    print(f"Loaded {len(records)} HCI records from {in_path} ({source_kind})")

    if args.export_log:
        out_path = Path(args.export_log)
        out_path.write_bytes(records_to_btsnoop_bytes(records))
        print(f"Exported standard btsnoop H4 log -> {out_path}")

    att_events = extract_att_events(records)
    if args.handle:
        target = args.handle.lower()
        if not target.startswith("0x"):
            target = "0x" + target
        att_events = [ev for ev in att_events if (ev.get("handle") or "").lower() == target]

    print(f"ATT packets matched: {len(att_events)}")
    for row in summarize_att_handles(att_events):
        print(f"  Handle {row['handle']:10s} | count={row['count']:4d} | {', '.join(row['opcodes'])}")

    shown = att_events[: args.limit]
    for ev in shown:
        print(
            f"  #{ev['record_index']:04d} {ev['timestamp']} | {ev['flow']:14s} | "
            f"{ev['summary']} | {ev['value_hex']}"
        )
    if len(att_events) > len(shown):
        print(f"  ... ({len(att_events) - len(shown)} more ATT packets; pass --limit to show more)")
    return 0


def _cmd_sim(args: argparse.Namespace) -> int:
    watch = MockLunarDiscoveryWatch()
    params = {}
    if args.title:
        params["title"] = args.title
    if args.body:
        params["body"] = args.body
    res = watch.run_action(args.cmd, params)
    print(f"TX (Phone -> Watch): {res['request_hex']}")
    for hx, dec in zip(res["responses_hex"], res["responses_decoded"]):
        print(f"RX (Watch -> Phone): {hx}")
        print(f"  -> {dec['cmd_name']} ({dec['role']}) payload={json.dumps(dec['decoded_payload'])}")
    return 0


def _cmd_analyze_flash(args: argparse.Namespace) -> int:
    flash_dir = (
        Path(args.dir)
        if args.dir
        else Path(__file__).resolve().parent.parent / "captures" / "watch_flash"
    )
    result = analyze_flash_dir(flash_dir)
    print(result["report"])
    return 0


def _cmd_scan_jl(args: argparse.Namespace) -> int:
    jl_path = (
        Path(args.path)
        if args.path
        else Path(__file__).resolve().parent.parent / "captures" / "watch_flash" / "JL.bin"
    )
    if not jl_path.exists():
        print(f"Missing {jl_path}", file=sys.stderr)
        return 1
    raw = jl_path.read_bytes()
    parsed = parse_jieli_res_container(raw)
    print(f"=== {jl_path.name} ({len(raw)}B / declared={parsed.get('declared_size', 0)}B) ===")
    for sf in parsed.get("files", []):
        print(f"  - {sf['name']:10s} off=0x{sf['offset']:06X} size={sf['size']:8d}B complete={sf['complete']}")
    files = {f["name"]: raw[f["offset"] : f["offset"] + f["size"]] for f in parsed.get("files", []) if f.get("complete")}

    sty = files.get("JL.sty", b"")
    if sty:
        import re
        from collections import Counter

        page_cnt = sty[0x11] if len(sty) > 0x18 else 0
        tree_base = struct.unpack_from("<I", sty, 0x18)[0] if len(sty) >= 0x1C else 0
        print(f"\n[JL.sty] {len(sty)}B | pages={page_cnt} | tree_base=0x{tree_base:X}")
        body = sty[tree_base:] if tree_base < len(sty) else sty
        all_strs = _printable_strings(body, min_len=2)
        uniq_strs = sorted(set(all_strs))
        print(f"         body_strings={len(all_strs)} unique={len(uniq_strs)}")
        bat_rel = [s for s in uniq_strs if any(k in s.lower() for k in ("bat", "chg", "char", "pwr", "pow", "prog", "arc", "ring", "perc", "volt", "rtc", "heart", "step", "spo", "strpic"))]
        print(f"         power/sensor/ui_strings={bat_rel}")
        print(f"         sample_other_strings={uniq_strs[:50]}")

        hits: dict[str, list[str]] = {}
        bat_records: list[str] = []
        for m in re.finditer(b"([\x01-\x3f])([\x00-\xff])([\x00-\x04])([\x08-\x90])([\x00-\x64])\xff\xff\xff", body):
            wtype = m.group(1)[0]
            wflag = m.group(3)[0]
            wlen = m.group(4)[0]
            page_id = m.group(5)[0]
            off = m.start()
            if off + 28 > len(body):
                continue
            act = body[off + 16 : off + 24].split(b"\x00", 1)[0].decode("ascii", "replace")
            extra = body[off + 24 : off + 32].split(b"\x00", 1)[0].decode("ascii", "replace")
            key = f"0x{wtype:02X}(flag=0x{wflag:02X},len={wlen})"
            hits.setdefault(key, []).append(act)
            if any(k in (act + extra).lower() for k in ("bat", "chg", "char", "pwr", "pow", "prog", "volt", "per")):
                bat_records.append(
                    f"  page={page_id:2d} @0x{tree_base+off:05X} type=0x{wtype:02X} len={wlen} act={act!r} fmt={extra!r} hex={body[off:off+min(wlen,68)].hex(' ')}"
                )
        print("         Widget types across all pages:")
        for key in sorted(hits):
            acts = sorted(set(a for a in hits[key] if a and all(32 <= ord(c) < 127 for c in a)))
            print(f"           {key:26s} count={len(hits[key]):4d} actions={acts[:20]}")
        print(f"         Battery/Charging/Progress records ({len(bat_records)}):")
        for row in bat_records[:40]:
            print(row)

        if getattr(args, "prog", False):
            print("\n=== Exact 0x14 / 0x15 MultiProgress Decode (All JL.sty Pages) ===")
            pg_count = sty[0x11] if len(sty) > 0x18 else 0
            for pg in range(pg_count):
                base_off = struct.unpack_from("<I", sty, 0x18 + pg * 20)[0]
                pg_len = struct.unpack_from("<I", sty, 0x18 + pg * 20 + 4)[0]
                rel_off = struct.unpack_from("<I", sty, 0x18 + pg * 20 + 8)[0]
                rel_len = struct.unpack_from("<H", sty, 0x18 + pg * 20 + 12)[0]
                if not (base_off < rel_off <= len(sty)):
                    continue
                chunk = sty[base_off:rel_off]
                for pos in range(max(0, len(chunk) - 35)):
                    wtype = chunk[pos]
                    if wtype not in (0x14, 0x15):
                        continue
                    if chunk[pos + 1] > 0x10 or chunk[pos + 2 : pos + 4] != b"\x01\x24" or chunk[pos + 5 : pos + 8] != b"\xff\xff\xff":
                        continue
                    rec = chunk[pos : pos + 36]
                    dptr = struct.unpack_from("<I", rec, 12)[0] & 0xFFFF
                    print(f"  pg={pg:2d} +0x{pos:03X} type=0x{wtype:02X}: {rec.hex(' ')}")
                    if wtype == 0x14:
                        act_s = rec[16:24].split(b"\x00", 1)[0].decode("ascii", "replace")
                        p1, p2, ch = struct.unpack_from("<III", rec, 24)
                        print(f"    -> act={act_s!r} dptr=0x{dptr:03X} p1=0x{p1:08X} p2=0x{p2:08X} child=0x{ch:08X}")
                    else:
                        f0, f1, f2, f3, c565, flg, alp, a0, a1, u32 = struct.unpack_from("<HHHHHBBHHI", rec, 16)
                        print(f"    -> dptr=0x{dptr:03X} u16=({f0},{f1},{f2},{f3}) c565=0x{c565:04X} flg=0x{flg:02X} alp={alp} ang=({a0},{a1}) tail=0x{u32:08X}")
                    if dptr + 40 <= len(chunk):
                        dlen = 44 if wtype == 0x14 else 40
                        print(f"    -> data@0x{dptr:03X}: {chunk[dptr : dptr + dlen].hex(' ')}")
            print("\n=== JL.sty Page 11 Control Tree (+0x000..+0x230) ===")
            base11 = struct.unpack_from("<I", sty, 0x18 + 11 * 20)[0]
            rel11 = struct.unpack_from("<I", sty, 0x18 + 11 * 20 + 8)[0]
            chunk11 = sty[base11:rel11]
            for pos in range(0, min(len(chunk11), 0x230), 16):
                h_str = " ".join(f"{b:02X}" for b in chunk11[pos : pos + 16])
                a_str = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk11[pos : pos + 16])
                print(f"  +0x{pos:03X}: {h_str:<47s} | {a_str}")
            return 0

        print("         Inspecting JL.sty Page 2 & Page 11 (0x14/0x15 MultiProgress):")
        for pg in (2, 11):
            base_off = struct.unpack_from("<I", sty, 0x18 + pg * 20)[0]
            pg_len = struct.unpack_from("<I", sty, 0x18 + pg * 20 + 4)[0]
            rel_off = struct.unpack_from("<I", sty, 0x18 + pg * 20 + 8)[0]
            rel_len = struct.unpack_from("<H", sty, 0x18 + pg * 20 + 12)[0]
            print(f"           Page {pg}: tree=0x{base_off:05X} len={pg_len}B reloc=0x{rel_off:05X}({rel_len}B)")
            chunk = sty[base_off : rel_off]
            for pos in range(0, min(len(chunk), 960), 16):
                h_str = " ".join(f"{b:02X}" for b in chunk[pos : pos + 16])
                a_str = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk[pos : pos + 16])
                print(f"             +0x{pos:03X}: {h_str:<47s} | {a_str}")
            rels = list(struct.unpack_from(f"<{rel_len // 2}H", sty, rel_off))
            print(f"             relocs({len(rels)}): {[hex(r) for r in rels]}")

        # Also inspect JL.res sections 2 and 11 image dimensions
        res_buf = files.get("JL.res", b"")
        if res_buf:
            res_secs = [struct.unpack_from("<I", res_buf, 0x14)[0]] + [
                struct.unpack_from("<I", res_buf, 0x18 + (k - 1) * 8 + 4)[0]
                for k in range(1, min(15, struct.unpack_from("<I", res_buf, 8)[0]))
            ]
            for pg in (2, 11):
                if pg < len(res_secs):
                    so = res_secs[pg]
                    ni = struct.unpack_from("<H", res_buf, so + 0x10)[0]
                    ds = struct.unpack_from("<I", res_buf, so + 0x0C)[0]
                    dims = []
                    for k in range(min(ni, 40)):
                        iw, ih = struct.unpack_from("<HH", res_buf, ds + k * 20 + 8)
                        dims.append(f"#{k+1}:{iw}x{ih}")
                    print(f"           JL.res sec {pg} ({ni} imgs): {dims}")

    for rname in ("JL.res", "JL.str"):
        rbuf = files.get(rname, b"")
        if not rbuf:
            continue
        sec_cnt = struct.unpack_from("<I", rbuf, 8)[0] if len(rbuf) >= 12 else 0
        sec_offs = [struct.unpack_from("<I", rbuf, 0x14)[0]] if len(rbuf) >= 0x18 else []
        for s_i in range(1, min(sec_cnt, 200)):
            if 0x18 + (s_i - 1) * 8 + 8 <= len(rbuf):
                sec_offs.append(struct.unpack_from("<I", rbuf, 0x18 + (s_i - 1) * 8 + 4)[0])
        total_sec_imgs = 0
        sec_dims: Counter[str] = Counter()
        for so in sec_offs:
            if 0 < so and so + 0x20 <= len(rbuf):
                ni = struct.unpack_from("<H", rbuf, so + 0x10)[0]
                do = so + 0x24 if rbuf[so + 0x1C : so + 0x20] == b"\x00\x04\x00\x00" else struct.unpack_from("<I", rbuf, so + 0x14)[0] + 0x18
                # Fallback via sec header format: RU40 sec header points descriptor offset at so+0x0C
                desc_start = struct.unpack_from("<I", rbuf, so + 0x0C)[0]
                if not (so <= desc_start < len(rbuf)):
                    desc_start = so + 0x24
                total_sec_imgs += ni
                for k in range(min(ni, 300)):
                    p = desc_start + k * 20
                    if p + 20 <= len(rbuf):
                        iw, ih = struct.unpack_from("<HH", rbuf, p + 8)
                        if 0 < iw <= 480 and 0 < ih <= 480:
                            sec_dims[f"{iw}x{ih}"] += 1
        print(f"\n[{rname}] {len(rbuf)}B | sections={sec_cnt} | total_imgs~={total_sec_imgs} | top_dims={sec_dims.most_common(15)}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="python -m boat_lab",
        description="boAt Lunar Discovery BLE Protocol Lab (Android & Termux Edition)",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_serve = sub.add_parser("serve", help="Start local Web Lab server (default http://127.0.0.1:8765)")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8765)
    p_serve.add_argument("-v", "--verbose", action="store_true", help="Enable live terminal BLE/HTTP debugger (on by default)")
    p_serve.add_argument("-q", "--quiet", action="store_true", help="Disable live terminal BLE/HTTP debug logs")

    p_decode = sub.add_parser("decode", help="Inspect hex bytes and detect length/checksum fields")
    p_decode.add_argument("hex", nargs="+", help="Hex bytes string")

    p_diff = sub.add_parser("diff", help="Diff 2 or more hex packets byte-by-byte")
    p_diff.add_argument("packets", nargs="+", help="Hex packet strings (quote each packet)")

    p_snoop = sub.add_parser("snoop", help="Parse btsnoop_hci.log or Android bugreport (.txt / .zip)")
    p_snoop.add_argument("path", help="Path to btsnoop_hci.log, bugreport.txt, or bugreport.zip")
    p_snoop.add_argument("--att-only", action="store_true", help="Show decoded ATT summary & packets")
    p_snoop.add_argument("--handle", default="", help="Filter ATT handle (e.g. 0x0025)")
    p_snoop.add_argument("--limit", type=int, default=40, help="Max ATT rows to print")
    p_snoop.add_argument("--export-log", default="", help="Export extracted records as btsnoop H4 .log")

    p_sim = sub.add_parser("sim", help="Run a simulated command against the Mock Watch")
    p_sim.add_argument(
        "--cmd",
        required=True,
        choices=["ping", "find", "time", "notify", "hr", "spo2", "steps", "watchface"],
    )
    p_sim.add_argument("--title", default="")
    p_sim.add_argument("--body", default="")

    p_af = sub.add_parser("analyze-flash", help="Inspect dumped WATCH*.bin ResFS / RU40 watchface headers")
    p_af.add_argument("--dir", default="", help="Flash dump directory (default captures/watch_flash)")

    p_jl = sub.add_parser("scan-jl", help="Scan dumped JL.bin / JL.sty for all widget types and action strings")
    p_jl.add_argument("--path", default="", help="Path to JL.bin (default captures/watch_flash/JL.bin)")
    p_jl.add_argument("--prog", action="store_true", help="Print compact 0x14/0x15 MultiProgress structs and Page 11 ctrls only")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.subcommand == "serve":
        serve(host=args.host, port=args.port, verbose=not args.quiet)
        return 0
    if args.subcommand == "decode":
        return _cmd_decode(args)
    if args.subcommand == "diff":
        return _cmd_diff(args)
    if args.subcommand == "snoop":
        return _cmd_snoop(args)
    if args.subcommand == "sim":
        return _cmd_sim(args)
    if args.subcommand == "analyze-flash":
        return _cmd_analyze_flash(args)
    if args.subcommand == "scan-jl":
        return _cmd_scan_jl(args)
    parser.print_help()
    return 1
