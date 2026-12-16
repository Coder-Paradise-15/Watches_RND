# boAt Lunar Discovery — BLE Protocol Lab (Android & Termux Edition)

> **Educational & Non-Harm Notice**  
> This project is created strictly for **educational purposes, open Bluetooth Low Energy (BLE) protocol learning, and personal interoperability research** on a smartwatch you own. It is **not intended to cause harm, exploit any service, bypass authentication controls for unauthorized devices, or redistribute proprietary vendor firmware/assets** (all raw OEM flash dumps and bugreports are excluded via `.gitignore`). Use responsibly on hardware you own.

**Version:** `v1.0.0`

## Contents of the Files

```text
Watches_RND/boat/
├── README.md                    # Disclaimer, version, file contents, setup & milestone guide
├── .gitignore                   # Excludes bytecode, OEM flash dumps, captures & bugreports
├── device_profile.json          # Redacted sample GATT services & characteristics template
├── docs/
│   └── protocol_notes.md        # Hardware facts, KaHa/RCSP references & mapping logbook
├── boat_lab/
│   ├── __init__.py
│   ├── __main__.py              # `python -m boat_lab` entry point
│   ├── cli.py                   # Termux CLI (decode, diff, snoop, sim, scan-jl, serve)
│   ├── protocol.py              # Hex parser, CRC/checksum finder, packet diff & SIM codec
│   ├── btsnoop.py               # RFC 1761 btsnoop + Android btsnooz/zip + L2CAP/ATT parser
│   ├── rcsp.py                  # JieLi RCSP framing, FAT16/ResFS readers & 0x07/0x08/0x09 RTC codecs
│   ├── kaha.py                  # KaHa / CoveIoT packet builder & CMD/RSP decoder
│   ├── jieli_wf.py              # RU40 RLE encoder, .sty tree splicer & 1% Dual-Layer Vernier engine
│   ├── telemetry.py             # Bidirectional SIG/RCSP/KaHa telemetry catalog & JSONL store
│   ├── mock_watch.py            # Stateful simulated smartwatch GATT & telemetry engine
│   └── server.py                # Localhost HTTP server + REST API (stdlib only)
├── web/
│   └── index.html               # Mobile Web Bluetooth UI: Telemetry Syncer, Studio, Snoop & Debugger
├── samples/
│   ├── __init__.py
│   └── sample_generator.py      # Generates synthetic btsnoop_hci.log & sample frames
└── tests/
    └── test_lab.py              # Automated unittest verification suite
```

---

A self-contained **Bluetooth Low Energy (BLE) protocol research lab, `btsnoop` / `btsnooz` packet decoder, mock GATT watch simulator, Telemetry Syncer, and Web Bluetooth inspector** built specifically to run on your **Motorola Android phone** (via Termux + Chrome) or any Python 3 environment.

> **Verified vs. Simulated Data:** Public hardware/ecosystem details for the **boAt Lunar Discovery** (powered by **boAt Crest / CoveIoT / KaHa**, Bluetooth SIG Company ID `0x0922`) are kept strictly separate from this project's **Simulated Lab Schema (`SIM-*`)**, which is a practice binary framing format for testing decoders, checksums, and notifications offline.

---

## 1. Is Python Available on Your Motorola Android Device?

**Yes — via Termux**, Python 3 runs natively on Android without root.

1. Open **Termux** on your Motorola phone and check if Python is already installed:
   ```bash
   python --version
   ```
2. If it says `command not found`, install Python using Termux's package manager:
   ```bash
   pkg update && pkg upgrade -y
   pkg install python -y
   ```
3. **Zero `pip install` dependencies:** Every module in `boat_lab` uses **only the Python 3 standard library**, so you will not run into C-compiler, Rust, or BLE permission build errors inside Termux.

### Can Python in Termux scan BLE directly?
No — on non-rooted Android, Termux CLI Python cannot talk directly to Android's Bluetooth hardware (`bleak` / `bluepy` require Linux BlueZ sockets or root).  
**That is why this lab solves it in two root-free ways right on your Motorola phone:**
1. **Live BLE via Chrome Web Bluetooth (`http://localhost:8765`):** When you run the Python lab server in Termux and open `http://localhost:8765` in **Chrome on your phone**, Chrome treats `localhost` on the same device as a **Secure Context**, enabling `navigator.bluetooth` to scan, connect to, inspect, and log your physical **boAt Lunar Discovery** directly from your phone!
2. **HCI Snoop Capture Analysis (`btsnoop_hci.log` / `bugreport.zip`):** Capture real traffic between the official **boAt Crest** app and your watch using Motorola's built-in **Developer Options -> Enable Bluetooth HCI snoop log**, generate a Bug Report on the phone, and parse it directly in this lab (CLI or Web UI) — no PC or Wireshark needed.

*(And if you do not have Python installed yet, you can still open `web/index.html` directly in Chrome for the client-side Hex Decoder, Packet Diff tool, Mock Watch simulator, and `.log` viewer!)*

---

## 2. Quick Start on Motorola Android (Termux + Chrome)

```bash
cd ~/projects/Watches_RND/boat

# 1. Run unit tests to verify everything works on your device
python -m unittest discover -s tests -v

# 2. Start the Android Web Lab + Mock Watch server
python -m boat_lab serve --port 8765
```

Then open **Chrome** on the same Motorola phone and visit:
`http://localhost:8765`

> **Tip:** Grant Termux storage permission (`termux-setup-storage`) if you want the CLI to read `bugreport-*.zip` or `btsnoop_hci.log` files saved in `/sdcard/Download/`. Or simply upload them through the Web UI file picker in Chrome!

---

## 3. CLI Usage (Termux)

```bash
# Decode a raw hex packet (structural fields, ASCII, lengths, matching CRCs/checksums)
python -m boat_lab decode "ab 01 00 03 01 00 01 6a 85"

# Diff two or more captured packets byte-by-byte to locate opcodes, counters & CRCs
python -m boat_lab diff "ab 01 00 03 01 00 01 6a 85" "ab 01 01 03 01 00 02 9a 84"

# Run the stateful Mock Watch simulator interactively in terminal
python -m boat_lab sim --cmd ping
python -m boat_lab sim --cmd find
python -m boat_lab sim --cmd hr
python -m boat_lab sim --cmd steps

# Generate a synthetic sample btsnoop_hci.log and inspect its ATT packets
python -m samples.sample_generator samples/sample_capture.log
python -m boat_lab snoop samples/sample_capture.log --att-only

# Parse a real Android bugreport (.zip or .txt) or btsnoop_hci.log
python -m boat_lab snoop /sdcard/Download/bugreport.zip --att-only --export-log decoded.log
```

---

## 4. Capturing Real Packets on Non-Rooted Motorola Android

1. On your Motorola phone: **Settings -> About phone -> tap Build number 7 times** to unlock Developer options.
2. Go to **Settings -> System -> Developer options**.
3. Enable **Enable Bluetooth HCI snoop log** (choose **Filtered** only if required, or **Enabled / Unfiltered** if shown so payloads aren't stripped).
4. Toggle Bluetooth **OFF and back ON**.
5. Open **boAt Crest**, connect your **boAt Lunar Discovery**, and perform one action at a time while noting the clock time (e.g., *Find Watch*, *Sync Steps*, *Test Notification*, *Heart Rate*).
6. Generate a Bug Report directly on the phone (**Developer options -> Take bug report -> Interactive report**) or via `adb bugreport bugreport.zip`.
7. Open the saved `.zip` / `.txt` in this lab's **HCI / Bugreport Log** tab (or via `python -m boat_lab snoop ...`).
8. **Turn off** *Enable Bluetooth HCI snoop log* in Developer options when finished so it does not fill up phone storage.

---

## 5. Milestone Highlights (`v1.0.0`)

- **Hardware Target:** Verified against **boAt Lunar Discovery** (JieLi `ResFS`/`RU40`, KaHa SIG ID `0x0922`) over Web Bluetooth (`0000ae00` JieLi RCSP + `6e400001` KaHa NUS + SIG `0x180F`/`0x180D`/`0x180A`).
- **True `1%` (`3.6°`) Dual-Layer Vernier Watchface (`watch2_1pct_vernier`):** Uses four simultaneous `WATCH2.sty` `0x0F` `"battery"` controls (`align=0x01` `%d` pill, `align=0x02` bottom `%02d` `ONES` ring, `align=0x00` top `%02d` `TENS` mask, and `align=0x02` `720px` 3-digit `100%` cap) to render continuous `1%` (`3.6°`) steps (`0%–100%`; `92%` verified live on hardware at `331.2°`) in a compact `2.1px`-inside-`2.9px` track with tier-colored discharging themes (`Red`, `Orange`, `Yellow`, `Neon Cyan`) and RCSP §13 flashing to `/WATCH4`.
- **Live Telemetry Tab, Auto-Connect & Time Syncer:** Dedicated **Telemetry** tab before Watchface Studio featuring `getDevices()` auto-pair/reconnect, JieLi RCSP `0x07`/`0x08` RTC time synchronization (`func=0x02` with `0x00` fallback + custom hex template support), full telemetry registry (`22` signals), and persistent bidirectional JSONL/CSV recording (`captures/telemetry_log.jsonl`).
