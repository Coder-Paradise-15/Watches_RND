# boAt Lunar Discovery — Protocol Research Notes

## 1. Confirmed Public Hardware & Ecosystem Context

| Property | Value | Status |
| :--- | :--- | :--- |
| Device Model | **boAt Lunar Discovery** (and Lunar Discovery Neo variant) | Public product spec |
| Display | 1.39-inch HD TFT, 240 × 240 px, functional crown | Public product spec |
| Bluetooth | BLE 5.3 (Discovery) / Bluetooth 5.4 (Neo) | Public product spec |
| Companion App | **boAt Crest** (`com.coveiot.android.boat` / CoveIoT) | Public ecosystem |
| Platform Vendor | **KaHa Pte. Ltd.** (Cove IoT wearable platform) | Public ecosystem |
| Bluetooth SIG Company ID | **`0x0922`** (`KAHA PTE. LTD.`) | Bluetooth SIG registry |
| Open-Source References | `udaysinh-git/boat-watch` (KaHa WA37V1 / boAt Prism), `Vestcodes/Blerivo` (KaHa/Moyoung/SMA clean-room protocol layer) | Public GitHub / docs |

> **Important:** White-label smartwatches using the boAt Crest app can run different OEM firmware/MCU families across models (e.g., KaHa WA37V1, Realtek, JieLi). Do **not** assume another model's proprietary UUIDs or opcodes match the **boAt Lunar Discovery** until you observe them in your own GATT scan or `btsnoop_hci.log`!

---

## 2. Standard Bluetooth SIG GATT UUIDs (Reference)

When you inspect your watch using Chrome Web Bluetooth or nRF Connect, standard BLE services often appear alongside the watch's custom vendor services:

| UUID | Service Name | Typical Characteristics |
| :--- | :--- | :--- |
| `0x1800` | Generic Access | `0x2A00` Device Name, `0x2A01` Appearance |
| `0x1801` | Generic Attribute | `0x2A05` Service Changed |
| `0x180A` | Device Information | `0x2A24` Model Number, `0x2A25` Serial, `0x2A26` Firmware Rev, `0x2A27` Hardware Rev, `0x2A29` Manufacturer |
| `0x180F` | Battery Service | `0x2A19` Battery Level (uint8 %) |
| `0x180D` | Heart Rate | `0x2A37` Heart Rate Measurement |

Many RTOS wearables also expose a Nordic UART Service (NUS) or a vendor serial-over-BLE TX/RX pair:
- NUS Reference Service (unverified on Lunar Discovery): `6e400001-b5a3-f393-e0a9-e50e24dcca9e`
  - RX Write: `6e400002-b5a3-f393-e0a9-e50e24dcca9e`
  - TX Notify: `6e400003-b5a3-f393-e0a9-e50e24dcca9e`

---

## 3. Observed Mapping Logbook (Fill From Your Watch)

Update `device_profile.json` or record findings below after scanning your **boAt Lunar Discovery**:

### A. Advertising & Identity
- Advertised Local Name: `______________________`
- Bluetooth Address / Device ID: `______________________`
- Manufacturer Specific Data (`0xFF`): `______________________` (check for `22 09` little-endian `0x0922`)

### B. Discovered Vendor GATT Services & Characteristics
| Service UUID | Characteristic UUID | ATT Handle (from snoop) | Properties (`read`/`write`/`wnr`/`notify`) | Suspected Role |
| :--- | :--- | :--- | :--- | :--- |
| `...` | `...` | `0x____` | `...` | Command / Control? |
| `...` | `...` | `0x____` | `...` | Telemetry / Notify? |
| `...` | `...` | `0x____` | `...` | Watchface / Bulk OTA? |

### C. Reverse-Engineering Workflow (Diff Method)
1. Enable **Bluetooth HCI snoop log** on your Motorola phone.
2. Perform **one isolated action** in `boAt Crest` (e.g., press *Find My Watch* twice, 5 seconds apart).
3. Load the captured `bugreport.zip` or `btsnoop_hci.log` in this lab.
4. Filter to `ATT_WRITE_REQ (0x12)`, `ATT_WRITE_CMD (0x52)`, and `ATT_HANDLE_VALUE_NTF (0x1B)`.
5. Copy 2–3 packets into the **Packet Diff** tab:
   - Constant prefix bytes = **Start-of-Frame / Header**
   - Incrementing by `+1` per packet = **Sequence Counter**
   - Constant within same action, different between *Find Watch* vs *Sync Time* = **Command Opcode**
   - Matches packet byte count or payload byte count = **Length Field**
   - Last 1–2 bytes changing unpredictably = **CRC / Checksum** (test in **Hex & Checksum Lab**!)

---

## 4. Simulated Lab Schema (`SIM-*`) — Practice Reference Only

> **Disclaimer:** The frame format below is **simulated** for this project's `mock_watch.py` simulator and unit tests. It is **not** a reverse-engineered specification of the real boAt Lunar Discovery firmware.

```text
+------+---------+-----+--------+------------+------------------+-----------+
| SOF  | VerFlag | Seq | Cmd ID | PayloadLen | Payload          | CRC-16/MB |
| 0xAB | 1 byte  | 1 B | 1 byte | 2 B (LE)   | N bytes          | 2 B (LE)  |
+------+---------+-----+--------+------------+------------------+-----------+
```
- **SOF:** `0xAB`
- **VerFlag:** `0x01` (request from phone) / `0x81` (response from watch) / `0x82` (async notification from watch)
- **Seq:** `0x00..0xFF` rolling sequence counter
- **Cmd ID:**
  - `0x01` `PING_INFO` — return simulated watch model, firmware, battery
  - `0x02` `FIND_WATCH` — trigger vibration alert counter
  - `0x03` `SET_TIME` — `[uint32 LE unix_ts, int8 tz_quarter_hours]`
  - `0x04` `PUSH_NOTIFICATION` — `[uint8 category, uint8 title_len, title_utf8, body_utf8]`
  - `0x05` `MEASURE_HR` — sample & notify simulated heart rate BPM
  - `0x06` `MEASURE_SPO2` — sample & notify simulated SpO2 %
  - `0x07` `SYNC_STEPS` — return simulated daily step/distance/kcal payload
  - `0x08` `WATCHFACE_HEADER` — parse simulated 240×240 watchface header test payload
- **CRC-16/MODBUS (LE):** Computed over bytes `[0 : 6 + PayloadLen]` (SOF through end of Payload).
