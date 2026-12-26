# CveHunter

Native Kotlin + Jetpack Compose Android app for a rooted OnePlus (built for a OnePlus 8 Pro with a
NetHunter kernel + Magisk, also runs on 8T). It scans Wi-Fi, Bluetooth/BLE and IP hosts,
fingerprints services, matches known CVEs, and runs PoC probes. Exploit order:
**root (NetHunter/Termux PATH) -> Termux -> app-space probe**.

## Features

- **Scanners**: Wi-Fi AP scan (WPA2/WPA3/WEP/WPS capability match), Bluetooth classic + BLE scan,
  TCP `/24` sweep with service banner grabbing.
- **CVE search tab**: search 129 bundled entries by CVE ID, name or keyword; filter by surface
  (Wi-Fi / Bluetooth / BLE / Network) and severity; open the NVD page; one-tap **Exploit** runs the
  entry's attack on every scanned device that matches its service.
- **Multi-protocol discovery**: SSDP + mDNS from the app; nmap UDP broadcast scripts and IPv6 NDP
  sweep with root.
- **CVE database (5 seed files, merged)**: `cve_database.json` (core), `cve_db_wifi.json` (44
  Wi-Fi entries), `cve_db_bluetooth.json` (27 classic Bluetooth entries), `cve_db_braktooth.json`
  (27 BrakTooth CVEs), `cve_db_ble.json` (24 BLE entries). OTA: the app fetches all five files from
  this repo (24 h throttle + manual "Update DB"), validates them, and installs one combined copy.
- **App-space probes**: Heartbleed, SSLv3/POODLE, Shellshock, SMBv1 negotiate.
- **Root toolbox** (`su`, NetHunter terminal + Termux + Kali chroot paths on PATH): nmap NSE
  `vuln`, monitor mode, deauth, ARP spoof, tcpdump, PMKID capture, handshake crack, WPS audit,
  WEP audit (ARP replay + aircrack-ng), Kr00k deauth+capture, Dragonblood WPA3/SAE + dragonslayer
  run, CVE-2023-52160 rogue AP (eaphammer / hostapd-mana), evil twin, DNS MITM.
- **Bluetooth**: BlueBorne SDP/L2CAP triage, BleedingBit l2ping ladder, generic L2CAP reachability
  ladder (BlueBorne Linux, BleedingTooth, BadBluetooth, BlueFrag), KNOB key-size watch (`btmon`),
  SDP dump + pair audit buttons, HID keystroke injection for CVE-2023-45866 (`hid_inject.py`), phone
  stack self-check (Android patch, kernel config, BlueZ version, `ClassicBondedOnly`).
- **BLE**: GATT audit without bonding (unauthenticated read/write count, TI OAD `f000ffc0`,
  Fast Pair `FE2C`, vendor UUIDs) and GATT fuzzer with connection-loss crash oracle.
- **Capture viewer**: in-app pcap parser. **HTML report**: share via FileProvider.
- **Tools button**: lists which NetHunter/Termux/Kali tools are installed. **Setup exploits** button:
  writes `hid_inject.py`, clones `dragonslayer` + `fragattacks` into the chroot, and builds dragonslayer.
- **Adapters button**: finds external radios and sets them up: USB OTG Wi-Fi adapters (driver, monitor/AP/5 GHz
  caps), USB Bluetooth controllers (`hciconfig up`), and an ESP32 board with Marauder firmware on a USB serial
  port (`/dev/ttyUSB*` or `/dev/ttyACM*`, 115200 baud). It brings an external USB Wi-Fi adapter up as `mon0`, selects
  it (all Wi-Fi attacks then use it through `RootExploits.monitorSafeIface()`), saves the selections, and reports the
  result. It first loads USB Wi-Fi kernel modules (`modprobe`/`insmod` for `mt76x2u`, `ath9k_htc`, `rt2800usb`,
  `88XXau`), finds USB Wi-Fi chips by USB ID even when no interface exists yet, copies missing MediaTek firmware
  (`mt7662u.bin`, `mt7662u_rom_patch.bin`) from the Kali chroot and points the kernel firmware loader to it, then
  rebinds the USB device and shows the `dmesg` lines when no interface appears. **ESP32 scan** sends `scanap` +
  `listap` to the ESP32 Marauder and prints the AP list.
- **Internal Wi-Fi guard**: monitor mode, frame injection and AP mode are refused on the internal Wi-Fi chip, because
  this crashed the whole phone (kernel/driver bug). Those attacks return `STOPPED: the internal Wi-Fi chip can crash
  the whole phone...` until a USB OTG Wi-Fi adapter is attached and selected with **Adapters**. Capture and ARP spoof
  keep using the interface with the default route (`RootExploits.managedIface()`).
- **Per-row result**: tapping a CVE row (or the Exploit button on a CVE card) shows `Running: ...` and then the
  result or block reason in a box directly under that CVE row, and also in the red banner at the top when the
  attack is blocked.
- **Progress banner**: while an exploit, hunt or tool runs, a progress bar and a `Working: <task> (Ns)` line show
  under the tabs with elapsed seconds; Exploit buttons are disabled until the task finishes. Only one long task runs
  at a time (extra taps log `Busy: ...`). Errors are caught and logged instead of closing the app.
- **Crash detector + persistent log**: while a task runs the app keeps a flag file; if it is still there on the
  next start, a red banner and a log line say which task did not finish (phone crash or app kill). The log is
  saved to `Android/data/com.cvehunter/files/logs/cvehunter.log`, restored on start, and **Share log** sends it.
- **Foreground service + wake lock**: long tasks run in `TaskService` (low-priority notification, 30 min partial
  wake lock), so they stay alive with the screen off. **STOP** is the panic stop: kills all attack tools,
  removes `mon0`/`ap0` and resets routing.
- **Wi-Fi pre-flight**: before each active Wi-Fi attack the app shows the USB adapter name, checks/creates
  `mon0` and runs `aireplay-ng --test mon0`; a failed check stops the attack with the reason (evil twin skips
  the injection step).
- **Monitor ON / Monitor OFF**: **Monitor ON** tries three ways to bring `mon0` up on the USB adapter: add
  `mon0` on the interface (first as-is, then with the interface down), add `mon0` on the phy, or switch the adapter
  itself to monitor mode and rename it to `mon0`. **Monitor OFF** removes `mon0` or restores the renamed adapter to
  managed mode. On failure the log and red banner show each step output plus `iw phy`, `rfkill` and `dmesg` lines.
- **Session memory**: devices and exploit results are saved to `session.json` and restored on the next start.
- **Adapter bar**: shows the active Wi-Fi, Bluetooth, ESP32 and HackRF state. **Refresh** reads it again.
- **Wordlist manager**: **Wordlist** picks a file, copies it to app storage and `/sdcard/cvehunter/wordlist.txt`,
  shows lines and size; WPA cracking uses it and warns when none is set.
- **Scope reminder**: active attacks ask first: "Do you own this target, or do you have permission to test it?"
- **Exports**: **JSON** and **CSV** buttons share devices, services, CVE matches and results.
- **HackRF One** (USB SDR, receive only): **Adapters** detects it (USB 1d50:6089); **HackRF info** prints
  `hackrf_info`; **HackRF 2.4G / 5G / 433** run `hackrf_sweep` and list the strongest bins; **HackRF RX 433**
  records 5 s of IQ at 2 MS/s into `Android/data/com.cvehunter/files/hackrf/`. It never transmits and does not
  decode Wi-Fi frames.
- **Capabilities button**: checks the kernel config (cfg80211/mac80211, nl80211 testmode, Bluetooth/HIDP, raw sockets,
  NAT, USB OTG), the Wi-Fi driver (`iw phy`: monitor, AP, 5/6 GHz), runs a real injection test
  (`aireplay-ng --test mon0`), lists USB devices and Bluetooth HCI controllers (`hciconfig`), and ends with a
  YES/NO verdict of what the phone can do: monitor, inject, AP mode (evil twin / rogue enterprise AP),
  BlueZ attacks, USB OTG external radios, ARP spoof/MITM.

## Exploitation (what the Exploit button actually runs)

- **Shellshock (CVE-2014-6271)**: runs `id; uname -a` on the target through the CGI header and prints the command output.
- **Heartbleed (CVE-2014-0160)**: dumps up to 16 KiB of server memory per call into `heartbleed_leak.bin`.
- **WPA/WPA2 (KRACK entries)**: PMKID capture, else deauth + 4-way handshake capture, then `hashcat -m 22000`
  (or `aircrack-ng -w`) with `/sdcard/cvehunter/wordlist.txt` or `rockyou.txt`; prints the passphrase when cracked.
- **WEP / WPS**: ARP-replay IV capture + `aircrack-ng`; `reaver` PIN run.
- **Evil twin** (button on a Wi-Fi row): adds `ap0` with `iw dev <iface> interface add ap0 type __ap` and
  starts `hostapd` with a valid nl80211 config (`interface=ap0`, `hw_mode=g`, `channel=1`, `ssid=...`)
  plus `dnsmasq`; **Stop AP** kills hostapd and removes ap0.
- **CVE-2023-52160**: rogue enterprise AP. `eaphammer --cert-wizard create --self-signed --cn cvehunter` runs
  first if no cert exists (certs live in `<eaphammer>/certs/active`, required for `--creds`), then
  `eaphammer -i <iface> --channel 1 --auth wpa-eap --essid <SSID> --creds`; loot is read from its `loot/` dirs.
  Fallback `hostapd-mana`: config with `mana_wpe=1`, `mana_credout=...`, a server cert + DH params from openssl,
  and the `eap_user` file (`* PEAP,TTLS,TLS,MD5,GTC` and `"t" ... [2]`); captured creds are read from stdout
  (`MANA EAP ... ASLEAP/HASHCAT`) and `mana.credout` (the old code grepped a file that hostapd-mana never writes).
- **Dragonblood (CVE-2019-9494..9499)**: checks WPA3/SAE, writes `dragonslayer/client.conf` (ssid + identity,
  default `bob`), builds dragonslayer if needed, then runs `./dragonslayer-client.sh -i <iface> -a 0` from the
  `dragonslayer/` subdir (reflection attack; `-a 1/2/3` = invalid curve / zero scalar; `-d` debug). The old
  `python dragonslayer ... -n` call was wrong: dragonslayer is a patched wpa_supplicant, not a Python script.
- **CVE-2023-45866**: runs the bundled `hid_inject.py` as root: connects to the target's HID control/interrupt
  L2CAP channels (PSM 0x11/0x13) without pairing, answers HIDP control requests (GET_REPORT / report descriptor,
  GET_PROTOCOL, SET_PROTOCOL), then sends boot-keyboard reports to type `id; uname -a` (needs BlueZ, e.g. Kali
  chroot + USB BT adapter). The official SkySafe repo has no public PoC script, so this script is our own.
- **BLE (SweynTooth, TI OAD, Airoha RACE, WhisperPair)**: GATT audit/fuzz with unauthenticated access and
  connection-loss oracles.
- **EternalBlue (MS17-010)**: nmap NSE confirmation (`smb-vuln-ms17-010`); full exploit needs Metasploit on a PC.

## What each CVE entry can do from the phone

The CVE search tab labels every entry with its capability:

| Label | Meaning |
| --- | --- |
| live probe from phone | app runs the check directly (e.g. BlueBorne SDP, L2CAP ladder, GATT audit/fuzz, HID check, PMKID, WPS, WEP) |
| capture + analyze (root) | app drives monitor mode / deauth / tcpdump or writes the step; analysis is manual (KRACK, FragAttacks, Kr00k) |
| Kali/NetHunter tool + probe | app checks preconditions and tool presence, then you run the tool in the Kali chroot (Dragonblood, FragAttacks, CVE-2023-52160, CVE-2023-45866) |
| phone stack self-check | checks your own Android patch level, kernel config, BlueZ and pairing config |
| info only | needs modified controller firmware or a dedicated radio (BIAS, BLURtooth, BrakTooth, SweynTooth LL tests, mac80211/Broadcom frame injection) |

Honest ceiling: BlueBorne/BleedingTooth/BadBluetooth/BlueFrag probes prove L2CAP reachability and
SDP exposure; the final exploit needs a crafted payload from the matching stack version. KNOB, BIAS
and BrakTooth PoCs need modified controller firmware. SweynTooth Link Layer tests need a native
BLE controller (e.g. nRF52). The app never claims a CVE is exploitable without its probe result.

## Project tree

```
CveHunter/
├── settings.gradle.kts
├── build.gradle.kts
├── .github/workflows/release-apk.yml
└── app/
    ├── build.gradle.kts
    └── src/main/
        ├── AndroidManifest.xml
        ├── assets/cve_database.json      # core seed (v3)
        ├── assets/cve_db_wifi.json       # Wi-Fi CVEs
        ├── assets/cve_db_bluetooth.json  # classic Bluetooth CVEs
        ├── assets/cve_db_braktooth.json  # BrakTooth CVEs
        ├── assets/cve_db_ble.json        # BLE CVEs
        ├── assets/hid_inject.py          # CVE-2023-45866 HID keystroke injector
        ├── res/values/strings.xml
        ├── res/xml/file_paths.xml
        └── java/com/cvehunter/
            ├── MainActivity.kt
            ├── AppViewModel.kt
            ├── TaskService.kt
            ├── model/Models.kt
            ├── store/{LogStore,SessionStore}.kt
            ├── scan/{WifiScanner,BluetoothScanner,NetworkSweep}.kt
            ├── probe/BannerGrabber.kt
            ├── cve/{CveDatabase,CveMatcher}.kt
            ├── capture/PcapParser.kt
            ├── report/{HtmlReport,ExportReport}.kt
            ├── discover/{UdpDiscovery,RootNeighborScanner}.kt
            ├── root/{RootShell,RootExploits,RootMitm,ToolBox,PocInstaller,CapabilityCheck,Adapters,Wordlist,HackRf}.kt
            └── exploit/
                ├── ExploitEngine.kt
                ├── TermuxBridge.kt
                ├── WifiAttacks.kt
                ├── EnterpriseAttacks.kt
                ├── BtAttacks.kt
                ├── Fuzzers.kt
                ├── GattFuzzer.kt
                └── probes/{HeartbleedProbe,SslProbe,ShellshockProbe,SmbProbe}.kt
```

## Build

Requirements: JDK 17, Android SDK platform 34 + build-tools 34.0.0, Gradle 8.7+ (or Android Studio).

```bash
gradle assembleDebug
# or: gradle wrapper --gradle-version 8.7 && ./gradlew assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

Built with Gradle 8.7 + AGP 8.5.2 + Kotlin 2.0.20. Run on a physical device (emulators have no radios).

GitHub Actions (`.github/workflows/release-apk.yml`) runs on every push to `main` that changes app code:
`gradle assembleDebug`, then it creates a new release `v0.1.<run_number>` with `CveHunter-v0.1.<run_number>.apk`
attached and marked as latest. The APK is also saved as a workflow artifact.

## OnePlus 8 Pro (NetHunter kernel + Magisk) setup

1. Magisk: `su -c id` must return `uid=0`. Grant root to CveHunter when Magisk asks.
2. The NetHunter kernel may advertise monitor mode + injection on the internal Wi-Fi chip, but using
   it crashed the whole OnePlus 8 Pro (kernel/driver bug). The app therefore blocks monitor mode,
   injection and AP mode on the internal chip. Attach a USB OTG Wi-Fi adapter, tap **Adapters**, then
   check with **Capabilities** and **Check injection**.
3. Install tools in the NetHunter terminal / Kali chroot (or Termux):
   `apt install aircrack-ng hcxtools hcxdumptool hashcat reaver hostapd dnsmasq nmap dsniff tcpdump bluez bluez-tools btmon openssl`
   Rogue AP tools: `hostapd-mana` or `eaphammer`. Dragonslayer build deps:
   `apt install libnl-3-dev libnl-genl-3-dev pkg-config libssl-dev net-tools libdbus-1-dev gcc make`.
   HackRF One (optional): `apt install hackrf`. Connect it by OTG USB with enough power (powered hub or Y-cable).
   Then tap **Setup exploits** in the app: it writes `hid_inject.py`, clones `dragonslayer` + `fragattacks`,
   and builds dragonslayer (`./build.sh`).
4. The app finds tools in NetHunter terminal (`/data/data/com.offsec.nhterm/files/usr/bin`), Termux,
   and the Kali chroot (`/data/local/nhsystem/kali-arm64`), and wraps chroot tools with `chroot`.
5. Android releases the internal BT controller only when the Bluetooth stack is stopped; for
   BlueZ tools (`hcitool`, `sdptool`, `l2ping`, `btmon`) a USB BT adapter or the NetHunter BT
   Arsenal is the reliable path.

## Use

1. Grant location + Bluetooth permissions.
2. **Scan Wi-Fi**, **Scan BT**, **Sweep /24**, **Discover all**. Tap **Adapters** to add external radios (USB
   OTG Wi-Fi, USB Bluetooth, ESP32 Marauder on serial), **Capabilities** to see what the kernel and radios allow,
   **Tools** to see installed tools, **Setup exploits** to install the PoC tools, and **ESP32 scan** for a
   Marauder Wi-Fi scan.
3. Open **CVE search**: type e.g. `KRACK`, `BlueBorne`, `CVE-2023-45866`, `WPA3`, `SweynTooth`,
   filter by Wi-Fi / Bluetooth / BLE, tap **Exploit** to run the attack on matching devices, or **NVD**
   for details.
4. Or tap **Inspect** on a device: fingerprint it, run probes, fuzz, root actions (Deauth, ARP spoof,
   PMKID, Evil twin / Stop AP, SDP dump, Pair audit, Fuzz GATT).
5. **Capture 15s** -> view parsed packets. **DNS MITM** -> ARP-spoof a target -> **MITM log**.
6. **Report** -> share the HTML report. **JSON** / **CSV** -> share machine-readable exports. **Share log** -> send
   the persistent log file. **Wordlist** -> pick a wordlist. **Update DB** -> pull the five DB files from this repo.
7. **HackRF info / 2.4G / 5G / 433 / RX 433** -> check the SDR, sweep a band, or record raw IQ. **STOP** stops all tools.

## OTA database

`CveDatabase` fetches all five files from `app/src/main/assets/` in this repo via raw GitHub URLs.
Bump `"version"` in each changed file. Malformed files are rejected; unknown `exploitId`s are safe.

## Limits

- Full exploits exist only where the attack radio can do it: WEP, WPS, WPA/WPA2 offline crack, rogue enterprise AP,
  Shellshock RCE, Heartbleed memory leak, BLE GATT attacks, and HID injection with a BlueZ-capable adapter.
- BlueBorne/BleedingTooth/BadBluetooth/BlueFrag still stop at L2CAP reachability; the crafted kernel payload is not
  shipped. Kr00k and FragAttacks capture and guide (zero-key decryption and the fragattack suite are manual).
- BrakTooth, SweynTooth Link Layer, KNOB, BIAS and BLURtooth need modified controller firmware or a dedicated radio.
- Active Wi-Fi attacks need a USB OTG Wi-Fi adapter with monitor-mode injection; the internal chip is blocked (it can crash the whole phone).
- HackRF One support is receive only (info, spectrum sweep, raw IQ capture). It does not transmit, does not decode
  Wi-Fi frames, and raw IQ files need a PC tool (GNU Radio, SDR#, inspectrum, Universal Radio Hacker) for analysis.
- KRACK and FragAttacks testers need modified Linux drivers; on the phone the app captures and
  guides, the full test suite runs best in the Kali chroot with a supported USB adapter.
- `hid_inject.py` follows HIDP for boot keyboards, but the SkySafe advisory has no public PoC script;
  host stacks differ (kernel `hidp`, BlueZ input plugin, Windows, macOS), so test it against your own device.
- The pcap parser is triage-grade (no TCP reassembly, VLAN, IPv6 payloads).
- A crash is not code execution. BrakTooth/BIAS/KNOB/SweynTooth LL exploits need firmware or
  dedicated radios that a phone app cannot provide.
- `iptables -t nat -F` on MITM stop flushes all NAT rules on the phone.
- Use only on networks and devices you own or are authorized to test.
