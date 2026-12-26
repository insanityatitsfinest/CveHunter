# CveHunter

Native Kotlin + Jetpack Compose Android app for a rooted OnePlus (built for a OnePlus 8 Pro with a
NetHunter kernel + Magisk, also runs on 8T). It scans Wi-Fi, Bluetooth/BLE and IP hosts,
fingerprints services, matches known CVEs, and runs PoC probes. Exploit order:
**root (NetHunter/Termux PATH) -> Termux -> app-space probe**.

## Features

- **Scanners**: Wi-Fi AP scan (WPA2/WPA3/WEP/WPS capability match), Bluetooth classic + BLE scan,
  TCP `/24` sweep with service banner grabbing.
- **CVE search tab**: search 129 bundled entries by CVE ID, name or keyword; filter by surface
  (Wi-Fi / Bluetooth / BLE / Network) and severity; open the NVD page; one-tap **Hunt** runs the
  entry's probe on every scanned device that matches its service.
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
  check, CVE-2023-52160 rogue-AP tool check, evil twin, DNS MITM.
- **Bluetooth**: BlueBorne SDP/L2CAP triage, BleedingBit l2ping ladder, generic L2CAP reachability
  ladder (BlueBorne Linux, BleedingTooth, BadBluetooth, BlueFrag), KNOB key-size watch (`btmon`),
  HID service check for CVE-2023-45866, phone stack self-check (Android patch, kernel config,
  BlueZ version, `ClassicBondedOnly`).
- **BLE**: GATT audit without bonding (unauthenticated read/write count, TI OAD `f000ffc0`,
  Fast Pair `FE2C`, vendor UUIDs) and GATT fuzzer with connection-loss crash oracle.
- **Capture viewer**: in-app pcap parser. **HTML report**: share via FileProvider.
- **Tools button**: lists which NetHunter/Termux/Kali tools are installed.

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
└── app/
    ├── build.gradle.kts
    └── src/main/
        ├── AndroidManifest.xml
        ├── assets/cve_database.json      # core seed (v3)
        ├── assets/cve_db_wifi.json       # Wi-Fi CVEs
        ├── assets/cve_db_bluetooth.json  # classic Bluetooth CVEs
        ├── assets/cve_db_braktooth.json  # BrakTooth CVEs
        ├── assets/cve_db_ble.json        # BLE CVEs
        ├── res/values/strings.xml
        ├── res/xml/file_paths.xml
        └── java/com/cvehunter/
            ├── MainActivity.kt
            ├── AppViewModel.kt
            ├── model/Models.kt
            ├── scan/{WifiScanner,BluetoothScanner,NetworkSweep}.kt
            ├── probe/BannerGrabber.kt
            ├── cve/{CveDatabase,CveMatcher}.kt
            ├── capture/PcapParser.kt
            ├── report/HtmlReport.kt
            ├── discover/{UdpDiscovery,RootNeighborScanner}.kt
            ├── root/{RootShell,RootExploits,RootMitm,ToolBox}.kt
            └── exploit/
                ├── ExploitEngine.kt
                ├── TermuxBridge.kt
                ├── WifiAttacks.kt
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

## OnePlus 8 Pro (NetHunter kernel + Magisk) setup

1. Magisk: `su -c id` must return `uid=0`. Grant root to CveHunter when Magisk asks.
2. NetHunter kernel gives the internal Wi-Fi chip monitor mode + injection. The app checks this via
   **Check injection** (`aireplay-ng --test mon0`). An external USB adapter (OTG) is more reliable
   for injection and for Bluetooth HCI tools.
3. Install tools in the NetHunter terminal / Kali chroot (or Termux):
   `apt install aircrack-ng hcxtools hcxdumptool hashcat reaver hostapd dnsmasq nmap dsniff tcpdump bluez bluez-tools btmon`
   Rogue AP tools: `hostapd-mana` or `eaphammer`. Optional: `dragonslayer` (github.com/vanhoefm/dragonslayer),
   `fragattack.py` (github.com/vanhoefm/fragattacks).
4. The app finds tools in NetHunter terminal (`/data/data/com.offsec.nhterm/files/usr/bin`), Termux,
   and the Kali chroot (`/data/local/nhsystem/kali-arm64`), and wraps chroot tools with `chroot`.
5. Android releases the internal BT controller only when the Bluetooth stack is stopped; for
   BlueZ tools (`hcitool`, `sdptool`, `l2ping`, `btmon`) a USB BT adapter or the NetHunter BT
   Arsenal is the reliable path.

## Use

1. Grant location + Bluetooth permissions.
2. **Scan Wi-Fi**, **Scan BT**, **Sweep /24**, **Discover all**. Tap **Tools** to see installed tools.
3. Open **CVE search**: type e.g. `KRACK`, `BlueBorne`, `CVE-2023-45866`, `WPA3`, `SweynTooth`,
   filter by Wi-Fi / Bluetooth / BLE, tap **Hunt** to run the probe on matching devices, or **NVD**
   for details.
4. Or tap **Inspect** on a device: fingerprint it, run probes, fuzz, root actions.
5. **Capture 15s** -> view parsed packets. **DNS MITM** -> ARP-spoof a target -> **MITM log**.
6. **Report** -> share the HTML report. **Update DB** -> pull the five DB files from this repo.

## OTA database

`CveDatabase` fetches all five files from `app/src/main/assets/` in this repo via raw GitHub URLs.
Bump `"version"` in each changed file. Malformed files are rejected; unknown `exploitId`s are safe.

## Limits

- Active Wi-Fi attacks need monitor-mode injection; verify with **Check injection** first.
- KRACK and FragAttacks testers need modified Linux drivers; on the phone the app captures and
  guides, the full test suite runs best in the Kali chroot with a supported USB adapter.
- The pcap parser is triage-grade (no TCP reassembly, VLAN, IPv6 payloads).
- A crash is not code execution. BrakTooth/BIAS/KNOB/SweynTooth LL exploits need firmware or
  dedicated radios that a phone app cannot provide.
- `iptables -t nat -F` on MITM stop flushes all NAT rules on the phone.
- Use only on networks and devices you own or are authorized to test.
