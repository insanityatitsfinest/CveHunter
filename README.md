# CveHunter

Native Kotlin + Jetpack Compose Android app for a rooted OnePlus (built for the OnePlus 8T).
It scans Wi-Fi, Bluetooth/BLE and IP hosts, fingerprints services, matches known CVEs, and runs
PoC probes. Exploit order: **root -> Termux -> app-space probe**.

## Features

- **Scanners**: Wi-Fi AP scan (WPA2/WPS/WPA3 capability match), Bluetooth classic + BLE scan,
  TCP `/24` sweep with service banner grabbing.
- **Multi-protocol discovery**: SSDP + mDNS from the app; nmap UDP broadcast scripts and IPv6 NDP
  sweep with root.
- **CVE matcher + OTA database**: bundled `cve_database.json` seed, persisted copy in `filesDir`,
  HTTPS update from the repo copy (24 h throttle + manual "Update DB").
- **App-space probes**: Heartbleed (CVE-2014-0160), SSLv3/POODLE (CVE-2014-3566), Shellshock
  (CVE-2014-6271), SMBv1 dialect/negotiate triage (MS17-010).
- **Root toolbox** (`su`): nmap NSE `vuln` confirmation, monitor mode, deauth, ARP spoof, tcpdump,
  BlueBorne/BleedingBit l2ping ladder, DNS MITM (dnsmasq + iptables DNAT).
- **Wi-Fi attack chain**: injection check, PMKID capture (hcxdumptool/hcxpcapngtool), handshake
  capture + crack, WPS audit (reaver), evil twin (hostapd).
- **Bluetooth, deeper**: SDP dump, KNOB watch (`btmon`), pairing audit, link-key reuse.
- **Fuzzers with crash oracle**: TCP service fuzzer (port liveness before/after each payload) and
  BLE GATT fuzzer (connection loss = crash candidate).
- **Capture viewer**: in-app pure-Kotlin pcap parser (Ethernet/IPv4/TCP/UDP/ICMP/ARP).
- **HTML report**: one-tap shareable report via FileProvider.

## Project tree

```
CveHunter/
├── settings.gradle.kts
├── build.gradle.kts
├── cve_database.json                     # hosted OTA copy (raw GitHub URL)
└── app/
    ├── build.gradle.kts
    └── src/main/
        ├── AndroidManifest.xml
        ├── assets/cve_database.json      # bundled seed (version 2)
        ├── res/values/strings.xml
        ├── res/xml/file_paths.xml
        └── java/com/cvehunter/
            ├── MainActivity.kt
            ├── AppViewModel.kt
            ├── model/Models.kt
            ├── scan/WifiScanner.kt
            ├── scan/BluetoothScanner.kt
            ├── scan/NetworkSweep.kt
            ├── probe/BannerGrabber.kt
            ├── cve/CveDatabase.kt
            ├── cve/CveMatcher.kt
            ├── capture/PcapParser.kt
            ├── report/HtmlReport.kt
            ├── discover/UdpDiscovery.kt
            ├── discover/RootNeighborScanner.kt
            ├── root/RootShell.kt
            ├── root/RootExploits.kt
            ├── root/RootMitm.kt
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
# Option A: local Gradle
gradle assembleDebug

# Option B: generate the wrapper once, then use it
gradle wrapper --gradle-version 8.7
./gradlew assembleDebug

adb install -r app/build/outputs/apk/debug/app-debug.apk
```

This project was built with Gradle 8.7 + AGP 8.5.2 + Kotlin 2.0.20.
Run on a physical device (emulators have no radios).

## OnePlus / Magisk setup

1. Magisk: `su -c id` must return `uid=0`. Grant root to CveHunter when Magisk asks.
2. Termux packages (the root module shells into them):
   `pkg install nmap dsniff bluez tcpdump aircrack-ng net-tools dnsmasq hashcat hcxtools hcxdumptool reaver avahi btmon`
3. Monitor mode: the app tries `iw dev wlan0 interface add mon0 type monitor` automatically.
   Use "Check injection" first. If injection fails, capture-only attacks (PMKID passive, tcpdump,
   fuzzing) still work; active ones (deauth/WPS/evil twin) will not.

## Use

1. Grant location + Bluetooth permissions.
2. **Scan Wi-Fi**, **Scan BT**, **Sweep /24**, **Discover all**.
3. Tap **Inspect** on a device: fingerprint it, see matched CVEs, run probes, fuzz, and use root
   actions (Deauth, ARP spoof, PMKID, Fuzz GATT, Fuzz :80/:445).
4. **Capture 15s** -> view parsed packets in-app. **DNS MITM** -> ARP-spoof a target -> **MITM log**.
5. **Report** -> share the HTML report. **Update DB** -> pull the latest `cve_database.json`.

## OTA database

`CveDatabase.DEFAULT_URL` points at
`https://raw.githubusercontent.com/insanityatitsfinest/CveHunter/main/cve_database.json`.
Bump `"version"` on every change. Unknown `exploitId`s are safe (the engine reports "No probe").

## Limits

- Active Wi-Fi attacks need monitor-mode injection; some 8T kernels refuse it.
- The pcap parser is triage-grade (no TCP reassembly, VLAN, IPv6 payloads).
- A crash is not code execution. The crash oracle proves something broke; turning that into a
  shell needs reverse engineering.
- `iptables -t nat -F` on MITM stop flushes all NAT rules on the phone.
- Use only on networks and devices you own or are authorized to test.
