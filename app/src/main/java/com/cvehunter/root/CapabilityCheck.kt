package com.cvehunter.root

/**
 * Checks what the phone's kernel and radios allow: monitor mode, frame injection, AP mode,
 * Bluetooth HCI access, USB OTG host mode, NAT/IP forwarding. Ends with a verdict that maps
 * each result to the app attacks it enables. Blocking; call from Dispatchers.IO.
 */
object CapabilityCheck {

    private fun yn(b: Boolean) = if (b) "YES" else "NO"

    fun report(): String {
        if (!RootShell.check()) return "Root: NO. Kernel and hardware checks need root (su).\n"
        val sb = StringBuilder()
        val kernel = RootShell.exec("uname -r", 5).trim().ifEmpty { "?" }
        val iface = RootExploits.wifiIface()

        // ---------- Kernel ----------
        sb.append("== Kernel ==\n")
        val nhDir = RootShell.exec("test -d /data/local/nhsystem && echo yes", 4).contains("yes")
        val nhMod = RootShell.exec("ls /system/lib/modules /vendor/lib/modules /lib/modules 2>/dev/null | grep -ic nethunter", 6).trim().toIntOrNull() ?: 0
        val nethunter = kernel.contains("nethunter", true) || kernel.contains("kali", true) || nhDir || nhMod > 0
        sb.append("Kernel: $kernel\n")
        sb.append("NetHunter/Kali kernel or chroot: ${yn(nethunter)}${if (nhDir) " (Kali chroot present)" else ""}\n")
        sb.append("SELinux: ${RootShell.exec("getenforce 2>/dev/null", 4).trim().ifEmpty { "?" }}\n")

        val cfg = RootShell.exec(
            "(zcat /proc/config.gz 2>/dev/null || cat /boot/config 2>/dev/null || " +
                "cat /lib/modules/$kernel/config 2>/dev/null) | grep -E '^(CONFIG_CFG80211|CONFIG_MAC80211|" +
                "CONFIG_MAC80211_MESH|CONFIG_NL80211_TESTMODE|CONFIG_BT|CONFIG_BT_HCIUART|CONFIG_BT_HCIVHCI|" +
                "CONFIG_BT_HIDP|CONFIG_BT_LE|CONFIG_USB_OTG|CONFIG_PACKET|CONFIG_NETFILTER|CONFIG_IP_NF_NAT)=' " +
                "| sort -u", 12).trim()
        val mods = RootShell.exec("cut -d' ' -f1 /proc/modules 2>/dev/null | tr '\\n' ' '", 6).trim()
            .split(' ').filter { it.isNotBlank() }
        val cfgReadable = cfg.isNotEmpty()
        fun cfgHas(opt: String) = Regex("(?m)^$opt=[ym]$").containsMatchIn(cfg)
        fun modHas(name: String) = mods.any { it == name || it.startsWith("$name") }
        fun opt(opt: String, mod: String): String = when {
            cfgReadable && cfgHas(opt) -> "yes"
            cfgReadable -> "no"
            modHas(mod) -> "yes (module loaded)"
            else -> "?"
        }

        sb.append("Kernel config: ${if (cfgReadable) "readable" else "not readable (CONFIG_IKCONFIG off) — using /proc/modules"}\n")
        sb.append("  802.11 stack cfg80211/mac80211: ${opt("CONFIG_MAC80211", "mac80211")} (cfg80211 ${opt("CONFIG_CFG80211", "cfg80211")})\n")
        sb.append("  nl80211 testmode (monitor/inject support): ${opt("CONFIG_NL80211_TESTMODE", "cfg80211")}\n")
        sb.append("  Bluetooth core: ${opt("CONFIG_BT", "bluetooth")}, HIDP: ${opt("CONFIG_BT_HIDP", "hidp")}, " +
            "HCI UART/USB: ${opt("CONFIG_BT_HCIUART", "hci_uart")}/${opt("CONFIG_BT_HCIUSB", "btusb")}\n")
        sb.append("  Raw packet sockets (tcpdump): ${opt("CONFIG_PACKET", "af_packet")}, " +
            "NAT (MITM redirect): ${opt("CONFIG_IP_NF_NAT", "nf_nat")}\n")
        sb.append("  USB host/OTG: ${opt("CONFIG_USB_OTG", "usb_f_")}\n")
        val ipForward = RootShell.exec("test -w /proc/sys/net/ipv4/ip_forward && echo yes", 4).contains("yes")
        sb.append("  ip_forward writable: ${yn(ipForward)}\n")

        // ---------- Wi-Fi radio ----------
        sb.append("\n== Wi-Fi hardware ==\n")
        val devs = ToolBox.iw("dev 2>/dev/null | grep -E 'Interface|type'", 8).trim()
        sb.append("Interfaces: ${devs.replace('\n', ' ').ifEmpty { "(none)" }}\n")
        val driver = RootShell.exec("basename \$(readlink -f /sys/class/net/$iface/device/driver 2>/dev/null) 2>/dev/null", 5).trim()
        val pci = RootShell.exec("cat /sys/class/net/$iface/device/vendor /sys/class/net/$iface/device/device 2>/dev/null | tr '\\n' ' '", 5).trim()
        sb.append("Chip driver: ${driver.ifEmpty { "?" }}${if (pci.isNotEmpty()) " (ids $pci)" else ""}\n")
        val iwPhy = ToolBox.iw("phy 2>/dev/null", 10)
        val modes = iwPhy.lines().filter { it.trim().startsWith("* ") && it.trim().length < 30 }
            .map { it.trim().removePrefix("* ").trim() }.distinct()
        val monitorCap = Regex("(?m)^[ \\t]*\\* monitor[ \\t]*$").containsMatchIn(iwPhy)
        val apCap = Regex("(?m)^[ \\t]*\\* AP[ \\t]*$").containsMatchIn(iwPhy)
        val has5g = Regex("(?m)^[ \\t]*\\* 5[0-9]{3}(\\.[0-9]+)? MHz").containsMatchIn(iwPhy)
        val has6g = Regex("(?m)^[ \\t]*\\* (59[0-9]{2}|6[0-9]{3}|7[0-9]{3})").containsMatchIn(iwPhy)
        sb.append("Driver lists monitor mode: ${yn(monitorCap || Regex("type monitor").containsMatchIn(devs))}\n")
        sb.append("Driver lists AP mode: ${yn(apCap)}\n")
        sb.append("5 GHz band: ${yn(has5g)}, 6 GHz band: ${yn(has6g)}\n")
        if (iwPhy.isNotBlank() && modes.isNotEmpty()) sb.append("Interface modes from iw phy: ${modes.joinToString(", ")}\n")

        // Real injection test only on a USB adapter; the internal chip can crash the whole phone.
        var injection = false
        var injNote = ""
        if (RootExploits.monitorSafeIface() != null) {
            if (ToolBox.path("aireplay-ng") == null) {
                injNote = "aireplay-ng not installed — injection not tested"
            } else {
                RootExploits.enableMonitorMode()
                val ap = ToolBox.cmd("aireplay-ng")
                val out = if (ap == null) "" else RootShell.exec("$ap --test mon0 2>&1", 32)
                    .replace(Regex("\\[timeout after \\d+s]"), "").trim()
                RootShell.exec("pkill aireplay-ng 2>/dev/null", 4)
                RootExploits.disableMonitorMode()
                injection = out.contains("Injection is working", true) || out.contains("30/30")
                injNote = if (injection) "aireplay-ng --test mon0: Injection is working"
                else "aireplay-ng --test mon0: ${out.lines().firstOrNull { it.isNotBlank() }?.trim() ?: "no output"}"
            }
        } else injNote = "skipped: no USB Wi-Fi adapter — internal chip is not used for monitor mode (can crash the phone)"
        sb.append("Monitor mode usable: ${yn(monitorCap || devs.contains("type monitor"))}\n")
        sb.append("Frame injection works: ${yn(injection)} — $injNote\n")

        // ---------- USB host (external radios) ----------
        sb.append("\n== USB / external radios ==\n")
        val usb = RootShell.exec(
            "if command -v lsusb >/dev/null 2>&1; then lsusb; else for f in /sys/bus/usb/devices/*/product; " +
                "do cat \$f 2>/dev/null; done; fi", 8).trim()
        val usbLines = usb.lines().filter { it.isNotBlank() }
        sb.append("USB host mode (OTG) works: ${yn(usbLines.isNotEmpty())}\n")
        if (usbLines.isNotEmpty()) usbLines.take(6).forEach { sb.append("  USB device: ${it.trim().take(90)}\n") }
        else sb.append("  No USB devices seen. Attach a powered OTG adapter with a USB Wi-Fi or BT dongle.\n")
        val usbWifi = usb.contains("wireless", true) || usb.contains("802.11", true) || usb.contains("wlan", true) || usb.contains("atheros", true) || usb.contains("ralink", true) || usb.contains("realtek", true) || usb.contains("mediatek", true)
        val usbBt = usb.contains("bluetooth", true)
        if (usbLines.isNotEmpty()) sb.append("  External Wi-Fi adapter seen: ${yn(usbWifi)}; USB Bluetooth adapter seen: ${yn(usbBt)}\n")

        // ---------- Bluetooth ----------
        sb.append("\n== Bluetooth hardware ==\n")
        val hci = RootShell.exec("ls /sys/class/bluetooth 2>/dev/null | tr '\\n' ' '", 5).trim()
        sb.append("HCI controllers in /sys/class/bluetooth: ${hci.ifEmpty { "(none)" }}\n")
        val hciInfo = ToolBox.run("hciconfig", "-a", 10)?.lines()
            ?.filter { it.contains("Bus:") || it.contains("BD Address") || it.contains("HCI Version") || it.contains("UP RUNNING") || it.contains("DOWN") }
            ?.take(8)?.joinToString("\n")?.trim().orEmpty()
        if (hciInfo.isEmpty()) sb.append("hciconfig: not installed or no adapter answers (BlueZ needed; internal BT is usually held by Android)\n")
        else sb.append("hciconfig:\n").append(hciInfo.lines().joinToString("\n") { "  $it" }).append("\n")
        val btAccess = hciInfo.contains("BD Address")
        sb.append("Bluetooth HCI usable by BlueZ tools: ${yn(btAccess)}\n")

        // ---------- Tools ----------
        val tools = listOf("aireplay-ng", "airodump-ng", "hcxdumptool", "hcxpcapngtool", "hashcat",
            "hostapd", "hostapd-mana", "eaphammer", "dnsmasq", "tcpdump", "arpspoof", "nmap",
            "hciconfig", "hcitool", "sdptool", "l2ping", "btmon", "openssl", "git")
        val have = tools.filter { ToolBox.has(it) }
        val miss = tools.filter { !ToolBox.has(it) }
        sb.append("\n== Tools ==\n")
        sb.append("Installed: ${have.joinToString(", ").ifEmpty { "-" }}\n")
        if (miss.isNotEmpty()) sb.append("Missing: ${miss.joinToString(", ")}\n")

        // ---------- Verdict ----------
        sb.append("\n== What is possible on this phone ==\n")
        fun verdict(ok: Boolean, what: String) = sb.append("[${if (ok) "YES" else "NO "}] $what\n")
        verdict(monitorCap || devs.contains("type monitor"), "Passive Wi-Fi capture on mon0 (tcpdump, airodump-ng, PMKID)")
        verdict(injection, "Wi-Fi frame injection: deauth, handshake force, reaver WPS, evil twin")
        verdict(apCap, "Wi-Fi AP mode: evil twin, rogue enterprise AP (hostapd-mana / eaphammer)")
        verdict(has5g, "5 GHz channel scanning and capture")
        verdict(btAccess, "BlueZ tools on a Bluetooth controller: SDP, l2ping, KNOB, hid_inject.py")
        verdict(usbLines.isNotEmpty(), "USB OTG host: external Wi-Fi / Bluetooth adapter")
        verdict(usbWifi, "External USB Wi-Fi adapter attached (use for monitor + injection)")
        verdict(usbBt, "External USB Bluetooth adapter attached (use for BlueZ attacks)")
        verdict(ipForward, "ARP spoof / DNS MITM (ip_forward + iptables NAT)")
        verdict(ToolBox.has("tcpdump") || cfgReadable, "Raw packet capture (needs tcpdump binary)")
        if (RootExploits.monitorSafeIface() == null) sb.append("Note: the internal Wi-Fi chip can crash the whole phone in monitor/injection/AP mode. Wi-Fi attacks are blocked until a USB OTG adapter is attached and selected with 'Adapters'.\n")
        if (!apCap) sb.append("Note: no AP mode in the driver — evil twin / rogue enterprise AP need an external adapter.\n")
        if (!btAccess) sb.append("Note: BlueZ cannot open the Bluetooth controller — attach a USB Bluetooth adapter or use the NetHunter BT Arsenal.\n")
        return sb.toString()
    }
}
