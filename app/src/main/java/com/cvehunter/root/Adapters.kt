package com.cvehunter.root

import android.content.Context
import android.content.SharedPreferences

/**
 * External radios: USB OTG Wi-Fi adapters, USB Bluetooth adapters, and an ESP32 board
 * (Marauder firmware) on a USB serial port. Finds them, brings them up, remembers the
 * selected Wi-Fi adapter (used by RootExploits.wifiIface) and talks to the ESP32.
 * Blocking; call from Dispatchers.IO.
 */
object Adapters {

    private const val PREFS = "cvehunter"
    private const val K_WIFI = "adapter_wifi"
    private const val K_BT = "adapter_bt"
    private const val K_ESP = "adapter_esp"
    private const val K_MON_ORIG = "adapter_mon_orig"
    private var prefs: SharedPreferences? = null

    fun init(ctx: Context) {
        prefs = ctx.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    }

    fun selectedWifi(): String? = prefs?.getString(K_WIFI, null)
    fun selectedBt(): String? = prefs?.getString(K_BT, null)
    fun selectedEsp(): String? = prefs?.getString(K_ESP, null)

    private fun yn(b: Boolean) = if (b) "YES" else "NO"

    private fun isUsb(path: String): Boolean =
        RootShell.exec("readlink -f $path 2>/dev/null | grep -qi usb && echo yes", 4).contains("yes")

    private fun isMonitorOrAp(name: String) = Regex("^(mon|ap|p2p)").containsMatchIn(name)

    private fun isUsbIface(iface: String): Boolean =
        RootShell.exec(
            "for p in /sys/class/net/$iface/device /sys/class/net/$iface/phy80211/device; do " +
                "readlink -f \$p 2>/dev/null | grep -qi usb && { echo yes; exit 0; }; done", 5).contains("yes")

    /** Known USB Wi-Fi chips: vendor:product -> chip name and driver. */
    private val USB_WIFI = mapOf(
        "0e8d:7612" to "MediaTek MT7612U (mt76x2u)",
        "0e8d:7632" to "MediaTek MT7632U (mt76x2u)",
        "0e8d:7610" to "MediaTek MT7610U (mt76x0u)",
        "0e8d:7601" to "MediaTek MT7601U (mt7601u)",
        "148f:7601" to "MediaTek/Ralink MT7601U (mt7601u)",
        "0846:9053" to "Netgear A6210 (MT7612U, mt76x2u)",
        "7392:b822" to "Edimax EW-7822UAC (MT7612U, mt76x2u)",
        "0cf3:9271" to "Atheros AR9271 (ath9k_htc)",
        "0cf3:7015" to "Atheros AR7010 (ath9k_htc)",
        "148f:5370" to "Ralink RT5370 (rt2800usb)",
        "148f:5372" to "Ralink RT5372 (rt2800usb)",
        "148f:5572" to "Ralink RT5572 (rt2800usb)",
        "0bda:8812" to "Realtek RTL8812AU (88XXau)",
        "0bda:8813" to "Realtek RTL8812AU (88XXau)",
        "0bda:881a" to "Realtek RTL8811AU (88XXau)"
    )

    private val WIFI_DRIVERS = listOf(
        "mt76x2u", "mt76x0u", "mt7601u", "ath9k_htc", "rt2800usb", "88XXau", "rtl8812au"
    )

    data class UsbWifi(val id: String, val name: String, val node: String)

    /** USB Wi-Fi dongles attached now (by USB ID), even when no driver interface exists yet. */
    private fun usbWifiPresent(): List<UsbWifi> {
        val out = RootShell.exec(
            "for d in /sys/bus/usb/devices/*; do [ -f \$d/idVendor ] || continue; " +
                "echo \"\$(cat \$d/idVendor):\$(cat \$d/idProduct)|\${d##*/}|\$(cat \$d/product 2>/dev/null)\"; done", 8)
        return out.lines().mapNotNull { line ->
            val p = line.trim().split("|")
            if (p.size < 2) return@mapNotNull null
            val id = p[0].lowercase()
            val product = p.getOrElse(2) { "" }
            val name = USB_WIFI[id] ?: when {
                product.contains("mt7612", true) || product.contains("mt7662", true) ->
                    "MediaTek MT7612U (mt76x2u)"
                product.contains("mt7610", true) -> "MediaTek MT7610U (mt76x0u)"
                else -> return@mapNotNull null
            }
            UsbWifi(id, name, p[1])
        }.distinctBy { it.id + it.node }
    }

    /** Interfaces from iw dev plus /sys/class/net (works when iw is missing or in the Kali chroot). */
    private fun wifiIfaces(): List<String> {
        val fromIw = Regex("/Interface\\s+(\\S+)").findAll(ToolBox.iw("dev", 6))
            .map { it.groupValues[1] }.toList()
        val fromSys = RootShell.exec(
            "for i in /sys/class/net/*; do [ -e \$i/phy80211 ] || [ -e \$i/wireless ] || continue; " +
                "echo \${i##*/}; done", 5).split(Regex("\\s+")).filter { it.isNotBlank() }
        return (fromIw + fromSys).filter { !isMonitorOrAp(it) }.distinct()
    }

    private fun phyOf(iface: String): String =
        ToolBox.iw("dev $iface info 2>/dev/null | awk '/wiphy/{print \$2; exit}'", 5).trim()

    /** Caps of one Wi-Fi interface from `iw phy phyN`. */
    data class WifiCaps(val iface: String, val monitor: Boolean, val ap: Boolean, val band5: Boolean, val driver: String, val usb: Boolean)

    private fun caps(iface: String): WifiCaps {
        val phy = phyOf(iface)
        val iw = if (phy.isNotEmpty()) ToolBox.iw("phy phy$phy 2>/dev/null", 10) else ""
        val monitor = Regex("(?m)^[ \\t]*\\* monitor[ \\t]*$").containsMatchIn(iw)
        val ap = Regex("(?m)^[ \\t]*\\* AP[ \\t]*$").containsMatchIn(iw)
        val band5 = Regex("(?m)^[ \\t]*\\* 5[0-9]{3}(\\.[0-9]+)? MHz").containsMatchIn(iw)
        val driver = RootShell.exec("basename \$(readlink -f /sys/class/net/$iface/device/driver 2>/dev/null) 2>/dev/null", 5).trim()
        return WifiCaps(iface, monitor, ap, band5, driver.ifEmpty { "?" }, isUsbIface(iface))
    }

    /** Loads USB Wi-Fi kernel modules (mt76/ath9k/rt2800/Realtek) with modprobe or insmod. */
    private fun loadWifiModules(): String {
        val out = RootShell.exec(
            "k=\$(uname -r); " +
                "for m in cfg80211 mac80211 mt76 mt76_usb mt76x2_common mt76x2u mt76x0_common mt76x0u " +
                "mt7601u ath9k_htc rt2800usb 88XXau rtl8812au rtl88xxau; do " +
                "modprobe \$m 2>/dev/null && continue; " +
                "for d in /system/lib/modules /vendor/lib/modules /lib/modules/\$k " +
                "/lib/modules/\$k/kernel/drivers/net/wireless /lib/modules/\$k/extra; do " +
                "for f in \$d/\$m.ko; do [ -f \$f ] && insmod \$f 2>/dev/null && break; done; done; done; " +
                "cut -d' ' -f1 /proc/modules 2>/dev/null | grep -E 'mt76|mt7601|ath9k_htc|rt2800usb|8812|88XX' | tr '\\n' ' '", 30)
        return out.trim()
    }

    /** Firmware files a MediaTek chip needs, from the chip name. */
    private fun fwNeeded(name: String): List<String> = when {
        name.contains("MT7612") || name.contains("MT7632") -> listOf("mt7662u.bin", "mt7662u_rom_patch.bin")
        name.contains("MT7610") -> listOf("mt7610u.bin", "mt7610u_rom_patch.bin")
        name.contains("MT7601") -> listOf("mt7601u.bin")
        else -> emptyList()
    }

    private const val FW_DIRS = "/vendor/firmware /vendor/firmware_mnt/image /system/etc/firmware " +
        "/system/etc/firmware/mediatek /lib/firmware /lib/firmware/mediatek /vendor/lib/firmware /data/firmware"

    private fun findFw(name: String): String? {
        val out = RootShell.exec(
            "for d in $FW_DIRS; do for f in \$d/$name \$d/mediatek/$name; do " +
                "[ -s \$f ] && { echo \$f; exit 0; }; done; done", 6)
        return out.lineSequence().map { it.trim() }.firstOrNull { it.startsWith("/") }
    }

    private fun fwPresent(name: String): Boolean =
        findFw(name) != null ||
            RootShell.exec("test -s /data/local/tmp/cvehunter-fw/$name && echo yes", 4).contains("yes")

    /**
     * Copies missing MediaTek firmware from the Kali chroot to /data/local/tmp/cvehunter-fw
     * and points the kernel firmware loader there (no changes to /system or /vendor).
     */
    private fun prepareFirmware(needed: List<String>): String {
        val dst = "/data/local/tmp/cvehunter-fw"
        val notInSystem = needed.filter { findFw(it) == null }
        if (notInSystem.isEmpty()) return ""
        val roots = listOf("/data/local/nhsystem/kali-arm64", "/data/local/nhsystem/kali-armhf", "")
        RootShell.exec("mkdir -p $dst/mediatek", 5)
        val got = mutableListOf<String>()
        for (name in notInSystem) {
            val inTmp = RootShell.exec("test -s $dst/mediatek/$name && test -s $dst/$name && echo yes", 4).contains("yes")
            if (inTmp) { got.add(name); continue }
            for (r in roots) {
                val out = RootShell.exec(
                    "for f in $r/usr/lib/firmware/mediatek/$name $r/usr/lib/firmware/$name " +
                        "$r/lib/firmware/mediatek/$name $r/lib/firmware/$name " +
                        "$r/system/etc/firmware/$name $r/vendor/firmware/$name; do " +
                        "[ -s \$f ] && { echo \$f; exit 0; }; done", 5)
                val src = out.lineSequence().map { it.trim() }.firstOrNull { it.startsWith("/") }
                if (src != null) {
                    RootShell.exec("cp $src $dst/$name && cp $src $dst/mediatek/$name", 8)
                    got.add(name)
                    break
                }
            }
        }
        if (got.isEmpty()) return ""
        RootShell.exec("printf %s $dst > /sys/module/firmware_class/parameters/path 2>/dev/null", 5)
        return "Copied firmware ${got.joinToString(", ")} to $dst and set the kernel firmware path. "
    }

    /** Unbind and bind the USB interface again so the driver loads firmware that is now present. */
    private fun rebindUsb(nodes: List<String>) {
        if (nodes.isEmpty()) return
        val cmds = WIFI_DRIVERS.joinToString(" ") { d ->
            "if [ -d /sys/bus/usb/drivers/$d ]; then " +
                nodes.joinToString("; ") { n ->
                    "for i in /sys/bus/usb/devices/$n:*; do [ -e \$i ] || continue; " +
                        "b=\$(basename \$i); echo \$b > /sys/bus/usb/drivers/$d/unbind 2>/dev/null; " +
                        "sleep 1; echo \$b > /sys/bus/usb/drivers/$d/bind 2>/dev/null; done"
                } + "; fi"
        }
        RootShell.exec("$cmds; sleep 2", 25)
    }

    /** Last kernel lines about Wi-Fi drivers/firmware, to explain why no interface appeared. */
    private fun dmesgWifi(): String {
        val out = RootShell.exec(
            "dmesg 2>/dev/null | grep -iE 'mt76|mt7662|mt7612|firmware|ath9k|rt2x00|rtl88|usb 1-1' | tail -8", 8)
        return out.lines().map { it.trim() }.filter { it.isNotEmpty() }
            .joinToString(" | ") { it.take(150) }.take(900)
    }

    private fun hciList(): List<String> =
        RootShell.exec("ls /sys/class/bluetooth 2>/dev/null", 5)
            .split(Regex("\\s+")).filter { it.startsWith("hci") }.distinct()

    private fun serialPorts(): List<String> =
        RootShell.exec("ls /dev/ttyUSB* /dev/ttyACM* 2>/dev/null", 5)
            .split(Regex("\\s+")).filter { it.isNotBlank() }.distinct()

    private fun usbDevices(): List<String> =
        RootShell.exec(
            "if command -v lsusb >/dev/null 2>&1; then lsusb; else for f in /sys/bus/usb/devices/*/product; " +
                "do cat \$f 2>/dev/null; done; fi", 8).lines().filter { it.isNotBlank() }.map { it.trim() }

    /** Probe a serial port for an ESP32 (Marauder firmware). Returns the banner text, or "" when silent. */
    fun esp32Probe(port: String): String {
        RootShell.exec("stty -F $port 115200 raw -echo -crtscts 2>/dev/null", 6)
        RootShell.exec("printf '\\r\\n' > $port 2>/dev/null", 4)
        return RootShell.exec("timeout 2s cat $port 2>/dev/null | tr -d '\\000' | head -c 300", 6).trim()
    }

    /** Send one Marauder/serial command to the ESP32 and return its output. */
    fun esp32Command(cmd: String, seconds: Int = 8): String {
        val port = selectedEsp() ?: return "No ESP32 port selected. Tap 'Adapters' first (ESP32 Marauder on USB serial / OTG)."
        RootShell.exec("stty -F $port 115200 raw -echo -crtscts 2>/dev/null", 5)
        RootShell.exec("printf '${cmd.replace("'", "")}\\r\\n' > $port 2>/dev/null", 5)
        val out = RootShell.exec("timeout ${seconds}s cat $port 2>/dev/null | tr -d '\\000' | head -c 2000", seconds + 5)
        return out.trim().ifEmpty { "(no output from $port after command '$cmd')" }
    }

    /** Wi-Fi scan through ESP32 Marauder: scanap, wait, then listap. */
    fun esp32WifiScan(seconds: Int = 10): String {
        if (selectedEsp() == null) return "No ESP32 selected. Put an ESP32 with Marauder firmware on OTG USB and tap 'Adapters'."
        val a = esp32Command("scanap", 3)
        Thread.sleep(seconds * 1000L)
        val b = esp32Command("listap", 5)
        return "ESP32 Marauder scanap (${seconds}s):\n${a.take(300)}\n\nAP list from ESP32:\n$b"
    }

    /** Result of turning monitor mode on: ok=false means mon0 is not up; text says why. */
    data class MonitorResult(val ok: Boolean, val text: String)

    private fun monIsUp(iw: String, name: String): Boolean =
        RootShell.exec("test -e /sys/class/net/$name && $iw dev $name info 2>&1 | grep -q 'type monitor' && echo yes", 5)
            .contains("yes")

    /**
     * Turns on monitor mode as mon0 on a USB Wi-Fi adapter.
     * Methods: add mon0 to the interface, add mon0 to the phy, or switch the adapter itself to
     * monitor mode and rename it to mon0. Returns every step and the error text on failure.
     */
    fun enableMonitor(iface: String): MonitorResult {
        if (!isUsbIface(iface))
            return MonitorResult(false, "FAIL: $iface is not a USB Wi-Fi adapter. ${RootExploits.INTERNAL_WIFI_WARNING}")
        val iw = ToolBox.iwCmd()
        val sb = StringBuilder()
        RootShell.exec("rfkill unblock wifi 2>/dev/null; rfkill unblock all 2>/dev/null", 6)
        if (monIsUp(iw, "mon0")) {
            prefs?.edit()?.putString(K_WIFI, iface)?.apply()
            return MonitorResult(true, "mon0 is already up in monitor mode.\n")
        }
        val driver = RootShell.exec("basename \$(readlink -f /sys/class/net/$iface/device/driver 2>/dev/null) 2>/dev/null", 5).trim()
        val phy = phyOf(iface)
        sb.append("Adapter: $iface (driver ${driver.ifEmpty { "?" }}, phy ${phy.ifEmpty { "?" }})\n")
        fun saveSelected(name: String) {
            prefs?.edit()?.putString(K_WIFI, name)?.apply()
        }
        fun finish(how: String): MonitorResult {
            sb.append("mon0 is up on $iface ($how).\n")
            return MonitorResult(true, sb.toString())
        }
        val alreadyMon = RootShell.exec("$iw dev $iface info 2>&1 | grep -q 'type monitor' && echo yes", 5).contains("yes")
        if (!alreadyMon) {
            // Method 1: add mon0 on the interface, first as-is, then with the interface down.
            RootShell.exec("$iw dev mon0 del 2>/dev/null", 5)
            val a1 = RootShell.exec("$iw dev $iface interface add mon0 type monitor 2>&1", 10).trim()
            if (monIsUp(iw, "mon0")) {
                RootShell.exec("ip link set mon0 up 2>&1", 5)
                if (monIsUp(iw, "mon0")) { saveSelected(iface); return finish("added to interface") }
            }
            sb.append("Add mon0 to $iface failed: ${a1.ifEmpty { "no output" }.take(160)}\n")
            RootShell.exec("ip link set $iface down 2>&1", 5)
            val a1b = RootShell.exec("$iw dev $iface interface add mon0 type monitor 2>&1", 10).trim()
            RootShell.exec("ip link set mon0 up 2>&1", 5)
            if (monIsUp(iw, "mon0")) { saveSelected(iface); return finish("added to interface with $iface down") }
            if (a1b.isNotEmpty() && a1b != a1) sb.append("Add mon0 with $iface down failed: ${a1b.take(160)}\n")
            // Method 2: add mon0 on the phy.
            if (phy.isNotEmpty()) {
                val a2 = RootShell.exec("$iw phy phy$phy interface add mon0 type monitor 2>&1", 10).trim()
                RootShell.exec("ip link set mon0 up 2>&1", 5)
                if (monIsUp(iw, "mon0")) { saveSelected(iface); return finish("added to phy$phy") }
                sb.append("Add mon0 to phy$phy failed: ${a2.ifEmpty { "no output" }.take(160)}\n")
            }
        }
        // Method 3: switch the adapter itself to monitor mode, then rename it to mon0.
        val a3 = RootShell.exec("$iw dev $iface set type monitor 2>&1", 10).trim()
        val switched = RootShell.exec("$iw dev $iface info 2>&1 | grep -q 'type monitor' && echo yes", 5).contains("yes")
        if (switched) {
            val ren = RootShell.exec(
                "ip link set $iface down 2>&1; ip link set $iface name mon0 2>&1; ip link set mon0 up 2>&1", 8).trim()
            if (monIsUp(iw, "mon0")) {
                prefs?.edit()?.putString(K_WIFI, "mon0")?.putString(K_MON_ORIG, iface)?.apply()
                return finish("switched $iface to monitor and renamed to mon0")
            }
            sb.append("Monitor mode works on $iface, but rename to mon0 failed: ${ren.ifEmpty { "no output" }.take(160)}\n")
            RootShell.exec("$iw dev $iface set type managed 2>&1; ip link set $iface up 2>&1", 8)
        } else {
            sb.append("Set type monitor on $iface failed: ${a3.ifEmpty { "no output" }.take(160)}\n")
            RootShell.exec("ip link set $iface up 2>&1", 5)
        }
        val phyOut = if (phy.isNotEmpty())
            RootShell.exec("$iw phy phy$phy 2>/dev/null | grep -iE 'monitor|interface combinations' | head -3", 8).trim() else ""
        val rf = RootShell.exec("rfkill list 2>/dev/null | head -6", 5).trim()
        val dm = dmesgWifi()
        sb.append("FAIL: monitor mode did not turn on for $iface (driver ${driver.ifEmpty { "?" }}).")
        if (phyOut.isNotEmpty()) sb.append(" iw phy: ${phyOut.replace('\n', ' ').take(200)}.")
        if (rf.isNotEmpty()) sb.append(" rfkill: ${rf.replace('\n', ' ').take(200)}.")
        if (dm.isNotEmpty()) sb.append(" dmesg: $dm")
        return MonitorResult(false, sb.toString())
    }

    /** Turns monitor mode off: removes mon0, or restores a renamed USB adapter to managed mode. */
    fun disableMonitor(): String {
        val iw = ToolBox.iwCmd()
        val orig = prefs?.getString(K_MON_ORIG, null)
        if (orig != null && RootShell.exec("test -e /sys/class/net/mon0 && echo yes", 4).contains("yes")) {
            val out = RootShell.exec(
                "ip link set mon0 down 2>&1; $iw dev mon0 set type managed 2>&1; " +
                    "ip link set mon0 name $orig 2>&1; ip link set $orig up 2>&1", 10).trim()
            if (RootShell.exec("test -e /sys/class/net/$orig && echo yes", 4).contains("yes")) {
                prefs?.edit()?.remove(K_MON_ORIG)?.putString(K_WIFI, orig)?.apply()
                return "Monitor mode off: mon0 restored to $orig (managed). ${out.take(160)}"
            }
        }
        val out = RootShell.exec("$iw dev mon0 del 2>/dev/null; echo done", 6).trim()
        prefs?.edit()?.remove(K_MON_ORIG)?.apply()
        return "Monitor mode off: mon0 removed. $out"
    }

    /** Bring one Wi-Fi adapter into monitor mode as mon0 and remember it for the app attacks. */
    fun activateWifi(iface: String): String {
        val r = enableMonitor(iface)
        return if (r.ok) r.text + "Wi-Fi adapter selected, mon0 is up.\n" else r.text
    }

    /** Bring one Bluetooth controller up and remember it. */
    fun activateBt(hci: String): String {
        RootShell.exec("hciconfig $hci up 2>&1", 8)
        val out = RootShell.exec("hciconfig $hci 2>&1 | head -4", 6).trim()
        val ok = out.contains("UP RUNNING")
        if (ok) prefs?.edit()?.putString(K_BT, hci)?.apply()
        return if (ok) "Bluetooth adapter $hci is UP and selected:\n$out\n"
        else "Could not bring $hci up (hciconfig: ${out.take(200).ifEmpty { "not installed or no answer" }})\n"
    }

    /** One-line adapter state for the main screen: active Wi-Fi, Bluetooth, ESP32 and HackRF. Blocking; call from IO. */
    fun summary(): String {
        if (!RootShell.check()) return "Adapters: root needed"
        val wifi = RootExploits.monitorSafeIface()
        val wifiTxt = if (wifi != null) "$wifi (USB)" else {
            val chip = usbWifiPresent().firstOrNull()
            if (chip != null) "USB ${chip.name.split(" (")[0]} seen, no interface yet — tap Adapters"
            else "${RootExploits.managedIface()} (internal, attacks blocked)"
        }
        val bt = selectedBt() ?: hciList().firstOrNull() ?: "none"
        val esp = selectedEsp() ?: "none"
        return "Wi-Fi: $wifiTxt | BT: $bt | ESP32: $esp | ${HackRf.quickStatus()}"
    }

    /**
     * Finds all external radios and sets them up:
     * USB Wi-Fi with monitor mode -> mon0 + selected, external HCI -> up, ESP32 -> probed and saved.
     */
    fun setupAll(): String {
        if (!RootShell.check()) return "Root: NO. Adapter setup needs root (su).\n"
        val sb = StringBuilder()
        sb.append("== Adapters ==\n")

        // ---- Wi-Fi ----
        val loaded = loadWifiModules()
        if (loaded.isNotEmpty()) sb.append("Wi-Fi modules loaded: $loaded\n")
        var ifs = wifiIfaces()
        val usbWifi = usbWifiPresent()
        val existingUsb = RootExploits.monitorSafeIface()
        if (existingUsb != null && !ifs.contains(existingUsb)) ifs = ifs + existingUsb
        if (usbWifi.isNotEmpty()) {
            sb.append("USB Wi-Fi on OTG: " + usbWifi.joinToString(", ") { "${it.name} [${it.id}]" } + "\n")
        }
        if (usbWifi.isNotEmpty() && existingUsb == null) {
            val needed = usbWifi.flatMap { fwNeeded(it.name) }.distinct()
            val fwNote = prepareFirmware(needed)
            if (fwNote.isNotEmpty()) sb.append(fwNote).append("\n")
            rebindUsb(usbWifi.map { it.node })
            ifs = wifiIfaces()
            val stillMissing = needed.filter { !fwPresent(it) }
            if (stillMissing.isNotEmpty()) {
                sb.append("MT76 firmware missing: ${stillMissing.joinToString(", ")}. " +
                    "Put the files from linux-firmware (mediatek/) into /system/etc/firmware or /vendor/firmware, " +
                    "or install the firmware package in the Kali chroot (/usr/lib/firmware/mediatek), then tap Adapters again.\n")
            }
        }
        val capsList = ifs.map { caps(it) }
        if (capsList.isEmpty()) {
            sb.append("Wi-Fi: no interface from iw dev or /sys/class/net (iw missing or radio off)\n")
            if (usbWifi.isNotEmpty()) sb.append("A USB Wi-Fi dongle is attached, but its driver did not create an interface.\n")
            val dm = dmesgWifi()
            if (dm.isNotEmpty()) sb.append("dmesg (Wi-Fi): $dm\n")
        } else {
            for (c in capsList) {
                sb.append("Wi-Fi $c.iface: ${if (c.usb) "USB (external)" else "internal"}, driver $c.driver, " +
                    "monitor ${yn(c.monitor)}, AP ${yn(c.ap)}, 5GHz ${yn(c.band5)}\n")
            }
        }
        val externalWifi = capsList.filter { it.usb }
        val bestWifi = externalWifi.firstOrNull { it.monitor } ?: externalWifi.firstOrNull()
        if (bestWifi != null) {
            sb.append("Selecting external USB Wi-Fi ${bestWifi.iface} for monitor mode…\n")
            sb.append(activateWifi(bestWifi.iface))
        } else if (usbWifi.isNotEmpty()) {
            val chip = usbWifi.first()
            sb.append("USB Wi-Fi ${chip.name} is attached but has no active interface yet. Check the dmesg lines above " +
                "for a missing driver module or firmware, then tap Adapters again. If it still fails, use a powered OTG hub.\n")
        } else {
            sb.append("No USB Wi-Fi adapter found. Monitor mode, injection and AP mode are blocked on the internal chip " +
                "because they can crash the whole phone. Attach a USB OTG Wi-Fi adapter (Atheros AR9271, Ralink RT5370, " +
                "MediaTek MT7612U/MT76x0U, Realtek RTL8812AU), then tap 'Adapters' again.\n")
        }

        // ---- Bluetooth ----
        val hcis = hciList()
        if (hcis.isEmpty()) sb.append("Bluetooth: no HCI controller (attach a USB BT adapter or enable Bluetooth)\n")
        else {
            val ext = hcis.filter { isUsb("/sys/class/bluetooth/$it/device") }
            val use = ext.firstOrNull { it != "hci0" } ?: ext.firstOrNull() ?: hcis.firstOrNull { it != "hci0" } ?: hcis.first()
            sb.append("Bluetooth controllers: ${hcis.joinToString(", ")}${if (ext.isNotEmpty()) " (USB external: ${ext.joinToString(", ")})" else ""}\n")
            sb.append(activateBt(use))
        }

        // ---- USB devices ----
        val usb = usbDevices()
        sb.append("USB devices on OTG (${usb.size}): ${if (usb.isEmpty()) "none" else usb.take(6).joinToString(" | ") { it.take(60) }}\n")

        // ---- ESP32 on serial ----
        val ports = serialPorts()
        if (ports.isEmpty()) {
            sb.append("ESP32: no serial port (/dev/ttyUSB* or /dev/ttyACM*). Connect an ESP32 with Marauder firmware by OTG USB.\n")
        } else {
            var found: String? = null
            for (p in ports) {
                val banner = esp32Probe(p)
                val isEsp = banner.contains("Marauder", true) || banner.contains("ESP32", true) || banner.contains("> ")
                sb.append("Serial $p: ${if (banner.isEmpty()) "no answer (press reset on the board)" else "banner: ${banner.replace('\n', ' ').take(80)}"}\n")
                if (isEsp) { found = p; break }
            }
            if (found != null) {
                prefs?.edit()?.putString(K_ESP, found)?.apply()
                sb.append("ESP32 Marauder detected on $found and selected. Use 'ESP32 scan' for Wi-Fi scan (scanap + listap).\n")
            } else if (ports.isNotEmpty()) {
                sb.append("Serial port found but no Marauder banner. Flash Marauder firmware (justcallmekoko/ESP32Marauder) at 115200 baud, " +
                    "or tap 'Adapters' again after a reset.\n")
            }
        }

        // ---- HackRF One (USB SDR) ----
        val hkUsb = HackRf.usbPresent()
        val hkTools = listOf("hackrf_info", "hackrf_sweep", "hackrf_transfer").filter { ToolBox.has(it) }
        sb.append("HackRF One: " + when {
            hkUsb && hkTools.isNotEmpty() -> "USB board present, tools [${hkTools.joinToString(", ")}]. Use 'HackRF info' and the HackRF sweep buttons.\n"
            hkUsb -> "USB board present, tools missing (install hackrf in the Kali chroot or NetHunter).\n"
            hkTools.isNotEmpty() -> "tools installed, no USB board (connect by OTG with enough power: powered hub or Y-cable).\n"
            else -> "none (optional SDR: 1 MHz - 6 GHz, spectrum sweep + IQ capture).\n"
        })

        sb.append("\nActive: Wi-Fi ${selectedWifi() ?: "none"}, Bluetooth ${selectedBt() ?: "none"}, ESP32 ${selectedEsp() ?: "none"}, ${HackRf.quickStatus()}\n")
        return sb.toString()
    }
}
