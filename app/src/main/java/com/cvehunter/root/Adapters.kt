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

    private fun wifiIfaces(): List<String> =
        RootShell.exec("iw dev 2>/dev/null | awk '/Interface/{print \\$2}'", 6)
            .split(Regex("\\s+")).filter { it.isNotBlank() }.distinct()

    private fun phyOf(iface: String): String =
        RootShell.exec("iw dev $iface info 2>/dev/null | awk '/wiphy/{print \\$2; exit}'", 5).trim()

    /** Caps of one Wi-Fi interface from `iw phy phyN`. */
    data class WifiCaps(val iface: String, val monitor: Boolean, val ap: Boolean, val band5: Boolean, val driver: String, val usb: Boolean)

    private fun caps(iface: String): WifiCaps {
        val phy = phyOf(iface)
        val iw = if (phy.isNotEmpty()) RootShell.exec("iw phy phy$phy 2>/dev/null", 10) else ""
        val monitor = Regex("(?m)^[ \\t]*\\* monitor[ \\t]*$").containsMatchIn(iw)
        val ap = Regex("(?m)^[ \\t]*\\* AP[ \\t]*$").containsMatchIn(iw)
        val band5 = Regex("(?m)^[ \\t]*\\* 5[0-9]{3}(\\.[0-9]+)? MHz").containsMatchIn(iw)
        val driver = RootShell.exec("basename \$(readlink -f /sys/class/net/$iface/device/driver 2>/dev/null) 2>/dev/null", 5).trim()
        return WifiCaps(iface, monitor, ap, band5, driver.ifEmpty { "?" }, isUsb("/sys/class/net/$iface/device"))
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
                "do cat \\$f 2>/dev/null; done; fi", 8).lines().filter { it.isNotBlank() }.map { it.trim() }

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

    /** Bring one Wi-Fi adapter into monitor mode as mon0 and remember it for the app attacks. */
    fun activateWifi(iface: String): String {
        if (!isUsb("/sys/class/net/$iface/device"))
            return "Wi-Fi $iface is the internal chip — not used for monitor mode. ${RootExploits.INTERNAL_WIFI_WARNING}\n"
        RootShell.exec("rfkill unblock wifi 2>/dev/null; ip link set $iface up 2>&1", 8)
        RootShell.exec("iw dev mon0 del 2>/dev/null", 5)
        val out = RootShell.exec(
            "iw dev $iface interface add mon0 type monitor 2>&1; ip link set mon0 up 2>&1; " +
                "iw dev mon0 info 2>&1 | head -4", 10).trim()
        val ok = RootShell.exec("iw dev mon0 info >/dev/null 2>&1 && echo yes", 4).contains("yes")
        if (ok) {
            prefs?.edit()?.putString(K_WIFI, iface)?.apply()
            return "Wi-Fi adapter $iface selected, mon0 is up:\n$out\n"
        }
        return "Could not start monitor mode on $iface: ${out.take(200)}\n"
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
        val wifiTxt = if (wifi != null) "$wifi (USB)" else "${RootExploits.managedIface()} (internal, attacks blocked)"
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
        val ifs = wifiIfaces()
        val capsList = ifs.map { caps(it) }
        if (capsList.isEmpty()) {
            sb.append("Wi-Fi: no interface from 'iw dev' (iw missing or radio off)\n")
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
