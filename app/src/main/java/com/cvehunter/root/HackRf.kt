package com.cvehunter.root

import java.io.File
import java.util.Locale

/**
 * HackRF One support (USB SDR, 1 MHz - 6 GHz): detection, info, spectrum sweep and raw IQ capture.
 * Receive only: the app never transmits with the HackRF. Blocking; call from Dispatchers.IO.
 */
object HackRf {
    private const val CHROOT64 = "/data/local/nhsystem/kali-arm64"
    private const val CHROOT32 = "/data/local/nhsystem/kali-armhf"
    private const val TMP = "/data/local/tmp"

    private data class Band(val name: String, val loMhz: Int, val hiMhz: Int, val binHz: Int)

    private val BANDS = listOf(
        Band("2.4 GHz Wi-Fi/BT", 2400, 2484, 1_000_000),
        Band("5 GHz Wi-Fi", 5150, 5850, 1_000_000),
        Band("433 MHz ISM", 430, 440, 100_000),
        Band("915 MHz ISM", 902, 928, 100_000)
    )

    fun bandNames(): List<String> = BANDS.map { it.name }
    fun bandName(index: Int): String = BANDS.getOrNull(index)?.name ?: "?"

    /** USB IDs of attached devices (lsusb line, or sysfs idVendor:idProduct when lsusb is missing). */
    private fun usbIds(): String = RootShell.exec(
        "if command -v lsusb >/dev/null 2>&1; then lsusb; else for d in /sys/bus/usb/devices/*; " +
            "do [ -f \$d/idVendor ] && echo \$(cat \$d/idVendor):\$(cat \$d/idProduct); done; fi", 8)

    /** HackRF One = USB 1d50:6089 (rad1o = 1d50:60a1, Jawbreaker = 1d50:604b). */
    fun usbPresent(): Boolean {
        val ids = usbIds().lowercase()
        return ids.contains("1d50:6089") || ids.contains("1d50:60a1") || ids.contains("1d50:604b") ||
            ids.contains("hackrf")
    }

    private fun chrootOf(path: String): String? =
        listOf(CHROOT64, CHROOT32).firstOrNull { path.startsWith("$it/") }

    private fun installHint(): String {
        val root = listOf(CHROOT64, CHROOT32).firstOrNull {
            RootShell.exec("test -d $it && echo yes", 4).contains("yes")
        }
        return if (root != null)
            "Install in the Kali chroot: chroot $root apt-get update && chroot $root apt-get install -y hackrf"
        else "Install hackrf-tools (Kali/NetHunter: apt install hackrf; Termux: pkg install hackrf)."
    }

    /** One-line status for the adapter bar. */
    fun quickStatus(): String {
        val tools = listOf("hackrf_info", "hackrf_sweep", "hackrf_transfer").any { ToolBox.has(it) }
        val usb = usbPresent()
        return when {
            tools && usb -> "HackRF: ready"
            usb -> "HackRF: USB seen, tools missing"
            tools -> "HackRF: tools ready, no board"
            else -> "HackRF: none"
        }
    }

    /** Detection report, hackrf_info output and install hints. */
    fun info(): String {
        if (!RootShell.check()) return "Root unavailable — HackRF tools need su."
        val sb = StringBuilder()
        val usb = usbPresent()
        val tools = listOf("hackrf_info", "hackrf_sweep", "hackrf_transfer")
        sb.append("HackRF One: ${if (usb) "USB board found" else "not found on USB (looked for 1d50:6089)"}\n")
        if (tools.any { ToolBox.has(it) }) {
            sb.append(ShellTools.run("hackrf_info", "", 10).trim().take(1200)).append("\n")
        } else if (usb) {
            sb.append(installHint()).append("\n")
        }
        sb.append("Tools: " + tools.joinToString(", ") { "$it=${if (ToolBox.has(it)) "yes" else "no"}" })
        if (!usb) {
            sb.append("\nConnect HackRF One by OTG USB. It needs about 500 mA: use a powered hub or a Y-cable.")
            if (tools.none { ToolBox.has(it) }) sb.append("\n").append(installHint())
        }
        return sb.toString()
    }

    /** Sweep one band with hackrf_sweep (receive only) and list the strongest peaks. */
    fun sweep(bandIndex: Int, seconds: Int = 6): String {
        if (!RootShell.check()) return "Root unavailable"
        val band = BANDS.getOrNull(bandIndex) ?: return "Unknown band"
        if (!usbPresent()) return "No HackRF board found on USB (1d50:6089). Connect it by OTG with enough power, then retry."
        val p = ToolBox.path("hackrf_sweep") ?: return "hackrf_sweep not installed. ${installHint()}"
        val root = chrootOf(p)
        val rel = if (root != null) "/" + p.removePrefix(root) else p
        val file = if (root != null) "/tmp/cvehunter_sweep.csv" else "$TMP/cvehunter_sweep.csv"
        val runCmd = if (root != null) "chroot $root /usr/bin/timeout ${seconds}s $rel" else "timeout ${seconds}s $rel"
        val catCmd = if (root != null) "chroot $root cat $file" else "cat $file"
        val args = "-f ${band.loMhz}:${band.hiMhz} -w ${band.binHz} -l 32 -g 40 -a 1 -r $file"
        RootShell.exec("rm -f $file 2>/dev/null; $runCmd $args >/dev/null 2>&1", seconds + 12)
        val csv = RootShell.exec("$catCmd 2>/dev/null | tail -n 40", 20)
        if (csv.isBlank() || !csv.contains(",")) {
            return "Sweep failed: no CSV data from hackrf_sweep on ${band.name}. " +
                "Check the board with HackRF info and check USB power (powered hub or Y-cable)."
        }
        val peaks = parsePeaks(csv, limit = 8)
        if (peaks.isEmpty()) {
            return "Sweep ran on ${band.name} but no peaks were parsed: " +
                (csv.lineSequence().lastOrNull { it.isNotBlank() }?.take(200) ?: "(empty)")
        }
        val sb = StringBuilder()
        sb.append("Spectrum sweep ${band.name} (${band.loMhz}-${band.hiMhz} MHz, ${seconds}s, " +
            "bin ${band.binHz / 1000} kHz, LNA 32 dB, VGA 40 dB, amp on):\n")
        sb.append("Strongest bins (dB from hackrf_sweep):\n")
        for (pk in peaks) sb.append(String.format(Locale.US, "  %.2f MHz  %.1f dB\n", pk.first, pk.second))
        sb.append("Note: HackRF shows energy, it does not decode Wi-Fi frames. Use a USB Wi-Fi adapter for Wi-Fi attacks.")
        return sb.toString()
    }

    private fun parsePeaks(csv: String, limit: Int): List<Pair<Double, Double>> {
        val all = mutableListOf<Pair<Double, Double>>()
        for (line in csv.lineSequence()) {
            val parts = line.trim().split(",")
            if (parts.size < 7) continue
            val low = parts[2].trim().toDoubleOrNull() ?: continue
            val width = parts[4].trim().toDoubleOrNull() ?: continue
            for (i in 6 until parts.size) {
                val db = parts[i].trim().toDoubleOrNull() ?: continue
                all.add((low + (i - 6) * width) / 1_000_000.0 to db)
            }
        }
        val out = mutableListOf<Pair<Double, Double>>()
        for (pk in all.sortedByDescending { it.second }) {
            if (out.none { kotlin.math.abs(it.first - pk.first) < 2.0 }) out.add(pk)
            if (out.size >= limit) break
        }
        return out
    }

    /** Raw IQ capture with hackrf_transfer (receive only). Saves the file in [destDir]/hackrf. */
    fun captureRx(freqMhz: Int, seconds: Int = 5, destDir: String): String {
        if (!RootShell.check()) return "Root unavailable"
        if (freqMhz !in 1..6000) return "Frequency must be 1 to 6000 MHz"
        if (!usbPresent()) return "No HackRF board found on USB (1d50:6089). Connect it by OTG with enough power, then retry."
        val p = ToolBox.path("hackrf_transfer") ?: return "hackrf_transfer not installed. ${installHint()}"
        val root = chrootOf(p)
        val rel = if (root != null) "/" + p.removePrefix(root) else p
        val name = "hackrf_${freqMhz}MHz_${System.currentTimeMillis()}.iq"
        val tmpFile = if (root != null) "/tmp/$name" else "$TMP/$name"
        val rate = 2_000_000
        val samples = rate.toLong() * seconds
        val runCmd = if (root != null) "chroot $root /usr/bin/timeout ${seconds + 5}s $rel" else "timeout ${seconds + 5}s $rel"
        val out = RootShell.exec(
            "$runCmd -r $tmpFile -f ${freqMhz * 1_000_000L} -s $rate -n $samples -l 32 -g 40 -a 1 2>&1 | tail -2",
            seconds + 20)
        val dir = File(destDir, "hackrf").apply { mkdirs() }
        val dst = File(dir, name)
        val cp = RootShell.exec(
            "cp '$tmpFile' '${dst.absolutePath}' 2>/dev/null && rm -f '$tmpFile' && stat -c %s '${dst.absolutePath}'", 25)
        val size = cp.trim().lines().lastOrNull()?.trim()?.toLongOrNull() ?: 0L
        if (size <= 0) return "RX capture failed on $freqMhz MHz: ${out.trim().take(300)}"
        return "HackRF RX capture: ${dst.absolutePath} (${fmtSize(size)}, $freqMhz MHz, " +
            "${rate / 1_000_000} MS/s, ${seconds}s)\n" +
            "Raw IQ file: analyze it on a PC with GNU Radio, SDR#, inspectrum or Universal Radio Hacker." +
            if (out.isNotBlank()) "\n${out.trim().take(200)}" else ""
    }

    private fun fmtSize(b: Long): String = when {
        b >= 1_048_576 -> String.format(Locale.US, "%.1f MB", b / 1_048_576.0)
        b >= 1024 -> "${b / 1024} KB"
        else -> "$b B"
    }
}

/** Runs hackrf_* tools directly, with chroot wrapping for Kali chroot installs. */
private object ShellTools {
    fun run(binary: String, args: String, seconds: Int): String {
        val p = ToolBox.path(binary) ?: return "$binary not installed"
        val root = listOf("/data/local/nhsystem/kali-arm64", "/data/local/nhsystem/kali-armhf")
            .firstOrNull { p.startsWith("$it/") }
        val cmd = if (root != null) {
            val rel = "/" + p.removePrefix("$root/")
            "chroot $root /usr/bin/timeout ${seconds}s $rel $args 2>&1"
        } else {
            "timeout ${seconds}s $p $args 2>&1"
        }
        return RootShell.exec(cmd, seconds + 15)
    }
}
