package com.cvehunter.root

/**
 * Finds security tools installed on a rooted OnePlus 8 Pro running a NetHunter kernel:
 * NetHunter terminal (nhterm), Termux, and the Kali chroot at /data/local/nhsystem.
 */
object ToolBox {

    private val CHROOTS = listOf("/data/local/nhsystem/kali-arm64", "/data/local/nhsystem/kali-armhf")

    /** Where iw may live: Android bins, NetHunter/Termux, or the Kali chroot. */
    private val IW_PATHS = listOf(
        "/system/bin/iw", "/system/xbin/iw", "/vendor/bin/iw", "/sbin/iw",
        "/data/data/com.offsec.nhterm/files/usr/bin/iw",
        "/data/data/com.termux/files/usr/bin/iw",
        "/data/local/nhsystem/kali-arm64/usr/sbin/iw", "/data/local/nhsystem/kali-arm64/usr/bin/iw",
        "/data/local/nhsystem/kali-armhf/usr/sbin/iw", "/data/local/nhsystem/kali-armhf/usr/bin/iw"
    )
    @Volatile private var iwPath: String? = null

    private val DIRS = listOf(
        "/data/data/com.offsec.nhterm/files/usr/bin",
        "/data/data/com.termux/files/usr/bin",
        "/system/bin", "/system/xbin", "/vendor/bin", "/sbin"
    ) + CHROOTS.flatMap { listOf("$it/usr/bin", "$it/usr/sbin", "$it/bin", "$it/sbin") }

    @Volatile private var bins: Map<String, String>? = null

    /** Lists executables in every known bin dir. Blocking; needs root to read chroot dirs. */
    fun refresh(): Map<String, String> = synchronized(this) {
        val map = LinkedHashMap<String, String>()
        for (d in DIRS) {
            val out = RootShell.exec("ls -1 $d 2>/dev/null", 8)
            out.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.forEach { n ->
                if (!map.containsKey(n)) map[n] = "$d/$n"
            }
        }
        bins = map
        map
    }

    private fun map(): Map<String, String> = bins ?: refresh()

    /** Bin dirs first, then cloned PoC tools under the chroot /opt/cvehunter or /data/local/tmp/cvehunter. */
    fun path(name: String): String? = map()[name] ?: PocInstaller.find(name)
    fun has(name: String): Boolean = path(name) != null

    /** Shell command for iw: installed path (chroot-wrapped when needed) or bare iw. */
    fun iwCmd(): String {
        val p = iwPath ?: run {
            val checks = IW_PATHS.joinToString(" ") { "if [ -x $it ]; then echo $it; exit 0; fi;" }
            val found = RootShell.exec(checks, 5).lineSequence().map { it.trim() }
                .firstOrNull { it.startsWith("/") } ?: "iw"
            iwPath = found
            found
        }
        val root = CHROOTS.firstOrNull { p.startsWith("$it/") } ?: return p
        return "chroot $root ${p.removePrefix(root)}"
    }

    /** Shell command for a tool by name: installed path, chroot-wrapped if it lives in Kali. Null if missing. */
    fun cmd(binary: String): String? {
        val p = path(binary) ?: return null
        val root = CHROOTS.firstOrNull { p.startsWith("$it/") } ?: return p
        return "chroot $root ${p.removePrefix(root)}"
    }

    /** Result of the injection test: ok=true when aireplay-ng reports working injection. */
    data class InjectionResult(val ok: Boolean, val text: String, val why: String)

    private fun channelOfFreq(freq: Int): Int = when {
        freq in 2412..2484 -> (freq - 2407) / 5
        freq in 5000..5900 -> (freq - 5000) / 5
        freq in 5955..7115 -> (freq - 5950) / 5
        else -> 0
    }

    /** First BSS from a scan: BSSID, frequency, channel. */
    private fun scanTarget(iw: String, base: String?): Triple<String, Int, Int>? {
        var scan = RootShell.exec("$iw dev mon0 scan 2>&1", 15)
        if (!scan.contains("BSS ") && base != null) {
            RootShell.exec("ip link set $base down 2>&1", 5)
            scan = RootShell.exec("$iw dev mon0 scan 2>&1", 15)
        }
        var bssid: String? = null
        var freq = 0
        for (line in scan.lineSequence()) {
            val l = line.trim()
            if (l.startsWith("BSS ")) {
                if (bssid != null && freq > 0) break
                val m = Regex("^BSS ([0-9a-fA-F:]{17})").find(l) ?: continue
                bssid = m.groupValues[1]
                freq = 0
            } else if (l.startsWith("freq:") && bssid != null && freq == 0) {
                freq = l.removePrefix("freq:").trim().substringBefore(' ').toDoubleOrNull()?.toInt() ?: 0
            }
        }
        val b = bssid ?: return null
        val ch = channelOfFreq(freq)
        if (ch == 0) return null
        return Triple(b, freq, ch)
    }

    /** Result of the deauth check, with the frame count that aireplay-ng reported. */
    private data class DeauthOutcome(val text: String, val ok: Boolean, val why: String)

    /**
     * Real injection round: send [rounds] broadcast deauth loops to an AP found by a scan.
     * aireplay-ng prints one "Sending DeAuth ... to broadcast" line per loop and sends 128
     * frames per loop. ok=true only when aireplay-ng exited 0 and reported at least one loop.
     */
    private fun deauthTest(iw: String, ap: String, base: String?, rounds: Int = 5): DeauthOutcome {
        val t = scanTarget(iw, base) ?: return DeauthOutcome(
            "deauth test: no AP found by scan\n", false, "no AP found by scan")
        val (bssid, _, ch) = t
        RootShell.exec("$iw dev mon0 set channel $ch 2>&1", 5)
        val raw = RootShell.exec("$ap --deauth $rounds -a $bssid mon0 2>&1; echo \"exit=\$?\"", 12)
        RootShell.exec("pkill -f '[a]ireplay-ng' 2>/dev/null", 4)
        val exit = Regex("(?m)^exit=(\\d+)\\s*$").find(raw)?.groupValues?.get(1)?.toIntOrNull()
        val exited = exit?.toString() ?: "none (timeout or killed)"
        val out = raw.replace(Regex("(?m)^exit=\\d+\\s*$"), "")
            .replace(Regex("\\[timeout after \\d+s]"), "").trim()
        val lines = out.split('\n', '\r').map { it.trim() }.filter { it.isNotEmpty() }
        // Broadcast lines look like: Sending DeAuth (code 7) to broadcast -- BSSID: [xx:..]
        val sentRounds = lines.count {
            it.contains("Sending", true) && it.contains("DeAuth", true) && it.contains("to broadcast", true)
        }
        val frames = sentRounds * 128
        val bad = lines.firstOrNull { l ->
            listOf("error", "failed", "No such device", "Operation not supported", "Invalid", "not found")
                .any { l.contains(it, true) }
        }
        val timedOut = raw.contains("[timeout after")
        val ok = exit == 0 && sentRounds > 0 && !timedOut && bad == null
        val head = "deauth test ch $ch -> $bssid"
        val status = when {
            ok -> "$head: aireplay-ng reported $sentRounds broadcast rounds = $frames frames (128 per round), exit 0: OK"
            sentRounds > 0 -> "$head: FAILED, exit $exited after $sentRounds sending rounds (exact frame count unknown)"
            else -> "$head: FAILED, 0 frames reported sent (exit $exited${if (timedOut) ", timeout" else ""})"
        }
        val why = when {
            ok -> "sent $frames deauth frames ($sentRounds x 128 broadcast rounds, aireplay-ng exit 0)"
            bad != null -> "deauth test: $bad"
            sentRounds > 0 -> "deauth test: aireplay-ng exit $exited after $sentRounds sending rounds"
            else -> "deauth test: 0 frames reported sent (aireplay-ng exit $exited${if (timedOut) ", timeout" else ""})"
        }
        val shown = out.ifEmpty { "(no output)" }
        return DeauthOutcome("$status\n${shown.take(500)}\n", ok, why)
    }

    /**
     * Runs aireplay-ng --test mon0 on a few busy channels. The test needs an AP that answers probe
     * requests on the current channel, so set the channel first. If probes get no answer, it runs a
     * real injection test: scan for an AP and send 5 broadcast deauth loops to it. Returns every output.
     */
    fun injectionTest(base: String? = null, channels: List<Int> = listOf(6, 1, 11), secondsPerChannel: Int = 12): InjectionResult {
        val ap = cmd("aireplay-ng") ?: return InjectionResult(false, "", "aireplay-ng is not installed")
        val iw = iwCmd()
        var lastOut = ""
        val sb = StringBuilder()
        for (ch in channels) {
            var set = RootShell.exec("$iw dev mon0 set channel $ch 2>&1", 5).trim()
            if (set.isNotEmpty() && base != null) {
                // Another interface on the same radio can block the channel change: bring it down.
                RootShell.exec("ip link set $base down 2>&1", 5)
                set = RootShell.exec("$iw dev mon0 set channel $ch 2>&1", 5).trim()
            }
            val raw = RootShell.exec("$ap --test mon0 2>&1", secondsPerChannel)
            RootShell.exec("pkill -f '[a]ireplay-ng' 2>/dev/null", 4)
            val out = raw.replace(Regex("\\[timeout after \\d+s]"), "").trim()
            lastOut = out
            sb.append("channel $ch${if (set.isNotEmpty()) " (channel change failed: ${set.take(80)})" else ""}: ${out.ifEmpty { "(no output)" }}\n")
            if (out.contains("Injection is working", true) || out.contains("30/30")) {
                if (base != null) RootShell.exec("ip link set $base up 2>&1", 5)
                return InjectionResult(true, sb.toString().trim(), "Injection is working")
            }
        }
        // Probe requests got no answer: send 5 broadcast deauth loops to the first AP from a scan.
        val d = deauthTest(iw, ap, base)
        sb.append(d.text)
        if (base != null) RootShell.exec("ip link set $base up 2>&1", 5)
        if (d.ok) return InjectionResult(true, sb.toString().trim(), "${d.why} (probe requests got no answer)")
        val lines = lastOut.lines().map { it.trim() }.filter { it.isNotEmpty() && !it.contains("Trying broadcast probe requests") }
        val probeWhy = lines.firstOrNull {
            it.contains("No AP", true) || it.contains("NOT working", true) || it.contains("fail", true) || it.contains("error", true)
        } ?: lines.lastOrNull() ?: "no AP answered the probe requests on channels ${channels.joinToString(", ")}"
        return InjectionResult(false, sb.toString().trim(), "$probeWhy; ${d.why}")
    }

    /** Run iw with args from Android bins, NetHunter/Termux, or the Kali chroot. */
    fun iw(args: String, timeoutSec: Int = 8): String = RootShell.exec("${iwCmd()} $args 2>&1", timeoutSec)

    /** Run a tool by name. Kali chroot binaries are wrapped with chroot. Returns null if not installed. */
    fun run(binary: String, args: String, timeoutSec: Int = 30): String? {
        val p = path(binary) ?: return null
        val root = CHROOTS.firstOrNull { p.startsWith("$it/") }
        val cmd = if (root != null) {
            "chroot $root /usr/bin/$binary $args 2>&1 || chroot $root /bin/$binary $args 2>&1"
        } else {
            "$p $args 2>&1"
        }
        return RootShell.exec(cmd, timeoutSec)
    }

    /** Run a tool and kill it after [seconds]. Chroot binaries are wrapped with chroot + timeout. */
    fun runTimed(binary: String, args: String, seconds: Int): String? {
        val p = path(binary) ?: return null
        val root = CHROOTS.firstOrNull { p.startsWith("$it/") }
        val cmd = if (root != null) {
            val rel = "/" + p.removePrefix("$root/")
            "chroot $root /usr/bin/timeout ${seconds}s $rel $args 2>&1"
        } else {
            "timeout ${seconds}s $p $args 2>&1"
        }
        return RootShell.exec(cmd, seconds + 15)
    }

    /** Human-readable availability report for the app log. */
    fun report(): String {
        val m = refresh()
        if (m.isEmpty()) return "No tools found (root required to read NetHunter/Termux dirs)"
        val groups = linkedMapOf(
            "Wi-Fi" to listOf(
                "aireplay-ng", "airodump-ng", "aircrack-ng", "hcxdumptool", "hcxpcapngtool",
                "hashcat", "reaver", "hostapd", "hostapd-mana", "eaphammer", "dragonslayer",
                "fragattack.py", "iw", "tcpdump", "arpspoof"
            ),
            "Bluetooth" to listOf(
                "hciconfig", "hcitool", "sdptool", "l2ping", "btmon", "bluetoothctl",
                "bluetoothd", "gatttool", "btvirt"
            ),
            "Network" to listOf("nmap", "dnsmasq"),
            "SDR (HackRF)" to listOf("hackrf_info", "hackrf_sweep", "hackrf_transfer", "hackrf_spiflash", "hackrf_debug")
        )
        val sb = StringBuilder()
        for ((g, tools) in groups) {
            val have = tools.filter { m.containsKey(it) }
            val miss = tools.filter { !m.containsKey(it) }
            sb.append("$g: have [${have.joinToString(", ").ifEmpty { "-" }}]")
            if (miss.isNotEmpty()) sb.append(" missing [${miss.joinToString(", ")}]")
            sb.append("\n")
        }
        val chroot = CHROOTS.firstOrNull { m.values.any { p -> p.startsWith("$it/") } }
        sb.append("Dirs scanned: NetHunter terminal, Termux, system bins")
        if (chroot != null) sb.append(", Kali chroot $chroot")
        return sb.toString()
    }
}
