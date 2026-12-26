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
