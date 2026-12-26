package com.cvehunter.root

import android.content.Context
import android.util.Base64

/**
 * Installs and runs the PoC tools that turn checks into real exploitation:
 * bundled hid_inject.py (CVE-2023-45866) and the cloned dragonslayer / fragattacks repos.
 * Blocking; call from Dispatchers.IO. Needs root.
 */
object PocInstaller {

    private val CHROOTS = listOf("/data/local/nhsystem/kali-arm64", "/data/local/nhsystem/kali-armhf")
    const val HOST_WORK = "/data/local/tmp/cvehunter"

    /** A Python script placed on disk, with its chroot context (null = run in Android/NetHunter namespace). */
    data class PyScript(val chroot: String?, val toolPath: String, val hostPath: String)

    /** Kali chroot root if one exists (prefers one with python3). */
    fun chrootRoot(): String? =
        CHROOTS.firstOrNull { RootShell.exec("test -x $it/usr/bin/python3 && echo yes", 5).contains("yes") }
            ?: CHROOTS.firstOrNull { RootShell.exec("test -d $it/usr/bin && echo yes", 5).contains("yes") }

    /** Chroot that contains [hostPath], or null when the path is on the Android side. */
    fun chrootOf(hostPath: String): String? = CHROOTS.firstOrNull { hostPath.startsWith("$it/") }

    /** Write text to a host path with root (mkdir -p + base64 decode). */
    fun writeText(path: String, text: String): Boolean {
        val b64 = Base64.encodeToString(text.toByteArray(Charsets.UTF_8), Base64.NO_WRAP)
        RootShell.exec("mkdir -p ${path.substringBeforeLast('/')} && echo '$b64' | base64 -d > $path && chmod 644 $path", 10)
        return RootShell.exec("test -s $path && echo ok", 5).contains("ok")
    }

    /** Writes assets/hid_inject.py to the chroot (preferred) or /data/local/tmp/cvehunter. */
    fun hidScript(ctx: Context): PyScript? {
        val text = runCatching {
            ctx.assets.open("hid_inject.py").bufferedReader().use { it.readText() }
        }.getOrNull() ?: return null
        val root = chrootRoot()
        if (root != null) {
            val host = "$root/opt/cvehunter/hid_inject.py"
            if (!writeText(host, text)) return null
            return PyScript(root, "/opt/cvehunter/hid_inject.py", host)
        }
        val host = "$HOST_WORK/hid_inject.py"
        if (!writeText(host, text)) return null
        return PyScript(null, host, host)
    }

    /** Runs a Python script as root (chroot python3 when the script is in the chroot). */
    fun runPython(script: PyScript, args: String, timeoutSec: Int = 45): String {
        val cmd = if (script.chroot != null) {
            "chroot ${script.chroot} /usr/bin/python3 ${script.toolPath} $args 2>&1"
        } else {
            "python3 ${script.toolPath} $args 2>&1"
        }
        val out = RootShell.exec(cmd, timeoutSec)
        return if (out.contains("python3: not found") || out.contains("python3: inaccessible", true) ||
            out.contains("exec failed", true)) "python3 not available: ${out.trim().take(200)}" else out
    }

    /** First file matching [name] (exact or shell glob) under the PoC dirs, or null. */
    fun find(name: String): String? {
        val roots = listOfNotNull(chrootRoot()?.let { "$it/opt/cvehunter" }, HOST_WORK)
        for (r in roots) {
            val out = RootShell.exec("find $r -maxdepth 5 -type f -name '$name' 2>/dev/null | head -1", 8).trim()
            if (out.isNotEmpty()) return out
        }
        return null
    }

    /** Runs [cmd] with the working directory set to [hostDir] (wrapped in chroot when the dir is in a chroot). */
    fun runShell(hostDir: String, cmd: String, timeoutSec: Int = 60): String {
        val root = chrootOf(hostDir)
        return if (root != null) {
            val inner = "/" + hostDir.removePrefix(root).trimStart('/')
            RootShell.exec("chroot $root /bin/sh -c 'cd $inner && $cmd' 2>&1", timeoutSec)
        } else {
            RootShell.exec("cd $hostDir && $cmd 2>&1", timeoutSec)
        }
    }

    private val REPOS = listOf(
        "dragonslayer" to "https://github.com/vanhoefm/dragonslayer.git",
        "fragattacks" to "https://github.com/vanhoefm/fragattacks.git"
    )

    /** Clones the PoC repositories into the chroot /opt/cvehunter (or /data/local/tmp/cvehunter/repos) and builds dragonslayer. */
    fun setup(ctx: Context): String {
        val sb = StringBuilder()
        RootShell.exec("mkdir -p $HOST_WORK", 5)
        val hs = hidScript(ctx)
        sb.append(if (hs != null) "hid_inject.py -> ${hs.hostPath}\n" else "hid_inject.py: write failed (root?)\n")
        if (ToolBox.path("git") == null) {
            sb.append("git not found in NetHunter/Termux/Kali chroot. Install it (apt install git) and run Setup exploits again.\n")
            return sb.toString()
        }
        val root = chrootRoot()
        for ((name, url) in REPOS) {
            val toolDir = if (root != null) "/opt/cvehunter/$name" else "$HOST_WORK/repos/$name"
            val hostDir = if (root != null) "$root$toolDir" else toolDir
            if (RootShell.exec("test -d $hostDir/.git && echo yes", 5).contains("yes")) {
                sb.append("$name: already installed\n")
            } else {
                val out = ToolBox.run("git", "clone --depth 1 $url $toolDir", 120)
                val ok = RootShell.exec("test -d $hostDir/.git && echo yes", 5).contains("yes")
                sb.append(if (ok) "$name: installed -> $hostDir\n"
                else "$name: clone failed: ${out?.trim()?.lines()?.lastOrNull()?.take(160)}\n")
            }
            if (name == "dragonslayer") sb.append(buildDragonslayer(hostDir))
        }
        return sb.toString()
    }

    /** dragonslayer needs its modified wpa_supplicant/hostapd compiled: cd dragonslayer && ./build.sh */
    fun buildDragonslayer(repoDir: String): String {
        val binary = "$repoDir/wpa_supplicant/wpa_supplicant"
        val bin = RootShell.exec("test -x $binary && echo yes", 5)
        if (bin.contains("yes")) return "dragonslayer: build present\n"
        if (!RootShell.exec("test -d $repoDir/dragonslayer && echo yes", 5).contains("yes")) return "dragonslayer: source missing\n"
        val out = runShell(repoDir, "./build.sh 2>&1 | tail -5", 240)
        val ok = RootShell.exec("test -x $binary && echo yes", 5).contains("yes")
        return if (ok) "dragonslayer: build OK\n"
        else "dragonslayer: build failed (need: apt install libnl-3-dev libnl-genl-3-dev pkg-config libssl-dev net-tools libdbus-1-dev gcc make): ${out.trim().lines().lastOrNull()?.take(160)}\n"
    }
}
