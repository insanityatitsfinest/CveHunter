package com.cvehunter.root

import android.content.Context
import android.util.Base64

/**
 * Installs and runs the PoC tools that turn checks into real exploitation:
 * bundled hid_inject.py (CVE-2023-45866) and cloned dragonslayer / fragattacks / reblog.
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

    private fun writeText(path: String, text: String): Boolean {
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

    /** Runs a found script/binary as root with a timeout. .py files run under python3. */
    fun runPath(path: String, args: String, timeoutSec: Int = 40): String {
        val root = CHROOTS.firstOrNull { path.startsWith("$it/") }
        val isPy = path.endsWith(".py")
        val rel = if (root != null) "/" + path.removePrefix("$root/") else path
        val cmd = when {
            root != null && isPy -> "chroot $root /usr/bin/python3 $rel $args 2>&1"
            root != null -> "chroot $root /usr/bin/timeout ${timeoutSec}s $rel $args 2>&1"
            isPy -> "timeout ${timeoutSec}s python3 $rel $args 2>&1"
            else -> "timeout ${timeoutSec}s $rel $args 2>&1"
        }
        return RootShell.exec(cmd, timeoutSec + 15)
    }

    /** Runs a cloned Python PoC by file name, e.g. "fragattack.py". Null if not installed. */
    fun runTool(name: String, args: String, timeoutSec: Int = 40): String? {
        val p = find(name) ?: return null
        val root = CHROOTS.firstOrNull { p.startsWith("$it/") }
        val script = if (root != null) PyScript(root, "/" + p.removePrefix("$root/"), p)
        else PyScript(null, p, p)
        return runPython(script, args, timeoutSec)
    }

    private val REPOS = listOf(
        "dragonslayer" to "https://github.com/vanhoefm/dragonslayer.git",
        "fragattacks" to "https://github.com/vanhoefm/fragattacks.git",
        "reblog" to "https://github.com/skysafe/reblog.git"
    )

    /** Clones the PoC repositories into the chroot /opt/cvehunter (or /data/local/tmp/cvehunter/repos). */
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
                continue
            }
            val out = ToolBox.run("git", "clone --depth 1 $url $toolDir", 120)
            val ok = RootShell.exec("test -d $hostDir/.git && echo yes", 5).contains("yes")
            sb.append(if (ok) "$name: installed -> $hostDir\n"
            else "$name: clone failed: ${out?.trim()?.lines()?.lastOrNull()?.take(160)}\n")
        }
        return sb.toString()
    }
}
