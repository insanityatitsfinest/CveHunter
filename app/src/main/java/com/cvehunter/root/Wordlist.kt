package com.cvehunter.root

import android.content.Context
import android.net.Uri
import java.io.File
import java.util.Locale

/**
 * Wordlist manager: import a wordlist from the file picker, report its size and line count,
 * and find the active list for WPA cracking.
 */
object Wordlist {
    private const val CHROOT64 = "/data/local/nhsystem/kali-arm64"
    private const val CHROOT32 = "/data/local/nhsystem/kali-armhf"

    /** App external copy. Same path the app sees at runtime; root can copy it to /sdcard. */
    fun appPath(): String = "/storage/emulated/0/Android/data/com.cvehunter/files/wordlists/user.txt"

    private fun candidates(ctx: Context?): List<String> {
        val appDir = ctx?.getExternalFilesDir(null)?.absolutePath
        return listOfNotNull(
            appDir?.let { "$it/wordlists/user.txt" },
            appPath(),
            "/sdcard/cvehunter/wordlist.txt",
            "/sdcard/wordlist.txt",
            "$CHROOT64/usr/share/wordlists/rockyou.txt",
            "$CHROOT32/usr/share/wordlists/rockyou.txt",
            "/data/data/com.offsec.nhterm/files/usr/share/wordlists/rockyou.txt",
            "/data/data/com.termux/files/usr/share/wordlists/rockyou.txt"
        )
    }

    /** Active wordlist path (first existing non-empty file), or null when none is found. */
    fun find(ctx: Context? = null): String? =
        candidates(ctx).distinct().firstOrNull { RootShell.exec("test -s '$it' && echo yes", 4).contains("yes") }

    /** Copies the picked document into app storage and to /sdcard/cvehunter/wordlist.txt. */
    fun import(ctx: Context, uri: Uri): String {
        val dir = File(ctx.getExternalFilesDir(null) ?: ctx.filesDir, "wordlists").apply { mkdirs() }
        val dst = File(dir, "user.txt")
        val copied = runCatching {
            ctx.contentResolver.openInputStream(uri)?.use { input ->
                dst.outputStream().use { out -> input.copyTo(out) }
            } ?: -1L
        }.getOrDefault(-1L)
        if (copied <= 0) return "Wordlist import failed: the file is empty or cannot be opened."
        RootShell.exec(
            "mkdir -p /sdcard/cvehunter 2>/dev/null; cp '${dst.absolutePath}' /sdcard/cvehunter/wordlist.txt 2>/dev/null", 20)
        val lines = lineCount(dst)
        val kb = dst.length() / 1024
        return "Wordlist saved: $lines lines, $kb KB, ${fmtSize(dst.length())}. " +
            "New runs use it now (also copied to /sdcard/cvehunter/wordlist.txt when root is available)."
    }

    /** One-line summary of the active wordlist for the main screen. Blocking; call from IO. */
    fun status(ctx: Context? = null): String {
        val p = find(ctx) ?: return "Wordlist: none — tap Wordlist to pick one"
        val size = RootShell.exec("stat -c %s '$p' 2>/dev/null", 6).trim().toLongOrNull()
            ?: RootShell.exec("wc -c < '$p' 2>/dev/null", 10).trim().toLongOrNull() ?: 0L
        val wc = RootShell.exec("wc -l < '$p' 2>/dev/null", 15).trim().toLongOrNull()
        val lines = if (wc != null && wc > 0) wc else {
            val f = File(p)
            if (f.exists()) lineCount(f) else 0L
        }
        return "Wordlist: ${p.substringAfterLast('/')} ($lines lines, ${fmtSize(size)})"
    }

    private fun lineCount(f: File): Long = runCatching {
        f.bufferedReader().useLines { it.count().toLong() }
    }.getOrDefault(0L)

    private fun fmtSize(b: Long): String = when {
        b >= 1_048_576 -> String.format(Locale.US, "%.1f MB", b / 1_048_576.0)
        b >= 1024 -> "${b / 1024} KB"
        else -> "$b B"
    }
}
