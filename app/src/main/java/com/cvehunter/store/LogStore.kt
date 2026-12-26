package com.cvehunter.store

import android.content.Context
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Persistent activity log file: the log survives app restarts and crashes.
 * Stored in the app external files dir under logs/ (shareable via FileProvider).
 */
object LogStore {
    private const val MAX_BYTES = 512 * 1024L
    private const val KEEP_CHARS = 200 * 1024

    fun logFile(ctx: Context): File =
        File(ctx.getExternalFilesDir(null) ?: ctx.filesDir, "logs/cvehunter.log").apply {
            parentFile?.mkdirs()
        }

    /** Appends one timestamped line to the log file. Small write; safe to call from any thread. */
    fun append(ctx: Context, line: String) {
        runCatching {
            val f = logFile(ctx)
            val stamp = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())
            f.appendText("$stamp $line\n")
            if (f.length() > MAX_BYTES) trim(f)
        }
    }

    private fun trim(f: File) {
        runCatching {
            val text = f.readText()
            f.writeText(text.takeLast(KEEP_CHARS))
        }
    }

    /** Returns the newest [maxLines] lines, oldest first. Empty when no log exists yet. */
    fun tail(ctx: Context, maxLines: Int = 200): List<String> {
        val f = logFile(ctx)
        if (!f.exists()) return emptyList()
        return runCatching { f.readLines().takeLast(maxLines) }.getOrDefault(emptyList())
    }
}

/**
 * Crash flag: a flag file holds the name of the running task while it runs.
 * If the flag is still there on the next start, the task did not finish:
 * the phone restarted (crash) or the app was killed.
 */
object CrashGuard {
    private const val FILE = "active_task.txt"

    private fun flag(ctx: Context) = File(ctx.filesDir, FILE)

    fun start(ctx: Context, label: String) {
        runCatching { flag(ctx).writeText("${System.currentTimeMillis()}\n$label") }
    }

    fun clear(ctx: Context) {
        runCatching { flag(ctx).delete() }
    }

    /** Returns a warning when the last task did not finish, else null. Clears the flag. */
    fun checkAndClear(ctx: Context): String? {
        val f = flag(ctx)
        if (!f.exists()) return null
        val text = runCatching { f.readText() }.getOrDefault("")
        f.delete()
        val lines = text.lines()
        val started = lines.getOrNull(0)?.toLongOrNull()
        val label = lines.getOrNull(1)?.takeIf { it.isNotBlank() } ?: "a task"
        val whenTxt = started?.let {
            " (started ${SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date(it))})"
        } ?: ""
        return "WARNING: the last task did not finish$whenTxt: \"$label\". " +
            "The phone restarted or the app was closed while it ran. Check the log for the last lines before the stop."
    }
}
