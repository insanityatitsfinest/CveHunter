package com.cvehunter.root

import java.util.concurrent.TimeUnit

/** Synchronous `su -c` runner. Called from Dispatchers.IO only. */
object RootShell {

    @Volatile private var cached: Boolean? = null

    fun check(): Boolean = cached ?: synchronized(this) {
        val ok = runCatching { exec("id", 4).contains("uid=0") }.getOrDefault(false)
        cached = ok
        ok
    }

    fun resetCache() { cached = null }

    fun exec(cmd: String, timeoutSec: Int = 30): String =
        run(listOf("su", "-c", cmd), timeoutSec.toLong() * 1000)

    private fun run(argv: List<String>, timeoutMs: Long): String {
        val p = runCatching { ProcessBuilder(argv).redirectErrorStream(true).start() }
            .getOrElse { return "exec failed: ${it.message}" }
        val out = StringBuilder()
        val t = Thread {
            runCatching {
                p.inputStream.bufferedReader().forEachLine { out.append(it).append('\n') }
            }
        }
        t.isDaemon = true
        t.start()
        if (!p.waitFor(timeoutMs, TimeUnit.MILLISECONDS)) {
            p.destroy()
            return out.toString() + "\n[timeout after ${timeoutMs / 1000}s]"
        }
        t.join(300)
        return out.toString()
    }
}
