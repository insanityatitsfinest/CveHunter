package com.cvehunter.cve

import android.content.Context
import com.cvehunter.model.CveEntry
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

object CveDatabase {

    /** Hosted DB (raw copy of cve_database.json in the CveHunter repo). */
    const val DEFAULT_URL =
        "https://raw.githubusercontent.com/insanityatitsfinest/CveHunter/main/cve_database.json"

    private const val CACHE_FILE = "cve_database.json"
    private const val MIN_ENTRIES = 1

    @Volatile private var cache: List<CveEntry>? = null

    @Volatile var version: Int = 0;        private set
    @Volatile var source: String = "?";    private set
    @Volatile var lastCheckedMs: Long = 0; private set

    // ---------- loading ----------

    private fun dbFile(ctx: Context) = File(ctx.filesDir, CACHE_FILE)

    /** Load persisted DB if present, else the bundled asset. */
    fun load(ctx: Context): List<CveEntry> = cache ?: synchronized(this) {
        val persisted = dbFile(ctx).takeIf { it.exists() }?.let { f ->
            runCatching { parseAndValidate(f.readText(), "persisted", "persisted") }.getOrNull()
        }
        val (list, ver, src) = persisted ?: run {
            val text = ctx.assets.open("cve_database.json").bufferedReader().use { it.readText() }
            parseAndValidate(text, "asset", "built-in")
        }
        cache = list; version = ver; source = src
        list
    }

    fun all(): List<CveEntry> = cache ?: emptyList()

    // ---------- OTA ----------

    sealed class UpdateResult {
        data class Updated(val from: Int, val to: Int, val entries: Int) : UpdateResult()
        data class UpToDate(val version: Int) : UpdateResult()
        data class Failed(val reason: String) : UpdateResult()
    }

    /**
     * Fetch remote DB, validate, and install if newer. Blocking — call from Dispatchers.IO.
     */
    fun checkAndUpdate(ctx: Context, url: String = DEFAULT_URL,
                       force: Boolean = false): UpdateResult = synchronized(this) {
        lastCheckedMs = System.currentTimeMillis()
        val remote = runCatching { fetch(url) }.getOrElse {
            return UpdateResult.Failed("network: ${it.message}")
        }
        val (list, ver, _) = runCatching { parseAndValidate(remote, "remote", "?") }
            .getOrElse { return UpdateResult.Failed("invalid payload: ${it.message}") }

        if (!force && ver <= version) return UpdateResult.UpToDate(version)

        val from = version
        // Atomic install: tmp file -> rename. Old DB survives a crash mid-write.
        val tmp = File(dbFile(ctx).parent, "$CACHE_FILE.tmp")
        tmp.writeText(remote)
        if (!tmp.renameTo(dbFile(ctx))) {
            tmp.delete()
            return UpdateResult.Failed("could not replace ${dbFile(ctx)}")
        }
        cache = list; version = ver; source = "updated"
        UpdateResult.Updated(from = from, to = ver, entries = list.size)
    }

    private fun fetch(url: String): String {
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = 8000
            readTimeout = 15000
            requestMethod = "GET"
            setRequestProperty("User-Agent", "CveHunter/0.1")
        }
        try {
            if (conn.responseCode !in 200..299) throw IllegalStateException("HTTP ${conn.responseCode}")
            conn.inputStream.use { return it.bufferedReader().use { r -> r.readText() } }
        } finally {
            conn.disconnect()
        }
    }

    // ---------- validation ----------

    /**
     * Parses + validates. Throws on anything malformed, so a bad upload can never poison the DB.
     */
    private fun parseAndValidate(text: String, tag: String,
                                 fallbackSource: String): Triple<List<CveEntry>, Int, String> {
        val root = JSONObject(text)
        val ver = root.optInt("version", 1)
        val arr = root.optJSONArray("cves")
            ?: throw IllegalArgumentException("missing 'cves' array")
        if (arr.length() < MIN_ENTRIES) throw IllegalArgumentException("empty cves array")

        val seen = mutableSetOf<String>()
        val list = (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            val id = o.optString("id").ifEmpty { throw IllegalArgumentException("entry $i: no id") }
            if (!seen.add(id)) throw IllegalArgumentException("duplicate id $id")
            CveEntry(
                id = id,
                alias = o.optString("alias", id),
                service = o.optString("service").ifEmpty {
                    throw IllegalArgumentException("$id: no service")
                },
                bannerPattern = o.optString("bannerPattern").ifEmpty { null },
                maxVersion = o.optString("maxVersion").ifEmpty { null },
                severity = o.optString("severity", "INFO").uppercase(),
                exploitId = o.optString("exploitId").ifEmpty {
                    throw IllegalArgumentException("$id: no exploitId")
                }
            )
        }
        return Triple(list, ver, if (tag == "remote") "OTA v$ver" else fallbackSource)
    }
}
