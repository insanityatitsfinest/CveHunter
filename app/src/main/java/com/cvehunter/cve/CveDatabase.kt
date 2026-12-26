package com.cvehunter.cve

import android.content.Context
import com.cvehunter.model.CveEntry
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object CveDatabase {

    private const val BASE_URL =
        "https://raw.githubusercontent.com/insanityatitsfinest/CveHunter/main/app/src/main/assets/"

    /** Bundled seed files. Each holds a slice of the database (core, Wi-Fi, Bluetooth, BrakTooth, BLE). */
    private val ASSET_FILES = listOf(
        "cve_database.json",
        "cve_db_wifi.json",
        "cve_db_bluetooth.json",
        "cve_db_braktooth.json",
        "cve_db_ble.json"
    )

    /** Kept for reference: main file URL. OTA fetches all files in ASSET_FILES. */
    const val DEFAULT_URL = BASE_URL + "cve_database.json"

    private val REMOTE_URLS = ASSET_FILES.map { BASE_URL + it }

    private const val CACHE_FILE = "cve_database.json"
    private const val MIN_ENTRIES = 1

    @Volatile private var cache: List<CveEntry>? = null

    @Volatile var version: Int = 0;        private set
    @Volatile var source: String = "?";    private set
    @Volatile var lastCheckedMs: Long = 0; private set

    // ---------- loading ----------

    private fun dbFile(ctx: Context) = File(ctx.filesDir, CACHE_FILE)

    /** Load the persisted OTA snapshot if present, else merge the bundled asset files. */
    fun load(ctx: Context): List<CveEntry> = cache ?: synchronized(this) {
        val persisted = dbFile(ctx).takeIf { it.exists() }?.let { f ->
            runCatching {
                val (list, ver, _) = parseAndValidate(f.readText(), "persisted", "persisted")
                Triple(list, ver, "persisted")
            }.getOrNull()
        }
        val (list, ver, src) = persisted ?: run {
            val merged = LinkedHashMap<String, CveEntry>()
            var maxVer = 1
            for (name in ASSET_FILES) {
                val text = ctx.assets.open(name).bufferedReader().use { it.readText() }
                val (part, v, _) = parseAndValidate(text, "asset", "built-in")
                part.forEach { merged.putIfAbsent(it.id, it) }
                if (v > maxVer) maxVer = v
            }
            if (merged.isEmpty()) throw IllegalStateException("no CVE entries in assets")
            Triple(merged.values.toList(), maxVer, "built-in")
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
     * Fetch all remote DB files, validate each, merge, and install if newer.
     * Blocking — call from Dispatchers.IO.
     */
    fun checkAndUpdate(ctx: Context, url: String = DEFAULT_URL,
                       force: Boolean = false): UpdateResult = synchronized(this) {
        lastCheckedMs = System.currentTimeMillis()
        val urls = if (url != DEFAULT_URL) listOf(url) else REMOTE_URLS
        val merged = LinkedHashMap<String, CveEntry>()
        var remoteVer = 1
        for (u in urls) {
            val remote = runCatching { fetch(u) }.getOrElse {
                return UpdateResult.Failed("network: ${it.message}")
            }
            val (part, v, _) = runCatching { parseAndValidate(remote, "remote", "?") }
                .getOrElse { return UpdateResult.Failed("invalid payload: ${it.message}") }
            part.forEach { merged.putIfAbsent(it.id, it) }
            if (v > remoteVer) remoteVer = v
        }
        val list = merged.values.toList()

        if (!force && remoteVer <= version) return UpdateResult.UpToDate(version)

        val from = version
        // Atomic install: tmp file -> rename. Old DB survives a crash mid-write.
        val tmp = File(dbFile(ctx).parent, "$CACHE_FILE.tmp")
        tmp.writeText(serialize(list, remoteVer))
        if (!tmp.renameTo(dbFile(ctx))) {
            tmp.delete()
            return UpdateResult.Failed("could not replace ${dbFile(ctx)}")
        }
        cache = list; version = remoteVer; source = "updated"
        UpdateResult.Updated(from = from, to = remoteVer, entries = list.size)
    }

    private fun fetch(url: String): String {
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = 8000
            readTimeout = 15000
            requestMethod = "GET"
            setRequestProperty("User-Agent", "CveHunter/0.2")
        }
        try {
            if (conn.responseCode !in 200..299) throw IllegalStateException("HTTP ${conn.responseCode}")
            conn.inputStream.use { return it.bufferedReader().use { r -> r.readText() } }
        } finally {
            conn.disconnect()
        }
    }

    // ---------- validation / serialization ----------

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
                },
                description = o.optString("description", ""),
                surface = o.optString("surface", "network").ifEmpty { "network" },
                capability = o.optString("capability", "probe").ifEmpty { "probe" }
            )
        }
        return Triple(list, ver, if (tag == "remote") "OTA v$ver" else fallbackSource)
    }

    private fun serialize(list: List<CveEntry>, ver: Int): String {
        val arr = JSONArray()
        for (e in list) {
            arr.put(JSONObject().apply {
                put("id", e.id)
                put("alias", e.alias)
                put("service", e.service)
                put("bannerPattern", e.bannerPattern ?: JSONObject.NULL)
                put("maxVersion", e.maxVersion ?: JSONObject.NULL)
                put("severity", e.severity)
                put("exploitId", e.exploitId)
                put("description", e.description)
                put("surface", e.surface)
                put("capability", e.capability)
            })
        }
        return JSONObject().apply {
            put("version", ver)
            put("updated", SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date()))
            put("cves", arr)
        }.toString()
    }
}
