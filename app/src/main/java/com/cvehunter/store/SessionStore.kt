package com.cvehunter.store

import android.content.Context
import com.cvehunter.cve.CveDatabase
import com.cvehunter.model.CveMatch
import com.cvehunter.model.DeviceKind
import com.cvehunter.model.DiscoveredDevice
import com.cvehunter.model.ExploitResult
import com.cvehunter.model.ServiceInfo
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/** Saves scanned devices and exploit results as JSON, so they survive restart or crash. */
object SessionStore {
    private const val FILE = "session.json"

    data class Snapshot(val devices: List<DiscoveredDevice>, val results: List<ExploitResult>)

    fun save(ctx: Context, devices: List<DiscoveredDevice>, results: List<ExploitResult>) {
        runCatching {
            val root = JSONObject()
            val dArr = JSONArray()
            for (d in devices) {
                val o = JSONObject()
                o.put("id", d.id)
                o.put("name", d.name ?: JSONObject.NULL)
                o.put("address", d.address)
                o.put("kind", d.kind.name)
                o.put("extra", d.extra ?: JSONObject.NULL)
                val sArr = JSONArray()
                for (s in d.services) {
                    sArr.put(JSONObject().put("port", s.port).put("protocol", s.protocol).put("banner", s.banner))
                }
                o.put("services", sArr)
                val cArr = JSONArray()
                for (m in d.matchedCves) {
                    cArr.put(JSONObject().put("id", m.cve.id).put("evidence", m.evidence))
                }
                o.put("cves", cArr)
                dArr.put(o)
            }
            root.put("devices", dArr)
            val rArr = JSONArray()
            for (r in results) {
                rArr.put(JSONObject().put("device", r.device).put("cveId", r.cveId)
                    .put("outcome", r.outcome).put("success", r.success))
            }
            root.put("results", rArr)
            File(ctx.filesDir, FILE).writeText(root.toString())
        }
    }

    fun load(ctx: Context): Snapshot {
        val f = File(ctx.filesDir, FILE)
        if (!f.exists()) return Snapshot(emptyList(), emptyList())
        return runCatching {
            val root = JSONObject(f.readText())
            val db = CveDatabase.all().associateBy { it.id }
            val devices = mutableListOf<DiscoveredDevice>()
            val dArr = root.optJSONArray("devices") ?: JSONArray()
            for (i in 0 until dArr.length()) {
                val o = dArr.getJSONObject(i)
                val kind = runCatching { DeviceKind.valueOf(o.getString("kind")) }.getOrDefault(DeviceKind.IP_HOST)
                val d = DiscoveredDevice(
                    id = o.getString("id"),
                    name = if (o.isNull("name")) null else o.optString("name"),
                    address = o.optString("address"),
                    kind = kind,
                    extra = if (o.isNull("extra")) null else o.optString("extra")
                )
                val sArr = o.optJSONArray("services") ?: JSONArray()
                for (j in 0 until sArr.length()) {
                    val s = sArr.getJSONObject(j)
                    d.services.add(ServiceInfo(s.optInt("port"), s.optString("protocol"), s.optString("banner")))
                }
                val cArr = o.optJSONArray("cves") ?: JSONArray()
                for (j in 0 until cArr.length()) {
                    val c = cArr.getJSONObject(j)
                    val entry = db[c.optString("id")] ?: continue
                    d.matchedCves.add(CveMatch(entry, c.optString("evidence")))
                }
                devices.add(d)
            }
            val results = mutableListOf<ExploitResult>()
            val rArr = root.optJSONArray("results") ?: JSONArray()
            for (i in 0 until rArr.length()) {
                val o = rArr.getJSONObject(i)
                results.add(ExploitResult(o.optString("device"), o.optString("cveId"),
                    o.optString("outcome"), o.optBoolean("success")))
            }
            Snapshot(devices, results)
        }.getOrDefault(Snapshot(emptyList(), emptyList()))
    }

    fun clear(ctx: Context) {
        runCatching { File(ctx.filesDir, FILE).delete() }
    }
}
