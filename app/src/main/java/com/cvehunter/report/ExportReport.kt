package com.cvehunter.report

import android.content.Context
import com.cvehunter.model.DiscoveredDevice
import com.cvehunter.model.ExploitResult
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Machine-readable exports of devices, CVE matches and exploit results (JSON and CSV). */
object ExportReport {

    fun save(ctx: Context, ext: String, text: String): File {
        val dir = File(ctx.getExternalFilesDir(null), "reports").apply { mkdirs() }
        val f = File(dir, "cvehunter_${System.currentTimeMillis()}.$ext")
        f.writeText(text)
        return f
    }

    fun json(devices: List<DiscoveredDevice>, results: List<ExploitResult>): String {
        val sb = StringBuilder()
        sb.append("{\n  \"generated\": \"${iso()}\",\n  \"devices\": [")
        devices.forEachIndexed { i, d ->
            if (i > 0) sb.append(",")
            sb.append("\n    {\"id\": ${q(d.id)}, \"name\": ${d.name?.let { q(it) } ?: "null"}, ")
            sb.append("\"address\": ${q(d.address)}, \"kind\": ${q(d.kind.name)}, ")
            sb.append("\"extra\": ${d.extra?.let { q(it) } ?: "null"}, ")
            sb.append("\"services\": [")
            sb.append(d.services.joinToString(", ") {
                "{\"port\": ${it.port}, \"protocol\": ${q(it.protocol)}, \"banner\": ${q(it.banner)}}"
            })
            sb.append("], \"cves\": [")
            sb.append(d.matchedCves.joinToString(", ") {
                "{\"id\": ${q(it.cve.id)}, \"alias\": ${q(it.cve.alias)}, \"severity\": ${q(it.cve.severity)}, " +
                    "\"evidence\": ${q(it.evidence)}}"
            })
            sb.append("]}")
        }
        sb.append("\n  ],\n  \"results\": [")
        results.forEachIndexed { i, r ->
            if (i > 0) sb.append(",")
            sb.append("\n    {\"device\": ${q(r.device)}, \"cveId\": ${q(r.cveId)}, ")
            sb.append("\"success\": ${r.success}, \"outcome\": ${q(r.outcome)}}")
        }
        sb.append("\n  ]\n}\n")
        return sb.toString()
    }

    /** CSV: one row per record. Columns: record,device,address,kind,item,severity,detail,success */
    fun csv(devices: List<DiscoveredDevice>, results: List<ExploitResult>): String {
        val sb = StringBuilder("record,device,address,kind,item,severity,detail,success\n")
        fun row(vararg cols: String) {
            sb.append(cols.joinToString(",") { c(it) }).append("\n")
        }
        for (r in results) {
            row("result", r.device, "", "", r.cveId, "", r.outcome, r.success.toString())
        }
        for (d in devices) {
            val name = d.name ?: d.address
            for (m in d.matchedCves) {
                row("cve", name, d.address, d.kind.name, m.cve.id, m.cve.severity, m.evidence, "")
            }
            for (s in d.services) {
                row("service", name, d.address, d.kind.name, ":${s.port} ${s.protocol}", "", s.banner, "")
            }
        }
        return sb.toString()
    }

    private fun iso(): String =
        SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss", Locale.US).format(Date())

    private fun q(s: String): String {
        val sb = StringBuilder("\"")
        for (ch in s) {
            when (ch) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> if (ch < ' ') sb.append(String.format(Locale.US, "\\u%04x", ch.code)) else sb.append(ch)
            }
        }
        return sb.append("\"").toString()
    }

    private fun c(s: String): String = "\"" + s.replace("\"", "\"\"") + "\""
}
