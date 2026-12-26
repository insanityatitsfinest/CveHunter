package com.cvehunter.report

import android.content.Context
import com.cvehunter.model.*
import java.io.File
import java.text.SimpleDateFormat
import java.util.*

object HtmlReport {

    fun build(devices: List<DiscoveredDevice>, results: List<ExploitResult>, log: List<String>): String {
        val now = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())
        val sevColor = mapOf(
            "CRITICAL" to "#c62828", "HIGH" to "#ef6c00",
            "MEDIUM" to "#f9a825", "INFO" to "#546e7f")
        val sb = StringBuilder()
        sb.append("""<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CveHunter Report — $now</title><style>
body{font-family:system-ui,sans-serif;margin:16px;background:#fafafa;color:#222}
h1{font-size:1.3rem}h2{font-size:1.05rem;margin-top:1.4em}
table{border-collapse:collapse;width:100%;font-size:.85rem}
td,th{border:1px solid #ccc;padding:4px 8px;text-align:left}
.badge{display:inline-block;padding:1px 8px;border-radius:10px;color:#fff;font-size:.75rem}
.card{background:#fff;border:1px solid #ddd;border-radius:8px;padding:12px;margin:8px 0}
code{background:#eee;padding:1px 4px;border-radius:3px}
.log{font-family:monospace;font-size:.75rem;white-space:pre-wrap}
</style></head><body>""")
        sb.append("<h1>CveHunter report</h1><p>$now — ${devices.size} devices, " +
            "${results.size} exploit runs</p>")

        sb.append("<h2>Exploit results</h2><table><tr><th>Device</th><th>CVE</th>" +
            "<th>Result</th></tr>")
        for (r in results) {
            val mark = if (r.success) "✔" else "✘"
            sb.append("<tr><td>${esc(r.device)}</td><td>${esc(r.cveId)}</td>" +
                "<td>$mark ${esc(r.outcome.take(300))}</td></tr>")
        }
        sb.append("</table>")

        for (d in devices) {
            sb.append("<div class='card'><b>${esc(d.name ?: d.address)}</b> " +
                "(${d.kind}, ${esc(d.address)})")
            d.extra?.let { sb.append("<br><small>${esc(it)}</small>") }
            if (d.services.isNotEmpty()) {
                sb.append("<br>Services: ")
                d.services.forEach { s -> sb.append("<code>:${s.port} ${esc(s.protocol)}</code> ") }
            }
            if (d.matchedCves.isNotEmpty()) {
                sb.append("<table><tr><th>CVE</th><th>Sev</th><th>Evidence</th></tr>")
                for (m in d.matchedCves) {
                    val c = sevColor[m.cve.severity] ?: "#546e7f"
                    sb.append("<tr><td>${esc(m.cve.id)}<br><small>${esc(m.cve.alias)}</small></td>" +
                        "<td><span class='badge' style='background:$c'>${esc(m.cve.severity)}</span></td>" +
                        "<td>${esc(m.evidence)}</td></tr>")
                }
                sb.append("</table>")
            }
            sb.append("</div>")
        }

        sb.append("<h2>Activity log</h2><div class='log'>${esc(log.joinToString("\n"))}</div>")
        sb.append("</body></html>")
        return sb.toString()
    }

    private fun esc(s: String) = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    fun save(ctx: Context, html: String): File {
        val dir = File(ctx.getExternalFilesDir(null), "reports").apply { mkdirs() }
        val f = File(dir, "cvehunter_${System.currentTimeMillis()}.html")
        f.writeText(html)
        return f
    }
}
