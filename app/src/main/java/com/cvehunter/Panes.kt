package com.cvehunter

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.cvehunter.cve.CveDatabase
import com.cvehunter.model.*

@Composable
fun DeviceRow(
    d: DiscoveredDevice,
    vm: AppViewModel,
    isRoot: Boolean? = null,
    askScope: AskScope = { _, _ -> }
) {
    var expanded by remember { mutableStateOf(false) }
    val busy by vm.busy.collectAsState()
    val feedback by vm.feedback.collectAsState()
    // Root state comes from the one IO check in MainScreen; never run su on the UI thread here.
    val root = isRoot == true
    Card(Modifier.fillMaxWidth().padding(vertical = 2.dp)) {
        Column(Modifier.padding(10.dp)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Column(Modifier.weight(1f)) {
                    Text(d.name ?: "(${d.kind} device)", style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold)
                    Text("${d.kind} · ${d.address}${d.extra?.let { " — $it" } ?: ""}",
                        style = MaterialTheme.typography.bodySmall)
                }
                TextButton(onClick = { expanded = !expanded }) {
                    Text(if (d.matchedCves.isEmpty()) "Inspect" else "${d.matchedCves.size} CVE")
                }
            }
            if (expanded) {
                Row(
                    Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    TextButton(onClick = { vm.fingerprint(d.id) }) { Text("Fingerprint") }
                    if (root) {
                        if (d.kind == DeviceKind.WIFI || d.kind == DeviceKind.IP_HOST) {
                            OutlinedButton(onClick = {
                                askScope("Deauth ${d.address}") { vm.deauthDevice(d.id) }
                            }) { Text("Deauth") }
                            OutlinedButton(onClick = {
                                askScope("ARP spoof ${d.address}") { vm.arpSpoofDevice(d.id) }
                            }) { Text("ARP spoof") }
                        }
                        if (d.kind == DeviceKind.WIFI) {
                            OutlinedButton(onClick = {
                                askScope("PMKID capture ${d.address}") { vm.pmkidCapture(d.id) }
                            }) { Text("PMKID") }
                            OutlinedButton(onClick = {
                                askScope("Evil twin ${d.name ?: d.address}") { vm.startEvilTwin(d.id) }
                            }) { Text("Evil twin") }
                            OutlinedButton(onClick = { vm.stopEvilTwin() }) { Text("Stop AP") }
                        }
                    }
                    if (d.kind == DeviceKind.IP_HOST) {
                        OutlinedButton(onClick = {
                            askScope("TCP fuzz ${d.address} :80") { vm.fuzzTcp(d.id, 80) }
                        }) { Text("Fuzz :80") }
                        OutlinedButton(onClick = {
                            askScope("TCP fuzz ${d.address} :445") { vm.fuzzTcp(d.id, 445) }
                        }) { Text("Fuzz :445") }
                    }
                    if (d.kind == DeviceKind.BLUETOOTH) {
                        OutlinedButton(onClick = { vm.sdpDump(d.id) }) { Text("SDP dump") }
                        OutlinedButton(onClick = {
                            askScope("Bluetooth pair audit ${d.address}") { vm.pairAudit(d.id) }
                        }) { Text("Pair audit") }
                    }
                    if (d.kind == DeviceKind.BLUETOOTH && d.extra?.contains("ble") == true) {
                        OutlinedButton(onClick = {
                            askScope("BLE GATT fuzz ${d.address}") { vm.fuzzBle(d.id) }
                        }) { Text("Fuzz GATT") }
                    }
                }
                d.services.forEach { s ->
                    Text("  :${s.port} ${s.protocol} — ${s.banner.take(80)}",
                        style = MaterialTheme.typography.bodySmall)
                }
                d.matchedCves.take(12).forEach { m ->
                    Column(Modifier.fillMaxWidth()) {
                        Row(
                            Modifier.fillMaxWidth()
                                .clickable(enabled = busy == null) {
                                    askScope("Exploit ${m.cve.id} (${m.cve.alias}) on ${d.name ?: d.address}") {
                                        vm.exploit(d.id, m)
                                    }
                                }
                                .padding(vertical = 2.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(Modifier.weight(1f)) {
                                Text("${m.cve.id} · ${m.cve.alias} [${m.cve.severity}]",
                                    style = MaterialTheme.typography.bodyMedium)
                                Text(m.evidence, style = MaterialTheme.typography.bodySmall)
                            }
                            Button(onClick = {
                                askScope("Exploit ${m.cve.id} (${m.cve.alias}) on ${d.name ?: d.address}") {
                                    vm.exploit(d.id, m)
                                }
                            }, enabled = busy == null) {
                                Text("Run ${m.cve.severity.take(1)}")
                            }
                        }
                        feedback["dev|${d.id}|${m.cve.id}"]?.let { FeedbackBox(it) }
                    }
                }
                if (d.matchedCves.size > 12) {
                    Text("… and ${d.matchedCves.size - 12} more — use the CVE search tab to hunt a specific CVE.",
                        style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CveSearchPane(vm: AppViewModel, askScope: AskScope = { _, _ -> }) {
    val all = remember { CveDatabase.all() }
    var query by remember { mutableStateOf("") }
    var surface by remember { mutableStateOf("all") }
    var sev by remember { mutableStateOf("ALL") }
    val ctx = LocalContext.current

    val filtered = remember(query, surface, sev) {
        val q = query.trim()
        all.filter { c ->
            (surface == "all" || c.surface == surface) &&
                (sev == "ALL" || c.severity == sev) &&
                (q.isEmpty() || listOf(c.id, c.alias, c.description, c.service, c.exploitId, c.surface)
                    .any { it.contains(q, ignoreCase = true) })
        }
    }

    Column(Modifier.fillMaxSize()) {
        OutlinedTextField(
            value = query,
            onValueChange = { query = it },
            modifier = Modifier.fillMaxWidth(),
            label = { Text("Search CVE id, name or keyword") },
            singleLine = true
        )
        Row(
            Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            listOf("all" to "All", "wifi" to "Wi-Fi", "bluetooth" to "Bluetooth",
                "ble" to "BLE", "network" to "Network").forEach { (k, label) ->
                FilterChip(selected = surface == k, onClick = { surface = k }, label = { Text(label) })
            }
        }
        Row(
            Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            listOf("ALL", "CRITICAL", "HIGH", "MEDIUM", "INFO").forEach { s ->
                FilterChip(selected = sev == s, onClick = { sev = s }, label = { Text(s) })
            }
        }
        Text("${filtered.size} of ${all.size} entries shown — tap Exploit to run its attack on every matching scanned device",
            style = MaterialTheme.typography.labelSmall)

        if (filtered.isEmpty()) {
            Text("No entry in the local database matches \"${query.trim()}\".",
                style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 8.dp))
            val cveLike = Regex("CVE-\\d{4}-\\d+", RegexOption.IGNORE_CASE).find(query)?.value?.uppercase()
            if (cveLike != null) {
                OutlinedButton(onClick = { openNvd(ctx, cveLike) },
                    modifier = Modifier.padding(top = 4.dp)) { Text("Open $cveLike on NVD") }
            }
        }

        LazyColumn(Modifier.weight(1f)) {
            items(filtered, key = { it.id }) { c -> CveCard(c, vm, askScope) }
        }
    }
}

@Composable
fun CveCard(c: CveEntry, vm: AppViewModel, askScope: AskScope = { _, _ -> }) {
    var open by remember { mutableStateOf(false) }
    val ctx = LocalContext.current
    val busy by vm.busy.collectAsState()
    val feedback by vm.feedback.collectAsState()
    Card(Modifier.fillMaxWidth().clickable { open = !open }.padding(vertical = 2.dp)) {
        Column(Modifier.padding(10.dp)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Column(Modifier.weight(1f)) {
                    Text(c.id, fontWeight = FontWeight.SemiBold,
                        style = MaterialTheme.typography.titleSmall)
                    Text(c.alias, style = MaterialTheme.typography.bodyMedium)
                }
                TextButton(onClick = { open = !open }) { Text(if (open) "Less" else "More") }
            }
            Text("${c.severity} · ${c.surface} · ${capLabel(c.capability)}",
                style = MaterialTheme.typography.bodySmall)
            Row(
                Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Button(onClick = {
                    askScope("${c.id} (${c.alias}) on all matching scanned devices") { vm.hunt(c) }
                }, enabled = busy == null) { Text(if (busy != null) "Running…" else "Exploit") }
                OutlinedButton(onClick = { openNvd(ctx, c.id) }) { Text("NVD") }
            }
            feedback["cve|${c.id}"]?.let { FeedbackBox(it) }
            if (open) {
                Text(c.description, style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(top = 4.dp))
                Text("Probe: ${c.exploitId} · match: ${c.service}",
                    style = MaterialTheme.typography.labelSmall)
            }
        }
    }
}

/** Result box shown directly under the CVE row the user tapped. */
@Composable
private fun FeedbackBox(text: String) {
    val blocked = text.contains("STOPPED:") || text.contains("FAIL:") || text.contains("FAILED:") ||
        text.startsWith("Needs root") || text.startsWith("Error:") || text.startsWith("Busy:")
    val colors = if (blocked) {
        CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer,
            contentColor = MaterialTheme.colorScheme.onErrorContainer)
    } else {
        CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer,
            contentColor = MaterialTheme.colorScheme.onSecondaryContainer)
    }
    Card(
        Modifier.fillMaxWidth().padding(start = 4.dp, top = 2.dp, bottom = 4.dp),
        colors = colors
    ) {
        Text(text, style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 6.dp))
    }
}

private fun capLabel(cap: String): String = when (cap) {
    "probe" -> "live probe from phone"
    "capture" -> "capture + analyze (root)"
    "tool" -> "Kali/NetHunter tool + probe"
    "selfcheck" -> "phone stack self-check"
    else -> "info only"
}

private fun openNvd(ctx: Context, id: String) {
    val url = if (id.startsWith("CVE-")) {
        "https://nvd.nist.gov/vuln/detail/$id"
    } else {
        "https://nvd.nist.gov/vuln/search/results?query=${Uri.encode(id)}"
    }
    runCatching {
        ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
    }
}
