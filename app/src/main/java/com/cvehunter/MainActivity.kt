package com.cvehunter

import android.Manifest
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.cvehunter.capture.PcapPacket
import com.cvehunter.cve.CveDatabase
import com.cvehunter.model.*
import com.cvehunter.root.RootShell

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                Surface { MainScreen() }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainScreen(vm: AppViewModel = viewModel()) {
    val devices by vm.devices.collectAsState()
    val log by vm.log.collectAsState()
    val packets by vm.packets.collectAsState()
    val busy by vm.busy.collectAsState()
    val ctx = LocalContext.current
    var tab by remember { mutableStateOf(0) }
    var mitmOn by remember { mutableStateOf(false) }
    var isRoot by remember { mutableStateOf<Boolean?>(null) }

    val permissions = buildList {
        add(Manifest.permission.ACCESS_FINE_LOCATION)
        add(Manifest.permission.ACCESS_COARSE_LOCATION)
        if (Build.VERSION.SDK_INT >= 33) {
            add(Manifest.permission.NEARBY_WIFI_DEVICES)
            add(Manifest.permission.BLUETOOTH_SCAN)
            add(Manifest.permission.BLUETOOTH_CONNECT)
        }
    }.toTypedArray()

    val permLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()) { }

    LaunchedEffect(Unit) {
        permLauncher.launch(permissions)
        isRoot = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { RootShell.check() }
    }

    Scaffold(topBar = { TopAppBar(title = { Text("CveHunter") }) }) { padding ->
        Column(Modifier.padding(padding).fillMaxSize().padding(8.dp)) {
            TabRow(selectedTabIndex = tab) {
                Tab(selected = tab == 0, onClick = { tab = 0 }, text = { Text("Devices") })
                Tab(selected = tab == 1, onClick = { tab = 1 },
                    text = { Text("CVE search (${CveDatabase.all().size})") })
            }
            Spacer(Modifier.height(6.dp))
            if (busy != null) {
                LinearProgressIndicator(Modifier.fillMaxWidth())
                Text("Working: $busy", style = MaterialTheme.typography.bodySmall,
                    fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.height(4.dp))
            }

            if (tab == 0) {
                DevicesPane(vm, devices, packets, ctx, mitmOn, isRoot,
                    onToggleMitm = { mitmOn = !mitmOn })
            } else {
                CveSearchPane(vm)
            }

            HorizontalDivider()
            Text("Activity log", style = MaterialTheme.typography.labelMedium)
            LazyColumn(Modifier.height(130.dp)) {
                items(log) { line ->
                    Text(line, style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}

@Composable
private fun DevicesPane(
    vm: AppViewModel,
    devices: Map<String, DiscoveredDevice>,
    packets: List<PcapPacket>,
    ctx: Context,
    mitmOn: Boolean,
    isRoot: Boolean?,
    onToggleMitm: () -> Unit
) {
    Column(Modifier.fillMaxSize()) {
        Row(
            Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Button(onClick = { vm.scanWifi() }) { Text("Scan Wi-Fi") }
            Button(onClick = { vm.scanBluetooth() }) { Text("Scan BT") }
            Button(onClick = { vm.sweepSubnet() }) { Text("Sweep /24") }
            Button(onClick = { vm.discoverAll() }) { Text("Discover all") }
        }
        Spacer(Modifier.height(4.dp))
        Row(
            Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Button(onClick = { vm.captureAndShow() }) { Text("Capture 15s") }
            Button(onClick = {
                if (mitmOn) vm.stopMitm() else vm.startMitm()
                onToggleMitm()
            }) { Text(if (mitmOn) "Stop MITM" else "DNS MITM") }
            OutlinedButton(onClick = { vm.mitmLog() }) { Text("MITM log") }
            OutlinedButton(onClick = { vm.shareReport(ctx) }) { Text("Report") }
            OutlinedButton(onClick = { vm.checkDbUpdate(force = true) }) { Text("Update DB") }
            OutlinedButton(onClick = { vm.injectionCheck() }) { Text("Check injection") }
            OutlinedButton(onClick = { vm.toolReport() }) { Text("Tools") }
            OutlinedButton(onClick = { vm.checkCapabilities() }) { Text("Capabilities") }
            OutlinedButton(onClick = { vm.setupAdapters() }) { Text("Adapters") }
            OutlinedButton(onClick = { vm.esp32Scan() }) { Text("ESP32 scan") }
            OutlinedButton(onClick = { vm.setupExploits() }) { Text("Setup exploits") }
        }
        Spacer(Modifier.height(4.dp))

        Text(
            "CVE DB v${CveDatabase.version} (${CveDatabase.source}) — ${CveDatabase.all().size} entries | " +
                "Root: " + when (isRoot) { true -> "yes"; false -> "no"; null -> "checking…" },
            style = MaterialTheme.typography.bodySmall
        )
        Spacer(Modifier.height(4.dp))

        LazyColumn(Modifier.weight(1f)) {
            items(devices.values.toList(), key = { it.id }) { d ->
                DeviceRow(d, vm, isRoot)
            }
            if (packets.isNotEmpty()) {
                item {
                    Text("Captured packets (${packets.size})",
                        style = MaterialTheme.typography.labelMedium)
                }
                items(packets.take(200)) { p ->
                    Text("${p.proto}  ${p.src} → ${p.dst}  ${p.info}  (${p.length}B)",
                        style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}

@Composable
fun DeviceRow(d: DiscoveredDevice, vm: AppViewModel, isRoot: Boolean? = null) {
    var expanded by remember { mutableStateOf(false) }
    val busy by vm.busy.collectAsState()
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
                            OutlinedButton(onClick = { vm.deauthDevice(d.id) }) { Text("Deauth") }
                            OutlinedButton(onClick = { vm.arpSpoofDevice(d.id) }) { Text("ARP spoof") }
                        }
                        if (d.kind == DeviceKind.WIFI) {
                            OutlinedButton(onClick = { vm.pmkidCapture(d.id) }) { Text("PMKID") }
                            OutlinedButton(onClick = { vm.startEvilTwin(d.id) }) { Text("Evil twin") }
                            OutlinedButton(onClick = { vm.stopEvilTwin() }) { Text("Stop AP") }
                        }
                    }
                    if (d.kind == DeviceKind.IP_HOST) {
                        OutlinedButton(onClick = { vm.fuzzTcp(d.id, 80) }) { Text("Fuzz :80") }
                        OutlinedButton(onClick = { vm.fuzzTcp(d.id, 445) }) { Text("Fuzz :445") }
                    }
                    if (d.kind == DeviceKind.BLUETOOTH) {
                        OutlinedButton(onClick = { vm.sdpDump(d.id) }) { Text("SDP dump") }
                        OutlinedButton(onClick = { vm.pairAudit(d.id) }) { Text("Pair audit") }
                    }
                    if (d.kind == DeviceKind.BLUETOOTH && d.extra?.contains("ble") == true) {
                        OutlinedButton(onClick = { vm.fuzzBle(d.id) }) { Text("Fuzz GATT") }
                    }
                }
                d.services.forEach { s ->
                    Text("  :${s.port} ${s.protocol} — ${s.banner.take(80)}",
                        style = MaterialTheme.typography.bodySmall)
                }
                d.matchedCves.take(12).forEach { m ->
                    Row(Modifier.fillMaxWidth().padding(vertical = 2.dp),
                        horizontalArrangement = Arrangement.SpaceBetween) {
                        Column(Modifier.weight(1f)) {
                            Text("${m.cve.id} · ${m.cve.alias} [${m.cve.severity}]",
                                style = MaterialTheme.typography.bodyMedium)
                            Text(m.evidence, style = MaterialTheme.typography.bodySmall)
                        }
                        Button(onClick = { vm.exploit(d.id, m) }, enabled = busy == null) {
                            Text(m.cve.severity.take(1))
                        }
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
fun CveSearchPane(vm: AppViewModel) {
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
            items(filtered, key = { it.id }) { c -> CveCard(c, vm) }
        }
    }
}

@Composable
fun CveCard(c: CveEntry, vm: AppViewModel) {
    var open by remember { mutableStateOf(false) }
    val ctx = LocalContext.current
    val busy by vm.busy.collectAsState()
    Card(Modifier.fillMaxWidth().padding(vertical = 2.dp)) {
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
                Button(onClick = { vm.hunt(c) }, enabled = busy == null) { Text(if (busy != null) "Running…" else "Exploit") }
                OutlinedButton(onClick = { openNvd(ctx, c.id) }) { Text("NVD") }
            }
            if (open) {
                Text(c.description, style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(top = 4.dp))
                Text("Probe: ${c.exploitId} · match: ${c.service}",
                    style = MaterialTheme.typography.labelSmall)
            }
        }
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
