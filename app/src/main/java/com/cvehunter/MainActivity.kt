package com.cvehunter

import android.Manifest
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
    val ctx = LocalContext.current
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
                    mitmOn = !mitmOn
                }) { Text(if (mitmOn) "Stop MITM" else "DNS MITM") }
                OutlinedButton(onClick = { vm.mitmLog() }) { Text("MITM log") }
                OutlinedButton(onClick = { vm.shareReport(ctx) }) { Text("Report") }
                OutlinedButton(onClick = { vm.checkDbUpdate(force = true) }) { Text("Update DB") }
                OutlinedButton(onClick = { vm.injectionCheck() }) { Text("Check injection") }
            }
            Spacer(Modifier.height(4.dp))

            val dbAll = CveDatabase.all()
            Text(
                "CVE DB v${CveDatabase.version} (${CveDatabase.source}) — ${dbAll.size} entries | " +
                    "Root: " + when (isRoot) { true -> "yes"; false -> "no"; null -> "checking…" },
                style = MaterialTheme.typography.bodySmall
            )
            Spacer(Modifier.height(4.dp))

            LazyColumn(Modifier.weight(1f)) {
                items(devices.values.toList(), key = { it.id }) { d ->
                    DeviceRow(d, vm)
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

            HorizontalDivider()
            Text("Activity log", style = MaterialTheme.typography.labelMedium)
            LazyColumn(Modifier.height(150.dp)) {
                items(log) { line ->
                    Text(line, style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}

@Composable
fun DeviceRow(d: DiscoveredDevice, vm: AppViewModel) {
    var expanded by remember { mutableStateOf(false) }
    val root = remember { RootShell.check() }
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
                        }
                    }
                    if (d.kind == DeviceKind.IP_HOST) {
                        OutlinedButton(onClick = { vm.fuzzTcp(d.id, 80) }) { Text("Fuzz :80") }
                        OutlinedButton(onClick = { vm.fuzzTcp(d.id, 445) }) { Text("Fuzz :445") }
                    }
                    if (d.kind == DeviceKind.BLUETOOTH && d.extra?.contains("ble") == true) {
                        OutlinedButton(onClick = { vm.fuzzBle(d.id) }) { Text("Fuzz GATT") }
                    }
                }
                d.services.forEach { s ->
                    Text("  :${s.port} ${s.protocol} — ${s.banner.take(80)}",
                        style = MaterialTheme.typography.bodySmall)
                }
                d.matchedCves.forEach { m ->
                    Row(Modifier.fillMaxWidth().padding(vertical = 2.dp),
                        horizontalArrangement = Arrangement.SpaceBetween) {
                        Column(Modifier.weight(1f)) {
                            Text("${m.cve.id} · ${m.cve.alias} [${m.cve.severity}]",
                                style = MaterialTheme.typography.bodyMedium)
                            Text(m.evidence, style = MaterialTheme.typography.bodySmall)
                        }
                        Button(onClick = { vm.exploit(d.id, m) }) {
                            Text(m.cve.severity.take(1))
                        }
                    }
                }
            }
        }
    }
}
