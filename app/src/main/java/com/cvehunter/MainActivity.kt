package com.cvehunter

import android.Manifest
import android.content.Context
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
import androidx.compose.ui.Alignment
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

/** Asks the user to confirm they own or may test the target. */
typealias AskScope = (String, () -> Unit) -> Unit

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainScreen(vm: AppViewModel = viewModel()) {
    val devices by vm.devices.collectAsState()
    val log by vm.log.collectAsState()
    val packets by vm.packets.collectAsState()
    val busy by vm.busy.collectAsState()
    val notice by vm.notice.collectAsState()
    val adapters by vm.adapters.collectAsState()
    val wordlist by vm.wordlist.collectAsState()
    val ctx = LocalContext.current
    var tab by remember { mutableStateOf(0) }
    var mitmOn by remember { mutableStateOf(false) }
    var isRoot by remember { mutableStateOf<Boolean?>(null) }
    var pending by remember { mutableStateOf<Pair<String, () -> Unit>?>(null) }
    val askScope: AskScope = { what, action -> pending = what to action }

    val permissions = buildList {
        add(Manifest.permission.ACCESS_FINE_LOCATION)
        add(Manifest.permission.ACCESS_COARSE_LOCATION)
        if (Build.VERSION.SDK_INT >= 33) {
            add(Manifest.permission.NEARBY_WIFI_DEVICES)
            add(Manifest.permission.BLUETOOTH_SCAN)
            add(Manifest.permission.BLUETOOTH_CONNECT)
            add(Manifest.permission.POST_NOTIFICATIONS)
        }
    }.toTypedArray()

    val permLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()) { }

    LaunchedEffect(Unit) {
        permLauncher.launch(permissions)
        isRoot = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { RootShell.check() }
    }

    pending?.let { p ->
        AlertDialog(
            onDismissRequest = { pending = null },
            title = { Text("Permission check") },
            text = {
                Text("About to run: ${p.first}\n\nDo you own this target, or do you have permission to test it? " +
                    "Run attacks only on networks and devices you are allowed to test.")
            },
            confirmButton = {
                TextButton(onClick = { pending = null; p.second() }) { Text("I have permission — run") }
            },
            dismissButton = { TextButton(onClick = { pending = null }) { Text("Cancel") } }
        )
    }

    Scaffold(topBar = { TopAppBar(title = { Text("CveHunter") }) }) { padding ->
        Column(Modifier.padding(padding).fillMaxSize().padding(8.dp)) {
            TabRow(selectedTabIndex = tab) {
                Tab(selected = tab == 0, onClick = { tab = 0 }, text = { Text("Devices") })
                Tab(selected = tab == 1, onClick = { tab = 1 },
                    text = { Text("CVE search (${CveDatabase.all().size})") })
            }
            Spacer(Modifier.height(6.dp))

            if (notice != null) {
                Card(
                    Modifier.fillMaxWidth().padding(bottom = 4.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)
                ) {
                    Row(Modifier.padding(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text(notice ?: "", style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.weight(1f))
                        TextButton(onClick = { vm.dismissNotice() }) { Text("OK") }
                    }
                }
            }

            if (busy != null) {
                Row(
                    Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    LinearProgressIndicator(Modifier.weight(1f))
                    Button(
                        onClick = { vm.panicStop() },
                        colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)
                    ) { Text("STOP") }
                }
                Text("Working: $busy", style = MaterialTheme.typography.bodySmall,
                    fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.height(4.dp))
            }

            Text(adapters, style = MaterialTheme.typography.labelSmall)
            Text(wordlist, style = MaterialTheme.typography.labelSmall)
            Spacer(Modifier.height(4.dp))

            if (tab == 0) {
                DevicesPane(vm, devices, packets, ctx, mitmOn, isRoot, askScope,
                    onToggleMitm = { mitmOn = !mitmOn })
            } else {
                CveSearchPane(vm, askScope)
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
    askScope: AskScope,
    onToggleMitm: () -> Unit
) {
    val wordlistPicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) vm.setWordlist(uri)
    }
    Column(Modifier.fillMaxSize()) {
        Row(
            Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Button(onClick = { vm.scanWifi() }) { Text("Scan Wi-Fi") }
            Button(onClick = { vm.scanBluetooth() }) { Text("Scan BT") }
            Button(onClick = { vm.sweepSubnet() }) { Text("Sweep /24") }
            Button(onClick = { vm.discoverAll() }) { Text("Discover all") }
            Button(
                onClick = { vm.panicStop() },
                colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)
            ) { Text("STOP") }
            OutlinedButton(onClick = { wordlistPicker.launch(arrayOf("*/*")) }) { Text("Wordlist") }
        }
        Spacer(Modifier.height(4.dp))
        Row(
            Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Button(onClick = { vm.captureAndShow() }) { Text("Capture 15s") }
            Button(onClick = {
                if (mitmOn) {
                    vm.stopMitm()
                    onToggleMitm()
                } else {
                    askScope("DNS MITM (dnsmasq on :53)") {
                        vm.startMitm()
                        onToggleMitm()
                    }
                }
            }) { Text(if (mitmOn) "Stop MITM" else "DNS MITM") }
            OutlinedButton(onClick = { vm.mitmLog() }) { Text("MITM log") }
            OutlinedButton(onClick = { vm.shareReport(ctx) }) { Text("Report") }
            OutlinedButton(onClick = { vm.shareLog(ctx) }) { Text("Share log") }
            OutlinedButton(onClick = { vm.shareJson(ctx) }) { Text("JSON") }
            OutlinedButton(onClick = { vm.shareCsv(ctx) }) { Text("CSV") }
            OutlinedButton(onClick = { vm.checkDbUpdate(force = true) }) { Text("Update DB") }
        }
        Spacer(Modifier.height(4.dp))
        Row(
            Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedButton(onClick = { vm.monitorOn() }) { Text("Monitor ON") }
            OutlinedButton(onClick = { vm.monitorOff() }) { Text("Monitor OFF") }
            OutlinedButton(onClick = { vm.injectionCheck() }) { Text("Check injection") }
            OutlinedButton(onClick = { vm.toolReport() }) { Text("Tools") }
            OutlinedButton(onClick = { vm.checkCapabilities() }) { Text("Capabilities") }
            OutlinedButton(onClick = { vm.setupAdapters() }) { Text("Adapters") }
            OutlinedButton(onClick = { vm.esp32Scan() }) { Text("ESP32 scan") }
            OutlinedButton(onClick = { vm.setupExploits() }) { Text("Setup exploits") }
        }
        Spacer(Modifier.height(4.dp))
        Row(
            Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedButton(onClick = { vm.hackrfInfo() }) { Text("HackRF info") }
            OutlinedButton(onClick = { vm.hackrfSweep(0) }) { Text("HackRF 2.4G") }
            OutlinedButton(onClick = { vm.hackrfSweep(1) }) { Text("HackRF 5G") }
            OutlinedButton(onClick = { vm.hackrfSweep(2) }) { Text("HackRF 433") }
            OutlinedButton(onClick = { vm.hackrfCaptureRx(433) }) { Text("HackRF RX 433") }
            OutlinedButton(onClick = { vm.refreshAdapters(); vm.refreshWordlist() }) { Text("Refresh") }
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
                DeviceRow(d, vm, isRoot, askScope)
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
