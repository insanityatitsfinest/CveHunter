package com.cvehunter

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.core.content.FileProvider
import androidx.lifecycle.viewModelScope
import com.cvehunter.exploit.BtAttacks
import com.cvehunter.exploit.GattFuzzer
import com.cvehunter.exploit.TcpFuzz
import com.cvehunter.exploit.WifiAttacks
import com.cvehunter.model.DeviceKind
import com.cvehunter.report.ExportReport
import com.cvehunter.report.HtmlReport
import com.cvehunter.root.Adapters
import com.cvehunter.root.HackRf
import com.cvehunter.root.RootExploits
import com.cvehunter.root.RootShell
import com.cvehunter.root.Wordlist
import com.cvehunter.store.LogStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

// ---------- Adapters / wordlist / notice / panic ----------

fun AppViewModel.dismissNotice() { _notice.value = null }

fun AppViewModel.refreshAdapters() {
    viewModelScope.launch {
        _adapters.value = withContext(Dispatchers.IO) {
            runCatching {
                if (!RootShell.check()) "Adapters: root needed"
                else Adapters.summary()
            }.getOrElse { "Adapters: ${it.message}" }
        }
    }
}

fun AppViewModel.refreshWordlist() {
    viewModelScope.launch {
        _wordlist.value = withContext(Dispatchers.IO) {
            runCatching { Wordlist.status(app) }.getOrElse { "Wordlist: ${it.message}" }
        }
    }
}

/** Copies the picked document into app storage and makes it the active wordlist. */
fun AppViewModel.setWordlist(uri: Uri) = launchTask("Importing wordlist") {
    val msg = withContext(Dispatchers.IO) { Wordlist.import(app, uri) }
    log(msg)
    _wordlist.value = withContext(Dispatchers.IO) { Wordlist.status(app) }
}

/** Panic stop: kills all running attack tools, removes mon0/ap0, resets routing. */
fun AppViewModel.panicStop() {
    viewModelScope.launch {
        log("PANIC STOP requested")
        val out = withContext(Dispatchers.IO) { RootExploits.panicStop() }
        log(out)
        refreshAdapters()
    }
}

// ---------- Monitor mode ----------

/** Turns on monitor mode on the USB Wi-Fi adapter; shows the steps or the fail reason in the banner. */
fun AppViewModel.monitorOn() = launchTask("Turning on Wi-Fi monitor mode (mon0)") {
    if (!RootShell.check()) {
        val msg = "Root unavailable — monitor mode needs su"
        _notice.value = msg
        log(msg)
        return@launchTask
    }
    val r = withContext(Dispatchers.IO) {
        val iface = RootExploits.monitorSafeIface()
        if (iface == null) Adapters.MonitorResult(false,
            "FAIL: no USB Wi-Fi adapter found. " + RootExploits.INTERNAL_WIFI_WARNING)
        else Adapters.enableMonitor(iface)
    }
    log(r.text)
    if (r.ok) log("Monitor ON: mon0 is up") else _notice.value = r.text.trim().take(400)
    refreshAdapters()
}

/** Turns monitor mode off: removes mon0 or restores the renamed adapter. */
fun AppViewModel.monitorOff() = launchTask("Turning off Wi-Fi monitor mode") {
    if (!RootShell.check()) { log("Root unavailable"); return@launchTask }
    log(withContext(Dispatchers.IO) { Adapters.disableMonitor() })
    refreshAdapters()
}

// ---------- HackRF One (USB SDR, receive only) ----------

fun AppViewModel.hackrfInfo() = launchTask("HackRF info") {
    if (!RootShell.check()) { log("Root unavailable"); return@launchTask }
    log(withContext(Dispatchers.IO) { HackRf.info() })
    refreshAdapters()
}

fun AppViewModel.hackrfSweep(bandIndex: Int) = launchTask("HackRF sweep: ${HackRf.bandName(bandIndex)} (6s)") {
    if (!RootShell.check()) { log("Root unavailable"); return@launchTask }
    log(withContext(Dispatchers.IO) { HackRf.sweep(bandIndex) })
}

fun AppViewModel.hackrfCaptureRx(freqMhz: Int, seconds: Int = 5) = launchTask("HackRF RX ${freqMhz} MHz (${seconds}s)") {
    if (!RootShell.check()) { log("Root unavailable"); return@launchTask }
    val dir = (app.getExternalFilesDir(null) ?: app.filesDir).absolutePath
    log(withContext(Dispatchers.IO) { HackRf.captureRx(freqMhz, seconds, dir) })
}

// ---------- Fuzzing ----------

fun AppViewModel.fuzzTcp(id: String, port: Int) = launchTask("Fuzzing ${_devices.value[id]?.address ?: id}:$port") {
    val d = _devices.value[id] ?: return@launchTask
    log("Fuzzing ${d.address}:$port …")
    val findings = withContext(Dispatchers.IO) {
        TcpFuzz.fuzz(d.address, port) { msg -> log(msg) }
    }
    if (findings.isEmpty()) log("No crashes — service is sturdy")
    else findings.forEach { log("FINDING [${it.payload}] ${it.reaction}") }
}

fun AppViewModel.fuzzBle(id: String) = launchTask("GATT fuzz ${_devices.value[id]?.address ?: id}") {
    val d = _devices.value[id] ?: return@launchTask
    @Suppress("DEPRECATION")
    val adapter = android.bluetooth.BluetoothAdapter.getDefaultAdapter()
    val bt = runCatching {
        adapter?.getRemoteDevice(d.address)
    }.getOrNull()
    if (bt == null) { log("BLE device not available"); return@launchTask }
    log("GATT fuzz ${d.address} …")
    val findings = GattFuzzer.enumerateAndFuzz(app, bt) { msg -> log(msg) }
    if (findings.isEmpty()) log("No GATT crashes")
    else findings.forEach { log("GATT FINDING [${it.payload}] ${it.charUuid.take(8)}: ${it.reaction}") }
}

// ---------- Root actions ----------

fun AppViewModel.deauthDevice(id: String) = launchTask("Deauth ${_devices.value[id]?.address ?: id}") {
    val d = _devices.value[id] ?: return@launchTask
    if (!RootShell.check()) { log("Root unavailable"); return@launchTask }
    val pf = withContext(Dispatchers.IO) { WifiAttacks.preflight() }
    log(pf.text)
    if (!pf.ok) { _notice.value = pf.text.trim().take(400); return@launchTask }
    log(withContext(Dispatchers.IO) { RootExploits.deauth(d.address, channel = null) })
}

fun AppViewModel.arpSpoofDevice(id: String) = launchTask("ARP spoof ${_devices.value[id]?.address ?: id} (60s)") {
    val d = _devices.value[id] ?: return@launchTask
    if (!RootShell.check()) { log("Root unavailable"); return@launchTask }
    log("ARP spoof ${d.address} for 60s …")
    log(withContext(Dispatchers.IO) {
        RootExploits.arpSpoof(d.address, RootExploits.managedIface())
    })
}

/** Full SDP record dump of a Bluetooth device (service list). */
fun AppViewModel.sdpDump(id: String) = viewModelScope.launch {
    val d = _devices.value[id] ?: return@launch
    if (!RootShell.check()) { log("Root unavailable"); return@launch }
    log("SDP browse ${d.address} …")
    log(withContext(Dispatchers.IO) { BtAttacks.sdpDump(d.address).trim().take(1500) })
}

/** Re-pair audit: authentication method, key sizes, Secure Connections flags. */
fun AppViewModel.pairAudit(id: String) = viewModelScope.launch {
    val d = _devices.value[id] ?: return@launch
    if (!RootShell.check()) { log("Root unavailable"); return@launch }
    log("Pair audit ${d.address} …")
    log(withContext(Dispatchers.IO) { BtAttacks.pairAudit(d.address).trim().take(1200) })
}

/** Evil twin: fake AP with the target's SSID on ap0 (hostapd + dnsmasq), for a deauth-assisted MITM. */
fun AppViewModel.startEvilTwin(id: String) = launchTask("Evil twin for ${_devices.value[id]?.name ?: id}") {
    val d = _devices.value[id] ?: return@launchTask
    if (!RootShell.check()) { log("Root unavailable"); return@launchTask }
    if (d.kind != DeviceKind.WIFI) { log("Evil twin needs a Wi-Fi AP"); return@launchTask }
    log("Starting evil twin for ${d.name ?: d.address} …")
    val out = withContext(Dispatchers.IO) { WifiAttacks.evilTwin(d.name ?: "FreeWiFi") }
    log(out)
    alertIfBlocked(out)
}

fun AppViewModel.stopEvilTwin() = viewModelScope.launch {
    if (!RootShell.check()) { log("Root unavailable"); return@launch }
    withContext(Dispatchers.IO) { WifiAttacks.stopEvilTwin() }
    log("Evil twin stopped")
}

fun AppViewModel.injectionCheck() = launchTask("Pre-flight check: adapter, mon0, injection") {
    if (!RootShell.check()) { log("Root unavailable"); return@launchTask }
    val out = withContext(Dispatchers.IO) { WifiAttacks.injectionCheck() }
    log(out)
    // Show the full channel, probe and deauth output in the result box under each Wi-Fi CVE row.
    val text = out.trim().take(1500)
    _devices.value.values.filter { it.kind == DeviceKind.WIFI }.forEach { d ->
        d.matchedCves.take(12).forEach { m -> setFeedback("dev|${d.id}|${m.cve.id}", text) }
    }
    alertIfBlocked(out)
}

fun AppViewModel.pmkidCapture(id: String) = launchTask("PMKID capture on ${_devices.value[id]?.address ?: id} (25s + pre-flight)") {
    val d = _devices.value[id] ?: return@launchTask
    if (!RootShell.check()) { log("Root unavailable"); return@launchTask }
    if (d.kind != DeviceKind.WIFI) { log("PMKID capture needs a Wi-Fi AP"); return@launchTask }
    val out = withContext(Dispatchers.IO) { WifiAttacks.pmkidCapture(d.address) }
    log(out)
    alertIfBlocked(out)
}

// ---------- Exports / share ----------

fun AppViewModel.shareReport(ctx: Context) = viewModelScope.launch {
    val html = withContext(Dispatchers.IO) {
        HtmlReport.build(_devices.value.values.toList(), _results.value, _log.value)
    }
    val file = withContext(Dispatchers.IO) { HtmlReport.save(ctx, html) }
    shareFile(ctx, file, "text/html", "CveHunter report")
    log("Report: ${file.absolutePath}")
}

/** Shares the persistent log file. */
fun AppViewModel.shareLog(ctx: Context) = viewModelScope.launch {
    val file = withContext(Dispatchers.IO) {
        val f = LogStore.logFile(ctx)
        if (!f.exists() || f.length() == 0L) f.writeText("(empty log)\n")
        f
    }
    shareFile(ctx, file, "text/plain", "CveHunter log")
    log("Log file: ${file.absolutePath}")
}

/** Shares devices + results + CVEs as JSON. */
fun AppViewModel.shareJson(ctx: Context) = viewModelScope.launch {
    val file = withContext(Dispatchers.IO) {
        ExportReport.save(ctx, "json",
            ExportReport.json(_devices.value.values.toList(), _results.value))
    }
    shareFile(ctx, file, "application/json", "CveHunter JSON export")
    log("JSON export: ${file.absolutePath}")
}

/** Shares devices + results + CVEs as CSV. */
fun AppViewModel.shareCsv(ctx: Context) = viewModelScope.launch {
    val file = withContext(Dispatchers.IO) {
        ExportReport.save(ctx, "csv",
            ExportReport.csv(_devices.value.values.toList(), _results.value))
    }
    shareFile(ctx, file, "text/csv", "CveHunter CSV export")
    log("CSV export: ${file.absolutePath}")
}

private fun AppViewModel.shareFile(ctx: Context, file: File, mime: String, subject: String) {
    runCatching {
        val uri = FileProvider.getUriForFile(ctx, "${ctx.packageName}.fileprovider", file)
        val send = Intent(Intent.ACTION_SEND).apply {
            type = mime
            putExtra(Intent.EXTRA_STREAM, uri)
            putExtra(Intent.EXTRA_SUBJECT, subject)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        ctx.startActivity(Intent.createChooser(send, subject))
    }.onFailure { log("Share failed: ${it.message}") }
}
