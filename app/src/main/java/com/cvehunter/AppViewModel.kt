package com.cvehunter

import android.app.Application
import android.content.Context
import android.content.Intent
import androidx.core.content.FileProvider
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.cvehunter.capture.PcapPacket
import com.cvehunter.capture.PcapParser
import com.cvehunter.cve.CveDatabase
import com.cvehunter.cve.CveMatcher
import com.cvehunter.discover.RootNeighborScanner
import com.cvehunter.discover.UdpDiscovery
import com.cvehunter.exploit.ExploitEngine
import com.cvehunter.exploit.GattFuzzer
import com.cvehunter.exploit.TcpFuzz
import com.cvehunter.exploit.TermuxBridge
import com.cvehunter.model.*
import com.cvehunter.probe.BannerGrabber
import com.cvehunter.report.HtmlReport
import com.cvehunter.root.Adapters
import com.cvehunter.root.CapabilityCheck
import com.cvehunter.root.PocInstaller
import com.cvehunter.root.RootExploits
import com.cvehunter.root.RootMitm
import com.cvehunter.root.RootShell
import com.cvehunter.root.ToolBox
import com.cvehunter.scan.BluetoothScanner
import com.cvehunter.scan.NetworkSweep
import com.cvehunter.scan.WifiScanner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class AppViewModel(app: Application) : AndroidViewModel(app) {

    private val _devices = MutableStateFlow<Map<String, DiscoveredDevice>>(emptyMap())
    val devices: StateFlow<Map<String, DiscoveredDevice>> = _devices

    private val _log = MutableStateFlow<List<String>>(emptyList())
    val log: StateFlow<List<String>> = _log

    private val _packets = MutableStateFlow<List<PcapPacket>>(emptyList())
    val packets: StateFlow<List<PcapPacket>> = _packets

    private val _results = MutableStateFlow<List<ExploitResult>>(emptyList())
    val results: StateFlow<List<ExploitResult>> = _results

    /** Text of the task that is running, with elapsed seconds; null when idle. */
    private val _busy = MutableStateFlow<String?>(null)
    val busy: StateFlow<String?> = _busy

    private val db: List<CveEntry> = CveDatabase.load(app)
    private val termux = TermuxBridge(app)
    private val engine = ExploitEngine(termux, app)
    private val wifiScanner = WifiScanner(app)
    private val btScanner = BluetoothScanner(app)

    private var lastPcap: java.io.File? = null

    init {
        Adapters.init(app)
        autoCheckDbUpdate()
    }

    private fun log(msg: String) {
        _log.value = listOf(msg) + _log.value.take(199)
    }

    /** Runs one long task at a time, shows its name + elapsed seconds, catches errors. */
    private fun launchTask(label: String, block: suspend () -> Unit) = viewModelScope.launch {
        if (_busy.value != null) {
            log("Busy: ${_busy.value}. Wait for it to finish.")
            return@launch
        }
        val started = System.currentTimeMillis()
        _busy.value = label
        log("▶ $label")
        val ticker = launch {
            while (true) {
                kotlinx.coroutines.delay(1000)
                _busy.value = "$label (${(System.currentTimeMillis() - started) / 1000}s)"
            }
        }
        try {
            block()
        } catch (t: Throwable) {
            log("Error: ${t.javaClass.simpleName}: ${t.message}")
        } finally {
            ticker.cancel()
            _busy.value = null
            log("■ Finished: $label (${(System.currentTimeMillis() - started) / 1000}s)")
        }
    }

    private fun upsert(d: DiscoveredDevice) {
        val cur = _devices.value.toMutableMap()
        cur[d.id] = cur[d.id]?.copy(
            name = cur[d.id]?.name ?: d.name,
            extra = cur[d.id]?.extra ?: d.extra
        ) ?: d
        _devices.value = cur
    }

    // ---------- Scans ----------

    fun scanWifi() = viewModelScope.launch {
        log("Wi-Fi scan started…")
        wifiScanner.scan { aps ->
            aps.forEach { ap ->
                wifiScanner.toDevices(ap).forEach { d ->
                    val existing = _devices.value[d.id]
                    if (existing != null) {
                        // keep matches, refresh capabilities/extra
                        existing.extra = d.extra
                        existing.matchedCves.clear()
                        existing.matchedCves.addAll(CveMatcher.match(existing, CveDatabase.all()))
                        upsert(existing)
                    } else {
                        d.matchedCves.addAll(CveMatcher.match(d, CveDatabase.all()))
                        upsert(d)
                    }
                }
            }
            log("Wi-Fi: ${aps.size} access points")
        }
    }

    fun scanBluetooth() = viewModelScope.launch {
        log("Bluetooth scan started…")
        val started = btScanner.start { d ->
            upsert(d)
        }
        log(if (started) "Bluetooth: discovering (leave this screen open ~20 s)" else
            "Bluetooth unavailable or disabled")
        kotlinx.coroutines.delay(20_000)
        btScanner.stop()
        // match after discovery so names are populated
        _devices.value.values.forEach { d ->
            if (d.kind == DeviceKind.BLUETOOTH) {
                d.matchedCves.clear()
                d.matchedCves.addAll(CveMatcher.match(d, CveDatabase.all()))
            }
        }
        val copy = _devices.value
        _devices.value = copy
        log("Bluetooth scan finished (${_devices.value.values.count { it.kind == DeviceKind.BLUETOOTH }} devices)")
    }

    fun sweepSubnet() = viewModelScope.launch {
        val subnet = NetworkSweep.localSubnet(getApplication())
        if (subnet == null) { log("Not connected to a Wi-Fi network"); return@launch }
        log("Sweeping $subnet.0/24 …")
        NetworkSweep.sweep(subnet) { host ->
            log("$host up — fingerprinting…")
            val d = DiscoveredDevice(id = "ip:$host", name = null, address = host,
                kind = DeviceKind.IP_HOST)
            d.services.addAll(BannerGrabber.grab(host))
            d.matchedCves.addAll(CveMatcher.match(d, CveDatabase.all()))
            upsert(d)
            log("$host done — services: ${d.services.map { it.port }.ifEmpty { listOf("filtered") }}")
        }
        log("Sweep complete")
    }

    fun discoverAll() = viewModelScope.launch {
        val subnet = NetworkSweep.localSubnet(getApplication())
        log("Multi-protocol discovery: SSDP/mDNS/NBNS/IPv6 …")
        val app = withContext(Dispatchers.IO) { UdpDiscovery.discover() }
        app.forEach { (ip, hint) ->
            val existing = _devices.value["ip:$ip"]
            if (existing != null) {
                existing.extra = "UDP discovery: $hint"
                upsert(existing)
            } else {
                upsert(DiscoveredDevice(id = "ip:$ip", name = null, address = ip,
                    kind = DeviceKind.IP_HOST, extra = "UDP discovery: $hint"))
            }
            log("$ip responded: $hint")
        }
        if (app.isEmpty()) log("No SSDP/mDNS responses")
        if (RootShell.check() && subnet != null) {
            log("Root discovery (nmap broadcast + IPv6) …")
            val root = withContext(Dispatchers.IO) { RootNeighborScanner.discoverAll(subnet) }
            log("Root discovery:\n${root.trim().take(600)}")
        }
    }

    fun fingerprint(id: String) = viewModelScope.launch {
        val d = _devices.value[id] ?: return@launch
        if (d.kind == DeviceKind.IP_HOST) {
            d.services.clear()
            d.services.addAll(BannerGrabber.grab(d.address))
        }
        d.matchedCves.clear()
        d.matchedCves.addAll(CveMatcher.match(d, CveDatabase.all()))
        upsert(d)
        log("Fingerprint ${d.name ?: d.address}: ${d.matchedCves.size} CVE matches")
    }

    fun exploit(id: String, match: CveMatch) {
        val d = _devices.value[id] ?: return
        launchTask("Running ${match.cve.id} on ${d.name ?: d.address}") {
            val r = engine.run(d, match) { msg -> log(msg) }
            _results.value = _results.value + r
            log(if (r.success) "✔ ${r.cveId} @ ${r.device}: ${r.outcome}"
                else "✘ ${r.cveId} @ ${r.device}: ${r.outcome}")
        }
    }

    // ---------- CVE hunt + tools ----------

    /** Run one CVE entry's attack against every scanned device that matches its service. */
    fun hunt(entry: CveEntry) = launchTask("Exploiting ${entry.id}") {
        val targets = _devices.value.values.filter { CveMatcher.matchesEntry(it, entry) }
        if (targets.isEmpty()) {
            log("Hunt ${entry.id}: no scanned device matches service '${entry.service}'. Run Scan Wi-Fi / Scan BT / Sweep first.")
            return@launchTask
        }
        log("Exploit ${entry.id} on ${targets.size} device(s) …")
        for ((i, d) in targets.withIndex()) {
            _busy.value = "Exploiting ${entry.id} — target ${i + 1}/${targets.size}: ${d.name ?: d.address}"
            log("→ ${d.name ?: d.address} (${d.kind})")
            val r = engine.run(d, CveMatch(entry, "hunt")) { msg -> log(msg) }
            _results.value = _results.value + r
            log((if (r.success) "✔ " else "· ") + "${r.cveId} @ ${r.device}: ${r.outcome.take(400)}")
        }
        log("Exploit ${entry.id} finished")
    }

    fun toolReport() = viewModelScope.launch {
        log("Checking NetHunter/Termux tools …")
        val report = withContext(Dispatchers.IO) { ToolBox.report() }
        log("Tools:\n$report")
    }

    /** Checks what the kernel and radios allow: monitor, injection, AP mode, Bluetooth HCI, USB OTG. */
    fun checkCapabilities() = launchTask("Checking kernel + hardware (monitor, injection, AP, Bluetooth, USB)") {
        if (!RootShell.check()) { log("Root unavailable — capability check needs su"); return@launchTask }
        log(withContext(Dispatchers.IO) { CapabilityCheck.report() })
    }

    /** Finds and enables external adapters: USB Wi-Fi (mon0), USB Bluetooth, ESP32 Marauder on serial. */
    fun setupAdapters() = launchTask("Looking for external adapters (USB Wi-Fi, USB BT, ESP32)") {
        if (!RootShell.check()) { log("Root unavailable — adapter setup needs su"); return@launchTask }
        log(withContext(Dispatchers.IO) { Adapters.setupAll() })
    }

    /** ESP32 Marauder Wi-Fi scan: scanap then listap, printed to the log. */
    fun esp32Scan() = launchTask("ESP32 Marauder scan (10s)") {
        if (!RootShell.check()) { log("Root unavailable"); return@launchTask }
        log(withContext(Dispatchers.IO) { Adapters.esp32WifiScan(10) })
    }

    /** Installs hid_inject.py, clones and builds dragonslayer, clones fragattacks. */
    fun setupExploits() = launchTask("Setting up exploit tools (hid_inject.py, dragonslayer, fragattacks)") {
        if (!RootShell.check()) { log("Root unavailable"); return@launchTask }
        val report = withContext(Dispatchers.IO) { PocInstaller.setup(getApplication()) }
        log("Setup exploits:\n$report")
    }

    // ---------- Fuzzing ----------

    fun fuzzTcp(id: String, port: Int) = viewModelScope.launch {
        val d = _devices.value[id] ?: return@launch
        log("Fuzzing ${d.address}:$port …")
        val findings = withContext(Dispatchers.IO) {
            TcpFuzz.fuzz(d.address, port) { msg -> log(msg) }
        }
        if (findings.isEmpty()) log("No crashes — service is sturdy")
        else findings.forEach { log("FINDING [${it.payload}] ${it.reaction}") }
    }

    fun fuzzBle(id: String) = viewModelScope.launch {
        val d = _devices.value[id] ?: return@launch
        @Suppress("DEPRECATION")
        val adapter = android.bluetooth.BluetoothAdapter.getDefaultAdapter()
        val bt = runCatching {
            adapter?.getRemoteDevice(d.address)
        }.getOrNull()
        if (bt == null) { log("BLE device not available"); return@launch }
        log("GATT fuzz ${d.address} …")
        val findings = GattFuzzer.enumerateAndFuzz(getApplication(), bt) { msg -> log(msg) }
        if (findings.isEmpty()) log("No GATT crashes")
        else findings.forEach { log("GATT FINDING [${it.payload}] ${it.charUuid.take(8)}: ${it.reaction}") }
    }

    // ---------- Root actions ----------

    fun deauthDevice(id: String) = launchTask("Deauth ${_devices.value[id]?.address ?: id}") {
        val d = _devices.value[id] ?: return@launchTask
        if (!RootShell.check()) { log("Root unavailable"); return@launchTask }
        log("Enabling monitor mode…")
        log(withContext(Dispatchers.IO) { RootExploits.enableMonitorMode() }.trim())
        log(withContext(Dispatchers.IO) { RootExploits.deauth(d.address, channel = null) })
    }

    fun arpSpoofDevice(id: String) = viewModelScope.launch {
        val d = _devices.value[id] ?: return@launch
        if (!RootShell.check()) { log("Root unavailable"); return@launch }
        log("ARP spoof ${d.address} for 60s …")
        log(withContext(Dispatchers.IO) {
            RootExploits.arpSpoof(d.address, RootExploits.managedIface())
        })
    }

    /** Full SDP record dump of a Bluetooth device (service list). */
    fun sdpDump(id: String) = viewModelScope.launch {
        val d = _devices.value[id] ?: return@launch
        if (!RootShell.check()) { log("Root unavailable"); return@launch }
        log("SDP browse ${d.address} …")
        log(withContext(Dispatchers.IO) { com.cvehunter.exploit.BtAttacks.sdpDump(d.address).trim().take(1500) })
    }

    /** Re-pair audit: authentication method, key sizes, Secure Connections flags. */
    fun pairAudit(id: String) = viewModelScope.launch {
        val d = _devices.value[id] ?: return@launch
        if (!RootShell.check()) { log("Root unavailable"); return@launch }
        log("Pair audit ${d.address} …")
        log(withContext(Dispatchers.IO) { com.cvehunter.exploit.BtAttacks.pairAudit(d.address).trim().take(1200) })
    }

    /** Evil twin: fake AP with the target's SSID on ap0 (hostapd + dnsmasq), for a deauth-assisted MITM. */
    fun startEvilTwin(id: String) = viewModelScope.launch {
        val d = _devices.value[id] ?: return@launch
        if (!RootShell.check()) { log("Root unavailable"); return@launch }
        if (d.kind != DeviceKind.WIFI) { log("Evil twin needs a Wi-Fi AP"); return@launch }
        log("Starting evil twin for ${d.name ?: d.address} …")
        log(withContext(Dispatchers.IO) { com.cvehunter.exploit.WifiAttacks.evilTwin(d.name ?: "FreeWiFi") })
    }

    fun stopEvilTwin() = viewModelScope.launch {
        if (!RootShell.check()) { log("Root unavailable"); return@launch }
        withContext(Dispatchers.IO) { com.cvehunter.exploit.WifiAttacks.stopEvilTwin() }
        log("Evil twin stopped")
    }

    fun injectionCheck() = launchTask("Injection test on mon0") {
        if (!RootShell.check()) { log("Root unavailable"); return@launchTask }
        log(withContext(Dispatchers.IO) { RootExploits.enableMonitorMode().trim() })
        log(withContext(Dispatchers.IO) {
            com.cvehunter.exploit.WifiAttacks.injectionCheck()
        }.trim())
    }

    fun pmkidCapture(id: String) = launchTask("PMKID capture on ${_devices.value[id]?.address ?: id} (25s)") {
        val d = _devices.value[id] ?: return@launchTask
        if (!RootShell.check()) { log("Root unavailable"); return@launchTask }
        if (d.kind != DeviceKind.WIFI) { log("PMKID capture needs a Wi-Fi AP"); return@launchTask }
        log(withContext(Dispatchers.IO) {
            RootExploits.enableMonitorMode().trim() + "\n" +
                com.cvehunter.exploit.WifiAttacks.pmkidCapture(d.address)
        })
    }

    // ---------- CVE DB OTA ----------

    fun checkDbUpdate(force: Boolean = false) = viewModelScope.launch {
        val r = withContext(Dispatchers.IO) {
            CveDatabase.checkAndUpdate(getApplication(), force = force)
        }
        log("CVE DB: " + when (r) {
            is CveDatabase.UpdateResult.Updated ->
                "updated v${r.from} -> v${r.to} (${r.entries} entries)"
            is CveDatabase.UpdateResult.UpToDate -> "up to date (v${r.version})"
            is CveDatabase.UpdateResult.Failed -> "update failed: ${r.reason}"
        })
        if (r is CveDatabase.UpdateResult.Updated) rematchAll()
    }

    /** Throttled auto-check: at most once per 24 h, silently skipped on failure. */
    fun autoCheckDbUpdate() {
        val prefs = getApplication<Application>()
            .getSharedPreferences("cvehunter", Context.MODE_PRIVATE)
        val last = prefs.getLong("db_check_ms", 0)
        if (System.currentTimeMillis() - last < 24 * 3600_000L) return
        viewModelScope.launch {
            val r = withContext(Dispatchers.IO) {
                CveDatabase.checkAndUpdate(getApplication())
            }
            if (r is CveDatabase.UpdateResult.Updated) {
                log("CVE DB: auto-updated to v${r.to} (${r.entries} entries)")
                rematchAll()
            } else if (r is CveDatabase.UpdateResult.UpToDate) {
                log("CVE DB: v${r.version} up to date")
            }
            prefs.edit().putLong("db_check_ms", System.currentTimeMillis()).apply()
        }
    }

    private fun rematchAll() {
        val dbNow = CveDatabase.all()
        _devices.value.values.forEach { d ->
            d.matchedCves.clear()
            d.matchedCves.addAll(CveMatcher.match(d, dbNow))
        }
        val copy = _devices.value
        _devices.value = copy
    }

    // ---------- Capture / MITM / Report ----------

    fun captureAndShow(seconds: Int = 15) = viewModelScope.launch {
        if (!RootShell.check()) { log("Root unavailable"); return@launch }
        val app = getApplication<Application>()
        val dir = app.getExternalFilesDir(null) ?: app.filesDir
        val iface = withContext(Dispatchers.IO) { RootExploits.managedIface() }
        log("Capturing ${seconds}s on $iface …")
        val out = withContext(Dispatchers.IO) {
            RootExploits.capture(iface, null, seconds, dir.absolutePath)
        }
        log(out)
        lastPcap = dir.listFiles { f -> f.name.startsWith("cvehunter_") && f.name.endsWith(".pcap") }
            ?.maxByOrNull { it.lastModified() }
        lastPcap?.let { f ->
            _packets.value = withContext(Dispatchers.IO) {
                runCatching { PcapParser.parse(f) }
                    .getOrElse { t -> log("pcap parse error: ${t.message}"); emptyList() }
            }
            log("Parsed ${_packets.value.size} packets from ${f.name}")
        } ?: log("No pcap file found in ${dir.absolutePath}")
    }

    fun startMitm() = viewModelScope.launch {
        if (!RootShell.check()) { log("Root unavailable"); return@launch }
        val out = withContext(Dispatchers.IO) {
            RootMitm.start() + "\n" + RootMitm.redirectInboundDns()
        }
        log(out)
    }

    fun mitmLog() = viewModelScope.launch {
        val tail = withContext(Dispatchers.IO) { RootMitm.tailLog() }
        log("DNS queries:\n${tail.trim().ifEmpty { "(none yet)" }}")
    }

    fun stopMitm() = viewModelScope.launch {
        withContext(Dispatchers.IO) { RootMitm.stop() }
        log("MITM stopped")
    }

    fun shareReport(ctx: Context) = viewModelScope.launch {
        val html = withContext(Dispatchers.IO) {
            HtmlReport.build(_devices.value.values.toList(), _results.value, _log.value)
        }
        val file = withContext(Dispatchers.IO) { HtmlReport.save(ctx, html) }
        runCatching {
            val uri = FileProvider.getUriForFile(ctx, "${ctx.packageName}.fileprovider", file)
            val send = Intent(Intent.ACTION_SEND).apply {
                type = "text/html"
                putExtra(Intent.EXTRA_STREAM, uri)
                putExtra(Intent.EXTRA_SUBJECT, "CveHunter report")
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            ctx.startActivity(Intent.createChooser(send, "Share report"))
        }.onFailure { log("Share failed: ${it.message}") }
        log("Report: ${file.absolutePath}")
    }
}
