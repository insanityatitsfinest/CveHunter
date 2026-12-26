package com.cvehunter

import android.app.Application
import android.content.Context
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.cvehunter.capture.PcapPacket
import com.cvehunter.capture.PcapParser
import com.cvehunter.cve.CveDatabase
import com.cvehunter.cve.CveMatcher
import com.cvehunter.discover.RootNeighborScanner
import com.cvehunter.discover.UdpDiscovery
import com.cvehunter.exploit.ExploitEngine
import com.cvehunter.exploit.TermuxBridge
import com.cvehunter.model.*
import com.cvehunter.probe.BannerGrabber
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
import com.cvehunter.store.CrashGuard
import com.cvehunter.store.LogStore
import com.cvehunter.store.SessionStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class AppViewModel(application: Application) : AndroidViewModel(application) {

    internal val app: Application = application

    internal val _devices = MutableStateFlow<Map<String, DiscoveredDevice>>(emptyMap())
    val devices: StateFlow<Map<String, DiscoveredDevice>> = _devices

    internal val _log = MutableStateFlow<List<String>>(emptyList())
    val log: StateFlow<List<String>> = _log

    private val _packets = MutableStateFlow<List<PcapPacket>>(emptyList())
    val packets: StateFlow<List<PcapPacket>> = _packets

    internal val _results = MutableStateFlow<List<ExploitResult>>(emptyList())
    val results: StateFlow<List<ExploitResult>> = _results

    /** Text of the task that is running, with elapsed seconds; null when idle. */
    private val _busy = MutableStateFlow<String?>(null)
    val busy: StateFlow<String?> = _busy

    /** Message shown in a banner at the top (crash warning, blocked attack reason). */
    internal val _notice = MutableStateFlow<String?>(null)
    val notice: StateFlow<String?> = _notice

    /** Result text shown under a CVE row. Key: "dev|<deviceId>|<cveId>" or "cve|<cveId>". */
    internal val _feedback = MutableStateFlow<Map<String, String>>(emptyMap())
    val feedback: StateFlow<Map<String, String>> = _feedback

    /** Adapter bar: active Wi-Fi, Bluetooth, ESP32, HackRF. */
    internal val _adapters = MutableStateFlow("Adapters: checking…")
    val adapters: StateFlow<String> = _adapters

    /** Wordlist bar: active wordlist name, lines and size. */
    internal val _wordlist = MutableStateFlow("Wordlist: checking…")
    val wordlist: StateFlow<String> = _wordlist

    private val db: List<CveEntry> = CveDatabase.load(app)
    private val termux = TermuxBridge(app)
    private val engine = ExploitEngine(termux, app)
    private val wifiScanner = WifiScanner(app)
    private val btScanner = BluetoothScanner(app)

    private var lastPcap: java.io.File? = null
    private var saveJob: Job? = null

    init {
        Adapters.init(app)
        // 1) Old log lines from disk (newest first).
        val old = LogStore.tail(app, 200)
        if (old.isNotEmpty()) _log.value = old.asReversed()
        // 2) Crash detector: a left-over flag means the last task did not finish.
        CrashGuard.checkAndClear(app)?.let { msg ->
            _notice.value = msg
            log(msg)
        }
        // 3) Restore devices and results from the last session.
        val snap = SessionStore.load(app)
        if (snap.devices.isNotEmpty()) _devices.value = snap.devices.associateBy { it.id }
        if (snap.results.isNotEmpty()) _results.value = snap.results
        if (snap.devices.isNotEmpty() || snap.results.isNotEmpty()) {
            log("Restored ${snap.devices.size} devices and ${snap.results.size} exploit results from the last session")
        }
        refreshAdapters()
        refreshWordlist()
        autoCheckDbUpdate()
    }

    internal fun log(msg: String) {
        _log.value = (listOf(msg) + _log.value).take(200)
        LogStore.append(app, msg)
    }

    /** Shows the red banner when an attack was blocked (no target, internal chip, failed pre-flight, no root). */
    internal fun alertIfBlocked(outcome: String) {
        val line = outcome.lineSequence().firstOrNull {
            it.contains("STOPPED:") || it.contains("FAIL:") || it.contains("FAILED:") ||
                it.trim().startsWith("Needs root")
        } ?: return
        _notice.value = line.trim().take(400)
    }

    /** Sets or clears the result text under one CVE row. */
    internal fun setFeedback(key: String?, text: String?) {
        if (key == null) return
        val cur = _feedback.value.toMutableMap()
        if (text == null) cur.remove(key) else cur[key] = text
        _feedback.value = cur
    }

    /** First useful line of an attack outcome: blocked reason first, else the first non-empty line. */
    internal fun briefOutcome(outcome: String): String {
        val lines = outcome.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }
        val line = lines.firstOrNull {
            it.contains("STOPPED:") || it.contains("FAIL:") || it.contains("FAILED:") ||
                it.startsWith("Needs root") || it.startsWith("Error:")
        } ?: lines.firstOrNull() ?: "(no output)"
        return line.take(400)
    }

    /** Box text: full pre-flight/test output (channel and deauth details) or the short outcome line. */
    internal fun feedbackText(outcome: String): String {
        val t = outcome.trim()
        return if (t.contains("Pre-flight:") || t.contains("injection FAILED") || t.contains("deauth test"))
            t.take(1500)
        else briefOutcome(outcome)
    }

    /** Saves devices + results to disk after a short pause (debounced). */
    private fun scheduleSave() {
        saveJob?.cancel()
        saveJob = viewModelScope.launch {
            delay(600)
            val d = _devices.value.values.toList()
            val r = _results.value
            withContext(Dispatchers.IO) { SessionStore.save(app, d, r) }
        }
    }

    /** Runs one long task at a time: busy banner, crash flag, wake lock, error catch, save. */
    internal fun launchTask(label: String, feedbackKey: String? = null, block: suspend () -> Unit) = viewModelScope.launch {
        if (_busy.value != null) {
            val msg = "Busy: ${_busy.value}. Wait for it to finish."
            setFeedback(feedbackKey, msg)
            log(msg)
            return@launch
        }
        val started = System.currentTimeMillis()
        _busy.value = label
        setFeedback(feedbackKey, "Running: $label")
        CrashGuard.start(app, label)
        TaskService.start(app, label)
        log("▶ $label")
        val ticker = launch {
            while (true) {
                delay(1000)
                _busy.value = "$label (${(System.currentTimeMillis() - started) / 1000}s)"
            }
        }
        try {
            block()
        } catch (t: Throwable) {
            val msg = "Error: ${t.javaClass.simpleName}: ${t.message}"
            setFeedback(feedbackKey, msg)
            log(msg)
        } finally {
            ticker.cancel()
            _busy.value = null
            CrashGuard.clear(app)
            TaskService.stop(app)
            if (feedbackKey != null && _feedback.value[feedbackKey]?.startsWith("Running:") == true) {
                setFeedback(feedbackKey, "$label finished — open the Activity log for the output.")
            }
            log("■ Finished: $label (${(System.currentTimeMillis() - started) / 1000}s)")
            scheduleSave()
        }
    }

    private fun upsert(d: DiscoveredDevice) {
        val cur = _devices.value.toMutableMap()
        cur[d.id] = cur[d.id]?.copy(
            name = cur[d.id]?.name ?: d.name,
            extra = cur[d.id]?.extra ?: d.extra
        ) ?: d
        _devices.value = cur
        scheduleSave()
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
        delay(20_000)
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
        scheduleSave()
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
        val key = "dev|$id|${match.cve.id}"
        launchTask("Running ${match.cve.id} on ${d.name ?: d.address}", key) {
            val r = engine.run(d, match) { msg -> log(msg) }
            _results.value = _results.value + r
            scheduleSave()
            log(if (r.success) "✔ ${r.cveId} @ ${r.device}: ${r.outcome}"
                else "✘ ${r.cveId} @ ${r.device}: ${r.outcome}")
            setFeedback(key, feedbackText(r.outcome))
            alertIfBlocked(r.outcome)
        }
    }

    // ---------- CVE hunt + tools ----------

    /** Run one CVE entry's attack against every scanned device that matches its service. */
    fun hunt(entry: CveEntry) = launchTask("Exploiting ${entry.id}", "cve|${entry.id}") {
        val key = "cve|${entry.id}"
        val targets = _devices.value.values.filter { CveMatcher.matchesEntry(it, entry) }
        if (targets.isEmpty()) {
            val msg = "Nothing ran for ${entry.id}: no scanned device matches '${entry.service}'. " +
                "Run Scan Wi-Fi (or Scan BT / Sweep /24 / Discover all) first, then tap Exploit again."
            _notice.value = msg
            setFeedback(key, msg)
            log(msg)
            return@launchTask
        }
        log("Exploit ${entry.id} on ${targets.size} device(s) …")
        val sb = StringBuilder()
        for ((i, d) in targets.withIndex()) {
            _busy.value = "Exploiting ${entry.id} — target ${i + 1}/${targets.size}: ${d.name ?: d.address}"
            log("→ ${d.name ?: d.address} (${d.kind})")
            val r = engine.run(d, CveMatch(entry, "hunt")) { msg -> log(msg) }
            _results.value = _results.value + r
            scheduleSave()
            log((if (r.success) "✔ " else "· ") + "${r.cveId} @ ${r.device}: ${r.outcome.take(400)}")
            if (sb.isNotEmpty()) sb.append('\n')
            sb.append("${d.name ?: d.address}: ${feedbackText(r.outcome)}")
            setFeedback(key, sb.toString().take(1500))
            alertIfBlocked(r.outcome)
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

    /** Finds and enables external adapters: USB Wi-Fi (mon0), USB Bluetooth, ESP32, HackRF. */
    fun setupAdapters() = launchTask("Looking for external adapters (USB Wi-Fi, USB BT, ESP32, HackRF)") {
        if (!RootShell.check()) { log("Root unavailable — adapter setup needs su"); return@launchTask }
        log(withContext(Dispatchers.IO) { Adapters.setupAll() })
        _adapters.value = withContext(Dispatchers.IO) { Adapters.summary() }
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
        scheduleSave()
    }

    // ---------- Capture / MITM ----------

    fun captureAndShow(seconds: Int = 15) = launchTask("Capturing ${seconds}s on managed Wi-Fi") {
        if (!RootShell.check()) { log("Root unavailable"); return@launchTask }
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

    fun startMitm() = launchTask("Starting DNS MITM (dnsmasq on :53)") {
        if (!RootShell.check()) { log("Root unavailable"); return@launchTask }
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
}
