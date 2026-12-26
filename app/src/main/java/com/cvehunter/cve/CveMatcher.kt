package com.cvehunter.cve

import com.cvehunter.model.*

object CveMatcher {

    private val PORT_TO_SERVICE = mapOf(
        21 to "ftp", 80 to "http", 8080 to "http", 443 to "ssl", 8443 to "ssl",
        139 to "smb", 445 to "smb"
    )

    fun servicesOf(device: DiscoveredDevice): Set<String> = buildSet {
        when (device.kind) {
            DeviceKind.BLUETOOTH -> {
                add("bluetooth")
                if (device.extra?.contains("ble") == true) add("ble")
            }
            DeviceKind.WIFI -> add("wifi_ap") // matched against AP capabilities string
            DeviceKind.IP_HOST -> device.services.forEach { add(it.protocol) }
        }
        device.services.forEach { PORT_TO_SERVICE[it.port]?.let { p -> add(p) } }
    }

    fun match(device: DiscoveredDevice, db: List<CveEntry>): List<CveMatch> {
        val services = servicesOf(device)
        return db.filter { entry ->
            entry.service in services &&
                (entry.bannerPattern == null || bannerMatches(device, entry)) &&
                (entry.maxVersion == null || versionAtOrBelow(device, entry))
        }.map { CveMatch(it, evidenceFor(device, it)) }
    }

    /** Service-level match used by hunt: the probe itself checks the precondition (WPA3, WEP, SDP...). */
    fun matchesEntry(device: DiscoveredDevice, entry: CveEntry): Boolean {
        if (entry.service !in servicesOf(device)) return false
        if (entry.maxVersion != null && !versionAtOrBelow(device, entry)) return false
        return true
    }

    private fun bannerMatches(device: DiscoveredDevice, entry: CveEntry): Boolean {
        val regex = runCatching {
            entry.bannerPattern!!.toRegex(RegexOption.IGNORE_CASE)
        }.getOrNull() ?: return false
        return when (device.kind) {
            DeviceKind.BLUETOOTH -> (device.name ?: "").let { regex.containsMatchIn(it) } ||
                device.services.any { regex.containsMatchIn(it.banner) }
            DeviceKind.WIFI -> regex.containsMatchIn(device.extra ?: "") ||
                regex.containsMatchIn(device.name ?: "")
            DeviceKind.IP_HOST -> device.services.any {
                regex.containsMatchIn(it.banner) || regex.containsMatchIn("${it.port}")
            }
        }
    }

    private fun versionAtOrBelow(device: DiscoveredDevice, entry: CveEntry): Boolean {
        val found = Regex("(\\d+)\\.(\\d+)(\\.(\\d+))?")
            .find(device.services.joinToString(" ") { it.banner } + " " + (device.name ?: ""))
            ?: return true // no version info: stay optimistic, let the probe confirm
        val v = (found.groupValues[1].toIntOrNull() ?: 0) * 1_000_000 +
                (found.groupValues[2].toIntOrNull() ?: 0) * 1_000 +
                (found.groupValues[4].toIntOrNull() ?: 0)
        val max = entry.maxVersion!!.split(".").map { it.toIntOrNull() ?: 0 }
        val m = (max.getOrNull(0) ?: 0) * 1_000_000 + (max.getOrNull(1) ?: 0) * 1_000 +
                (max.getOrNull(2) ?: 0)
        return v <= m
    }

    private fun evidenceFor(device: DiscoveredDevice, entry: CveEntry): String = when {
        device.kind == DeviceKind.BLUETOOTH -> "BT device name/class matches ${entry.id}"
        device.kind == DeviceKind.WIFI -> "AP capabilities match ${entry.id}"
        entry.bannerPattern != null -> "banner regex hit on ${entry.service} service"
        else -> "${entry.service} port open"
    }
}
