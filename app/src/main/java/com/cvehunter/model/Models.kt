package com.cvehunter.model

enum class DeviceKind { WIFI, BLUETOOTH, IP_HOST }

data class ServiceInfo(
    val port: Int,
    val protocol: String,   // http | ssl | smb | ftp | ssh | telnet | unknown
    val banner: String
)

data class CveEntry(
    val id: String,
    val alias: String,
    val service: String,
    val bannerPattern: String?,
    val maxVersion: String?,
    val severity: String,
    val exploitId: String,
    val description: String = "",
    val surface: String = "network",    // network | wifi | bluetooth | ble
    val capability: String = "probe"    // probe | capture | tool | selfcheck | info
)

data class CveMatch(val cve: CveEntry, val evidence: String)

data class DiscoveredDevice(
    val id: String,              // unique: kind:address
    var name: String?,
    val address: String,
    val kind: DeviceKind,
    var extra: String? = null,   // SSID/BSSID, RSSI etc.
    val services: MutableList<ServiceInfo> = mutableListOf(),
    val matchedCves: MutableList<CveMatch> = mutableListOf()
)

data class ExploitResult(val device: String, val cveId: String, val outcome: String, val success: Boolean)
