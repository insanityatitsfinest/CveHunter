package com.cvehunter.scan

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.wifi.ScanResult
import android.net.wifi.WifiManager
import com.cvehunter.model.*

class WifiScanner(private val ctx: Context) {

    data class AccessPoint(
        val ssid: String, val bssid: String, val rssi: Int,
        val frequency: Int, val capabilities: String
    )

    fun scan(onResult: (List<AccessPoint>) -> Unit) {
        val wm = ctx.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context?, i: Intent?) {
                @Suppress("DEPRECATION")
                val results: List<ScanResult> = wm.scanResults ?: emptyList()
                runCatching { ctx.applicationContext.unregisterReceiver(this) }
                onResult(results.filter { it.SSID.isNotBlank() }.map {
                    AccessPoint(it.SSID, it.BSSID, it.level, it.frequency, it.capabilities ?: "")
                })
            }
        }
        ctx.applicationContext.registerReceiver(receiver, IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION))
        if (!wm.startScan()) {
            // Throttled by the system; retry once shortly after.
            android.os.Handler(android.os.Looper.getMainLooper()).postDelayed({
                runCatching { wm.startScan() }
            }, 2500)
        }
    }

    /** Convert an AP into an app-visible device. */
    fun toDevices(ap: AccessPoint): List<DiscoveredDevice> = listOf(
        DiscoveredDevice(
            id = "wifi:${ap.bssid}",
            name = ap.ssid,
            address = ap.bssid,
            kind = DeviceKind.WIFI,
            extra = "RSSI ${ap.rssi} dBm @ ${ap.frequency} MHz | ${ap.capabilities.take(60)}"
        )
    )
}
