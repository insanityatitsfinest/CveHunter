package com.cvehunter.scan

import android.content.Context
import android.net.ConnectivityManager
import android.net.wifi.WifiManager
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit

/** Fast TCP connect sweep of the local /24 to find live IP hosts. */
object NetworkSweep {

    fun localSubnet(ctx: Context): String? {
        val addr = runCatching {
            @Suppress("DEPRECATION")
            (ctx.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager).connectionInfo?.ipAddress
        }.getOrNull()
        if (addr != null && addr != 0) {
            return intToIp(addr).substringBeforeLast(".")
        }
        return null
    }

    fun intToIp(i: Int): String =
        "${i and 0xff}.${(i shr 8) and 0xff}.${(i shr 16) and 0xff}.${(i shr 24) and 0xff}"

    suspend fun sweep(subnet: String, timeoutMs: Int = 400,
                      onHost: suspend (String) -> Unit) = coroutineScope {
        val sem = Semaphore(64)
        for (i in 1..254) {
            launch(Dispatchers.IO) {
                sem.withPermit {
                    val host = "$subnet.$i"
                    val open = openPorts(host, listOf(22, 80, 443, 445, 139), timeoutMs)
                    if (open.isNotEmpty()) onHost(host)
                }
            }
        }
    }

    fun openPorts(host: String, ports: List<Int>, timeoutMs: Int): List<Int> =
        ports.filter { port ->
            runCatching {
                java.net.Socket().use { s ->
                    s.connect(java.net.InetSocketAddress(host, port), timeoutMs)
                    true
                }
            }.getOrDefault(false)
        }
}
