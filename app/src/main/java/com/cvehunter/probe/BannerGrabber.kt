package com.cvehunter.probe

import com.cvehunter.model.*
import kotlinx.coroutines.*
import java.net.*
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

object BannerGrabber {

    private val SERVICE_PORTS = mapOf(
        21 to "ftp", 22 to "ssh", 23 to "telnet", 25 to "smtp", 80 to "http",
        139 to "smb", 443 to "ssl", 445 to "smb", 1433 to "mssql",
        3306 to "mysql", 5432 to "postgres", 5900 to "vnc",
        8080 to "http", 8443 to "ssl", 502 to "modbus", 111 to "rpcbind"
    )

    suspend fun grab(host: String, timeoutMs: Int = 1500): List<ServiceInfo> = coroutineScope {
        SERVICE_PORTS.map { (port, proto) ->
            async(Dispatchers.IO) {
                runCatching { grabOne(host, port, proto, timeoutMs) }.getOrNull()
            }
        }.awaitAll().filterNotNull()
    }

    private fun grabOne(host: String, port: Int, proto: String, timeoutMs: Int): ServiceInfo? {
        if (proto == "ssl") {
            val ss = SSLSocketFactory.getDefault().createSocket(host, port) as SSLSocket
            ss.use {
                it.soTimeout = timeoutMs
                it.startHandshake()
                return ServiceInfo(port, proto, "TLS ${it.session.protocol} cipher=${it.session.cipherSuite}")
            }
        }
        Socket().use { s ->
            s.connect(InetSocketAddress(host, port), timeoutMs)
            s.soTimeout = timeoutMs
            s.getOutputStream().write("\r\n".toByteArray()) // nudge plain-text services
            s.getOutputStream().flush()
            val sb = StringBuilder()
            runCatching {
                val input = s.getInputStream().bufferedReader()
                repeat(4) {
                    val line = input.readLine() ?: return@repeat
                    sb.append(line).append(' ')
                }
            }
            val banner = sb.toString().trim()
            return if (banner.isEmpty()) null else ServiceInfo(port, proto, banner)
        }
    }
}
