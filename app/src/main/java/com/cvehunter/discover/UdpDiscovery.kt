package com.cvehunter.discover

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.ByteBuffer

/**
 * Passive-ish discovery: SSDP (UPnP: TVs, cast, routers, cameras),
 * mDNS all-known-services (printers, HomeKit, Chromecast), to multicast addrs.
 * NBNS/IPv6 handled by RootNeighborScanner via nmap.
 */
object UdpDiscovery {

    suspend fun discover(timeoutMs: Int = 5000): Map<String, String> =
        withContext(Dispatchers.IO) {
            val found = mutableMapOf<String, String>()
            val sock = runCatching {
                DatagramSocket(null).apply {
                    broadcast = true
                    reuseAddress = true
                    soTimeout = timeoutMs
                }
            }.getOrNull() ?: return@withContext found
            try {
                // --- probes ---
                val ssdp = ("M-SEARCH * HTTP/1.1\r\n" +
                    "HOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n" +
                    "ST: ssdp:all\r\nMX: 2\r\n\r\n").toByteArray()
                send(sock, ssdp, InetAddress.getByName("239.255.255.250"), 1900)
                val mdns = mdnsAllServicesQuery()
                send(sock, mdns, InetAddress.getByName("224.0.0.251"), 5353)

                // --- collect ---
                val buf = ByteArray(2048)
                val deadline = System.currentTimeMillis() + timeoutMs
                while (System.currentTimeMillis() < deadline) {
                    val p = DatagramPacket(buf, buf.size)
                    runCatching {
                        sock.receive(p)
                        val from = p.address.hostAddress ?: return@runCatching
                        val text = String(p.data, 0, p.length, Charsets.ISO_8859_1)
                        val hint = when {
                            text.contains("SERVER:", true) ->
                                Regex("SERVER: ([^\\r\\n]+)").find(text)?.groupValues?.get(1)?.trim()
                                    ?: "UPnP"
                            text.contains("_http") || text.contains("_ipp") -> "mdns service"
                            text.contains("_services._dns-sd") -> "mdns service list"
                            text.contains("HTTP/1.", true) -> "SSDP responder"
                            else -> text.take(60).replace('\n', ' ')
                        }
                        found.merge(from, hint) { a, b -> if (b in a) a else "$a | $b" }
                    }
                }
            } finally { sock.close() }
            found
        }

    private fun send(s: DatagramSocket, msg: ByteArray, addr: InetAddress, port: Int) {
        runCatching { s.send(DatagramPacket(msg, msg.size, addr, port)) }
    }

    /** Standard mDNS query for all known services (PTR ?). */
    private fun mdnsAllServicesQuery(): ByteArray {
        fun label(s: String) = s.split(".").joinToString("") { "${it.length}$it" }
        val q = "_services._dns-sd._local"
        return ByteBuffer.allocate(12 + 1 + label(q).length + 4)
            .putShort(0).putShort(0).putShort(1).putShort(0).putShort(0).putShort(0) // header, qd=1
            .put(label(q).toByteArray(Charsets.US_ASCII)).put(0)
            .putShort(12).putShort(1)  // PTR, IN
            .array()
    }
}
