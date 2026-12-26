package com.cvehunter.capture

import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder

data class PcapPacket(
    val timeMs: Long,
    val src: String,
    val dst: String,
    val proto: String,
    val info: String,
    val length: Int
)

/** Minimal pcap reader: Ethernet + IPv4 + TCP/UDP/ICMP/ARP. Enough for triage. */
object PcapParser {

    fun parse(file: File, maxPackets: Int = 5000): List<PcapPacket> {
        RandomAccessFile(file, "r").use { raf ->
            val gh = ByteArray(24)
            if (raf.read(gh) != 24) throw IllegalArgumentException("not a pcap (too short)")
            val magic = ByteBuffer.wrap(gh).order(ByteOrder.BIG_ENDIAN).int
            // Standard little-endian pcap files start with d4 c3 b2 a1 on disk,
            // which reads as 0xd4c3b2a1 in big-endian order.
            val little = when (magic) {
                0xa1b2c3d4.toInt(), 0xa1b23c4d.toInt() -> false
                0xd4c3b2a1.toInt(), 0x4d3cb2a1.toInt() -> true
                else -> throw IllegalArgumentException("not a pcap (magic=${Integer.toHexString(magic)})")
            }
            val order = if (little) ByteOrder.LITTLE_ENDIAN else ByteOrder.BIG_ENDIAN
            val nano = magic == 0xa1b23c4d.toInt() || magic == 0x4d3cb2a1.toInt()
            val maxLen = 65535
            val out = mutableListOf<PcapPacket>()
            while (out.size < maxPackets) {
                val rh = ByteArray(16)
                if (raf.read(rh) != 16) break
                val hh = ByteBuffer.wrap(rh).order(order)
                val sec = hh.int.toLong() and 0xffffffffL
                val frac = hh.int.toLong() and 0xffffffffL
                val incl = hh.int
                hh.int // origLen
                if (incl !in 1..maxLen) break
                val pkt = ByteArray(incl)
                raf.readFully(pkt)
                val ms = sec * 1000 + (if (nano) frac / 1_000_000 else frac / 1000)
                out += decode(pkt, ms)
            }
            return out
        }
    }

    private fun decode(pkt: ByteArray, timeMs: Long): PcapPacket {
        if (pkt.size < 14) return PcapPacket(timeMs, "?", "?", "eth", "short frame", pkt.size)
        val ethType = ((pkt[12].toInt() and 0xff) shl 8) or (pkt[13].toInt() and 0xff)
        return when (ethType) {
            0x0800 -> if (pkt.size >= 34) decodeIpv4(pkt, 14, timeMs)
            else PcapPacket(timeMs, "?", "?", "IPv4", "truncated", pkt.size)
            0x0806 -> if (pkt.size >= 42) decodeArp(pkt, timeMs)
            else PcapPacket(timeMs, "?", "?", "ARP", "truncated", pkt.size)
            0x86dd -> PcapPacket(timeMs, macOf(pkt, 6), macOf(pkt, 12), "IPv6", "ethertype", pkt.size)
            else -> PcapPacket(timeMs, macOf(pkt, 6), macOf(pkt, 12),
                "0x%04x".format(ethType), "ethertype", pkt.size)
        }
    }

    private fun decodeIpv4(pkt: ByteArray, off: Int, timeMs: Long): PcapPacket {
        val ihl = (pkt[off].toInt() and 0x0f) * 4
        if (ihl < 20) return PcapPacket(timeMs, "?", "?", "IPv4", "bad IHL", pkt.size)
        val proto = pkt[off + 9].toInt() and 0xff
        val src = ipOf(pkt, off + 12)
        val dst = ipOf(pkt, off + 16)
        val l4 = off + ihl
        return when (proto) {
            6 -> { // TCP
                if (l4 + 14 > pkt.size) return PcapPacket(timeMs, src, dst, "TCP", "truncated", pkt.size)
                val sport = u16(pkt, l4); val dport = u16(pkt, l4 + 2)
                val flags = pkt[l4 + 13].toInt() and 0x3f
                val fl = buildString {
                    if (flags and 0x02 != 0) append("SYN ")
                    if (flags and 0x10 != 0) append("ACK ")
                    if (flags and 0x01 != 0) append("FIN ")
                    if (flags and 0x04 != 0) append("RST ")
                    if (flags and 0x08 != 0) append("PSH ")
                }.trim()
                PcapPacket(timeMs, "$src:$sport", "$dst:$dport", "TCP",
                    fl.ifEmpty { "data" }, pkt.size)
            }
            17 -> {
                if (l4 + 6 > pkt.size) return PcapPacket(timeMs, src, dst, "UDP", "truncated", pkt.size)
                PcapPacket(timeMs, "$src:${u16(pkt, l4)}", "$dst:${u16(pkt, l4 + 2)}",
                    "UDP", "len ${u16(pkt, l4 + 4)}", pkt.size)
            }
            1 -> PcapPacket(timeMs, src, dst, "ICMP",
                if (l4 < pkt.size) "type ${pkt[l4].toInt() and 0xff}" else "type ?", pkt.size)
            else -> PcapPacket(timeMs, src, dst, "ip proto $proto", "", pkt.size)
        }
    }

    private fun decodeArp(pkt: ByteArray, timeMs: Long): PcapPacket {
        val op = u16(pkt, 20)
        val senderIp = ipOf(pkt, 28)
        val targetIp = ipOf(pkt, 38)
        return PcapPacket(timeMs, senderIp, targetIp, "ARP",
            if (op == 1) "who-has $targetIp tell $senderIp" else "is-at $targetIp", pkt.size)
    }

    private fun macOf(pkt: ByteArray, off: Int) =
        (off until off + 6).joinToString(":") { "%02x".format(pkt[it].toInt() and 0xff) }

    private fun ipOf(pkt: ByteArray, off: Int) =
        "${pkt[off].toInt() and 0xff}.${pkt[off + 1].toInt() and 0xff}." +
            "${pkt[off + 2].toInt() and 0xff}.${pkt[off + 3].toInt() and 0xff}"

    private fun u16(b: ByteArray, off: Int) =
        ((b[off].toInt() and 0xff) shl 8) or (b[off + 1].toInt() and 0xff)
}
