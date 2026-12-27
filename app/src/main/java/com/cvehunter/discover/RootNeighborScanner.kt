package com.cvehunter.discover

import com.cvehunter.root.RootExploits
import com.cvehunter.root.RootShell
import com.cvehunter.root.ToolBox

/** Root-side discovery for UDP-only and IPv6-only devices. Blocking. */
object RootNeighborScanner {

    /**
     * nmap broadcast scripts: NBNS (Windows/Samba), UPnP/SSDP, DNS-SD.
     * Catches printers, NAS, cast devices that never answer a TCP connect.
     */
    fun udpBroadcastSweep(subnet: String): String = RootShell.exec(
        "${ToolBox.cmd("nmap") ?: "nmap"} -sU -p U:137,1900,5353,5683,1982 " +
            "--script broadcast-netbios-name-service,broadcast-upnp-discovery," +
            "broadcast-dns-service-discovery -sn $subnet/24 -oG - | grep Up | head -40", 120)

    /** IPv6 neighbors via NDP sweep on the LAN's /64. */
    fun ipv6Sweep(): String {
        val sub6 = RootShell.exec(
            "ip -6 addr show ${RootExploits.wifiIface()} scope global | awk '/inet6/{print \$2; exit}'", 5)
            .lineSequence().firstOrNull { it.contains(':') } ?: return "No global IPv6"
        val prefix = sub6.substringBefore("/")
        return RootShell.exec("${ToolBox.cmd("nmap") ?: "nmap"} -6 -sn $prefix/64 -oG - | grep Up | head -40", 120)
    }

    /** Everything at once; returns combined host list. */
    fun discoverAll(subnet: String): String =
        "--- UDP broadcast ---\n" + udpBroadcastSweep(subnet) + "\n--- IPv6 ---\n" + ipv6Sweep()
}
