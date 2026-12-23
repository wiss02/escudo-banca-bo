package com.escudobanca.bo.domain

/**
 * Pure-Kotlin IPv4 & IPv6 packet header inspector for the local VpnService firewall sinkhole.
 * Detects SSH (22/2222), ADB over TCP (5555/5037), and common RAT/C2/remote-desktop ports.
 */
object PacketInspector {

    private val sshPorts = setOf(22, 2222)
    private val adbPorts = setOf(5555, 5037)
    private val ratAndRemotePorts = setOf(
        1337, 3389, 4444, 5900, 5901, 6666, 6667, 7070, 8888, 9001, 9050, 31337
    )

    fun parseIpPacket(buffer: ByteArray, length: Int, nowMs: Long = System.currentTimeMillis()): BlockedPacketInfo? {
        if (length < 20 || length > buffer.size) return null
        val version = (buffer[0].toInt() ushr 4) and 0x0F

        return when (version) {
            4 -> parseIpv4(buffer, length, nowMs)
            6 -> parseIpv6(buffer, length, nowMs)
            else -> null
        }
    }

    private fun parseIpv4(b: ByteArray, len: Int, nowMs: Long): BlockedPacketInfo? {
        val ihl = (b[0].toInt() and 0x0F) * 4
        if (ihl < 20 || len < ihl + 4) return null

        // Later IPv4 fragments do not contain a transport header at the IHL offset.
        val fragmentOffset = ((b[6].toInt() and 0x1F) shl 8) or (b[7].toInt() and 0xFF)
        if (fragmentOffset != 0) return null
        val protoNum = b[9].toInt() and 0xFF
        val proto = protocolName(protoNum) ?: return null

        val dstIp = "${b[16].toInt() and 0xFF}.${b[17].toInt() and 0xFF}." +
            "${b[18].toInt() and 0xFF}.${b[19].toInt() and 0xFF}"

        val dstPort = ((b[ihl + 2].toInt() and 0xFF) shl 8) or (b[ihl + 3].toInt() and 0xFF)
        return BlockedPacketInfo(
            timestamp = nowMs,
            protocol = proto,
            destinationIp = dstIp,
            destinationPort = dstPort,
            category = classifyPort(dstPort)
        )
    }

    private fun parseIpv6(b: ByteArray, len: Int, nowMs: Long): BlockedPacketInfo? {
        if (len < 44) return null
        val nextHeader = b[6].toInt() and 0xFF
        val proto = protocolName(nextHeader) ?: return null

        val groups = (0 until 8).map { idx ->
            val offset = 24 + idx * 2
            val value = ((b[offset].toInt() and 0xFF) shl 8) or (b[offset + 1].toInt() and 0xFF)
            value.toString(16)
        }
        val dstIp = groups.joinToString(":")
        val dstPort = ((b[42].toInt() and 0xFF) shl 8) or (b[43].toInt() and 0xFF)

        return BlockedPacketInfo(
            timestamp = nowMs,
            protocol = proto,
            destinationIp = dstIp,
            destinationPort = dstPort,
            category = classifyPort(dstPort)
        )
    }

    private fun protocolName(proto: Int): String? = when (proto) {
        6 -> "TCP"
        17 -> "UDP"
        else -> null
    }

    fun classifyPort(port: Int): PacketThreatCategory = when {
        port in sshPorts -> PacketThreatCategory.SSH_TUNNEL
        port in adbPorts -> PacketThreatCategory.ADB_DEBUG
        port in ratAndRemotePorts -> PacketThreatCategory.RAT_BACKDOOR
        else -> PacketThreatCategory.BLOCKED_APP_TRAFFIC
    }
}
