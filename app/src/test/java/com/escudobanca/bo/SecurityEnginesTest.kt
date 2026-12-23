package com.escudobanca.bo

import com.escudobanca.bo.domain.BolivianBanksCatalog
import com.escudobanca.bo.domain.FileSignatureScanner
import com.escudobanca.bo.domain.PacketInspector
import com.escudobanca.bo.domain.PacketThreatCategory
import com.escudobanca.bo.domain.RiskLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class SecurityEnginesTest {

    private fun buildIpv4TcpPacket(dstIp: IntArray, dstPort: Int): ByteArray {
        val pkt = ByteArray(40)
        pkt[0] = 0x45.toByte() // IPv4, IHL = 5 (20 bytes)
        pkt[9] = 6.toByte()    // Protocol 6 = TCP
        pkt[16] = dstIp[0].toByte()
        pkt[17] = dstIp[1].toByte()
        pkt[18] = dstIp[2].toByte()
        pkt[19] = dstIp[3].toByte()
        // TCP header starts at byte 20; destination port is at bytes 22..23
        pkt[22] = ((dstPort ushr 8) and 0xFF).toByte()
        pkt[23] = (dstPort and 0xFF).toByte()
        return pkt
    }

    @Test
    fun packetInspectorRejectsInvalidLengthAndLaterFragments() {
        val bytes = buildIpv4TcpPacket(intArrayOf(192, 0, 2, 1), 22)
        assertEquals(null, PacketInspector.parseIpPacket(byteArrayOf(0x45), 40))
        assertEquals(null, PacketInspector.parseIpPacket(bytes, bytes.size + 1))
        assertEquals(null, PacketInspector.parseIpPacket(bytes, -1))
        bytes[7] = 1
        assertEquals(null, PacketInspector.parseIpPacket(bytes, bytes.size))
    }

    @Test
    fun packetInspectorDetectsSshAdbAndRatPorts() {
        val sshPkt = buildIpv4TcpPacket(intArrayOf(198, 51, 100, 7), 22)
        val sshRes = PacketInspector.parseIpPacket(sshPkt, sshPkt.size, nowMs = 1000L)
        assertNotNull(sshRes)
        assertEquals("TCP", sshRes!!.protocol)
        assertEquals("198.51.100.7", sshRes.destinationIp)
        assertEquals(22, sshRes.destinationPort)
        assertEquals(PacketThreatCategory.SSH_TUNNEL, sshRes.category)

        val ratPkt = buildIpv4TcpPacket(intArrayOf(203, 0, 113, 9), 4444)
        val ratRes = PacketInspector.parseIpPacket(ratPkt, ratPkt.size, nowMs = 1000L)
        assertEquals(PacketThreatCategory.RAT_BACKDOOR, ratRes!!.category)

        val adbPkt = buildIpv4TcpPacket(intArrayOf(192, 0, 2, 4), 5555)
        val adbRes = PacketInspector.parseIpPacket(adbPkt, adbPkt.size, nowMs = 1000L)
        assertEquals(PacketThreatCategory.ADB_DEBUG, adbRes!!.category)
    }

    @Test
    fun fileScannerCatchesDisguisedApkAndAllowsRealWhatsAppStickerAndAudio() {
        // Build real mini APK zip bytes containing classes.dex disguised as a WebP sticker
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zos.write(byteArrayOf(1, 2, 3))
            zos.closeEntry()
            zos.putNextEntry(ZipEntry("classes.dex"))
            zos.write("dex\n035\u0000".toByteArray())
            zos.closeEntry()
        }
        val fakeStickerBytes = baos.toByteArray()
        val fakeRes = FileSignatureScanner.analyzeBytes("sticker_gracioso.webp", fakeStickerBytes, fakeStickerBytes.size.toLong())
        assertEquals(RiskLevel.CRITICAL, fakeRes.riskLevel)

        // Genuine WebP header: RIFF....WEBP
        val realWebp = "RIFF\u0000\u0000\u0000\u0000WEBPVP8 ".toByteArray(Charsets.ISO_8859_1)
        val webpRes = FileSignatureScanner.analyzeBytes("sticker_whatsapp.webp", realWebp, 2048L)
        assertEquals(RiskLevel.SAFE, webpRes.riskLevel)

        // Genuine Ogg/Opus WhatsApp voice note: OggS
        val realOpus = "OggS\u0000\u0002\u0000\u0000".toByteArray(Charsets.ISO_8859_1)
        val opusRes = FileSignatureScanner.analyzeBytes("PTT-20261214-WA0001.opus", realOpus, 4096L)
        assertEquals(RiskLevel.SAFE, opusRes.riskLevel)
    }

    @Test
    fun bolivianBankCloneDetectionFlagsSideloadedBankAndAllowsPlayStoreBank() {
        val fakeFie = BolivianBanksCatalog.evaluateAppRisk(
            packageName = "com.update.bancofie.bonus",
            appName = "Banco FIE Móvil",
            installerPackage = "com.whatsapp",
            hasAccessibilityActive = false,
            hasNotificationListenerActive = false,
            requestsOverlay = true,
            canDrawOverlaysNow = true,
            hasSmsPermissions = true
        )
        assertTrue(fakeFie.isSuspectedBankClone)
        assertEquals(RiskLevel.CRITICAL, fakeFie.riskLevel)

        val realFie = BolivianBanksCatalog.evaluateAppRisk(
            packageName = "bo.com.bancofie.bancamovil",
            appName = "Banco FIE",
            installerPackage = "com.android.vending",
            hasAccessibilityActive = false,
            hasNotificationListenerActive = false,
            requestsOverlay = false,
            canDrawOverlaysNow = false,
            hasSmsPermissions = false
        )
        assertFalse(realFie.isSuspectedBankClone)
        assertEquals(RiskLevel.SAFE, realFie.riskLevel)
    }
}
