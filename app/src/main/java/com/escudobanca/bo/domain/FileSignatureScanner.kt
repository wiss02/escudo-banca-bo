package com.escudobanca.bo.domain

import java.io.ByteArrayInputStream
import java.util.Locale
import java.util.zip.ZipInputStream

/**
 * Inspects real file magic bytes and ZIP/APK headers to detect Android trojans (.apk / classes.dex),
 * ELF binaries, and scripts disguised as WhatsApp stickers (.webp), voice notes (.opus/.ogg),
 * images (.jpg/.png), or bank receipts (.pdf).
 */
object FileSignatureScanner {

    private val dangerousExtensions = listOf(".apk", ".dex", ".elf", ".sh", ".bat", ".exe", ".msi", ".jar")
    private val mediaOrDocPrefixes = listOf(".pdf", ".webp", ".opus", ".ogg", ".mp3", ".jpg", ".jpeg", ".png", ".doc", ".xlsx")

    fun analyzeBytes(fileName: String, headerAndSample: ByteArray, totalSize: Long): ScannedFileResult {
        val lowerName = fileName.lowercase(Locale.ROOT).trim()

        // 1. Check double-extension social engineering (e.g., Comprobante_FIE.pdf.apk or sticker.webp.apk)
        val hasDoubleExtension = dangerousExtensions.any { ext ->
            lowerName.endsWith(ext) && mediaOrDocPrefixes.any { fake -> lowerName.contains("$fake.") }
        }

        // 2. Check ELF native binary (\x7F E L F)
        if (headerAndSample.size >= 4 &&
            headerAndSample[0] == 0x7F.toByte() &&
            headerAndSample[1] == 'E'.code.toByte() &&
            headerAndSample[2] == 'L'.code.toByte() &&
            headerAndSample[3] == 'F'.code.toByte()
        ) {
            return ScannedFileResult(
                fileName = fileName,
                sizeBytes = totalSize,
                detectedFormat = "Binario Ejecutable Linux/Android (ELF)",
                riskLevel = RiskLevel.CRITICAL,
                verdict = "¡PELIGRO! Es un ejecutable nativo ELF oculto. No debe abrirse ni ejecutarse."
            )
        }

        // 3. Check raw Dalvik Executable (dex\n035...)
        if (headerAndSample.size >= 4 &&
            headerAndSample[0] == 'd'.code.toByte() &&
            headerAndSample[1] == 'e'.code.toByte() &&
            headerAndSample[2] == 'x'.code.toByte() &&
            headerAndSample[3] == '\n'.code.toByte()
        ) {
            return ScannedFileResult(
                fileName = fileName,
                sizeBytes = totalSize,
                detectedFormat = "Código Ejecutable Android (DEX)",
                riskLevel = RiskLevel.CRITICAL,
                verdict = "¡PELIGRO! Contiene código ejecutable Dalvik (.dex) capaz de inyectar funciones maliciosas."
            )
        }

        // 4. Check ZIP / APK signature (PK\x03\x04)
        if (headerAndSample.size >= 4 &&
            headerAndSample[0] == 'P'.code.toByte() &&
            headerAndSample[1] == 'K'.code.toByte() &&
            headerAndSample[2] == 0x03.toByte() &&
            headerAndSample[3] == 0x04.toByte()
        ) {
            val looksLikeApkInside = containsApkEntries(headerAndSample)
            if (looksLikeApkInside || lowerName.endsWith(".apk")) {
                val disguised = !lowerName.endsWith(".apk") || hasDoubleExtension
                return ScannedFileResult(
                    fileName = fileName,
                    sizeBytes = totalSize,
                    detectedFormat = if (disguised) "Instalador APK Disfrazado" else "Instalador Android (APK)",
                    riskLevel = if (disguised) RiskLevel.CRITICAL else RiskLevel.HIGH,
                    verdict = if (disguised) {
                        "¡ESTAFA DETECTADA! Este archivo finge ser documento/sticker/multimedia pero por dentro es un instalador APK."
                    } else {
                        "Archivo instalador APK fuera de Google Play. Jamás instales APKs recibidos por WhatsApp o SMS."
                    }
                )
            }
        }

        // 5. Check shell script (#!) disguised as media/document
        if (headerAndSample.size >= 2 &&
            headerAndSample[0] == '#'.code.toByte() &&
            headerAndSample[1] == '!'.code.toByte()
        ) {
            return ScannedFileResult(
                fileName = fileName,
                sizeBytes = totalSize,
                detectedFormat = "Script Ejecutable Shell (#!)",
                riskLevel = RiskLevel.HIGH,
                verdict = "Contiene comandos de script ejecutables. No lo ejecutes si provino de un desconocido."
            )
        }

        if (hasDoubleExtension || dangerousExtensions.any { lowerName.endsWith(it) }) {
            return ScannedFileResult(
                fileName = fileName,
                sizeBytes = totalSize,
                detectedFormat = "Extensión Ejecutable Riesgosa",
                riskLevel = RiskLevel.HIGH,
                verdict = "Tiene extensión de programa ejecutable o doble extensión engañosa."
            )
        }

        // 6. Verify genuine safe media/document headers (WhatsApp WebP sticker, Ogg/Opus audio, PDF, PNG, JPEG)
        val realFormat = detectSafeFormat(headerAndSample)
        return ScannedFileResult(
            fileName = fileName,
            sizeBytes = totalSize,
            detectedFormat = realFormat,
            riskLevel = RiskLevel.SAFE,
            verdict = "Archivo multimedia/documento genuino. No contiene código APK ni scripts ejecutables."
        )
    }

    private fun containsApkEntries(sample: ByteArray): Boolean {
        val ascii = String(sample, Charsets.ISO_8859_1)
        if (ascii.contains("AndroidManifest.xml") || ascii.contains("classes.dex")) {
            return true
        }
        return try {
            ZipInputStream(ByteArrayInputStream(sample)).use { zis ->
                var entry = zis.nextEntry
                var checked = 0
                while (entry != null && checked < 25) {
                    val name = entry.name
                    if (name == "AndroidManifest.xml" || name.endsWith(".dex")) {
                        return true
                    }
                    checked++
                    entry = zis.nextEntry
                }
                false
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun detectSafeFormat(b: ByteArray): String {
        if (b.size >= 12 &&
            b[0] == 'R'.code.toByte() && b[1] == 'I'.code.toByte() &&
            b[2] == 'F'.code.toByte() && b[3] == 'F'.code.toByte() &&
            b[8] == 'W'.code.toByte() && b[9] == 'E'.code.toByte() &&
            b[10] == 'B'.code.toByte() && b[11] == 'P'.code.toByte()
        ) {
            return "Sticker / Imagen WebP Real"
        }
        if (b.size >= 4 &&
            b[0] == 'O'.code.toByte() && b[1] == 'g'.code.toByte() &&
            b[2] == 'g'.code.toByte() && b[3] == 'S'.code.toByte()
        ) {
            return "Nota de Voz / Audio Ogg-Opus Real"
        }
        if (b.size >= 5 &&
            b[0] == '%'.code.toByte() && b[1] == 'P'.code.toByte() &&
            b[2] == 'D'.code.toByte() && b[3] == 'F'.code.toByte()
        ) {
            return "Documento PDF Real"
        }
        if (b.size >= 4 &&
            b[0] == 0x89.toByte() && b[1] == 'P'.code.toByte() &&
            b[2] == 'N'.code.toByte() && b[3] == 'G'.code.toByte()
        ) {
            return "Imagen PNG Real"
        }
        if (b.size >= 3 &&
            b[0] == 0xFF.toByte() && b[1] == 0xD8.toByte() && b[2] == 0xFF.toByte()
        ) {
            return "Imagen JPEG Real"
        }
        return "Archivo de Datos Estándar"
    }
}
