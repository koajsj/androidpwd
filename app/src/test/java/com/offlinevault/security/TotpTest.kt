package com.offlinevault.security

import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import com.offlinevault.utils.TotpQrImage
import org.junit.Assert.*
import org.junit.Test

class TotpTest {
    private val sha1 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    @Test fun rfc6238VectorsAcrossAlgorithmsAndLargeCounters() {
        val secrets = listOf(sha1,
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====",
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA=")
        val times = listOf(59L, 1111111109L, 1111111111L, 1234567890L, 2000000000L, 20000000000L)
        val expected = listOf(
            listOf("94287082", "46119246", "90693936"), listOf("07081804", "68084774", "25091201"),
            listOf("14050471", "67062674", "99943326"), listOf("89005924", "91819424", "93441116"),
            listOf("69279037", "90698825", "38618901"), listOf("65353130", "77737706", "47863826"))
        times.forEachIndexed { row, time ->
            listOf("SHA1", "SHA256", "SHA512").forEachIndexed { col, algorithm ->
                assertEquals(expected[row][col], Totp.code(TotpConfig(secrets[col], algorithm, 8, 30), time * 1000))
            }
        }
    }
    @Test fun timeBoundaryAndUriValidation() {
        val config = Totp.parse("otpauth://totp/Synthetic?secret=$sha1&digits=6&period=30")
        assertEquals(1, Totp.remainingSeconds(config, 29999))
        assertEquals(30, Totp.remainingSeconds(config, 30000))
        assertEquals(Totp.code(config, 30000), Totp.code(config, 59999))
        assertNotEquals(Totp.code(config, 29999), Totp.code(config, 30000))
        listOf("otpauth://hotp/Test?secret=$sha1", "otpauth://totp/Test?secret=$sha1&secret=$sha1",
            "otpauth://totp/Test?secret=$sha1&algorithm=MD5", "otpauth://totp/Test?secret=$sha1&period=0",
            "otpauth://totp/Test?secret=$sha1&digits=10", "INVALID!", sha1 + "B").forEach { bad ->
            assertThrows(Exception::class.java) { Totp.parse(bad) }
        }
    }

    @Test fun generatedCodeExpiresExactlyAtItsConfiguredWindowBoundary() {
        val config = TotpConfig(sha1, "SHA1", 6, 45)
        val generated = Totp.generate(config, 89_999L)
        assertEquals(Totp.code(config, 89_999L), generated.value)
        assertTrue(generated.isCurrentAt(89_999L))
        assertTrue(generated.isCurrentAt(45_000L))
        assertFalse(generated.isCurrentAt(90_000L))
        assertFalse(generated.isCurrentAt(44_999L))
        assertEquals(1, Totp.remainingSeconds(config, 89_999L))
        assertEquals(45, Totp.remainingSeconds(config, 90_000L))
        assertThrows(IllegalArgumentException::class.java) { Totp.remainingSeconds(config, -1L) }
        assertThrows(IllegalArgumentException::class.java) {
            Totp.remainingSeconds(config.copy(period = 0), 90_000L)
        }
    }

    @Test fun configDebugRepresentationDoesNotIncludeTheSecret() {
        assertFalse(Totp.parse(sha1).toString().contains(sha1))
        val invalidUri = "otpauth://totp/Synthetic?secret=$sha1&invalid=%"
        val error = assertThrows(IllegalArgumentException::class.java) { Totp.parse(invalidUri) }
        assertFalse(error.toString().contains(sha1))
        assertNull(error.cause)
    }

    @Test fun provisioningSeparatesIssuerAndAccountAndPreservesPlusAndAlgorithm() {
        val source = "otpauth://totp/Synthetic%20Bank%3Aalice+tag%40example.test?secret=$sha1&issuer=Synthetic+Bank&algorithm=SHA256&digits=8&period=45"
        val provisioning = TotpProvisioning.parse(source)
        assertEquals("Synthetic Bank", provisioning.issuer)
        assertEquals("alice+tag@example.test", provisioning.account)
        assertEquals(TotpConfig(sha1, "SHA256", 8, 45), Totp.parse(provisioning.fieldValue))
        assertFalse(provisioning.toString().contains(sha1))
        assertEquals(provisioning.account, TotpProvisioning.parse(provisioning.fieldValue).account)
    }

    @Test fun provisioningRejectsInvalidOrMisleadingLabelsWithoutIncludingTheSecretInErrors() {
        listOf(
            sha1,
            "otpauth://hotp/Synthetic?secret=$sha1",
            "otpauth://totp/?secret=$sha1",
            "otpauth://totp/Synthetic%3A?secret=$sha1",
            "otpauth://totp/Bank:user?secret=$sha1&issuer=Different",
            "otpauth://totp/user%0Aother?secret=$sha1",
            "otpauth://totp/user%E2%80%AE?secret=$sha1",
            "otpauth://totp/u%EF?secret=$sha1",
            "otpauth://totp/user?secret=$sha1&issuer=Synthetic&%69ssuer=Other",
            "otpauth://totp/user?secret=$sha1&digits=bad"
        ).forEach { invalid ->
            val error = assertThrows(IllegalArgumentException::class.java) { TotpProvisioning.parse(invalid) }
            assertFalse(error.toString().contains(sha1))
            assertNull(error.cause)
        }
    }

    @Test fun imagePixelsDecodeOfflineAndDuplicateChecksArePerRecord() {
        val source = "otpauth://totp/Synthetic%3Aalice?secret=$sha1"
        val matrix = QRCodeWriter().encode(source, BarcodeFormat.QR_CODE, 300, 300)
        val pixels = IntArray(matrix.width * matrix.height) {
            if (matrix.get(it % matrix.width, it / matrix.width)) 0xff000000.toInt() else 0xffffffff.toInt()
        }
        val setup = TotpQrImage.decodePixels(pixels, matrix.width, matrix.height)
        assertEquals("Synthetic", setup.issuer)
        assertEquals("alice", setup.account)
        assertTrue(setup.conflictsWith(sha1.lowercase()))
        assertTrue(setup.conflictsWith(
            "otpauth://totp/synthetic:ALICE?secret=ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        ))
        assertFalse(setup.conflictsWith(
            "otpauth://totp/Other:alice?secret=ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        ))
        assertThrows(IllegalArgumentException::class.java) {
            TotpQrImage.decodePixels(pixels, Int.MAX_VALUE, Int.MAX_VALUE)
        }
    }
}
