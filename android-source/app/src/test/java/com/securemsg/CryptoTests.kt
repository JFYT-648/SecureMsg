package com.securemsg

import android.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.ByteArrayOutputStream
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class CryptoTests {

    private fun newKeyPair(): KeyPair = Crypto.generateKeyPair()

    private fun decode(enc: String): ByteArray {
        require(enc.startsWith("ENC1:"))
        return Base64.decode(enc.substring(5), Base64.DEFAULT)
    }

    private fun encode(raw: ByteArray): String =
        "ENC1:" + Base64.encodeToString(raw, Base64.NO_WRAP)

    private fun flip(raw: ByteArray, index: Int): ByteArray {
        val copy = raw.copyOf()
        copy[index] = (copy[index].toInt() xor 0x01).toByte()
        return copy
    }

    @Test
    fun v3_roundtrip_various_plaintexts() {
        val alice = newKeyPair() // 收件人
        val bob = newKeyPair()   // 发送者
        val samples = listOf(
            "a",
            "你好，世界！",
            "第一行\n第二行\r\n第三行",
            "long-" + "中文Abc123".repeat(500)
        )
        for (text in samples) {
            val enc = Crypto.encrypt(alice.public, bob, text)
            assertTrue(enc.startsWith("ENC1:"))
            val res = Crypto.decrypt(alice.private, enc)
            assertEquals(text, res.plaintext)
            assertTrue(res.verified)
            assertEquals(Crypto.exportPublicKey(bob.public), res.senderPubB64)
            // 指纹一致
            assertEquals(
                Crypto.fingerprint(bob.public),
                Crypto.fingerprint(Crypto.importPublicKey(res.senderPubB64!!))
            )
        }
    }

    @Test
    fun v3_layout_and_lengths() {
        val alice = newKeyPair()
        val bob = newKeyPair()
        val text = "layout-test"
        val raw = decode(Crypto.encrypt(alice.public, bob, text))
        assertEquals(3, raw[0].toInt() and 0xFF)
        assertEquals(91, ((raw[1].toInt() and 0xFF) shl 8) or (raw[2].toInt() and 0xFF))
        assertEquals(91, ((raw[94].toInt() and 0xFF) shl 8) or (raw[95].toInt() and 0xFF))
        val sigLen = ((raw[231].toInt() and 0xFF) shl 8) or (raw[232].toInt() and 0xFF)
        assertTrue(sigLen in 6..80)
        val n = text.toByteArray(Charsets.UTF_8).size
        assertEquals(231 + 2 + sigLen + n + 16, raw.size)
    }

    @Test
    fun v3_tamper_any_field_fails() {
        val alice = newKeyPair()
        val bob = newKeyPair()
        val text = "hello"
        val enc = Crypto.encrypt(alice.public, bob, text)
        val raw = decode(enc)
        val sigLen = ((raw[231].toInt() and 0xFF) shl 8) or (raw[232].toInt() and 0xFF)
        val cipherStart = 233 + sigLen
        val n = text.toByteArray(Charsets.UTF_8).size
        val tagStart = cipherStart + n

        val targets = mapOf(
            "ephPub" to 3 + 10,
            "senderPub" to 96 + 10,
            "salt" to 187 + 5,
            "nonce" to 219 + 5,
            "sig" to 233 + 3,
            "ciphertext" to cipherStart,
            "tag" to tagStart
        )
        for ((name, idx) in targets) {
            val tampered = encode(flip(raw, idx))
            assertThrows("篡改 $name 应失败", IllegalArgumentException::class.java) {
                Crypto.decrypt(alice.private, tampered)
            }
        }
        // 篡改 senderPub 应报签名无效（若仍为合法公钥点）
        val badSender = encode(flip(raw, 96 + 10))
        val ex = assertThrows(IllegalArgumentException::class.java) {
            Crypto.decrypt(alice.private, badSender)
        }
        assertTrue(
            ex.message!!.contains("签名无效") || ex.message!!.contains("密文损坏")
        )
    }

    @Test
    fun v3_wrong_private_key_fails() {
        val alice = newKeyPair()
        val mallory = newKeyPair()
        val bob = newKeyPair()
        val enc = Crypto.encrypt(alice.public, bob, "secret")
        val ex = assertThrows(IllegalArgumentException::class.java) {
            Crypto.decrypt(mallory.private, enc)
        }
        assertTrue(ex.message!!.contains("解密失败"))
    }

    @Test
    fun v3_invalid_base64_and_bad_version() {
        val alice = newKeyPair()
        val ex1 = assertThrows(IllegalArgumentException::class.java) {
            Crypto.decrypt(alice.private, "ENC1:@@@not-base64@@@")
        }
        assertEquals("内容不是有效的密文", ex1.message)

        val ex2 = assertThrows(IllegalArgumentException::class.java) {
            Crypto.decrypt(alice.private, encode(byteArrayOf(9, 1, 2, 3)))
        }
        assertTrue(ex2.message!!.contains("不支持的密文版本"))
    }

    @Test
    fun v2_compat_decrypt() {
        val alice = newKeyPair()
        val text = "旧版兼容消息 v2"
        val enc = encryptV2(alice.public, text)
        val res = Crypto.decrypt(alice.private, enc)
        assertEquals(text, res.plaintext)
        assertFalse(res.verified)
        assertNull(res.senderPubB64)
    }

    @Test
    fun nonP256_public_key_rejected() {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp384r1"))
        val p384 = kpg.generateKeyPair()
        val b64 = Base64.encodeToString(p384.public.encoded, Base64.NO_WRAP)
        val ex = assertThrows(IllegalArgumentException::class.java) {
            Crypto.importPublicKey(b64)
        }
        assertEquals("只支持 P-256 公钥", ex.message)
    }

    // ===== 跨端固定向量（由 Windows 端 tools/crypto-check --gen-vector 生成，与 docs/protocol-v3.md 附录一致） =====
    private val WIN_RECIPIENT_PRIV_B64 =
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgMtCiiWegXfnIc5CL+XmDb5TR+asklXGDEFsI5r4MZwGhRANCAAQKZg4A8gmKI8aDNV0ph1M7qo8+No0t2hhB1Ohex8UIprVHG8aQ6MOoWkmQKyLKMEswsaRym7Hpkyw+PaUOt7Q0"
    private val WIN_RECIPIENT_PUB_B64 =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAECmYOAPIJiiPGgzVdKYdTO6qPPjaNLdoYQdToXsfFCKa1RxvGkOjDqFpJkCsiyjBLMLGkcpux6ZMsPj2lDre0NA=="
    private val WIN_SENDER_PRIV_B64 =
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgio+rYDb+u+SalgN1ZHCPLthZYqt0C1PsIyqoxteAEPmhRANCAAQZCMRnLkRj47D8aAYbaBkn2TDoYhuxxEunbr56UgVP7YgairZa1Hva/fW08YfUIduY2BSvNmFm/GQpnpOh5/kZ"
    private val WIN_SENDER_PUB_B64 =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEGQjEZy5EY+Ow/GgGG2gZJ9kw6GIbscRLp26+elIFT+2IGoq2WtR72v31tPGH1CHbmNgUrzZhZvxkKZ6Toef5GQ=="
    private val WIN_VECTOR_CIPHER =
        "ENC1:AwBbMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE7Om4eswRZdJ0Rc46h2Dp/N+vP0urTqr0HWfHQXUi5yltv3hXOeo7Jz1S1D8mpEr4Sgba5Y4Xs0ZyfDyq26YtPwBbMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEGQjEZy5EY+Ow/GgGG2gZJ9kw6GIbscRLp26+elIFT+2IGoq2WtR72v31tPGH1CHbmNgUrzZhZvxkKZ6Toef5GaSbiA73+RklBczbMB/q5BwY6iCuL7yDJRQcUkeDgAkvj+W3RJUiSZHgc4oRAEYwRAIgYedQeCpTMj5UxYzx9eCHSkCw6uijrjYpDfutPyYUShwCICwrgnh1BzDubb8z3EhI0Jb8Km6MKbFYS0ek8pKzeucODvq4tydaUwJ33+Q9OgFC+2WUIObXqnnxkO24LCIFXd2XMZqXTTmEodYa02iUUZxgK89S/uE36cCmngFMPaguj646RAbY//vQBEosBJi6"
    private val WIN_PLAINTEXT = "SecureMsg v3 跨端测试向量\n第二行：你好，世界！"

    @Test
    fun crossPlatform_decryptWindowsVector() {
        val kf = KeyFactory.getInstance("EC")
        val recipientPriv = kf.generatePrivate(
            PKCS8EncodedKeySpec(Base64.decode(WIN_RECIPIENT_PRIV_B64, Base64.DEFAULT))
        )
        val res = Crypto.decrypt(recipientPriv, WIN_VECTOR_CIPHER)
        assertEquals(WIN_PLAINTEXT, res.plaintext)
        assertTrue(res.verified)
        assertEquals(WIN_SENDER_PUB_B64, res.senderPubB64)
        assertEquals(
            Crypto.fingerprint(Crypto.importPublicKey(WIN_SENDER_PUB_B64)),
            Crypto.fingerprint(Crypto.importPublicKey(res.senderPubB64!!))
        )
    }

    /** 用固定密钥生成一条 Android 端密文并打印，供 Windows 端 --decrypt-vector 反向验证。 */
    @Test
    fun crossPlatform_emitAndroidVectorForWindows() {
        val kf = KeyFactory.getInstance("EC")
        val recipientPriv = kf.generatePrivate(
            PKCS8EncodedKeySpec(Base64.decode(WIN_RECIPIENT_PRIV_B64, Base64.DEFAULT))
        )
        val senderPriv = kf.generatePrivate(
            PKCS8EncodedKeySpec(Base64.decode(WIN_SENDER_PRIV_B64, Base64.DEFAULT))
        )
        val senderPub = kf.generatePublic(
            X509EncodedKeySpec(Base64.decode(WIN_SENDER_PUB_B64, Base64.DEFAULT))
        )
        val recipientPub = Crypto.importPublicKey(WIN_RECIPIENT_PUB_B64)

        val enc = Crypto.encrypt(recipientPub, KeyPair(senderPub, senderPriv), WIN_PLAINTEXT)
        println("ANDROID_VECTOR_CIPHER=$enc")

        val res = Crypto.decrypt(recipientPriv, enc)
        assertEquals(WIN_PLAINTEXT, res.plaintext)
        assertTrue(res.verified)
        assertEquals(WIN_SENDER_PUB_B64, res.senderPubB64)
    }

    // ---- 旧版 v2 加密 helper（仅供测试构造兼容密文） ----

    private fun encryptV2(recipient: java.security.PublicKey, plaintext: String): String {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        val eph = kpg.generateKeyPair()
        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(eph.private)
        ka.doPhase(recipient, true)
        val shared = ka.generateSecret()
        val salt = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }
        val nonce = ByteArray(12).also { java.security.SecureRandom().nextBytes(it) }
        val key = hkdf(shared, salt, "SecureMsg-v2".toByteArray(Charsets.UTF_8), 32)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        val body = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        val ephBytes = eph.public.encoded
        val out = ByteArrayOutputStream()
        out.write(2)
        out.write((ephBytes.size ushr 8) and 0xFF)
        out.write(ephBytes.size and 0xFF)
        out.write(ephBytes)
        out.write(salt)
        out.write(nonce)
        out.write(body)
        return "ENC1:" + Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP)
    }

    private fun hkdf(ikm: ByteArray, salt: ByteArray, info: ByteArray, len: Int): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(salt, "HmacSHA256"))
        val prk = mac.doFinal(ikm)
        mac.init(SecretKeySpec(prk, "HmacSHA256"))
        val out = ByteArrayOutputStream()
        var t = ByteArray(0)
        var counter = 1
        while (out.size() < len) {
            mac.reset()
            mac.update(t)
            mac.update(info)
            mac.update(counter.toByte())
            t = mac.doFinal()
            out.write(t)
            counter++
        }
        return out.toByteArray().copyOf(len)
    }
}
