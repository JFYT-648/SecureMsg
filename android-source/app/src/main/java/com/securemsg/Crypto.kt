package com.securemsg

import android.util.Base64
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * 纯本地加密实现，无任何网络、无第三方加密库。
 *
 * 协议 v3（详见 docs/protocol-v3.md，与 Windows 端逐字节一致）：
 *   ECIES over NIST P-256 + HKDF-SHA256 + AES-256-GCM + 发送者 ECDSA 签名 + AAD。
 *   布局：version(1)=3 | ephLen(2) | ephPub(91) | senderLen(2) | senderPub(91)
 *         | salt(32) | nonce(12) | sigLen(2) | sig(DER) | ciphertext(N) | tag(16)
 *   输出：ENC1: + 标准 Base64（无换行）。
 * 解密同时兼容 v2（无发送者、无签名、无 AAD）。
 */
object Crypto {

    private const val CURVE = "secp256r1"
    private const val PREFIX = "ENC1:"
    private const val VERSION_V3 = 3
    private const val VERSION_V2 = 2
    private const val NONCE_LEN = 12
    private const val SALT_LEN = 32
    private const val TAG_BITS = 128
    private const val TAG_LEN = 16
    private const val P256_SPKI_LEN = 91
    private const val V3_HEADER_LEN = 231
    private const val MAX_DER_SIG_LEN = 80
    private const val HKDF_INFO_V3 = "SecureMsg-v3"
    private const val HKDF_INFO_V2 = "SecureMsg-v2"

    private val random = SecureRandom()

    data class DecryptResult(
        val plaintext: String,
        val senderPubB64: String?,
        val verified: Boolean
    )

    /** 生成一对新的会话密钥。只活在内存里，不落盘。 */
    fun generateKeyPair(): KeyPair {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec(CURVE), random)
        return kpg.generateKeyPair()
    }

    /** 公钥导出成可复制/可扫码的 Base64 文本（X.509 SPKI DER）。 */
    fun exportPublicKey(pub: PublicKey): String =
        Base64.encodeToString(pub.encoded, Base64.NO_WRAP)

    /** 从 Base64 文本还原公钥，校验必须为 P-256，格式不对直接抛异常。 */
    fun importPublicKey(b64: String): PublicKey {
        val clean = b64.trim().replace("\r", "").replace("\n", "").replace(" ", "")
        val bytes = Base64.decode(clean, Base64.DEFAULT)
        return importPublicKeyDer(bytes)
    }

    private fun importPublicKeyDer(bytes: ByteArray): PublicKey {
        val kf = KeyFactory.getInstance("EC")
        val pub = kf.generatePublic(X509EncodedKeySpec(bytes))
        ensureP256(pub)
        return pub
    }

    private fun ensureP256(pub: PublicKey) {
        val ok = (pub as? ECPublicKey)?.params?.let { p ->
            p.curve.field.fieldSize == 256 && p.order.bitLength() == 256
        } ?: false
        if (!ok) throw IllegalArgumentException("只支持 P-256 公钥")
    }

    /** 公钥指纹：SHA-256(SPKI DER) 前 8 字节，16 位大写十六进制。与 Windows 端一致。 */
    fun fingerprint(pub: PublicKey): String {
        val h = MessageDigest.getInstance("SHA-256").digest(pub.encoded)
        return h.take(8).joinToString("") { "%02X".format(it.toInt() and 0xFF) }
    }

    /** 只产出 v3 密文。recipient 为收件人公钥，sender 为发送者长期密钥对。 */
    fun encrypt(recipient: PublicKey, sender: KeyPair, plaintext: String): String {
        ensureP256(recipient)
        val eph = generateKeyPair()
        val shared = ecdh(eph.private, recipient)

        // 每个环节都用独立随机：临时密钥对、salt、nonce
        val salt = ByteArray(SALT_LEN).also { random.nextBytes(it) }
        val nonce = ByteArray(NONCE_LEN).also { random.nextBytes(it) }
        val key = hkdfSha256(shared, salt, HKDF_INFO_V3.toByteArray(Charsets.UTF_8), 32)

        val ephBytes = eph.public.encoded
        val senderBytes = sender.public.encoded
        if (ephBytes.size != P256_SPKI_LEN || senderBytes.size != P256_SPKI_LEN) {
            throw IllegalStateException("P-256 公钥 DER 长度异常")
        }

        val header = ByteArray(V3_HEADER_LEN)
        header[0] = VERSION_V3.toByte()
        header[1] = (ephBytes.size ushr 8).toByte()
        header[2] = (ephBytes.size and 0xFF).toByte()
        System.arraycopy(ephBytes, 0, header, 3, P256_SPKI_LEN)
        header[94] = (senderBytes.size ushr 8).toByte()
        header[95] = (senderBytes.size and 0xFF).toByte()
        System.arraycopy(senderBytes, 0, header, 96, P256_SPKI_LEN)
        System.arraycopy(salt, 0, header, 187, SALT_LEN)
        System.arraycopy(nonce, 0, header, 219, NONCE_LEN)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(key, "AES"),
            GCMParameterSpec(TAG_BITS, nonce)
        )
        cipher.updateAAD(header)
        // body = ciphertext || tag
        val body = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        val cipherLen = body.size - TAG_LEN
        val cipherBytes = body.copyOfRange(0, cipherLen)
        val tag = body.copyOfRange(cipherLen, body.size)

        // 签名输入 = header || ciphertext || tag，不含 sigLen/sig
        val signInput = ByteArray(V3_HEADER_LEN + body.size)
        System.arraycopy(header, 0, signInput, 0, V3_HEADER_LEN)
        System.arraycopy(cipherBytes, 0, signInput, V3_HEADER_LEN, cipherLen)
        System.arraycopy(tag, 0, signInput, V3_HEADER_LEN + cipherLen, TAG_LEN)

        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(sender.private)
        signer.update(signInput)
        val sig = signer.sign()

        // 拼接：header | sigLen(2) | sig | ciphertext | tag
        val out = ByteArrayOutputStream()
        out.write(header)
        out.write((sig.size ushr 8) and 0xFF)
        out.write(sig.size and 0xFF)
        out.write(sig)
        out.write(cipherBytes)
        out.write(tag)
        return PREFIX + Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP)
    }

    /**
     * 解密。v3 先验签再解密，返回发送者公钥与 verified=true；
     * v2 兼容密文返回 senderPubB64=null、verified=false。
     */
    fun decrypt(privateKey: PrivateKey, ciphertext: String): DecryptResult {
        val stripped = ciphertext.filterNot { it.isWhitespace() }
        val s = if (stripped.startsWith(PREFIX)) stripped.substring(PREFIX.length) else stripped
        val raw = try {
            Base64.decode(s, Base64.DEFAULT)
        } catch (e: Exception) {
            throw IllegalArgumentException("内容不是有效的密文")
        }
        if (raw.isEmpty()) {
            throw IllegalArgumentException("密文损坏")
        }
        val ver = raw[0].toInt() and 0xFF
        return when (ver) {
            VERSION_V3 -> decryptV3(privateKey, raw)
            VERSION_V2 -> decryptV2(privateKey, raw)
            else -> throw IllegalArgumentException("不支持的密文版本：$ver")
        }
    }

    private fun decryptV3(privateKey: PrivateKey, raw: ByteArray): DecryptResult {
        // 固定头 231 字节 + sigLen(2) + 最短签名(6) + tag(16) 至少 255 字节
        val minSigLen = 6
        val total = raw.size
        if (total < V3_HEADER_LEN + 2 + minSigLen + TAG_LEN) {
            throw IllegalArgumentException("密文损坏")
        }

        val ephLen = ((raw[1].toInt() and 0xFF) shl 8) or (raw[2].toInt() and 0xFF)
        if (ephLen != P256_SPKI_LEN) throw IllegalArgumentException("密文损坏")
        val ephBytes = raw.copyOfRange(3, 3 + ephLen)

        val senderLen = ((raw[94].toInt() and 0xFF) shl 8) or (raw[95].toInt() and 0xFF)
        if (senderLen != P256_SPKI_LEN) throw IllegalArgumentException("密文损坏")
        val senderBytes = raw.copyOfRange(96, 96 + senderLen)

        val salt = raw.copyOfRange(187, 187 + SALT_LEN)
        val nonce = raw.copyOfRange(219, 219 + NONCE_LEN)

        // 偏移 231 处直接读取 sigLen，布局无歧义
        val sigLen = ((raw[V3_HEADER_LEN].toInt() and 0xFF) shl 8) or
            (raw[V3_HEADER_LEN + 1].toInt() and 0xFF)
        if (sigLen < minSigLen || sigLen > MAX_DER_SIG_LEN ||
            V3_HEADER_LEN + 2 + sigLen + TAG_LEN > total
        ) {
            throw IllegalArgumentException("密文损坏")
        }

        val sigStart = V3_HEADER_LEN + 2
        val cipherStart = sigStart + sigLen
        val cipherLen = total - cipherStart - TAG_LEN
        if (cipherLen < 0) throw IllegalArgumentException("密文损坏")
        val cipherBytes = raw.copyOfRange(cipherStart, cipherStart + cipherLen)
        val tag = raw.copyOfRange(cipherStart + cipherLen, total)
        val sig = raw.copyOfRange(sigStart, sigStart + sigLen)
        val header = raw.copyOfRange(0, V3_HEADER_LEN)

        // 签名输入 = header || ciphertext || tag，不含 sigLen/sig
        val signInput = ByteArray(V3_HEADER_LEN + cipherLen + TAG_LEN)
        System.arraycopy(header, 0, signInput, 0, V3_HEADER_LEN)
        System.arraycopy(cipherBytes, 0, signInput, V3_HEADER_LEN, cipherLen)
        System.arraycopy(tag, 0, signInput, V3_HEADER_LEN + cipherLen, TAG_LEN)

        // 先验签，再解密：签名无效时绝不接触明文
        try {
            val senderPub = importPublicKeyDer(senderBytes)
            val verifier = Signature.getInstance("SHA256withECDSA")
            verifier.initVerify(senderPub)
            verifier.update(signInput)
            if (!verifier.verify(sig)) {
                throw IllegalArgumentException("发送者签名无效：密文被篡改或伪造")
            }
        } catch (e: Exception) {
            throw IllegalArgumentException("发送者签名无效：密文被篡改或伪造")
        }

        val plainBytes: ByteArray
        try {
            val ephPub = importPublicKeyDer(ephBytes)
            val shared = ecdh(privateKey, ephPub)
            val key = hkdfSha256(shared, salt, HKDF_INFO_V3.toByteArray(Charsets.UTF_8), 32)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(key, "AES"),
                GCMParameterSpec(TAG_BITS, nonce)
            )
            cipher.updateAAD(header)
            plainBytes = cipher.doFinal(cipherBytes + tag)
        } catch (e: Exception) {
            throw IllegalArgumentException("解密失败：密文损坏，或不是发给当前这把密钥的")
        }

        val plaintext = decodeStrictUtf8(plainBytes)
        val senderB64 = Base64.encodeToString(senderBytes, Base64.NO_WRAP)
        return DecryptResult(plaintext, senderB64, true)
    }

    private fun decryptV2(privateKey: PrivateKey, raw: ByteArray): DecryptResult {
        if (raw.size < 3) throw IllegalArgumentException("密文损坏")
        val ephLen = ((raw[1].toInt() and 0xFF) shl 8) or (raw[2].toInt() and 0xFF)
        var off = 3
        if (ephLen <= 0 || off + ephLen + SALT_LEN + NONCE_LEN + TAG_LEN > raw.size) {
            throw IllegalArgumentException("密文损坏")
        }
        val ephBytes = raw.copyOfRange(off, off + ephLen)
        off += ephLen
        val salt = raw.copyOfRange(off, off + SALT_LEN)
        off += SALT_LEN
        val nonce = raw.copyOfRange(off, off + NONCE_LEN)
        off += NONCE_LEN
        val body = raw.copyOfRange(off, raw.size)

        val plainBytes: ByteArray
        try {
            val ephPub = importPublicKeyDer(ephBytes)
            val shared = ecdh(privateKey, ephPub)
            val key = hkdfSha256(shared, salt, HKDF_INFO_V2.toByteArray(Charsets.UTF_8), 32)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(key, "AES"),
                GCMParameterSpec(TAG_BITS, nonce)
            )
            plainBytes = cipher.doFinal(body)
        } catch (e: Exception) {
            throw IllegalArgumentException("解密失败：密文损坏，或不是发给当前这把密钥的")
        }

        val plaintext = decodeStrictUtf8(plainBytes)
        return DecryptResult(plaintext, null, false)
    }

    private fun decodeStrictUtf8(bytes: ByteArray): String = try {
        Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(bytes))
            .toString()
    } catch (e: Exception) {
        throw IllegalArgumentException("解密失败：明文不是有效的 UTF-8 文本")
    }

    private fun ecdh(priv: PrivateKey, pub: PublicKey): ByteArray {
        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(priv)
        ka.doPhase(pub, true)
        return ka.generateSecret()
    }

    /** RFC 5869 HKDF-SHA256。 */
    private fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, len: Int): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        val realSalt = if (salt.isEmpty()) ByteArray(32) else salt
        mac.init(SecretKeySpec(realSalt, "HmacSHA256"))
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
