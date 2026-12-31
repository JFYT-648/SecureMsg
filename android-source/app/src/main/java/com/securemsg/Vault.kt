package com.securemsg

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyStore
import java.security.spec.PKCS8EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * 密钥长期化：把当前私钥、公钥和联系人列表一起用 Android Keystore 里的 AES 主密钥
 * 加密成一个 blob 落盘（同步 commit 写盘）。聊天消息永远不落盘。
 * 读取时兼容旧格式（enc/iv/pub/contacts），并自动迁移为新格式。
 */
object Vault {

    private const val ALIAS = "securemsg_master"
    private const val PREFS = "securemsg_vault"
    private const val K_BLOB = "blob"
    private const val K_IV = "iv"
    // 旧格式字段，仅用于兼容迁移
    private const val K_ENC = "enc"
    private const val K_PUB = "pub"
    private const val K_CONTACTS = "contacts"

    private fun masterKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getEntry(ALIAS, null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }

        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(
            KeyGenParameterSpec.Builder(
                ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return gen.generateKey()
    }

    private fun encryptBlob(plain: ByteArray): Pair<String, String> {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, masterKey())
        val iv = cipher.iv
        val enc = cipher.doFinal(plain)
        return Base64.encodeToString(enc, Base64.NO_WRAP) to
            Base64.encodeToString(iv, Base64.NO_WRAP)
    }

    private fun decryptBlob(encB64: String, ivB64: String): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.DECRYPT_MODE,
            masterKey(),
            GCMParameterSpec(128, Base64.decode(ivB64, Base64.DEFAULT))
        )
        return cipher.doFinal(Base64.decode(encB64, Base64.DEFAULT))
    }

    /** 同步写盘（commit），失败时抛异常由调用方处理。 */
    fun save(context: Context, kp: KeyPair, contacts: List<Contact>) {
        val (enc, iv) = encryptBlob(encodeBlob(kp, contacts))
        val ok = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString(K_BLOB, enc)
            .putString(K_IV, iv)
            .remove(K_ENC)
            .remove(K_PUB)
            .remove(K_CONTACTS)
            .commit()
        if (!ok) throw IllegalStateException("密钥保存失败")
    }

    /** 读取失败返回 null，不崩溃。旧格式会自动迁移为新格式。 */
    fun load(context: Context): Pair<KeyPair, List<Contact>>? {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val blob = prefs.getString(K_BLOB, null)
        if (blob != null) {
            val iv = prefs.getString(K_IV, null) ?: return null
            return try {
                decodeBlob(decryptBlob(blob, iv))
            } catch (e: Exception) {
                null
            }
        }

        // 旧格式：enc/iv/pub/contacts
        val enc = prefs.getString(K_ENC, null) ?: return null
        val iv = prefs.getString(K_IV, null) ?: return null
        val pub = prefs.getString(K_PUB, null) ?: return null
        return try {
            val pkcs8 = decryptBlob(enc, iv)
            val kf = KeyFactory.getInstance("EC")
            val privateKey = kf.generatePrivate(PKCS8EncodedKeySpec(pkcs8))
            val publicKey = Crypto.importPublicKey(pub)
            val contacts = decodeContacts(prefs.getString(K_CONTACTS, "") ?: "")
            val kp = KeyPair(publicKey, privateKey)
            // 迁移为新格式；失败也仍返回已解出的数据
            try {
                save(context, kp, contacts)
            } catch (_: Exception) {
            }
            kp to contacts
        } catch (e: Exception) {
            null
        }
    }

    /** 同步清空（commit），返回后磁盘数据已清除。 */
    fun clear(context: Context) {
        val ok = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().clear().commit()
        if (!ok) throw IllegalStateException("清除本地密钥失败")
    }

    private fun encodeBlob(kp: KeyPair, contacts: List<Contact>): ByteArray {
        val bos = ByteArrayOutputStream()
        val data = DataOutputStream(bos)
        val priv = kp.private.encoded
        val pub = kp.public.encoded
        data.writeInt(priv.size)
        data.write(priv)
        data.writeInt(pub.size)
        data.write(pub)
        data.writeInt(contacts.size)
        contacts.forEach { c ->
            writeString(data, c.name)
            writeString(data, c.pubB64)
            writeString(data, c.fingerprint)
        }
        data.flush()
        return bos.toByteArray()
    }

    private fun decodeBlob(bytes: ByteArray): Pair<KeyPair, List<Contact>> {
        val data = DataInputStream(ByteArrayInputStream(bytes))
        val priv = readBytes(data)
        val pub = readBytes(data)
        val count = data.readInt()
        if (count < 0 || count > 10000) throw IllegalArgumentException("联系人数量异常")
        val contacts = ArrayList<Contact>(count)
        repeat(count) {
            contacts.add(Contact(readString(data), readString(data), readString(data)))
        }
        if (data.read() != -1) throw IllegalArgumentException("数据多余")
        val kf = KeyFactory.getInstance("EC")
        val privateKey = kf.generatePrivate(PKCS8EncodedKeySpec(priv))
        val publicKey = Crypto.importPublicKey(Base64.encodeToString(pub, Base64.NO_WRAP))
        return KeyPair(publicKey, privateKey) to contacts
    }

    private fun writeString(data: DataOutputStream, s: String) {
        val b = s.toByteArray(Charsets.UTF_8)
        data.writeInt(b.size)
        data.write(b)
    }

    private fun readBytes(data: DataInputStream): ByteArray {
        val len = data.readInt()
        if (len < 0 || len > 1024 * 1024) throw IllegalArgumentException("数据长度异常")
        val b = ByteArray(len)
        data.readFully(b)
        return b
    }

    private fun readString(data: DataInputStream): String =
        String(readBytes(data), Charsets.UTF_8)

    private fun decodeContacts(s: String): List<Contact> =
        s.split("\n").filter { it.isNotBlank() }.mapNotNull { line ->
            val p = line.split("\t")
            if (p.size >= 3) Contact(p[0], p[1], p[2]) else null
        }
}
