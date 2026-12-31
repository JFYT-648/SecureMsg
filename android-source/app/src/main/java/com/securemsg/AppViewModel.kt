package com.securemsg

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.security.KeyPair

data class Contact(
    val name: String,
    val pubB64: String,
    val fingerprint: String
)

data class ChatMessage(
    val id: Long,
    val fromMe: Boolean,
    val text: String,
    val cipher: String?,
    val time: Long,
    val contactFp: String,
    val verified: Boolean
)

class AppViewModel(app: Application) : AndroidViewModel(app) {

    private val _keyPair = MutableStateFlow<KeyPair?>(null)
    val keyPair = _keyPair.asStateFlow()

    private val _contacts = MutableStateFlow<List<Contact>>(emptyList())
    val contacts = _contacts.asStateFlow()

    private val _currentFp = MutableStateFlow("")
    val currentFp = _currentFp.asStateFlow()

    private val _messages = MutableStateFlow<List<ChatMessage>>(emptyList())
    val messages = _messages.asStateFlow()

    /** 密钥长期化：ON 时私钥、公钥与联系人加密落盘，重启可恢复；聊天消息永远不落盘。 */
    private val _persist = MutableStateFlow(false)
    val persist = _persist.asStateFlow()

    private var nextId = 1L

    init {
        val saved = Vault.load(app)
        if (saved != null) {
            _keyPair.value = saved.first
            _contacts.value = saved.second
            _currentFp.value = saved.second.firstOrNull()?.fingerprint.orEmpty()
            _persist.value = true
        } else {
            regenerate()
        }
    }

    /** 生成一对全新的会话密钥，旧密钥丢弃；长期化随之关闭。 */
    fun regenerate() {
        viewModelScope.launch {
            // 先丢弃内存中的旧密钥，UI 显示“正在生成密钥…”
            _keyPair.value = null
            _persist.value = false
            val kp = withContext(Dispatchers.Default) { Crypto.generateKeyPair() }
            // 生成完成后再清磁盘，确保旧密钥不残留
            runCatching { withContext(Dispatchers.IO) { Vault.clear(getApplication()) } }
            _keyPair.value = kp
        }
    }

    /** 切换密钥长期化。返回 false 表示落盘/清除失败（不崩溃）。 */
    fun setPersist(on: Boolean): Boolean {
        val kp = _keyPair.value ?: return false
        return try {
            if (on) {
                Vault.save(getApplication(), kp, _contacts.value)
                _persist.value = true
            } else {
                Vault.clear(getApplication())
                _persist.value = false
            }
            true
        } catch (e: Exception) {
            if (on) _persist.value = false
            false
        }
    }

    /** 即刻销毁所有数据：同步清空磁盘后再清内存，不二次确认，也不再生成新密钥。 */
    fun destroyAll() {
        try {
            Vault.clear(getApplication())
        } finally {
            _keyPair.value = null
            _contacts.value = emptyList()
            _currentFp.value = ""
            _messages.value = emptyList()
            _persist.value = false
        }
    }

    private fun persistIfNeeded() {
        if (_persist.value) {
            val kp = _keyPair.value ?: return
            try {
                Vault.save(getApplication(), kp, _contacts.value)
            } catch (_: Exception) {
                // 落盘失败不崩溃，保持内存状态
            }
        }
    }

    /** 默认名：公钥 Base64 去掉末尾等号后的最后 8 位。 */
    fun defaultName(pubB64: String): String = pubB64.trimEnd('=').takeLast(8)

    /** 返回 null 表示成功，否则返回错误文案。 */
    fun addContact(name: String, pubB64: String): String? {
        val pub = try {
            Crypto.importPublicKey(pubB64)
        } catch (e: Exception) {
            val msg = e.message
            return if (msg == "只支持 P-256 公钥") msg else "公钥格式不对，检查是否复制完整"
        }
        val fp = Crypto.fingerprint(pub)
        val normalized = Crypto.exportPublicKey(pub)
        if (_contacts.value.any { it.fingerprint == fp }) {
            return "这个公钥已经在列表里了"
        }
        val label = name.trim().ifEmpty { defaultName(normalized) }
        _contacts.value = _contacts.value + Contact(label, normalized, fp)
        _currentFp.value = fp
        persistIfNeeded()
        return null
    }

    fun removeContact(fp: String) {
        _contacts.value = _contacts.value.filterNot { it.fingerprint == fp }
        if (_currentFp.value == fp) {
            _currentFp.value = _contacts.value.firstOrNull()?.fingerprint.orEmpty()
        }
        persistIfNeeded()
    }

    fun selectContact(fp: String) {
        _currentFp.value = fp
    }

    /** 用当前联系人的公钥加密（后台线程），成功后追加一条己方消息，返回密文。 */
    suspend fun send(plaintext: String): Result<String> = runCatching {
        val fp = _currentFp.value
        val c = _contacts.value.firstOrNull { it.fingerprint == fp }
            ?: throw IllegalStateException("先添加并选择对方的公钥")
        if (plaintext.isBlank()) throw IllegalArgumentException("内容为空")
        val sender = _keyPair.value ?: throw IllegalStateException("密钥还在生成，稍等")
        val cipher = withContext(Dispatchers.Default) {
            val pub = Crypto.importPublicKey(c.pubB64)
            Crypto.encrypt(pub, sender, plaintext)
        }
        _messages.value = _messages.value + ChatMessage(
            id = nextId++,
            fromMe = true,
            text = plaintext,
            cipher = cipher,
            time = System.currentTimeMillis(),
            contactFp = fp,
            verified = true
        )
        cipher
    }

    /** 用当前私钥解密（后台线程），按发送者公钥归属联系人，成功后追加一条对方消息。 */
    suspend fun receive(cipher: String): Result<Unit> = runCatching {
        val kp = _keyPair.value ?: throw IllegalStateException("密钥还在生成，稍等")
        val result = withContext(Dispatchers.Default) { Crypto.decrypt(kp.private, cipher) }
        val contactFp: String
        if (result.verified) {
            val senderB64 = result.senderPubB64
                ?: throw IllegalArgumentException("发送者公钥不在联系人列表，已拒绝该消息")
            val fp = withContext(Dispatchers.Default) {
                try {
                    Crypto.fingerprint(Crypto.importPublicKey(senderB64))
                } catch (_: Exception) {
                    ""
                }
            }
            val matched = _contacts.value.firstOrNull { it.fingerprint == fp }
                ?: throw IllegalArgumentException("发送者公钥不在联系人列表，已拒绝该消息")
            contactFp = matched.fingerprint
        } else {
            val cur = _currentFp.value
            if (cur.isEmpty()) throw IllegalStateException("请先选择联系人")
            contactFp = cur
        }
        _messages.value = _messages.value + ChatMessage(
            id = nextId++,
            fromMe = false,
            text = result.plaintext,
            cipher = null,
            time = System.currentTimeMillis(),
            contactFp = contactFp,
            verified = result.verified
        )
    }
}
