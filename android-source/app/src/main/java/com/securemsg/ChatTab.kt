package com.securemsg

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

@Composable
fun ChatTab(vm: AppViewModel) {
    val contacts by vm.contacts.collectAsState()
    val messages by vm.messages.collectAsState()
    val currentFp by vm.currentFp.collectAsState()
    val persist by vm.persist.collectAsState()
    val clipboard = LocalClipboardManager.current
    val ctx = LocalContext.current

    var input by remember { mutableStateOf("") }
    var error by remember { mutableStateOf("") }
    var showContacts by remember { mutableStateOf(false) }
    var showAdd by remember { mutableStateOf(false) }
    var showScanner by remember { mutableStateOf(false) }
    var addPub by remember { mutableStateOf("") }
    var addName by remember { mutableStateOf("") }
    var addError by remember { mutableStateOf("") }

    val current = contacts.firstOrNull { it.fingerprint == currentFp }
    val visible = messages.filter { it.contactFp == currentFp }
    val listState = rememberLazyListState()
    val scope = rememberCoroutineScope()

    LaunchedEffect(currentFp, visible.size) {
        if (visible.isNotEmpty()) listState.animateScrollToItem(visible.size - 1)
    }

    // 自动识别：输入框里的内容只要能解密成功，就归类为对方消息，不看前缀
    LaunchedEffect(input) {
        val text = input.trim()
        if (text.length >= 200 && looksLikeCipher(text)) {
            delay(120)
            val result = vm.receive(text)
            if (result.isSuccess) {
                input = ""
                error = ""
                toast(ctx, "已识别为对方消息")
            } else if (text.startsWith("ENC1:")) {
                // 明确是密文但被拒绝（如发送者不在联系人列表）时给出原因；普通长文本保持静默
                error = result.exceptionOrNull()?.message ?: "解密失败"
            }
        }
    }

    Column(Modifier.fillMaxSize()) {
        Surface(color = MaterialTheme.colorScheme.surfaceVariant) {
            Row(
                Modifier
                    .fillMaxWidth()
                    .padding(start = 12.dp, end = 4.dp, top = 6.dp, bottom = 6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(Modifier.weight(1f)) {
                    Text(
                        current?.name ?: "未选择对方公钥",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        if (current == null) "点右侧 ＋ 粘贴或扫码对方的公钥" else "当前对话对象",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                TextButton(onClick = { showContacts = true }) { Text("切换") }
                IconButton(onClick = { showAdd = true }) {
                    Icon(Icons.Default.Add, contentDescription = "添加公钥")
                }
            }
        }

        Box(Modifier.weight(1f).fillMaxWidth()) {
            if (visible.isEmpty()) {
                Column(
                    Modifier.align(Alignment.Center).padding(24.dp),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Text("还没有消息", color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Spacer(Modifier.height(4.dp))
                    Text(
                        "输入内容点发送会加密并复制密文；粘贴收到的密文会自动识别并解密",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            } else {
                LazyColumn(
                    state = listState,
                    modifier = Modifier.fillMaxSize().padding(horizontal = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                    contentPadding = PaddingValues(vertical = 12.dp)
                ) {
                    items(visible, key = { it.id }) { msg ->
                        MessageBubble(msg) {
                            clipboard.setText(AnnotatedString(msg.cipher.orEmpty()))
                            toast(ctx, "密文已复制")
                        }
                    }
                }
            }
        }

        if (error.isNotEmpty()) {
            Text(
                error,
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 2.dp)
            )
        }

        Surface(tonalElevation = 3.dp) {
            Column(Modifier.fillMaxWidth().padding(8.dp)) {
                Row(verticalAlignment = Alignment.Bottom) {
                    OutlinedTextField(
                        value = input,
                        onValueChange = { input = it; error = "" },
                        modifier = Modifier.weight(1f),
                        placeholder = { Text("输入明文，支持 Markdown") },
                        maxLines = 4
                    )
                    Spacer(Modifier.width(6.dp))
                    Button(
                        onClick = {
                            if (current == null) {
                                error = "先添加并选择对方的公钥"
                            } else {
                                val text = input
                                scope.launch {
                                    vm.send(text)
                                        .onSuccess { cipher ->
                                            clipboard.setText(AnnotatedString(cipher))
                                            input = ""
                                            error = ""
                                            toast(ctx, "已加密并复制密文")
                                        }
                                        .onFailure { error = it.message ?: "加密失败" }
                                }
                            }
                        },
                        enabled = input.isNotBlank()
                    ) { Text("发送") }
                }
                Text(
                    "粘贴收到的密文会自动识别为对方消息，不用点任何按钮",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(start = 4.dp, top = 2.dp)
                )
            }
        }
    }

    if (showContacts) {
        AlertDialog(
            onDismissRequest = { showContacts = false },
            title = { Text("选择对话对象") },
            text = {
                Column {
                    if (contacts.isEmpty()) {
                        Text("还没有联系人，点右上角 ＋ 添加", style = MaterialTheme.typography.bodySmall)
                    }
                    contacts.forEach { c ->
                        Row(
                            Modifier.fillMaxWidth().padding(vertical = 2.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                c.name + if (c.fingerprint == currentFp) "  ✓" else "",
                                modifier = Modifier
                                    .weight(1f)
                                    .clickable {
                                        vm.selectContact(c.fingerprint)
                                        showContacts = false
                                    }
                                    .padding(vertical = 10.dp)
                            )
                            IconButton(onClick = { vm.removeContact(c.fingerprint) }) {
                                Icon(Icons.Default.Delete, contentDescription = "删除")
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showContacts = false }) { Text("关闭") }
            }
        )
    }

    if (showAdd) {
        AlertDialog(
            onDismissRequest = { showAdd = false },
            title = { Text("添加对方公钥") },
            text = {
                Column {
                    OutlinedTextField(
                        value = addName,
                        onValueChange = { addName = it },
                        label = { Text("备注名（可空，默认取公钥后 8 位）") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(
                        value = addPub,
                        onValueChange = { addPub = it; addError = "" },
                        label = { Text("粘贴公钥") },
                        modifier = Modifier.fillMaxWidth().height(110.dp)
                    )
                    Spacer(Modifier.height(8.dp))
                    OutlinedButton(onClick = { showScanner = true }) {
                        Icon(Icons.Default.QrCodeScanner, null)
                        Spacer(Modifier.width(6.dp))
                        Text("扫码")
                    }
                    Spacer(Modifier.height(8.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            "密钥长期化",
                            modifier = Modifier.weight(1f),
                            style = MaterialTheme.typography.bodyMedium
                        )
                        Switch(
                            checked = persist,
                            onCheckedChange = { on ->
                                if (!vm.setPersist(on)) toast(ctx, "密钥长期化设置失败")
                            }
                        )
                    }
                    Text(
                        "聊天内容关闭软件即销毁",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (addError.isNotEmpty()) {
                        Spacer(Modifier.height(6.dp))
                        Text(
                            addError,
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    val err = vm.addContact(addName, addPub)
                    if (err == null) {
                        showAdd = false
                        addName = ""
                        addPub = ""
                        addError = ""
                    } else {
                        addError = err
                    }
                }) { Text("添加") }
            },
            dismissButton = {
                TextButton(onClick = { showAdd = false }) { Text("取消") }
            }
        )
    }

    if (showScanner) {
        QrScannerDialog(
            onDismiss = { showScanner = false },
            onResult = { text ->
                addPub = text
                showScanner = false
                addError = ""
            }
        )
    }
}

/** 长度足够且（去掉空白后）只含 Base64 字符 / ENC1: 前缀时才尝试自动解密，避免输入长明文时反复触发。 */
private fun looksLikeCipher(text: String): Boolean {
    val body = if (text.startsWith("ENC1:")) text.substring(5) else text
    var hasBase64Char = false
    for (ch in body) {
        if (ch.isWhitespace()) continue
        val ok = ch in 'A'..'Z' || ch in 'a'..'z' || ch in '0'..'9' || ch == '+' || ch == '/' || ch == '='
        if (!ok) return false
        hasBase64Char = true
    }
    return hasBase64Char
}

@Composable
private fun MessageBubble(msg: ChatMessage, onCopyCipher: () -> Unit) {
    val isMe = msg.fromMe
    Row(
        Modifier.fillMaxWidth(),
        horizontalArrangement = if (isMe) Arrangement.End else Arrangement.Start
    ) {
        Column(
            Modifier
                .widthIn(max = 290.dp)
                .clip(RoundedCornerShape(14.dp))
                .background(
                    if (isMe) MaterialTheme.colorScheme.primaryContainer
                    else MaterialTheme.colorScheme.surfaceVariant
                )
                .padding(10.dp)
        ) {
            MarkdownText(
                text = msg.text,
                color = if (isMe) MaterialTheme.colorScheme.onPrimaryContainer
                else MaterialTheme.colorScheme.onSurfaceVariant,
                codeBg = if (isMe) MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f)
                else MaterialTheme.colorScheme.surface
            )
            if (!msg.verified) {
                Spacer(Modifier.height(2.dp))
                Text(
                    "未验证发送者",
                    fontSize = 11.sp,
                    color = MaterialTheme.colorScheme.outline
                )
            }
            if (isMe && msg.cipher != null) {
                Spacer(Modifier.height(2.dp))
                TextButton(
                    onClick = onCopyCipher,
                    contentPadding = PaddingValues(horizontal = 6.dp, vertical = 0.dp),
                    modifier = Modifier.height(28.dp)
                ) {
                    Icon(Icons.Default.ContentCopy, null, modifier = Modifier.size(13.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("复制密文", fontSize = 12.sp)
                }
            }
        }
    }
}
