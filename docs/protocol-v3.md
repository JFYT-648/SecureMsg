# SecureMsg 密文协议 v3（发送者认证 + AAD）

v2 的问题：匿名 ECIES，任何拿到收件人公钥的人都能伪造一条“对方消息”。
v3 在保持 ECIES 混合加密结构的基础上，加入**发送者长期公钥 + ECDSA P-256 签名**，并把密文头作为 GCM 的 AAD 认证。

两端（`win-source/Crypto.cs`、`android-source/.../Crypto.kt`）必须**逐字节一致**。所有整数均为大端。

## 1. 密钥

- 每端会话启动生成一对 NIST P-256（secp256r1）长期密钥。
- 同一把密钥既用于 ECDH（作为收件人），也用于 ECDSA（作为发送者）。
- 公钥导出：X.509 SubjectPublicKeyInfo DER 的 Base64（NO_WRAP / 无换行），P-256 下 DER 固定 91 字节。
- 导入公钥时必须校验曲线为 P-256（OID `1.2.840.10045.3.1.7`），其它曲线一律拒绝。

## 2. 密文布局

输出：`ENC1:` + 标准 Base64（无换行）编码的以下字节：

| 偏移 | 长度 | 字段 | 说明 |
|---|---|---|---|
| 0 | 1 | version | 值为 `3` |
| 1 | 2 | ephLen | 临时公钥 DER 长度，P-256 固定 91 |
| 3 | 91 | ephPub | 临时公钥 X.509 SPKI DER |
| 94 | 2 | senderLen | 发送者长期公钥 DER 长度，固定 91 |
| 96 | 91 | senderPub | 发送者长期公钥 X.509 SPKI DER |
| 187 | 32 | salt | 随机 |
| 219 | 12 | nonce | 随机 |
| 231 | 2 | sigLen | ECDSA 签名长度（DER，通常 70–72），**紧跟固定头，解析无歧义** |
| 233 | sigLen | sig | ECDSA 签名（DER，SEQUENCE） |
| 233+sigLen | N | ciphertext | 与明文 UTF-8 字节等长 |
| 233+sigLen+N | 16 | tag | GCM tag |

固定头长度 `H = 231`（version 到 nonce）；`sigLen` 与 `sig` 不参与签名，签名输入见 §3。

## 3. 加密

1. 生成临时 EC 密钥对 `eph`（P-256，系统 CSPRNG）。
2. `shared = ECDH(eph.private, recipientPub)`，取共享点 x 坐标，32 字节大端。
3. `key = HKDF-SHA256(ikm = shared, salt = salt(32), info = "SecureMsg-v3", L = 32)`。
4. `aad = 字节 [0, 231)`（即 version..nonce 原样）。
5. `AES-256-GCM(key, nonce(12), plaintext = UTF-8(明文), aad)` → `ciphertext`, `tag(16)`。
6. `signInput = header(231) || ciphertext || tag(16)`（即 version..nonce、密文、tag 依次拼接，不含 sigLen/sig）。
7. `sig = ECDSA-P256-SHA256(senderPriv, signInput)`，**ASN.1 DER 编码**（r,s 的 SEQUENCE）。
8. 按上表拼接：`header | sigLen(2) | sig | ciphertext | tag`，`ENC1:` + Base64。

## 4. 解密

1. 去空白；若以 `ENC1:` 开头则去掉；Base64 解码失败 → “内容不是有效的密文”。
2. 读 `version`：
   - `3`：按 v3 流程。
   - `2`：兼容旧格式（见 §6）。
   - 其它 → “不支持的密文版本”。
3. v3 边界校验：总长 ≥ 231 + 2 + 6 + 16；`ephLen == 91`、`senderLen == 91`；读偏移 231 处的 `sigLen`（必须 6..80 且 `233 + sigLen + 16 <= 总长`）；`N = 总长 - 233 - sigLen - 16`。任一不满足 → “密文损坏”。
4. 导入 `senderPub`（必须 P-256），用它对 `signInput = header || ciphertext || tag` 验签（SHA256withECDSA / DER）。验签失败 → “发送者签名无效：密文被篡改或伪造”。**先验签再解密**。
5. 导入 `ephPub`（必须 P-256），`shared = ECDH(本端私钥, ephPub)`，按 §3 派生密钥，`aad = 字节 [0, 231)`，GCM 解密失败 → “解密失败：密文损坏，或不是发给当前这把密钥的”。
6. 返回结果：`{ plaintext, senderPubB64 = Base64(senderPub DER), verified = true }`。

## 5. 发送者归属（UI 层）

- 解密成功后，用 `senderPubB64` 的指纹（SHA-256(SPKI DER) 前 8 字节，大写十六进制）匹配本端联系人：
  - 匹配到 → 该消息归属该联系人，`verified = true`；
  - 未匹配到任何联系人 → **拒绝接收**，提示“发送者公钥不在联系人列表，已拒绝该消息”，不写入聊天记录。
- 每条消息记录 `contactFp`，聊天界面只显示当前选中联系人的消息；切换/删除联系人不再混在一起。

## 6. v2 兼容解密

- 布局：`version(1)=2 | ephLen(2) | ephPub | salt(32) | nonce(12) | ciphertext | tag(16)`，无 sender、无签名、无 AAD。
- `key = HKDF-SHA256(shared, salt, info = "SecureMsg-v2", 32)`。
- 成功返回 `{ plaintext, senderPubB64 = null, verified = false }`，归属当前选中的联系人，气泡上标注“未验证发送者”。
- 新加密**只产出 v3**，不再产出 v2。

## 7. 测试要求

- 两端各自至少验证：v3 加密→解密往返（含中文/多行/长文本）、篡改 `ciphertext`/`tag`/`senderPub`/`ephPub` 任一字节必须失败、用错误私钥解密必须失败、v2 固定向量仍可解密。
- 跨端固定向量（由 Windows 端生成，放入本文档附录，Android 端测试读取验证）。

## 附录：跨端固定测试向量

由 `tools/crypto-check --gen-vector` 生成。Android 单测 `CryptoTests.crossPlatform_decryptWindowsVector` 用 `recipientPrivB64` 解密 `cipher` 并校验 `senderPubB64` 与明文；`crossPlatform_emitAndroidVectorForWindows` 用同一组固定密钥在 Android 端加密，再由 Windows 端 `tools/crypto-check --decrypt-vector` 反向验证。

```
recipientPrivB64=MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgMtCiiWegXfnIc5CL+XmDb5TR+asklXGDEFsI5r4MZwGhRANCAAQKZg4A8gmKI8aDNV0ph1M7qo8+No0t2hhB1Ohex8UIprVHG8aQ6MOoWkmQKyLKMEswsaRym7Hpkyw+PaUOt7Q0
recipientPubB64=MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAECmYOAPIJiiPGgzVdKYdTO6qPPjaNLdoYQdToXsfFCKa1RxvGkOjDqFpJkCsiyjBLMLGkcpux6ZMsPj2lDre0NA==
senderPrivB64=MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgio+rYDb+u+SalgN1ZHCPLthZYqt0C1PsIyqoxteAEPmhRANCAAQZCMRnLkRj47D8aAYbaBkn2TDoYhuxxEunbr56UgVP7YgairZa1Hva/fW08YfUIduY2BSvNmFm/GQpnpOh5/kZ
senderPubB64=MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEGQjEZy5EY+Ow/GgGG2gZJ9kw6GIbscRLp26+elIFT+2IGoq2WtR72v31tPGH1CHbmNgUrzZhZvxkKZ6Toef5GQ==
plaintext=SecureMsg v3 跨端测试向量\n第二行：你好，世界！
cipher=ENC1:AwBbMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE7Om4eswRZdJ0Rc46h2Dp/N+vP0urTqr0HWfHQXUi5yltv3hXOeo7Jz1S1D8mpEr4Sgba5Y4Xs0ZyfDyq26YtPwBbMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEGQjEZy5EY+Ow/GgGG2gZJ9kw6GIbscRLp26+elIFT+2IGoq2WtR72v31tPGH1CHbmNgUrzZhZvxkKZ6Toef5GaSbiA73+RklBczbMB/q5BwY6iCuL7yDJRQcUkeDgAkvj+W3RJUiSZHgc4oRAEYwRAIgYedQeCpTMj5UxYzx9eCHSkCw6uijrjYpDfutPyYUShwCICwrgnh1BzDubb8z3EhI0Jb8Km6MKbFYS0ek8pKzeucODvq4tydaUwJ33+Q9OgFC+2WUIObXqnnxkO24LCIFXd2XMZqXTTmEodYa02iUUZxgK89S/uE36cCmngFMPaguj646RAbY//vQBEosBJi6
```
（`plaintext` 中的 `\n` 为真实换行。）
