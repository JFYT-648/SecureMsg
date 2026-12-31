# SecureMsg

一个纯离线的消息加密工具，Android + Windows 双端，密文格式互通。

没有服务器、没有账号、没有网络权限。双方各自生成密钥对，交换公钥后把明文加密成一串 `ENC1:...` 的密文，贴到微信/QQ/短信等任何公开渠道发给对方，对方粘贴回程序即可解密。

## 目录结构

```
SecureMsg/
├─ android-source/        Android 端源码（Kotlin + Jetpack Compose）
├─ win-source/            Windows 端源码（C# WinForms，.NET 10）
├─ docs/protocol-v3.md    跨端密文协议 v3 规范（含固定测试向量）
├─ tools/crypto-check/    Windows 端加解密自测程序（111 项断言）
├─ SecureMsg-release.apk  Android 正式签名安装包（release）
├─ SecureMsg-debug.apk    Android 调试安装包（debug 签名）
└─ SecureMsg.exe          Windows 单文件可执行程序
```

> 说明：.NET SDK / JDK / Android SDK / 依赖缓存需自备 ; 其他人拿到源码后按下面「构建」章节准备标准工具链即可。

## 功能

- 启动即生成一对新的 P-256 密钥，默认只存在内存里，关闭即销毁
- 聊天式界面：自己发的消息靠右，收到的消息靠左，粘贴密文自动识别并解密
- **发送者认证**：每条密文带发送者长期公钥与 ECDSA 签名；只有发送者公钥在联系人列表里的消息才会被接受，伪造或篡改的消息会被拒绝
- **消息按联系人隔离**：每条消息归属到对应联系人，切换/删除联系人只显示各自的历史
- 密文不显示在气泡里，点「复制密文」直接进剪贴板
- 联系人默认名取公钥 Base64 去掉末尾 `=` 后的最后 8 位，可备注、可删除（删除前确认）
- 基础 Markdown 渲染：标题、粗体、斜体、行内代码、代码块、列表、引用（Android 另支持删除线与链接样式）
- 公钥交换：二维码扫码（Android）、二维码图片导入 / 剪贴板图片识别（Windows）、复制粘贴
- Android 独有：密钥长期化开关（Android Keystore 加密落盘）、销毁所有数据按钮

## 加密方案（v3）

算法：**ECIES over NIST P-256 + 发送者签名**，即「非对称加密一把临时对称密钥，对称密钥加密正文，发送者用长期私钥签名」。

| 步骤 | 说明 |
|---|---|
| 密钥对 | NIST P-256（secp256r1），`KeyPairGenerator` + 系统 `SecureRandom`；同一把密钥既做 ECDH 也做 ECDSA |
| 加密 | 每次生成一对临时 EC 密钥 → 与对方公钥做 ECDH → HKDF-SHA256 派生 32 字节密钥 → AES-256-GCM（头部作为 AAD） |
| 随机 | 临时密钥对、32 字节 salt、12 字节 nonce 全部由系统 CSPRNG 生成，无固定种子 |
| 认证 | GCM 自带 16 字节 tag；发送者用长期私钥对「头部 + 密文 + tag」做 ECDSA-SHA256（DER）签名 |
| 解密 | 先校验发送者签名，再派生密钥解密；签名无效直接拒绝，绝不接触明文 |

密文格式（v3，完整规范见 `docs/protocol-v3.md`）：

```
ENC1: + Base64(
    version      1 字节，值为 3
    ephLen       2 字节，大端，临时公钥 DER 长度（P-256 固定 91）
    ephPub       X.509 SubjectPublicKeyInfo DER
    senderLen    2 字节，大端，发送者公钥 DER 长度（固定 91）
    senderPub    发送者长期公钥 X.509 SubjectPublicKeyInfo DER
    salt         32 字节随机
    nonce        12 字节随机
    sigLen       2 字节，大端，ECDSA DER 签名长度（70–72）
    sig          ECDSA-SHA256 签名（DER）
    ciphertext   与明文等长
    tag          16 字节
)
```

公钥格式：X.509 SubjectPublicKeyInfo DER 的 Base64，Android 端 124 字符，Windows 端一致；两端均只接受 P-256 公钥。

HKDF info 固定为 `SecureMsg-v3`；v2 旧密文仍可解密（无发送者信息，气泡标注「未验证发送者」，归属当前选中的联系人），但新加密只产出 v3。

## 构建

### 环境要求

| 组件 | 版本 | 说明 |
|---|---|---|
| .NET SDK | 10.x | 构建 Windows 端与 `tools/crypto-check` |
| JDK | 17 | 构建 Android 端（设置 `JAVA_HOME`） |
| Android SDK | platform 34、build-tools 34.0.0 | 设置 `ANDROID_HOME`（或 `android-source/local.properties` 的 `sdk.dir`） |

首次构建需要联网下载 NuGet / Maven / Gradle 依赖（离线环境请自备缓存，或把 `NUGET_PACKAGES`、`GRADLE_USER_HOME` 指向本地缓存目录）。

### Android

```bash
cd android-source
./gradlew assembleDebug          # 调试包：app/build/outputs/apk/debug/app-debug.apk
./gradlew assembleRelease        # 正式签名包：app/build/outputs/apk/release/app-release.apk
./gradlew testDebugUnitTest      # 9 项单测（Robolectric，含跨端固定向量）
```

Windows 下把 `./gradlew` 换成 `gradlew.bat`。也可以用 Android Studio 直接打开 `android-source` 目录。

**发布签名**：`assembleRelease` 会读取 `android-source/keystore.properties`（字段 `storeFile / storePassword / keyAlias / keyPassword`）对 APK 签名。该文件与密钥库（默认放在仓库外的 `signing/` 目录）不在源码内；该文件不存在，release 构建仍可成功，但产出的是未签名 APK，需要自己配置签名后才能安装分发。

### Windows

```powershell
dotnet build win-source\SecureMsgWin.csproj -c Release
dotnet run --project tools\crypto-check\CryptoCheck.csproj -c Release   # 111 项加解密断言
```

发布单文件可执行程序：

```powershell
dotnet publish win-source\SecureMsgWin.csproj -c Release -r win-x64 `
  --self-contained true -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true -o out
```

产物为单个 `out/SecureMsg.exe`，自包含运行时，目标机器无需安装 .NET。

## 使用

1. 双方各自打开程序，自动生成密钥对。
2. 交换公钥：在「密钥」页出示二维码或复制公钥文本给对方。
3. 对方在「聊天」页点 ＋ 添加你的公钥（默认名自动取后 8 位）。
4. 对方输入内容点「发送」，程序自动加密并复制密文，气泡里只显示明文和「复制密文」。
5. 对方把密文贴到微信/QQ 发给你。
6. 你把密文粘贴进输入框，程序自动识别并解密，显示为对方消息。

约束：

- 每次启动都会生成新密钥，**每一轮都要重新交换公钥**。
- 密钥不落盘时，双方必须同时在线，关掉程序旧密文就解不开了。
- Windows 端没有任何持久化，单文件运行，关闭即丢。

## 安全模型

**目标**：传输链路上的第三方。它们只能看到 `ENC1:...` 的密文，且无法伪造或篡改消息（发送者签名 + GCM 认证都会失败）。

**不防**：

- 拿到手机/电脑的人。Android 端打开「密钥长期化」后私钥、公钥和联系人会用一个 blob 加密落盘；聊天消息始终只在内存里，关闭软件即销毁。
- 公钥交换环节的中间人。程序不显示指纹、不做核对，公钥被替换的风险按需求不设防。
- 重放：截获的旧密文被原样再次发送时仍会被接受并显示（没有时间戳/序号去重）。
- 对方解密后自己截图或转发。

**密钥长期化（仅 Android）**：开启后用 Android Keystore 里的 AES 主密钥把私钥、公钥和联系人列表加密成一个 blob，存进 SharedPreferences（同步 `commit` 落盘）；关闭即清除。点「重新生成」会先确认再自动关闭长期化。聊天记录永远不落盘。

**销毁所有数据（仅 Android）**：同步清空密钥、联系人、聊天记录、持久化存储（`commit` 确认写盘）后再退出进程，不二次确认。

## 目录说明

### android-source

```
app/src/main/java/com/securemsg/
├─ Crypto.kt          ECIES v3 加解密（P-256 + HKDF + AES-GCM + ECDSA 签名 + AAD，兼容 v2 解密）
├─ Vault.kt           Android Keystore 加密持久化（单 blob，兼容旧格式迁移）
├─ AppViewModel.kt    状态：密钥、联系人、消息、长期化、发送者归属
├─ MainActivity.kt    主界面、密钥页、底部导航
├─ ChatTab.kt         聊天界面、气泡、按联系人过滤、自动识别密文
├─ MarkdownText.kt    基础 Markdown 渲染
├─ QrScanner.kt       CameraX + ZXing 扫码
├─ QrUtils.kt         二维码生成
└─ HowToTab.kt        「说明」页
app/src/test/java/com/securemsg/CryptoTests.kt   9 项单测（Robolectric，含 Windows 固定向量）
```

### win-source

```
├─ Crypto.cs          ECIES v3 加解密（与 Android 端逐字节一致，兼容 v2 解密）
├─ MainForm.cs        主窗口、密钥页
├─ ChatView.cs        聊天界面、联系人管理、自动识别密文（去抖 + 后台解密）
├─ Bubble.cs          圆角气泡 + 消息列表（宽度自适应、未验证标签）
├─ MarkdownRenderer.cs 基础 Markdown 渲染到 RichTextBox
├─ QrCodec.cs         二维码生成与识别
├─ AddContactForm.cs  添加公钥对话框
├─ HowToPanel.cs      「如何使用」页
└─ Program.cs         入口
```

## 说明

- Android 包名 `com.securemsg`。`SecureMsg-release.apk` 为正式签名包（APK Signature Scheme v2，证书 `CN=SecureMsg`，SHA-256 指纹 `BE:C0:AD:57:17:53:DF:48:07:E0:84:B7:A5:0F:32:89:3C:70:97:D6:62:AC:C0:81:62:29:94:64:B3:09:58:BE`）；
 两个平台的密文格式完全一致，可以跨设备互发：手机加密电脑解、电脑加密手机解；固定测试向量双向验证见 `docs/protocol-v3.md` 附录。
- 源码中不含任何网络请求代码，Android 端也未申请 `INTERNET` 权限。
