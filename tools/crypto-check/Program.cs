using System.Security.Cryptography;
using System.Text;
using SecureMsgWin;

internal static class Program
{
    private static int _passed;
    private static int _failed;

    // ===== 跨端固定向量（由本工程 --gen-vector 生成，Android 端测试使用同一组常量）=====
    private const string VectorRecipientPrivB64 = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgMtCiiWegXfnIc5CL+XmDb5TR+asklXGDEFsI5r4MZwGhRANCAAQKZg4A8gmKI8aDNV0ph1M7qo8+No0t2hhB1Ohex8UIprVHG8aQ6MOoWkmQKyLKMEswsaRym7Hpkyw+PaUOt7Q0";
    private const string VectorRecipientPubB64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAECmYOAPIJiiPGgzVdKYdTO6qPPjaNLdoYQdToXsfFCKa1RxvGkOjDqFpJkCsiyjBLMLGkcpux6ZMsPj2lDre0NA==";
    private const string VectorSenderPrivB64 = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgio+rYDb+u+SalgN1ZHCPLthZYqt0C1PsIyqoxteAEPmhRANCAAQZCMRnLkRj47D8aAYbaBkn2TDoYhuxxEunbr56UgVP7YgairZa1Hva/fW08YfUIduY2BSvNmFm/GQpnpOh5/kZ";
    private const string VectorSenderPubB64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEGQjEZy5EY+Ow/GgGG2gZJ9kw6GIbscRLp26+elIFT+2IGoq2WtR72v31tPGH1CHbmNgUrzZhZvxkKZ6Toef5GQ==";
    private const string VectorCipher = "ENC1:AwBbMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE7Om4eswRZdJ0Rc46h2Dp/N+vP0urTqr0HWfHQXUi5yltv3hXOeo7Jz1S1D8mpEr4Sgba5Y4Xs0ZyfDyq26YtPwBbMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEGQjEZy5EY+Ow/GgGG2gZJ9kw6GIbscRLp26+elIFT+2IGoq2WtR72v31tPGH1CHbmNgUrzZhZvxkKZ6Toef5GaSbiA73+RklBczbMB/q5BwY6iCuL7yDJRQcUkeDgAkvj+W3RJUiSZHgc4oRAEYwRAIgYedQeCpTMj5UxYzx9eCHSkCw6uijrjYpDfutPyYUShwCICwrgnh1BzDubb8z3EhI0Jb8Km6MKbFYS0ek8pKzeucODvq4tydaUwJ33+Q9OgFC+2WUIObXqnnxkO24LCIFXd2XMZqXTTmEodYa02iUUZxgK89S/uE36cCmngFMPaguj646RAbY//vQBEosBJi6";
    private const string VectorPlaintext = "SecureMsg v3 跨端测试向量\n第二行：你好，世界！";

    private const int HeaderLen = 231;
    private const int SaltLen = 32;
    private const int NonceLen = 12;
    private const int TagLen = 16;

    private static void Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        if (args.Length > 0 && args[0] == "--gen-vector")
        {
            GenerateVector();
            return;
        }
        if (args.Length > 0 && args[0] == "--decrypt-vector")
        {
            // 反向跨端验证：用固定收件人私钥解开 Android 端生成的 v3 密文
            var cipher = args.Length > 1 ? args[1] : Console.In.ReadToEnd().Trim();
            try
            {
                using var recipient = SessionIdentity.ImportPrivateKey(VectorRecipientPrivB64);
                var r = Crypto.Decrypt(recipient, cipher);
                var ok = r.Plaintext == VectorPlaintext && r.Verified && r.SenderPubB64 == VectorSenderPubB64;
                Console.WriteLine(ok ? "PASS  Android 向量在 Windows 端解密并验签成功" : "FAIL  Android 向量校验不一致");
                if (!ok)
                {
                    Console.WriteLine($"  plaintextMatch={r.Plaintext == VectorPlaintext} verified={r.Verified} senderMatch={r.SenderPubB64 == VectorSenderPubB64}");
                }
                Environment.ExitCode = ok ? 0 : 1;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"FAIL  Android 向量解密异常：{ex.Message}");
                Environment.ExitCode = 1;
            }
            return;
        }

        RunTests();
        Console.WriteLine($"===== 通过 {_passed} 项，失败 {_failed} 项 =====");
        Environment.ExitCode = _failed == 0 ? 0 : 1;
    }

    // ---------------------------------------------------------------- 向量生成
    private static void GenerateVector()
    {
        using var recipient = SessionIdentity.Generate();
        using var sender = SessionIdentity.Generate();
        using var recipientPub = Crypto.ImportPublicKey(recipient.ExportPublicKey());
        var cipher = Crypto.Encrypt(recipientPub, sender, VectorPlaintext);

        Console.WriteLine("recipientPrivB64=" + recipient.ExportPrivateKey());
        Console.WriteLine("recipientPubB64=" + recipient.ExportPublicKey());
        Console.WriteLine("senderPrivB64=" + sender.ExportPrivateKey());
        Console.WriteLine("senderPubB64=" + sender.ExportPublicKey());
        Console.WriteLine("plaintext=" + VectorPlaintext);
        Console.WriteLine("cipher=" + cipher);
    }

    // ---------------------------------------------------------------- 断言
    private static void Check(bool cond, string name)
    {
        if (cond)
        {
            _passed++;
            Console.WriteLine($"PASS  {name}");
        }
        else
        {
            _failed++;
            Console.WriteLine($"FAIL  {name}");
        }
    }

    private static void CheckThrows(Action act, string name, params string[] expectedAnyParts)
    {
        try
        {
            act();
            _failed++;
            Console.WriteLine($"FAIL  {name}（未抛出异常）");
        }
        catch (ArgumentException ex)
        {
            var ok = expectedAnyParts.Length == 0 || expectedAnyParts.Any(p => ex.Message.Contains(p, StringComparison.Ordinal));
            if (ok)
            {
                _passed++;
                Console.WriteLine($"PASS  {name}  [{ex.Message}]");
            }
            else
            {
                _failed++;
                Console.WriteLine($"FAIL  {name}（消息不符：{ex.Message}）");
            }
        }
        catch (Exception ex)
        {
            _failed++;
            Console.WriteLine($"FAIL  {name}（异常类型 {ex.GetType().Name}：{ex.Message}）");
        }
    }

    // ---------------------------------------------------------------- 测试
    private static void RunTests()
    {
        TestRoundTrips();
        TestLayoutAndSignature();
        TestTamper();
        TestWrongKeyAndMalformed();
        TestStrictUtf8();
        TestV2Compat();
        TestCurveValidation();
        TestFixedVector();
    }

    private static void TestRoundTrips()
    {
        Console.WriteLine("--- 1. v3 加解密往返 ---");
        RoundTrip("空字符串", "");
        RoundTrip("1 字节", "a");
        RoundTrip("中文", "你好，世界！这是一条加密消息。");
        RoundTrip("多行 Markdown", "# 标题\n\n**粗体** 和 *斜体* 和 `code`\n\n- 第一项\n- 第二项\n\n> 引用\n\n```\ncode block\nline2\n```\n结束");
        RoundTrip("长文本", string.Concat(Enumerable.Repeat("这是一段很长的测试文本，用来验证长密文的加密与解密。", 400)));
        RoundTrip("emoji", "🔐 SecureMsg ✅ 🚀");
        RoundTrip("首尾空白与换行", "  \n\thello world\n  ");
    }

    private static void RoundTrip(string name, string plain)
    {
        using var recipient = SessionIdentity.Generate();
        using var sender = SessionIdentity.Generate();
        using var recipientPub = Crypto.ImportPublicKey(recipient.ExportPublicKey());
        var cipher = Crypto.Encrypt(recipientPub, sender, plain);
        Check(cipher.StartsWith("ENC1:", StringComparison.Ordinal), $"{name}: 前缀 ENC1:");
        Check(!cipher.Contains('\n') && !cipher.Contains('\r'), $"{name}: Base64 无换行");

        var r = Crypto.Decrypt(recipient, cipher);
        Check(r.Plaintext == plain, $"{name}: 明文一致");
        Check(r.Verified, $"{name}: Verified=true");
        Check(r.SenderPubB64 == sender.ExportPublicKey(), $"{name}: senderPubB64 一致");
        Check(Crypto.Fingerprint(r.SenderPubB64!) == sender.Fingerprint(), $"{name}: 指纹一致");

        // 不带前缀 / 带换行也应能解
        var noPrefix = cipher.Substring("ENC1:".Length);
        Check(Crypto.Decrypt(recipient, noPrefix).Plaintext == plain, $"{name}: 无前缀可解");
        var wrapped = "  " + InsertLineBreaks(cipher, 76) + "\r\n";
        Check(Crypto.Decrypt(recipient, wrapped).Plaintext == plain, $"{name}: 带空白换行可解");
    }

    private static string InsertLineBreaks(string s, int every)
    {
        var sb = new StringBuilder();
        for (var i = 0; i < s.Length; i++)
        {
            if (i > 0 && i % every == 0) sb.Append('\n');
            sb.Append(s[i]);
        }
        return sb.ToString();
    }

    private static void TestLayoutAndSignature()
    {
        Console.WriteLine("--- 2. v3 字节布局 ---");
        using var recipient = SessionIdentity.Generate();
        using var sender = SessionIdentity.Generate();
        using var recipientPub = Crypto.ImportPublicKey(recipient.ExportPublicKey());
        var plain = "布局校验";
        var plainBytes = Encoding.UTF8.GetBytes(plain);
        var cipher = Crypto.Encrypt(recipientPub, sender, plain);
        var raw = Convert.FromBase64String(cipher.Substring("ENC1:".Length));

        Check(raw[0] == 3, "version=3");
        Check(((raw[1] << 8) | raw[2]) == 91, "ephLen=91");
        Check(((raw[94] << 8) | raw[95]) == 91, "senderLen=91");
        var ephPub = raw.AsSpan(3, 91).ToArray();
        var senderPub = raw.AsSpan(96, 91).ToArray();
        Check(Convert.ToBase64String(senderPub) == sender.ExportPublicKey(), "senderPub 等于发送者公钥 DER");
        using (var eph = ECDiffieHellman.Create())
        {
            eph.ImportSubjectPublicKeyInfo(ephPub, out _);
            Check(Crypto.Fingerprint(Crypto.ExportPublicKey(eph)) == Crypto.FingerprintDer(ephPub), "ephPub 是合法 P-256 SPKI");
        }
        var n = plainBytes.Length;
        Check(raw.Length > HeaderLen + 2 + n + TagLen, "总长度 = 231+2+sigLen+N+16");
        var sigLen = (raw[HeaderLen] << 8) | raw[HeaderLen + 1];
        Check(sigLen >= 6 && sigLen <= 80, "sigLen 在 6..80");
        Check(raw.Length == HeaderLen + 2 + sigLen + n + TagLen, "sigLen 字段与实际签名长度一致");
        Check(raw[HeaderLen + 2] == 0x30 && raw[HeaderLen + 3] == sigLen - 2, "签名是 ASN.1 DER SEQUENCE（紧跟固定头）");
        Check(raw.Length - TagLen == HeaderLen + 2 + sigLen + n, "tag 位于末尾 16 字节");

        // 独立按协议构造的 v3 应能被 Crypto.Decrypt 解开（验证两端实现一致）
        var built = BuildV3Raw(recipient, sender, plainBytes);
        var r = Crypto.Decrypt(recipient, "ENC1:" + Convert.ToBase64String(built));
        Check(r.Plaintext == plain && r.Verified && r.SenderPubB64 == sender.ExportPublicKey(), "独立构造的 v3 可解密");

        // 独立构造的 v2 应能被 Crypto.Decrypt 解开（验证 v2 兼容）
    }

    private static void TestTamper()
    {
        Console.WriteLine("--- 3. 篡改检测 ---");
        using var recipient = SessionIdentity.Generate();
        using var sender = SessionIdentity.Generate();
        using var recipientPub = Crypto.ImportPublicKey(recipient.ExportPublicKey());
        const string plain = "篡改测试明文 tamper";
        var n = Encoding.UTF8.GetByteCount(plain);
        var cipher = Crypto.Encrypt(recipientPub, sender, plain);
        var raw = Convert.FromBase64String(cipher.Substring("ENC1:".Length));
        var sigLen = (raw[HeaderLen] << 8) | raw[HeaderLen + 1];
        var sigStart = HeaderLen + 2;
        var cipherStart = sigStart + sigLen;

        var cases = new (string Name, int Offset)[]
        {
            ("ephLen", 1),
            ("ephPub", 3 + 17),
            ("senderLen", 94),
            ("senderPub", 96 + 17),
            ("salt", 187 + 9),
            ("nonce", 219 + 4),
            ("sigLen", HeaderLen),
            ("sig", sigStart + 10),
            ("sig 末字节", sigStart + sigLen - 1),
            ("ciphertext", cipherStart),
            ("ciphertext 末字节", cipherStart + n - 1),
            ("tag", cipherStart + n + 7),
        };

        foreach (var (name, offset) in cases)
        {
            var t = (byte[])raw.Clone();
            t[offset] ^= 0x01;
            var tc = "ENC1:" + Convert.ToBase64String(t);
            if (name == "ephLen" || name == "senderLen")
            {
                CheckThrows(() => Crypto.Decrypt(recipient, tc), $"篡改 {name}", "密文损坏");
            }
            else if (name == "sigLen")
            {
                // 改 sigLen 字段本身：要么结构解析失败（密文损坏），要么签名无效
                CheckThrows(() => Crypto.Decrypt(recipient, tc), $"篡改 {name}", "密文损坏", "签名无效", "解密失败");
            }
            else
            {
                CheckThrows(() => Crypto.Decrypt(recipient, tc), $"篡改 {name}", "签名无效", "解密失败");
            }
        }

        // 版本号改为其它值
        {
            var t = (byte[])raw.Clone();
            t[0] = 4;
            CheckThrows(() => Crypto.Decrypt(recipient, "ENC1:" + Convert.ToBase64String(t)), "篡改 version=4", "不支持的密文版本");
        }

        // 截断
        var truncated = "ENC1:" + Convert.ToBase64String(raw.AsSpan(0, 200).ToArray());
        CheckThrows(() => Crypto.Decrypt(recipient, truncated), "截断到 200 字节", "密文损坏");
        // 多追加字节
        var appended = new byte[raw.Length + 1];
        Buffer.BlockCopy(raw, 0, appended, 0, raw.Length);
        appended[^1] = 0x00;
        CheckThrows(() => Crypto.Decrypt(recipient, "ENC1:" + Convert.ToBase64String(appended)), "末尾追加 1 字节", "密文损坏", "签名无效", "解密失败");
        Check(sigLen > 0, "sigLen 读取正常");
    }

    private static void TestWrongKeyAndMalformed()
    {
        Console.WriteLine("--- 4. 错误密钥 / 格式错误 ---");
        using var recipient = SessionIdentity.Generate();
        using var other = SessionIdentity.Generate();
        using var sender = SessionIdentity.Generate();
        using var recipientPub = Crypto.ImportPublicKey(recipient.ExportPublicKey());
        var cipher = Crypto.Encrypt(recipientPub, sender, "只给 recipient 的密文");

        CheckThrows(() => Crypto.Decrypt(other, cipher), "错误身份私钥解密", "解密失败");
        CheckThrows(() => Crypto.Decrypt(recipient, "这不是 Base64!!!"), "非法 Base64", "内容不是有效的密文");
        CheckThrows(() => Crypto.Decrypt(recipient, "ENC1:"), "只有前缀", "内容不是有效的密文", "密文损坏");

        // 不支持版本
        var raw = Convert.FromBase64String(cipher.Substring("ENC1:".Length));
        raw[0] = 9;
        CheckThrows(() => Crypto.Decrypt(recipient, "ENC1:" + Convert.ToBase64String(raw)), "版本 9", "不支持的密文版本");
        raw[0] = 2;
        // 版本改成 2 后按 v2 解析，长度/内容不匹配必然失败
        CheckThrows(() => Crypto.Decrypt(recipient, "ENC1:" + Convert.ToBase64String(raw)), "v3 密文改标 v2", "密文损坏", "解密失败");
        raw[0] = 0;
        CheckThrows(() => Crypto.Decrypt(recipient, "ENC1:" + Convert.ToBase64String(raw)), "版本 0", "不支持的密文版本");
    }

    private static void TestStrictUtf8()
    {
        Console.WriteLine("--- 5. 严格 UTF-8 ---");
        using var recipient = SessionIdentity.Generate();
        using var sender = SessionIdentity.Generate();
        var bad = new byte[] { 0xFF, 0xFE, 0xC3, 0x28, 0x41 };
        var raw = BuildV3Raw(recipient, sender, bad);
        CheckThrows(() => Crypto.Decrypt(recipient, "ENC1:" + Convert.ToBase64String(raw)), "非法 UTF-8 字节", "解密失败");

        var ok = Encoding.UTF8.GetBytes("正常 UTF-8");
        var rawOk = BuildV3Raw(recipient, sender, ok);
        Check(Crypto.Decrypt(recipient, "ENC1:" + Convert.ToBase64String(rawOk)).Plaintext == "正常 UTF-8", "独立构造 UTF-8 正常");
    }

    private static void TestV2Compat()
    {
        Console.WriteLine("--- 6. v2 兼容解密 ---");
        using var recipient = SessionIdentity.Generate();
        const string plain = "旧版 v2 密文，多行\n第二行 ✅";
        var v2 = BuildV2(recipient, plain);
        var r = Crypto.Decrypt(recipient, v2);
        Check(r.Plaintext == plain, "v2 明文一致");
        Check(!r.Verified, "v2 Verified=false");
        Check(r.SenderPubB64 == null, "v2 SenderPubB64=null");

        // 不带前缀
        Check(Crypto.Decrypt(recipient, v2.Substring("ENC1:".Length)).Plaintext == plain, "v2 无前缀可解");

        using var other = SessionIdentity.Generate();
        CheckThrows(() => Crypto.Decrypt(other, v2), "v2 错误密钥", "解密失败");

        // v2 篡改 tag
        var raw = Convert.FromBase64String(v2.Substring("ENC1:".Length));
        raw[^1] ^= 0x01;
        CheckThrows(() => Crypto.Decrypt(recipient, "ENC1:" + Convert.ToBase64String(raw)), "v2 篡改 tag", "解密失败");
    }

    private static void TestCurveValidation()
    {
        Console.WriteLine("--- 7. 曲线校验（只支持 P-256）---");
        using var p384 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
        var p384Pub = Convert.ToBase64String(p384.ExportSubjectPublicKeyInfo());
        CheckThrows(() => Crypto.ImportPublicKey(p384Pub), "导入 P-384 公钥被拒绝", "只支持 P-256 公钥");

        using var p521 = ECDsa.Create(ECCurve.NamedCurves.nistP521);
        var p521Priv = Convert.ToBase64String(p521.ExportPkcs8PrivateKey());
        CheckThrows(() => SessionIdentity.ImportPrivateKey(p521Priv), "导入 P-521 私钥被拒绝", "只支持 P-256 公钥");

        using var ok = SessionIdentity.Generate();
        using var imported = Crypto.ImportPublicKey(ok.ExportPublicKey());
        Check(Crypto.ExportPublicKey(imported) == ok.ExportPublicKey(), "P-256 公钥规范化一致");
        Check(Crypto.Fingerprint(imported) == ok.Fingerprint(), "指纹一致");
        Check(ok.Fingerprint().Length == 16, "指纹 16 位大写十六进制");
        Check(ok.Fingerprint() == ok.Fingerprint().ToUpperInvariant(), "指纹大写");
    }

    private static void TestFixedVector()
    {
        Console.WriteLine("--- 8. 跨端固定向量 ---");
        Check(!VectorCipher.StartsWith("PLACEHOLDER", StringComparison.Ordinal), "向量常量已填充");
        if (VectorCipher.StartsWith("PLACEHOLDER", StringComparison.Ordinal)) return;

        using var recipient = SessionIdentity.ImportPrivateKey(VectorRecipientPrivB64);
        using var sender = SessionIdentity.ImportPrivateKey(VectorSenderPrivB64);
        Check(recipient.ExportPublicKey() == VectorRecipientPubB64, "recipient 公钥匹配");
        Check(sender.ExportPublicKey() == VectorSenderPubB64, "sender 公钥匹配");

        var r = Crypto.Decrypt(recipient, VectorCipher);
        Check(r.Plaintext == VectorPlaintext, "固定向量明文一致");
        Check(r.Verified, "固定向量 Verified=true");
        Check(r.SenderPubB64 == VectorSenderPubB64, "固定向量 senderPubB64 一致");
        Check(Crypto.Fingerprint(r.SenderPubB64!) == sender.Fingerprint(), "固定向量发送者指纹一致");

        // 同一组固定密钥重新加密→解密
        using var recipientPub = Crypto.ImportPublicKey(VectorRecipientPubB64);
        var cipher2 = Crypto.Encrypt(recipientPub, sender, VectorPlaintext);
        var r2 = Crypto.Decrypt(recipient, cipher2);
        Check(r2.Plaintext == VectorPlaintext && r2.Verified && r2.SenderPubB64 == VectorSenderPubB64, "固定密钥重新加密往返");
    }

    // ---------------------------------------------------------------- 独立构造器（按 protocol-v3.md 逐字节实现）
    private static byte[] BuildV3Raw(SessionIdentity recipient, SessionIdentity sender, byte[] plainBytes)
    {
        using var eph = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        using var recipPub = Crypto.ImportPublicKey(recipient.ExportPublicKey());
        var shared = eph.DeriveRawSecretAgreement(recipPub.PublicKey);
        var salt = RandomNumberGenerator.GetBytes(SaltLen);
        var nonce = RandomNumberGenerator.GetBytes(NonceLen);
        var key = HKDF.DeriveKey(HashAlgorithmName.SHA256, shared, 32, salt, Encoding.UTF8.GetBytes("SecureMsg-v3"));

        var ephPub = eph.ExportSubjectPublicKeyInfo();
        var senderPub = Convert.FromBase64String(sender.ExportPublicKey());
        var header = new byte[HeaderLen];
        header[0] = 3;
        header[1] = (byte)(ephPub.Length >> 8);
        header[2] = (byte)(ephPub.Length & 0xFF);
        Buffer.BlockCopy(ephPub, 0, header, 3, ephPub.Length);
        header[94] = (byte)(senderPub.Length >> 8);
        header[95] = (byte)(senderPub.Length & 0xFF);
        Buffer.BlockCopy(senderPub, 0, header, 96, senderPub.Length);
        Buffer.BlockCopy(salt, 0, header, 187, SaltLen);
        Buffer.BlockCopy(nonce, 0, header, 219, NonceLen);

        var cipher = new byte[plainBytes.Length];
        var tag = new byte[TagLen];
        using (var aes = new AesGcm(key, TagLen))
        {
            aes.Encrypt(nonce, plainBytes, cipher, tag, header);
        }

        var signInput = new byte[HeaderLen + cipher.Length + TagLen];
        Buffer.BlockCopy(header, 0, signInput, 0, HeaderLen);
        Buffer.BlockCopy(cipher, 0, signInput, HeaderLen, cipher.Length);
        Buffer.BlockCopy(tag, 0, signInput, HeaderLen + cipher.Length, TagLen);
        var sig = sender.Signer.SignData(signInput, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);

        // 拼接：header | sigLen(2) | sig | ciphertext | tag
        var raw = new byte[HeaderLen + 2 + sig.Length + cipher.Length + TagLen];
        var pos = 0;
        Buffer.BlockCopy(header, 0, raw, pos, HeaderLen);
        pos += HeaderLen;
        raw[pos] = (byte)(sig.Length >> 8);
        raw[pos + 1] = (byte)(sig.Length & 0xFF);
        pos += 2;
        Buffer.BlockCopy(sig, 0, raw, pos, sig.Length);
        pos += sig.Length;
        Buffer.BlockCopy(cipher, 0, raw, pos, cipher.Length);
        pos += cipher.Length;
        Buffer.BlockCopy(tag, 0, raw, pos, TagLen);
        return raw;
    }

    private static string BuildV2(SessionIdentity recipient, string plain)
    {
        using var eph = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        using var recipPub = Crypto.ImportPublicKey(recipient.ExportPublicKey());
        var shared = eph.DeriveRawSecretAgreement(recipPub.PublicKey);
        var salt = RandomNumberGenerator.GetBytes(SaltLen);
        var nonce = RandomNumberGenerator.GetBytes(NonceLen);
        var key = HKDF.DeriveKey(HashAlgorithmName.SHA256, shared, 32, salt, Encoding.UTF8.GetBytes("SecureMsg-v2"));
        var plainBytes = Encoding.UTF8.GetBytes(plain);
        var cipher = new byte[plainBytes.Length];
        var tag = new byte[TagLen];
        using (var aes = new AesGcm(key, TagLen))
        {
            aes.Encrypt(nonce, plainBytes, cipher, tag);
        }

        var ephPub = eph.ExportSubjectPublicKeyInfo();
        using var ms = new MemoryStream();
        ms.WriteByte(2);
        ms.WriteByte((byte)(ephPub.Length >> 8));
        ms.WriteByte((byte)(ephPub.Length & 0xFF));
        ms.Write(ephPub);
        ms.Write(salt);
        ms.Write(nonce);
        ms.Write(cipher);
        ms.Write(tag);
        return "ENC1:" + Convert.ToBase64String(ms.ToArray());
    }
}
