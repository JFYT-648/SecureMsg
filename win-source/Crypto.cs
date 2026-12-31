using System.Security.Cryptography;
using System.Text;

namespace SecureMsgWin;

/// <summary>解密结果：v3 带发送者公钥且已验证签名；v2 兼容密文无发送者信息。</summary>
public sealed record DecryptResult(string Plaintext, string? SenderPubB64, bool Verified);

/// <summary>
/// 会话身份：同一把 NIST P-256 长期密钥同时用于 ECDH（收件人）与 ECDSA（发送者）。
/// 只存在于内存中，Dispose 时同时释放两个句柄。
/// </summary>
public sealed class SessionIdentity : IDisposable
{
    private readonly ECDsa _signer;
    private readonly ECDiffieHellman _keyAgreement;
    private bool _disposed;

    private SessionIdentity(ECDsa signer, ECDiffieHellman keyAgreement)
    {
        _signer = signer;
        _keyAgreement = keyAgreement;
    }

    public static SessionIdentity Generate()
    {
        var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        try
        {
            var ecdh = ECDiffieHellman.Create(ecdsa.ExportParameters(true));
            return new SessionIdentity(ecdsa, ecdh);
        }
        catch
        {
            ecdsa.Dispose();
            throw;
        }
    }

    /// <summary>从 PKCS#8 Base64 私钥还原身份（用于跨端测试向量）。</summary>
    public static SessionIdentity ImportPrivateKey(string pkcs8B64)
    {
        var der = Convert.FromBase64String(pkcs8B64.Trim());
        var ecdsa = ECDsa.Create();
        try
        {
            ecdsa.ImportPkcs8PrivateKey(der, out _);
            Crypto.EnsureP256(ecdsa.ExportParameters(false).Curve);
            var ecdh = ECDiffieHellman.Create(ecdsa.ExportParameters(true));
            return new SessionIdentity(ecdsa, ecdh);
        }
        catch
        {
            ecdsa.Dispose();
            throw;
        }
    }

    public string ExportPrivateKey() => Convert.ToBase64String(_signer.ExportPkcs8PrivateKey());

    /// <summary>公钥导出成 Base64 文本（X.509 SubjectPublicKeyInfo DER，P-256 固定 91 字节）。</summary>
    public string ExportPublicKey() => Convert.ToBase64String(_signer.ExportSubjectPublicKeyInfo());

    /// <summary>公钥指纹：SHA-256(SPKI DER) 前 8 字节，大写十六进制。</summary>
    public string Fingerprint() => Crypto.FingerprintDer(_signer.ExportSubjectPublicKeyInfo());

    internal ECDsa Signer => _signer;
    internal ECDiffieHellman KeyAgreement => _keyAgreement;

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _signer.Dispose();
        _keyAgreement.Dispose();
    }
}

/// <summary>
/// 与安卓端 Crypto.kt 完全一致的 v3 实现：
/// ECIES over NIST P-256 + HKDF-SHA256 + AES-256-GCM + 发送者 ECDSA 签名 + AAD。
/// v3 布局：version(1)=3 | ephLen(2) | ephPub(91) | senderLen(2) | senderPub(91) | salt(32) | nonce(12)
///          | sigLen(2) | sig(DER) | ciphertext(N) | tag(16)
/// 输出：ENC1: + Base64。解密同时兼容 v2（无签名、无 AAD）。
/// </summary>
public static class Crypto
{
    public const string Prefix = "ENC1:";
    public const byte Version3 = 3;
    public const byte Version2 = 2;

    private const int P256SpkiLen = 91;
    private const int SaltLen = 32;
    private const int NonceLen = 12;
    private const int TagLen = 16;
    private const int V3HeaderLen = 231;
    private const int MaxDerSigLen = 80;

    private static readonly byte[] HkdfInfoV3 = Encoding.UTF8.GetBytes("SecureMsg-v3");
    private static readonly byte[] HkdfInfoV2 = Encoding.UTF8.GetBytes("SecureMsg-v2");
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private static readonly UTF8Encoding LenientUtf8 = new(false);

    internal static void EnsureP256(ECCurve curve)
    {
        var oid = curve.Oid;
        var ok = oid != null &&
                 (oid.Value == "1.2.840.10045.3.1.7" ||
                  string.Equals(oid.FriendlyName, "nistP256", StringComparison.OrdinalIgnoreCase) ||
                  string.Equals(oid.FriendlyName, "ECDSA_P256", StringComparison.OrdinalIgnoreCase) ||
                  string.Equals(oid.FriendlyName, "secp256r1", StringComparison.OrdinalIgnoreCase));
        if (!ok)
        {
            throw new ArgumentException("只支持 P-256 公钥");
        }
    }

    private static string StripWhitespace(string s)
    {
        var sb = new StringBuilder(s.Length);
        foreach (var ch in s)
        {
            if (!char.IsWhiteSpace(ch)) sb.Append(ch);
        }
        return sb.ToString();
    }

    /// <summary>从 Base64 文本还原公钥，校验必须是 P-256，格式不对直接抛异常。</summary>
    public static ECDiffieHellman ImportPublicKey(string b64)
    {
        var der = Convert.FromBase64String(StripWhitespace(b64));
        var ecdh = ECDiffieHellman.Create();
        try
        {
            ecdh.ImportSubjectPublicKeyInfo(der, out _);
            EnsureP256(ecdh.ExportParameters(false).Curve);
            return ecdh;
        }
        catch
        {
            ecdh.Dispose();
            throw;
        }
    }

    /// <summary>公钥导出成 Base64 文本（X.509 SubjectPublicKeyInfo DER）。</summary>
    public static string ExportPublicKey(ECDiffieHellman kp)
    {
        return Convert.ToBase64String(kp.ExportSubjectPublicKeyInfo());
    }

    public static string Fingerprint(ECDiffieHellman kp)
    {
        return FingerprintDer(kp.ExportSubjectPublicKeyInfo());
    }

    /// <summary>由公钥 Base64（或 ENC1: 前缀密文中的 senderPub 字节）计算指纹。</summary>
    public static string Fingerprint(string pubB64)
    {
        return FingerprintDer(Convert.FromBase64String(StripWhitespace(pubB64)));
    }

    internal static string FingerprintDer(byte[] spkiDer)
    {
        var hash = SHA256.HashData(spkiDer);
        return Convert.ToHexString(hash, 0, 8);
    }

    public static string Encrypt(ECDiffieHellman recipient, SessionIdentity sender, string plaintext)
    {
        ArgumentNullException.ThrowIfNull(recipient);
        ArgumentNullException.ThrowIfNull(sender);
        ArgumentNullException.ThrowIfNull(plaintext);

        EnsureP256(recipient.ExportParameters(false).Curve);

        using var eph = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var shared = eph.DeriveRawSecretAgreement(recipient.PublicKey);

        // 每个环节都用独立随机：临时密钥对、salt、nonce
        var salt = RandomNumberGenerator.GetBytes(SaltLen);
        var nonce = RandomNumberGenerator.GetBytes(NonceLen);
        var key = HKDF.DeriveKey(HashAlgorithmName.SHA256, shared, 32, salt, HkdfInfoV3);

        var ephPub = eph.ExportSubjectPublicKeyInfo();
        var senderPub = sender.Signer.ExportSubjectPublicKeyInfo();
        if (ephPub.Length != P256SpkiLen || senderPub.Length != P256SpkiLen)
        {
            throw new CryptographicException("P-256 公钥 DER 长度异常");
        }

        var header = new byte[V3HeaderLen];
        header[0] = Version3;
        header[1] = (byte)(ephPub.Length >> 8);
        header[2] = (byte)(ephPub.Length & 0xFF);
        ephPub.CopyTo(header, 3);
        header[94] = (byte)(senderPub.Length >> 8);
        header[95] = (byte)(senderPub.Length & 0xFF);
        senderPub.CopyTo(header, 96);
        salt.CopyTo(header, 187);
        nonce.CopyTo(header, 219);

        var plainBytes = LenientUtf8.GetBytes(plaintext);
        var cipherBytes = new byte[plainBytes.Length];
        var tag = new byte[TagLen];
        using (var aes = new AesGcm(key, TagLen))
        {
            aes.Encrypt(nonce, plainBytes, cipherBytes, tag, header);
        }

        // 签名输入 = version..tag（头部 + 密文 + tag），不含 sigLen/sig
        var signedLen = V3HeaderLen + cipherBytes.Length + TagLen;
        var signInput = new byte[signedLen];
        Buffer.BlockCopy(header, 0, signInput, 0, V3HeaderLen);
        Buffer.BlockCopy(cipherBytes, 0, signInput, V3HeaderLen, cipherBytes.Length);
        Buffer.BlockCopy(tag, 0, signInput, V3HeaderLen + cipherBytes.Length, TagLen);

        var sig = sender.Signer.SignData(signInput, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);

        // 拼接：header | sigLen(2) | sig | ciphertext | tag
        var raw = new byte[V3HeaderLen + 2 + sig.Length + cipherBytes.Length + TagLen];
        var pos = 0;
        Buffer.BlockCopy(header, 0, raw, pos, V3HeaderLen);
        pos += V3HeaderLen;
        raw[pos] = (byte)(sig.Length >> 8);
        raw[pos + 1] = (byte)(sig.Length & 0xFF);
        pos += 2;
        Buffer.BlockCopy(sig, 0, raw, pos, sig.Length);
        pos += sig.Length;
        Buffer.BlockCopy(cipherBytes, 0, raw, pos, cipherBytes.Length);
        pos += cipherBytes.Length;
        Buffer.BlockCopy(tag, 0, raw, pos, TagLen);
        return Prefix + Convert.ToBase64String(raw);
    }

    public static DecryptResult Decrypt(SessionIdentity identity, string ciphertext)
    {
        ArgumentNullException.ThrowIfNull(identity);
        if (ciphertext == null) throw new ArgumentException("内容不是有效的密文");

        var s = StripWhitespace(ciphertext);
        if (s.StartsWith(Prefix, StringComparison.Ordinal))
        {
            s = s.Substring(Prefix.Length);
        }

        byte[] raw;
        try
        {
            raw = Convert.FromBase64String(s);
        }
        catch
        {
            throw new ArgumentException("内容不是有效的密文");
        }

        if (raw.Length < 1)
        {
            throw new ArgumentException("密文损坏");
        }

        return raw[0] switch
        {
            Version3 => DecryptV3(identity, raw),
            Version2 => DecryptV2(identity, raw),
            var v => throw new ArgumentException($"不支持的密文版本：{v}")
        };
    }

    private static DecryptResult DecryptV3(SessionIdentity identity, byte[] raw)
    {
        // 固定头 231 字节 + sigLen(2) + 最短签名(6) + tag(16) 至少 255 字节
        const int MinSigLen = 6;
        if (raw.Length < V3HeaderLen + 2 + MinSigLen + TagLen)
        {
            throw new ArgumentException("密文损坏");
        }

        var ephLen = (raw[1] << 8) | raw[2];
        if (ephLen != P256SpkiLen)
        {
            throw new ArgumentException("密文损坏");
        }
        var ephBytes = raw.AsSpan(3, ephLen).ToArray();

        var senderLen = (raw[94] << 8) | raw[95];
        if (senderLen != P256SpkiLen)
        {
            throw new ArgumentException("密文损坏");
        }
        var senderBytes = raw.AsSpan(96, senderLen).ToArray();

        var salt = raw.AsSpan(187, SaltLen).ToArray();
        var nonce = raw.AsSpan(219, NonceLen).ToArray();

        // 偏移 231 处直接读取 sigLen，布局无歧义
        var total = raw.Length;
        var sigLen = (raw[V3HeaderLen] << 8) | raw[V3HeaderLen + 1];
        if (sigLen < MinSigLen || sigLen > MaxDerSigLen ||
            V3HeaderLen + 2 + sigLen + TagLen > total)
        {
            throw new ArgumentException("密文损坏");
        }

        var sigStart = V3HeaderLen + 2;
        var cipherStart = sigStart + sigLen;
        var cipherLen = total - cipherStart - TagLen;
        var cipherBytes = raw.AsSpan(cipherStart, cipherLen).ToArray();
        var tag = raw.AsSpan(cipherStart + cipherLen, TagLen).ToArray();
        var sig = raw.AsSpan(sigStart, sigLen).ToArray();
        var header = raw.AsSpan(0, V3HeaderLen);

        // 签名输入 = header || ciphertext || tag，不含 sigLen/sig
        var signInput = new byte[V3HeaderLen + cipherLen + TagLen];
        header.CopyTo(signInput);
        Buffer.BlockCopy(cipherBytes, 0, signInput, V3HeaderLen, cipherLen);
        Buffer.BlockCopy(tag, 0, signInput, V3HeaderLen + cipherLen, TagLen);

        // 先验签，再解密：签名无效时绝不接触明文
        try
        {
            using var verifier = ECDsa.Create();
            verifier.ImportSubjectPublicKeyInfo(senderBytes, out _);
            EnsureP256(verifier.ExportParameters(false).Curve);
            if (!verifier.VerifyData(signInput, sig, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
            {
                throw new InvalidOperationException();
            }
        }
        catch (Exception)
        {
            throw new ArgumentException("发送者签名无效：密文被篡改或伪造");
        }

        byte[] plainBytes;
        try
        {
            using var eph = ECDiffieHellman.Create();
            eph.ImportSubjectPublicKeyInfo(ephBytes, out _);
            EnsureP256(eph.ExportParameters(false).Curve);
            var shared = identity.KeyAgreement.DeriveRawSecretAgreement(eph.PublicKey);
            var key = HKDF.DeriveKey(HashAlgorithmName.SHA256, shared, 32, salt, HkdfInfoV3);
            plainBytes = new byte[cipherBytes.Length];
            using var aes = new AesGcm(key, TagLen);
            aes.Decrypt(nonce, cipherBytes, tag, plainBytes, header);
        }
        catch (Exception)
        {
            throw new ArgumentException("解密失败：密文损坏，或不是发给当前这把密钥的");
        }

        string plain;
        try
        {
            plain = StrictUtf8.GetString(plainBytes);
        }
        catch (DecoderFallbackException)
        {
            throw new ArgumentException("解密失败：明文不是有效的 UTF-8 文本");
        }
        return new DecryptResult(plain, Convert.ToBase64String(senderBytes), true);
    }

    private static DecryptResult DecryptV2(SessionIdentity identity, byte[] raw)
    {
        if (raw.Length < 3)
        {
            throw new ArgumentException("密文损坏");
        }
        var ephLen = (raw[1] << 8) | raw[2];
        var off = 3;
        if (ephLen <= 0 || off + ephLen + SaltLen + NonceLen + TagLen > raw.Length)
        {
            throw new ArgumentException("密文损坏");
        }
        var ephBytes = raw.AsSpan(off, ephLen).ToArray();
        off += ephLen;
        var salt = raw.AsSpan(off, SaltLen).ToArray();
        off += SaltLen;
        var nonce = raw.AsSpan(off, NonceLen).ToArray();
        off += NonceLen;
        var body = raw.AsSpan(off);
        var cipherLen = body.Length - TagLen;
        if (cipherLen < 0)
        {
            throw new ArgumentException("密文损坏");
        }
        var cipherBytes = body.Slice(0, cipherLen).ToArray();
        var tag = body.Slice(cipherLen, TagLen).ToArray();

        byte[] plainBytes;
        try
        {
            using var eph = ECDiffieHellman.Create();
            eph.ImportSubjectPublicKeyInfo(ephBytes, out _);
            EnsureP256(eph.ExportParameters(false).Curve);
            var shared = identity.KeyAgreement.DeriveRawSecretAgreement(eph.PublicKey);
            var key = HKDF.DeriveKey(HashAlgorithmName.SHA256, shared, 32, salt, HkdfInfoV2);
            plainBytes = new byte[cipherBytes.Length];
            using var aes = new AesGcm(key, TagLen);
            aes.Decrypt(nonce, cipherBytes, tag, plainBytes);
        }
        catch (Exception)
        {
            throw new ArgumentException("解密失败：密文损坏，或不是发给当前这把密钥的");
        }

        string plain;
        try
        {
            plain = StrictUtf8.GetString(plainBytes);
        }
        catch (DecoderFallbackException)
        {
            throw new ArgumentException("解密失败：明文不是有效的 UTF-8 文本");
        }
        return new DecryptResult(plain, null, false);
    }
}
