using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace SecureMsgWin;

/// <summary>聊天式界面：顶部选对话对象，中间气泡，底部输入发送，粘贴密文自动识别。</summary>
public sealed class ChatView : UserControl
{
    private sealed record Contact(string Name, string PubB64, string Fingerprint);
    private sealed record Msg(bool FromMe, string Text, string? Cipher, DateTime Time, string ContactFp, bool Verified);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, string lParam);
    private const int EM_SETCUEBANNER = 0x1501;
    private const int AutoDecryptDelayMs = 150;

    private readonly Func<SessionIdentity> _keyProvider;
    private readonly List<Contact> _contacts = new();
    private readonly List<Msg> _messages = new();
    private readonly System.Windows.Forms.Timer _decryptTimer = new() { Interval = AutoDecryptDelayMs };
    private bool _decrypting;
    private string? _pendingDecryptText;
    private bool _rebuildingList;

    private readonly ComboBox _contactBox = new()
    {
        DropDownStyle = ComboBoxStyle.DropDownList,
        Width = 210
    };
    private readonly Button _addBtn = new() { Text = "添加公钥", AutoSize = true };
    private readonly Button _delBtn = new() { Text = "删除", AutoSize = true };
    private readonly MessageList _list = new() { Dock = DockStyle.Fill };
    private readonly TextBox _input = new()
    {
        Multiline = true,
        Height = 56,
        Dock = DockStyle.Fill,
        ScrollBars = ScrollBars.Vertical
    };
    private readonly Button _sendBtn = new() { Text = "发送", AutoSize = true };
    private readonly Label _hint = new()
    {
        Text = "粘贴收到的密文会自动识别为对方消息",
        AutoSize = true,
        ForeColor = Color.FromArgb(130, 138, 150)
    };
    private readonly Label _error = new() { AutoSize = true, ForeColor = Color.Firebrick };

    public ChatView(Func<SessionIdentity> keyProvider)
    {
        _keyProvider = keyProvider;
        BackColor = Color.FromArgb(245, 246, 248);

        var top = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            WrapContents = false,
            BackColor = Color.White,
            Padding = new Padding(10, 9, 10, 9)
        };
        top.Controls.Add(new Label
        {
            Text = "对话对象",
            AutoSize = true,
            ForeColor = Color.FromArgb(90, 96, 108),
            Padding = new Padding(0, 6, 2, 0)
        });
        top.Controls.Add(_contactBox);
        top.Controls.Add(_addBtn);
        top.Controls.Add(_delBtn);

        var bottom = new TableLayoutPanel
        {
            Dock = DockStyle.Bottom,
            AutoSize = true,
            ColumnCount = 2,
            RowCount = 3,
            BackColor = Color.White,
            Padding = new Padding(10, 8, 10, 8)
        };
        bottom.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        bottom.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        bottom.RowStyles.Add(new RowStyle(SizeType.Absolute, 60));
        bottom.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        bottom.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        bottom.Controls.Add(_input, 0, 0);
        bottom.Controls.Add(_sendBtn, 1, 0);
        bottom.Controls.Add(_hint, 0, 1);
        bottom.Controls.Add(_error, 0, 2);

        Controls.Add(_list);
        Controls.Add(bottom);
        Controls.Add(top);

        _addBtn.Click += (_, _) => AddContact();
        _delBtn.Click += (_, _) => RemoveContact();
        _sendBtn.Click += (_, _) => Send();
        _sendBtn.Enabled = false;

        _contactBox.SelectedIndexChanged += (_, _) => RebuildList();
        _decryptTimer.Tick += (_, _) =>
        {
            _decryptTimer.Stop();
            StartAutoDecrypt();
        };

        _input.HandleCreated += (_, _) =>
            SendMessage(_input.Handle, EM_SETCUEBANNER, (IntPtr)1, "输入明文，支持 Markdown，Ctrl+Enter 发送");
        _input.TextChanged += (_, _) =>
        {
            _sendBtn.Enabled = !string.IsNullOrWhiteSpace(_input.Text);
            // 去抖：停止输入约 150ms 后再尝试自动解密
            _decryptTimer.Stop();
            if (!IsDisposed) _decryptTimer.Start();
        };
        _input.KeyDown += (_, e) =>
        {
            if (e.Control && e.KeyCode == Keys.Enter)
            {
                e.SuppressKeyPress = true;
                if (_sendBtn.Enabled) Send();
            }
        };
    }

    private Contact? CurrentContact
    {
        get
        {
            var idx = _contactBox.SelectedIndex;
            return idx >= 0 && idx < _contacts.Count ? _contacts[idx] : null;
        }
    }

    private static string DefaultName(string pubB64)
    {
        var s = pubB64.TrimEnd('=');
        return s.Length <= 8 ? s : s.Substring(s.Length - 8);
    }

    private void AddContact()
    {
        using var dlg = new AddContactForm();
        if (dlg.ShowDialog(this) != DialogResult.OK) return;

        try
        {
            using var k = Crypto.ImportPublicKey(dlg.PublicKeyText);
            var normalized = Crypto.ExportPublicKey(k);
            var fp = Crypto.Fingerprint(k);
            // 用规范化后的完整公钥判重，避免截断指纹碰撞
            if (_contacts.Any(c => c.PubB64 == normalized))
            {
                MessageBox.Show(this, "这个公钥已经在列表里了", "SecureMsg",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            var name = string.IsNullOrWhiteSpace(dlg.ContactName) ? DefaultName(normalized) : dlg.ContactName;
            _contacts.Add(new Contact(name, normalized, fp));
            _contactBox.Items.Add(name);
            _contactBox.SelectedIndex = _contacts.Count - 1;
        }
        catch (Exception)
        {
            MessageBox.Show(this, "公钥格式不对，检查是否复制完整", "SecureMsg",
                MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private void RemoveContact()
    {
        var idx = _contactBox.SelectedIndex;
        if (idx < 0 || idx >= _contacts.Count) return;

        var contact = _contacts[idx];
        var answer = MessageBox.Show(
            this,
            $"确定删除联系人「{contact.Name}」吗？",
            "SecureMsg",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Question,
            MessageBoxDefaultButton.Button2);
        if (answer != DialogResult.Yes) return;

        _contacts.RemoveAt(idx);
        _contactBox.Items.RemoveAt(idx);
        if (_contacts.Count > 0)
        {
            _contactBox.SelectedIndex = Math.Min(idx, _contacts.Count - 1);
        }
        else
        {
            _contactBox.SelectedIndex = -1;
        }
        RebuildList();
    }

    private void Send()
    {
        var contact = CurrentContact;
        if (contact == null)
        {
            SetError("先添加并选择对方的公钥");
            return;
        }
        if (string.IsNullOrWhiteSpace(_input.Text))
        {
            SetError("内容为空");
            return;
        }

        try
        {
            using var pub = Crypto.ImportPublicKey(contact.PubB64);
            var cipher = Crypto.Encrypt(pub, _keyProvider(), _input.Text);
            var msg = new Msg(true, _input.Text, cipher, DateTime.Now, contact.Fingerprint, true);
            _messages.Add(msg);
            AddBubbleToView(msg);
            try
            {
                Clipboard.SetDataObject(cipher, true);
            }
            catch
            {
            }
            _input.Clear();
            SetError("");
            _input.Focus();
        }
        catch (Exception ex)
        {
            SetError(ex.Message);
        }
    }

    /// <summary>只有长度足够且（去掉空白后）形如 Base64 / ENC1: 前缀的文本才尝试自动解密。</summary>
    private static bool LooksLikeCipher(string text)
    {
        if (text.Length < 200) return false;
        var body = text.StartsWith(Crypto.Prefix, StringComparison.Ordinal)
            ? text.Substring(Crypto.Prefix.Length)
            : text;
        var hasBase64Char = false;
        foreach (var ch in body)
        {
            if (char.IsWhiteSpace(ch)) continue;
            var ok = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                     (ch >= '0' && ch <= '9') || ch == '+' || ch == '/' || ch == '=';
            if (!ok) return false;
            hasBase64Char = true;
        }
        return hasBase64Char;
    }

    private void StartAutoDecrypt()
    {
        if (IsDisposed) return;
        var text = _input.Text.Trim();
        if (!LooksLikeCipher(text)) return;

        if (_decrypting)
        {
            _pendingDecryptText = text;
            return;
        }
        _decrypting = true;
        var identity = _keyProvider();
        Task.Run(() =>
        {
            DecryptResult? result = null;
            try
            {
                result = Crypto.Decrypt(identity, text);
            }
            catch
            {
                result = null;
            }
            try
            {
                if (IsDisposed || !IsHandleCreated) return;
                BeginInvoke(new Action(() => OnAutoDecryptDone(text, result)));
            }
            catch (ObjectDisposedException)
            {
            }
            catch (InvalidOperationException)
            {
            }
        });
    }

    private void OnAutoDecryptDone(string text, DecryptResult? result)
    {
        _decrypting = false;
        if (IsDisposed) return;

        // 解不开就静默，继续当普通输入
        if (result == null)
        {
            TryRestartPending();
            return;
        }
        // 解密期间用户已改动输入，放弃这次结果
        if (_input.Text.Trim() != text)
        {
            TryRestartPending();
            return;
        }

        if (result.Verified && result.SenderPubB64 != null)
        {
            var fp = Crypto.Fingerprint(result.SenderPubB64);
            var idx = _contacts.FindIndex(c => c.Fingerprint == fp);
            if (idx < 0)
            {
                SetError("发送者公钥不在联系人列表，已拒绝该消息");
                TryRestartPending();
                return;
            }
            var contact = _contacts[idx];
            if (_contactBox.SelectedIndex != idx)
            {
                _contactBox.SelectedIndex = idx; // 触发 RebuildList
            }
            var msg = new Msg(false, result.Plaintext, null, DateTime.Now, contact.Fingerprint, true);
            _messages.Add(msg);
            AddBubbleToView(msg);
            _input.Clear();
            SetError("");
        }
        else
        {
            // v2 兼容密文：无发送者信息，归属当前选中的联系人并标注未验证
            var contact = CurrentContact;
            if (contact == null)
            {
                SetError("先添加并选择对方的公钥");
                TryRestartPending();
                return;
            }
            var msg = new Msg(false, result.Plaintext, null, DateTime.Now, contact.Fingerprint, false);
            _messages.Add(msg);
            AddBubbleToView(msg);
            _input.Clear();
            SetError("");
        }
        TryRestartPending();
    }

    private void TryRestartPending()
    {
        var pending = _pendingDecryptText;
        _pendingDecryptText = null;
        if (pending == null || IsDisposed) return;
        if (_input.Text.Trim() != pending || !LooksLikeCipher(pending)) return;
        _decryptTimer.Stop();
        _decryptTimer.Start();
    }

    private void RebuildList()
    {
        if (_rebuildingList) return;
        _rebuildingList = true;
        try
        {
            _list.ClearAll();
            var fp = CurrentContact?.Fingerprint;
            if (fp == null) return;
            foreach (var m in _messages)
            {
                if (m.ContactFp == fp) AddBubbleToView(m);
            }
        }
        finally
        {
            _rebuildingList = false;
        }
    }

    private void AddBubbleToView(Msg msg)
    {
        var bubble = new Bubble(msg.FromMe, msg.Text, msg.Cipher, msg.Time, msg.Verified, c =>
        {
            try
            {
                Clipboard.SetDataObject(c, true);
            }
            catch
            {
            }
        });
        _list.AddBubble(bubble, msg.FromMe);
    }

    private void SetError(string msg) => _error.Text = msg;

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _decryptTimer.Stop();
            _decryptTimer.Dispose();
        }
        base.Dispose(disposing);
    }
}
