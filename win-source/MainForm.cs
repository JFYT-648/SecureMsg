namespace SecureMsgWin;

public sealed class MainForm : Form
{
    private SessionIdentity _keyPair;

    private readonly PictureBox _qrBox = new()
    {
        Size = new Size(240, 240),
        SizeMode = PictureBoxSizeMode.Zoom,
        BackColor = Color.White
    };

    private readonly TextBox _pubBox = new()
    {
        Multiline = true,
        ReadOnly = true,
        ScrollBars = ScrollBars.Vertical,
        Font = new Font("Consolas", 8.5F),
        Dock = DockStyle.Fill
    };

    public MainForm()
    {
        _keyPair = SessionIdentity.Generate();

        Text = "SecureMsg";
        StartPosition = FormStartPosition.CenterScreen;
        ClientSize = new Size(480, 760);
        MinimumSize = new Size(440, 640);
        AutoScaleMode = AutoScaleMode.Font;
        BackColor = Color.FromArgb(245, 246, 248);

        var tabs = new TabControl { Dock = DockStyle.Fill };

        var chatPage = new TabPage("聊天");
        chatPage.Controls.Add(new ChatView(() => _keyPair) { Dock = DockStyle.Fill });
        tabs.TabPages.Add(chatPage);

        tabs.TabPages.Add(BuildKeyTab());

        var howToPage = new TabPage("如何使用");
        howToPage.Controls.Add(new HowToPanel { Dock = DockStyle.Fill });
        tabs.TabPages.Add(howToPage);

        Controls.Add(tabs);

        RefreshKeyUi();
    }

    private TabPage BuildKeyTab()
    {
        var page = new TabPage("密钥") { Padding = new Padding(12) };
        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 6,
            AutoScroll = true
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        for (var i = 0; i < 6; i++) layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles[2] = new RowStyle(SizeType.Absolute, 250);
        layout.RowStyles[3] = new RowStyle(SizeType.Absolute, 72);

        var title = new Label
        {
            Text = "本次会话的公钥",
            AutoSize = true,
            Font = new Font("Microsoft YaHei UI", 11F, FontStyle.Bold)
        };
        var hint = new Label
        {
            Text = "密钥只存在内存里，关闭程序即销毁，无法恢复",
            AutoSize = true,
            ForeColor = Color.Firebrick
        };

        var qrWrap = new Panel { Dock = DockStyle.Fill };
        _qrBox.Location = new Point(0, 0);
        qrWrap.Controls.Add(_qrBox);
        qrWrap.Resize += (_, _) =>
        {
            _qrBox.Left = Math.Max(0, (qrWrap.ClientSize.Width - _qrBox.Width) / 2);
            _qrBox.Top = Math.Max(0, (qrWrap.ClientSize.Height - _qrBox.Height) / 2);
        };

        var btnRow = new FlowLayoutPanel
        {
            AutoSize = true,
            Dock = DockStyle.Fill,
            WrapContents = false
        };
        var copyBtn = new Button { Text = "复制公钥", AutoSize = true };
        var regenBtn = new Button { Text = "重新生成", AutoSize = true };
        copyBtn.Click += async (_, _) => await CopyWithFeedback(copyBtn, _pubBox.Text);
        regenBtn.Click += (_, _) => Regenerate();
        btnRow.Controls.Add(copyBtn);
        btnRow.Controls.Add(regenBtn);

        var note = new Label
        {
            Text = "把公钥给对方（扫码或复制粘贴），对方用它加密后把密文发回给你。",
            AutoSize = true,
            ForeColor = Color.DimGray
        };

        layout.Controls.Add(title, 0, 0);
        layout.Controls.Add(hint, 0, 1);
        layout.Controls.Add(qrWrap, 0, 2);
        layout.Controls.Add(_pubBox, 0, 3);
        layout.Controls.Add(btnRow, 0, 4);
        layout.Controls.Add(note, 0, 5);

        page.Controls.Add(layout);
        return page;
    }

    private void RefreshKeyUi()
    {
        var pub = _keyPair.ExportPublicKey();
        _pubBox.Text = pub;
        var old = _qrBox.Image;
        _qrBox.Image = QrCodec.Generate(pub, 8);
        old?.Dispose();
    }

    private void Regenerate()
    {
        var answer = MessageBox.Show(
            this,
            "重新生成后旧公钥作废，正在传输的密文将无法解密。确定继续吗？",
            "SecureMsg",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Warning,
            MessageBoxDefaultButton.Button2);
        if (answer != DialogResult.Yes) return;

        var old = _keyPair;
        _keyPair = SessionIdentity.Generate();
        old.Dispose();
        RefreshKeyUi();
    }

    private async Task CopyWithFeedback(Button btn, string text)
    {
        if (string.IsNullOrEmpty(text)) return;
        if (!TrySetClipboard(text)) return;

        var old = btn.Text;
        btn.Text = "已复制";
        btn.Enabled = false;
        await Task.Delay(900);
        if (btn.IsDisposed) return;
        btn.Text = old;
        btn.Enabled = true;
    }

    private static bool TrySetClipboard(string text)
    {
        for (var attempt = 0; attempt < 2; attempt++)
        {
            try
            {
                Clipboard.SetDataObject(text, true);
                return true;
            }
            catch
            {
                if (attempt == 0) Thread.Sleep(30);
            }
        }
        return false;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _keyPair.Dispose();
            var img = _qrBox.Image;
            _qrBox.Image = null;
            img?.Dispose();
        }
        base.Dispose(disposing);
    }
}
