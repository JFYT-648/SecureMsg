namespace SecureMsgWin;

public sealed class AddContactForm : Form
{
    private readonly TextBox _nameBox = new() { Width = 320 };
    private readonly TextBox _pubBox = new()
    {
        Multiline = true,
        ScrollBars = ScrollBars.Vertical,
        Height = 110,
        Width = 320,
        Font = new Font("Consolas", 8.5F)
    };
    private readonly Label _msg = new() { AutoSize = true, ForeColor = Color.Firebrick };

    public string ContactName => _nameBox.Text.Trim();
    public string PublicKeyText => _pubBox.Text.Trim();

    public AddContactForm()
    {
        Text = "添加对方公钥";
        FormBorderStyle = FormBorderStyle.FixedDialog;
        StartPosition = FormStartPosition.CenterParent;
        MaximizeBox = false;
        MinimizeBox = false;
        ClientSize = new Size(360, 360);

        var y = 14;
        Controls.Add(new Label { Text = "备注名（可空）", AutoSize = true, Location = new Point(16, y) });
        y += 22;
        _nameBox.Location = new Point(16, y);
        Controls.Add(_nameBox);
        y += 34;

        Controls.Add(new Label
        {
            Text = "公钥（粘贴，或从二维码图片导入）",
            AutoSize = true,
            Location = new Point(16, y)
        });
        y += 22;
        _pubBox.Location = new Point(16, y);
        Controls.Add(_pubBox);
        y += 118;

        var fromImg = new Button
        {
            Text = "从二维码图片导入...",
            AutoSize = true,
            Location = new Point(16, y)
        };
        fromImg.Click += (_, _) => ImportImage();
        Controls.Add(fromImg);

        var fromClip = new Button
        {
            Text = "从剪贴板图片识别",
            AutoSize = true,
            Location = new Point(172, y)
        };
        fromClip.Click += (_, _) => ImportClipboard();
        Controls.Add(fromClip);
        y += 38;

        _msg.Location = new Point(16, y);
        Controls.Add(_msg);
        y += 28;

        var ok = new Button { Text = "确定", Location = new Point(166, y), Width = 82 };
        var cancel = new Button { Text = "取消", DialogResult = DialogResult.Cancel, Location = new Point(256, y), Width = 82 };
        ok.Click += (_, _) =>
        {
            var text = _pubBox.Text.Trim();
            if (text.Length == 0)
            {
                _msg.Text = "公钥不能为空";
                return;
            }
            try
            {
                using var k = Crypto.ImportPublicKey(text);
            }
            catch
            {
                _msg.Text = "公钥格式不对，检查是否复制完整";
                return;
            }
            DialogResult = DialogResult.OK;
        };
        Controls.Add(ok);
        Controls.Add(cancel);
        AcceptButton = ok;
        CancelButton = cancel;
    }

    private void ImportImage()
    {
        using var dlg = new OpenFileDialog
        {
            Filter = "图片|*.png;*.jpg;*.jpeg;*.bmp;*.gif|所有文件|*.*"
        };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;

        try
        {
            using var bmp = new Bitmap(dlg.FileName);
            var text = QrCodec.Decode(bmp);
            if (string.IsNullOrEmpty(text))
            {
                _msg.Text = "没识别到二维码";
                return;
            }
            _pubBox.Text = text;
            _msg.Text = "";
        }
        catch (Exception)
        {
            _msg.Text = "图片读取失败";
        }
    }

    private void ImportClipboard()
    {
        try
        {
            if (!Clipboard.ContainsImage())
            {
                _msg.Text = "剪贴板里没有图片";
                return;
            }
            using var img = Clipboard.GetImage();
            if (img == null)
            {
                _msg.Text = "剪贴板里没有图片";
                return;
            }
            using var bmp = new Bitmap(img);
            var text = QrCodec.Decode(bmp);
            if (string.IsNullOrEmpty(text))
            {
                _msg.Text = "没识别到二维码";
                return;
            }
            _pubBox.Text = text;
            _msg.Text = "";
        }
        catch (Exception)
        {
            _msg.Text = "识别失败";
        }
    }
}
