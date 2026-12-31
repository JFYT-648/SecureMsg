using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

namespace SecureMsgWin;

/// <summary>一条消息的气泡：圆角背景 + Markdown 文本 + 时间 + 未验证标签 + 复制密文链接（密文不显示）。</summary>
public sealed class Bubble : Panel
{
    // 全局共享字体：避免每条消息 new Font 造成 GDI 句柄泄漏
    private static readonly Font BaseFont = new("Microsoft YaHei UI", 9.5F);
    private static readonly Font TimeFont = new("Microsoft YaHei UI", 7.5F);
    private static readonly Font LinkFont = new("Microsoft YaHei UI", 8.5F);
    private static readonly Font TagFont = new("Microsoft YaHei UI", 7.5F);

    private readonly Color _bg;
    private readonly RichTextBox _rtb;
    private readonly Label _timeLabel;
    private readonly Label? _unverifiedLabel;
    private readonly LinkLabel? _copyLink;
    private int _maxWidth = 360;

    public Bubble(bool isMe, string text, string? cipher, DateTime time, bool verified, Action<string> onCopy)
    {
        _bg = isMe ? Color.FromArgb(222, 234, 255) : Color.FromArgb(244, 245, 247);
        Width = _maxWidth;
        Padding = new Padding(12, 10, 12, 10);
        BackColor = Color.FromArgb(245, 246, 248);
        SetStyle(
            ControlStyles.UserPaint |
            ControlStyles.AllPaintingInWmPaint |
            ControlStyles.OptimizedDoubleBuffer |
            ControlStyles.ResizeRedraw,
            true);

        _rtb = new RichTextBox
        {
            ReadOnly = true,
            BorderStyle = BorderStyle.None,
            BackColor = _bg,
            ScrollBars = RichTextBoxScrollBars.None,
            DetectUrls = false,
            WordWrap = true,
            Width = Width - Padding.Horizontal,
            Location = new Point(Padding.Left, Padding.Top),
            Font = BaseFont,
            TabStop = false,
            ShortcutsEnabled = true
        };
        MarkdownRenderer.Render(_rtb, text);
        Controls.Add(_rtb);

        _timeLabel = new Label
        {
            Text = time.ToString("HH:mm"),
            AutoSize = true,
            ForeColor = Color.FromArgb(150, 156, 166),
            Font = TimeFont
        };
        Controls.Add(_timeLabel);

        if (!verified)
        {
            _unverifiedLabel = new Label
            {
                Text = "未验证发送者",
                AutoSize = true,
                ForeColor = Color.FromArgb(176, 122, 52),
                Font = TagFont
            };
            Controls.Add(_unverifiedLabel);
        }

        if (isMe && cipher != null)
        {
            _copyLink = new LinkLabel
            {
                Text = "复制密文",
                AutoSize = true,
                LinkColor = Color.FromArgb(40, 90, 200),
                Font = LinkFont,
                LinkBehavior = LinkBehavior.HoverUnderline
            };
            _copyLink.LinkClicked += (_, _) => onCopy(cipher);
            Controls.Add(_copyLink);
        }

        LayoutBubble();
    }

    /// <summary>设置气泡最大宽度并重新测量高度（窗口宽度变化时由 MessageList 调用）。</summary>
    public void SetMaxWidth(int maxWidth)
    {
        if (maxWidth < 100) maxWidth = 100;
        if (maxWidth == _maxWidth && Width == maxWidth) return;
        _maxWidth = maxWidth;
        Width = maxWidth;
        LayoutBubble();
    }

    private void LayoutBubble()
    {
        _rtb.Width = Math.Max(40, Width - Padding.Horizontal);
        _rtb.Left = Padding.Left;
        _rtb.Top = Padding.Top;
        var h = MeasureHeight(_rtb);
        _rtb.Height = h;

        var y = Padding.Top + h + 6;
        _timeLabel.Location = new Point(Padding.Left, y + 1);
        if (_copyLink != null)
        {
            _copyLink.Location = new Point(Padding.Left + 44, y - 1);
        }

        var extra = 0;
        if (_unverifiedLabel != null)
        {
            // 单独一行显示“未验证发送者”，并相应增加气泡高度
            _unverifiedLabel.Location = new Point(Padding.Left, y + 16);
            extra = 16;
        }
        Height = y + 20 + extra + Padding.Bottom;
        Invalidate();
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.Clear(Parent?.BackColor ?? BackColor);

        using var path = RoundedRect(new Rectangle(0, 0, Width - 1, Height - 1), 12);
        using var brush = new SolidBrush(_bg);
        g.FillPath(brush, path);
    }

    private static GraphicsPath RoundedRect(Rectangle r, int radius)
    {
        var d = radius * 2;
        var path = new GraphicsPath();
        path.AddArc(r.X, r.Y, d, d, 180, 90);
        path.AddArc(r.Right - d, r.Y, d, d, 270, 90);
        path.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
        path.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
        path.CloseFigure();
        return path;
    }

    private static int MeasureHeight(RichTextBox rtb)
    {
        try
        {
            rtb.CreateControl();
            rtb.Height = 1000;
            rtb.Refresh();
            if (rtb.TextLength == 0) return 22;
            var last = rtb.TextLength - 1;
            var pos = rtb.GetPositionFromCharIndex(last);
            // 最后一行可能是大字号标题，用最后一个字符的实际字体高度，避免裁切
            rtb.Select(last, 1);
            var lastFont = rtb.SelectionFont ?? rtb.Font;
            rtb.Select(0, 0);
            return Math.Max(22, pos.Y + lastFont.Height + 10);
        }
        catch
        {
            return 60;
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _rtb.Dispose();
        }
        base.Dispose(disposing);
    }
}

/// <summary>消息列表：垂直排列气泡，己方靠右、对方靠左，宽度自适应，自动滚动到底部。</summary>
public sealed class MessageList : Panel
{
    private readonly List<Bubble> _items = new();

    public MessageList()
    {
        AutoScroll = true;
        DoubleBuffered = true;
        BackColor = Color.FromArgb(245, 246, 248);
    }

    public void AddBubble(Bubble bubble, bool right)
    {
        bubble.Tag = right;
        _items.Add(bubble);
        Controls.Add(bubble);
        Relayout();
        ScrollControlIntoView(bubble);
    }

    public void ClearAll()
    {
        foreach (var c in _items)
        {
            Controls.Remove(c);
            c.Dispose();
        }
        _items.Clear();
        AutoScrollMinSize = Size.Empty;
        Relayout();
    }

    protected override void OnResize(EventArgs e)
    {
        base.OnResize(e);
        Relayout();
    }

    private int MaxBubbleWidth()
    {
        var w = Math.Min(360, ClientSize.Width - 24);
        return Math.Max(220, w);
    }

    private void Relayout()
    {
        if (_items.Count == 0)
        {
            AutoScrollMinSize = Size.Empty;
            return;
        }
        var width = ClientSize.Width - 12;
        if (width < 100) width = 100;
        var maxW = MaxBubbleWidth();
        var y = 8;
        foreach (var c in _items)
        {
            c.SetMaxWidth(maxW);
            var right = c.Tag is bool b && b;
            c.Left = right ? Math.Max(0, width - c.Width) : 0;
            c.Top = y;
            y += c.Height + 8;
        }
        AutoScrollMinSize = new Size(0, y + 8);
    }
}
