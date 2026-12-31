using System.Drawing.Drawing2D;
using System.Drawing.Text;

namespace SecureMsgWin;

/// <summary>「如何使用」页：自绘的六步流程卡片 + 三条规则。</summary>
public sealed class HowToPanel : Panel
{
    private sealed record Step(int Num, string Title, string Desc, bool Mine);

    private static readonly Step[] Steps =
    {
        new(1, "你：启动", "打开程序，自动生成一对新密钥（只存在内存里）", true),
        new(2, "你：给出公钥", "把公钥给对方：让对方扫二维码，或复制公钥文本发过去", true),
        new(3, "对方：启动", "对方也打开程序，生成自己的一对密钥", false),
        new(4, "对方：加密", "对方在「聊天」页点「添加公钥」，输入想说的话，点发送", false),
        new(5, "对方：发送密文", "对方把自动复制的密文贴到微信/QQ 发给你", false),
        new(6, "你：解密", "把密文粘贴进输入框，自动识别为对方消息并显示明文", true)
    };

    private const int PadX = 16;
    private const int CardH = 64;
    private const int Gap = 26;
    private const int TopH = 58;

    private readonly Font _titleFont = new("Microsoft YaHei UI", 9.5F, FontStyle.Bold);
    private readonly Font _descFont = new("Microsoft YaHei UI", 8.5F);
    private readonly Font _numFont = new("Microsoft YaHei UI", 10F, FontStyle.Bold);
    private readonly Font _headFont = new("Microsoft YaHei UI", 11F, FontStyle.Bold);
    private readonly Font _subFont = new("Microsoft YaHei UI", 8.5F);
    private readonly Font _ruleFont = new("Microsoft YaHei UI", 8.5F);

    public HowToPanel()
    {
        AutoScroll = true;
        DoubleBuffered = true;
        BackColor = SystemColors.Window;
        SetStyle(
            ControlStyles.OptimizedDoubleBuffer |
            ControlStyles.AllPaintingInWmPaint |
            ControlStyles.UserPaint |
            ControlStyles.ResizeRedraw,
            true);

        Resize += (_, _) => UpdateScroll();
        UpdateScroll();
    }

    private void UpdateScroll()
    {
        var total = TopH + Steps.Length * CardH + (Steps.Length - 1) * Gap + 190;
        AutoScrollMinSize = new Size(0, total);
        Invalidate();
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
        g.TranslateTransform(AutoScrollPosition.X, AutoScrollPosition.Y);

        var width = ClientSize.Width - PadX * 2 - (VerticalScroll.Visible ? SystemInformation.VerticalScrollBarWidth : 0);
        if (width < 100) width = 100;

        var y = 12;
        using (var brush = new SolidBrush(Color.FromArgb(20, 28, 40)))
        {
            g.DrawString("使用流程", _headFont, brush, PadX, y);
        }
        y += 26;
        using (var brush = new SolidBrush(Color.FromArgb(110, 120, 135)))
        {
            g.DrawString("一次对话的六个步骤，先后顺序可以调换", _subFont, brush, PadX, y);
        }
        y += 26;

        for (var i = 0; i < Steps.Length; i++)
        {
            DrawCard(g, Steps[i], PadX, y, width);
            y += CardH;
            if (i < Steps.Length - 1)
            {
                DrawArrow(g, PadX + width / 2, y + 3, y + Gap - 3);
                y += Gap;
            }
        }

        y += 20;
        DrawRules(g, PadX, y, width);
    }

    private void DrawCard(Graphics g, Step s, int x, int y, int w)
    {
        var bg = s.Mine ? Color.FromArgb(234, 241, 255) : Color.FromArgb(230, 247, 245);
        var border = s.Mine ? Color.FromArgb(199, 219, 255) : Color.FromArgb(191, 232, 226);
        var badge = s.Mine ? Color.FromArgb(64, 110, 220) : Color.FromArgb(24, 150, 140);

        using (var path = RoundedRect(new Rectangle(x, y, w, CardH), 10))
        using (var brush = new SolidBrush(bg))
        using (var pen = new Pen(border, 1f))
        {
            g.FillPath(brush, path);
            g.DrawPath(pen, path);
        }

        var cx = x + 34;
        var cy = y + CardH / 2;
        using (var brush = new SolidBrush(badge))
        {
            g.FillEllipse(brush, cx - 15, cy - 15, 30, 30);
        }
        using (var brush = new SolidBrush(Color.White))
        using (var sf = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center })
        {
            g.DrawString(s.Num.ToString(), _numFont, brush, new RectangleF(cx - 15, cy - 15, 30, 30), sf);
        }

        var textX = x + 62;
        using (var brush = new SolidBrush(Color.FromArgb(20, 28, 40)))
        {
            g.DrawString(s.Title, _titleFont, brush, textX, y + 14);
        }
        using (var brush = new SolidBrush(Color.FromArgb(70, 80, 95)))
        using (var sf = new StringFormat { Trimming = StringTrimming.EllipsisCharacter, FormatFlags = StringFormatFlags.NoWrap })
        {
            g.DrawString(s.Desc, _descFont, brush, new RectangleF(textX, y + 36, w - 62 - 14, 22), sf);
        }
    }

    private static void DrawArrow(Graphics g, int cx, int y1, int y2)
    {
        using var pen = new Pen(Color.FromArgb(150, 160, 175), 1.5f) { EndCap = LineCap.ArrowAnchor };
        g.DrawLine(pen, cx, y1, cx, y2);
    }

    private void DrawRules(Graphics g, int x, int y, int w)
    {
        using (var brush = new SolidBrush(Color.FromArgb(20, 28, 40)))
        {
            g.DrawString("三条硬规则", _titleFont, brush, x, y);
        }
        y += 24;

        var rules = new[]
        {
            "每轮都要重新交换公钥：程序每次启动都生成新密钥，上一轮的公钥已作废。",
            "消息带发送者签名：伪造或篡改的消息会被拒绝，发送者公钥不在联系人列表里的消息也不会显示。",
            "双方必须同时在线：关掉程序私钥就没了，之后对方发来的密文解不开。"
        };

        for (var i = 0; i < rules.Length; i++)
        {
            var text = $"{i + 1}. {rules[i]}";
            TextRenderer.DrawText(
                g, text, _ruleFont,
                new Rectangle(x, y, w, 42),
                Color.FromArgb(70, 80, 95),
                TextFormatFlags.WordBreak | TextFormatFlags.NoPadding);
            y += 40;
        }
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
}
