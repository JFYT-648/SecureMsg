using System.Drawing;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Forms;

namespace SecureMsgWin;

/// <summary>把基础 Markdown 渲染进 RichTextBox：标题、粗体、斜体、行内代码、代码块、列表、引用。</summary>
public static class MarkdownRenderer
{
    private sealed record Block(string Kind, int Level, string Text);

    // 字体缓存：同一 (字体族, 字号, 字形) 只创建一次，避免每次渲染泄漏 Font
    private static readonly Dictionary<(string Family, float Size, FontStyle Style), Font> FontCache = new();
    private static readonly object FontLock = new();

    private static Font GetFont(string family, float size, FontStyle style)
    {
        var key = (family, size, style);
        lock (FontLock)
        {
            if (!FontCache.TryGetValue(key, out var font))
            {
                font = new Font(family, size, style);
                FontCache[key] = font;
            }
            return font;
        }
    }

    public static void Render(RichTextBox rtb, string md)
    {
        rtb.Clear();
        var baseFamily = rtb.Font.FontFamily.Name;
        var blocks = Parse(md);
        var first = true;
        foreach (var b in blocks)
        {
            if (!first) rtb.AppendText("\n");
            first = false;
            switch (b.Kind)
            {
                case "h":
                    var size = b.Level == 1 ? rtb.Font.Size + 4 : b.Level == 2 ? rtb.Font.Size + 2 : rtb.Font.Size + 1;
                    AppendInline(rtb, b.Text, GetFont(baseFamily, size, FontStyle.Bold), Color.Empty);
                    break;
                case "code":
                    rtb.SelectionFont = GetFont("Consolas", 9F, FontStyle.Regular);
                    rtb.SelectionBackColor = Color.FromArgb(232, 232, 232);
                    rtb.SelectionColor = rtb.ForeColor;
                    rtb.AppendText(b.Text);
                    rtb.SelectionBackColor = rtb.BackColor;
                    break;
                case "quote":
                    AppendInline(rtb, b.Text, rtb.Font, Color.FromArgb(110, 110, 110));
                    break;
                case "li":
                    rtb.SelectionFont = rtb.Font;
                    rtb.SelectionColor = rtb.ForeColor;
                    rtb.AppendText(b.Text);
                    break;
                default:
                    AppendInline(rtb, b.Text, rtb.Font, Color.Empty);
                    break;
            }
        }
        rtb.SelectionStart = 0;
        rtb.SelectionLength = 0;
    }

    private static List<Block> Parse(string md)
    {
        var lines = md.Replace("\r\n", "\n").Split('\n');
        var blocks = new List<Block>();
        var para = new StringBuilder();

        void FlushPara()
        {
            if (para.Length > 0)
            {
                blocks.Add(new Block("p", 0, para.ToString().Trim()));
                para.Clear();
            }
        }

        var i = 0;
        while (i < lines.Length)
        {
            var t = lines[i].Trim();
            if (t.StartsWith("```"))
            {
                FlushPara();
                var sb = new StringBuilder();
                i++;
                while (i < lines.Length && !lines[i].Trim().StartsWith("```"))
                {
                    sb.AppendLine(lines[i]);
                    i++;
                }
                i++;
                blocks.Add(new Block("code", 0, sb.ToString().TrimEnd('\n')));
            }
            else if (t.Length == 0)
            {
                FlushPara();
                i++;
            }
            else if (t.StartsWith("#"))
            {
                FlushPara();
                var level = 0;
                while (level < t.Length && t[level] == '#') level++;
                if (level >= 1 && level <= 6 && level < t.Length)
                {
                    blocks.Add(new Block("h", level, t.Substring(level).Trim()));
                }
                else
                {
                    para.AppendLine(t);
                }
                i++;
            }
            else if (t.StartsWith(">"))
            {
                FlushPara();
                blocks.Add(new Block("quote", 0, t.Substring(1).Trim()));
                i++;
            }
            else if (t.StartsWith("- ") || t.StartsWith("* "))
            {
                FlushPara();
                blocks.Add(new Block("li", 0, "• " + t.Substring(2).Trim()));
                i++;
            }
            else if (Regex.IsMatch(t, @"^\d+\.\s+"))
            {
                FlushPara();
                blocks.Add(new Block("li", 0, t));
                i++;
            }
            else
            {
                para.AppendLine(t);
                i++;
            }
        }
        FlushPara();
        return blocks;
    }

    private static void AppendInline(RichTextBox rtb, string text, Font baseFont, Color color)
    {
        var i = 0;
        var n = text.Length;
        var buf = new StringBuilder();

        void Flush()
        {
            if (buf.Length == 0) return;
            rtb.SelectionFont = baseFont;
            rtb.SelectionColor = color.IsEmpty ? rtb.ForeColor : color;
            rtb.AppendText(buf.ToString());
            buf.Clear();
        }

        while (i < n)
        {
            if (i + 1 < n && text[i] == '*' && text[i + 1] == '*')
            {
                var end = text.IndexOf("**", i + 2, StringComparison.Ordinal);
                if (end > i + 2)
                {
                    Flush();
                    rtb.SelectionFont = GetFont(baseFont.FontFamily.Name, baseFont.Size, FontStyle.Bold);
                    rtb.SelectionColor = color.IsEmpty ? rtb.ForeColor : color;
                    rtb.AppendText(text.Substring(i + 2, end - i - 2));
                    i = end + 2;
                    continue;
                }
            }
            if (text[i] == '`')
            {
                var end = text.IndexOf('`', i + 1);
                if (end > i + 1)
                {
                    Flush();
                    rtb.SelectionFont = GetFont("Consolas", Math.Max(8F, baseFont.Size - 0.5F), FontStyle.Regular);
                    rtb.SelectionBackColor = Color.FromArgb(228, 228, 228);
                    rtb.AppendText(text.Substring(i + 1, end - i - 1));
                    rtb.SelectionBackColor = rtb.BackColor;
                    i = end + 1;
                    continue;
                }
            }
            if (text[i] == '*')
            {
                var end = text.IndexOf('*', i + 1);
                if (end > i + 1)
                {
                    Flush();
                    rtb.SelectionFont = GetFont(baseFont.FontFamily.Name, baseFont.Size, FontStyle.Italic);
                    rtb.SelectionColor = color.IsEmpty ? rtb.ForeColor : color;
                    rtb.AppendText(text.Substring(i + 1, end - i - 1));
                    i = end + 1;
                    continue;
                }
            }
            buf.Append(text[i]);
            i++;
        }
        Flush();
    }
}
