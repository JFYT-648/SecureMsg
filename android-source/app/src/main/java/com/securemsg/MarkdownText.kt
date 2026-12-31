package com.securemsg

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private sealed interface MdBlock {
    data class Heading(val level: Int, val text: String) : MdBlock
    data class Paragraph(val text: String) : MdBlock
    data class Code(val code: String) : MdBlock
    data class Quote(val text: String) : MdBlock
    data class ListItem(val marker: String, val text: String) : MdBlock
}

private val orderedList = Regex("^(\\d+)\\.\\s+(.*)$")

private fun parseBlocks(src: String): List<MdBlock> {
    val lines = src.replace("\r\n", "\n").split("\n")
    val blocks = mutableListOf<MdBlock>()
    val para = StringBuilder()

    fun flushPara() {
        if (para.isNotEmpty()) {
            blocks.add(MdBlock.Paragraph(para.toString().trim()))
            para.clear()
        }
    }

    var i = 0
    while (i < lines.size) {
        val line = lines[i]
        val t = line.trim()
        when {
            t.startsWith("```") -> {
                flushPara()
                val code = StringBuilder()
                i++
                while (i < lines.size && !lines[i].trim().startsWith("```")) {
                    code.append(lines[i]).append("\n")
                    i++
                }
                i++
                blocks.add(MdBlock.Code(code.toString().trimEnd('\n')))
            }
            t.isEmpty() -> {
                flushPara()
                i++
            }
            t.startsWith("#") -> {
                flushPara()
                var level = 0
                while (level < t.length && t[level] == '#') level++
                if (level in 1..6 && level < t.length) {
                    blocks.add(MdBlock.Heading(level, t.substring(level).trim()))
                } else {
                    para.append(t).append("\n")
                }
                i++
            }
            t.startsWith(">") -> {
                flushPara()
                blocks.add(MdBlock.Quote(t.removePrefix(">").trim()))
                i++
            }
            t.startsWith("- ") || t.startsWith("* ") -> {
                flushPara()
                blocks.add(MdBlock.ListItem("•", t.substring(2).trim()))
                i++
            }
            orderedList.matches(t) -> {
                flushPara()
                val m = orderedList.find(t)!!
                blocks.add(MdBlock.ListItem(m.groupValues[1] + ".", m.groupValues[2]))
                i++
            }
            else -> {
                para.append(t).append("\n")
                i++
            }
        }
    }
    flushPara()
    return blocks
}

private fun inline(text: String, codeBg: Color, linkColor: Color): AnnotatedString =
    buildAnnotatedString {
        var i = 0
        val n = text.length
        while (i < n) {
            when {
                text.startsWith("**", i) -> {
                    val end = text.indexOf("**", i + 2)
                    if (end > i + 2) {
                        withStyle(SpanStyle(fontWeight = FontWeight.Bold)) {
                            append(text.substring(i + 2, end))
                        }
                        i = end + 2
                    } else {
                        append(text[i]); i++
                    }
                }
                text.startsWith("~~", i) -> {
                    val end = text.indexOf("~~", i + 2)
                    if (end > i + 2) {
                        withStyle(SpanStyle(textDecoration = TextDecoration.LineThrough)) {
                            append(text.substring(i + 2, end))
                        }
                        i = end + 2
                    } else {
                        append(text[i]); i++
                    }
                }
                text[i] == '`' -> {
                    val end = text.indexOf('`', i + 1)
                    if (end > i + 1) {
                        withStyle(SpanStyle(fontFamily = FontFamily.Monospace, background = codeBg)) {
                            append(text.substring(i + 1, end))
                        }
                        i = end + 1
                    } else {
                        append(text[i]); i++
                    }
                }
                text[i] == '*' -> {
                    val end = text.indexOf('*', i + 1)
                    if (end > i + 1) {
                        withStyle(SpanStyle(fontStyle = FontStyle.Italic)) {
                            append(text.substring(i + 1, end))
                        }
                        i = end + 1
                    } else {
                        append(text[i]); i++
                    }
                }
                text[i] == '[' -> {
                    val close = text.indexOf(']', i)
                    if (close > i && close + 1 < n && text[close + 1] == '(') {
                        val closeParen = text.indexOf(')', close + 1)
                        if (closeParen > close) {
                            withStyle(SpanStyle(color = linkColor, textDecoration = TextDecoration.Underline)) {
                                append(text.substring(i + 1, close))
                            }
                            i = closeParen + 1
                        } else {
                            append(text[i]); i++
                        }
                    } else {
                        append(text[i]); i++
                    }
                }
                else -> {
                    append(text[i]); i++
                }
            }
        }
    }

@Composable
fun MarkdownText(
    text: String,
    modifier: Modifier = Modifier,
    color: Color = MaterialTheme.colorScheme.onSurface,
    codeBg: Color = MaterialTheme.colorScheme.surfaceVariant,
    linkColor: Color = MaterialTheme.colorScheme.primary
) {
    val blocks = remember(text) { parseBlocks(text) }
    Column(modifier) {
        blocks.forEachIndexed { index, block ->
            if (index > 0) Spacer(Modifier.height(6.dp))
            when (block) {
                is MdBlock.Heading -> {
                    val size = when (block.level) {
                        1 -> 18.sp
                        2 -> 16.sp
                        3 -> 15.sp
                        else -> 14.sp
                    }
                    Text(
                        inline(block.text, codeBg, linkColor),
                        color = color,
                        fontSize = size,
                        fontWeight = FontWeight.Bold
                    )
                }
                is MdBlock.Paragraph -> {
                    Text(
                        inline(block.text, codeBg, linkColor),
                        color = color,
                        fontSize = 14.sp,
                        lineHeight = 20.sp
                    )
                }
                is MdBlock.Code -> {
                    Surface(color = codeBg, shape = RoundedCornerShape(6.dp)) {
                        Text(
                            block.code,
                            color = color,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 12.sp,
                            modifier = Modifier.fillMaxWidth().padding(8.dp)
                        )
                    }
                }
                is MdBlock.Quote -> {
                    Row(Modifier.height(IntrinsicSize.Min)) {
                        Box(
                            Modifier
                                .width(3.dp)
                                .fillMaxHeight()
                                .background(MaterialTheme.colorScheme.outline)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            inline(block.text, codeBg, linkColor),
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            fontSize = 14.sp,
                            lineHeight = 20.sp
                        )
                    }
                }
                is MdBlock.ListItem -> {
                    Row {
                        Text(block.marker, color = color, fontSize = 14.sp, modifier = Modifier.width(18.dp))
                        Text(
                            inline(block.text, codeBg, linkColor),
                            color = color,
                            fontSize = 14.sp,
                            lineHeight = 20.sp
                        )
                    }
                }
            }
        }
    }
}
