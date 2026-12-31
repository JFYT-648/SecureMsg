package com.securemsg

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material3.Card
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private data class HowToStep(
    val num: Int,
    val title: String,
    val desc: String,
    val mine: Boolean
)

private val howToSteps = listOf(
    HowToStep(1, "你：启动", "打开程序，自动生成一对新密钥（只存在内存里）", true),
    HowToStep(2, "你：给出公钥", "把公钥给对方：让对方扫二维码，或复制公钥文本发过去", true),
    HowToStep(3, "对方：启动", "对方也打开程序，生成自己的一对密钥", false),
    HowToStep(4, "对方：加密", "对方在「聊天」页点 ＋ 添加你的公钥，输入想说的话，点发送", false),
    HowToStep(5, "对方：发送密文", "对方把自动复制的密文贴到微信/QQ 发给你", false),
    HowToStep(6, "你：解密", "把密文粘贴进输入框，自动识别为对方消息并显示明文", true)
)

@Composable
fun HowToTab() {
    Column(
        Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp)
    ) {
        Text("使用流程", style = MaterialTheme.typography.titleMedium)
        Spacer(Modifier.height(2.dp))
        Text(
            "一次对话的六个步骤，先后顺序可以调换",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(Modifier.height(14.dp))

        howToSteps.forEachIndexed { index, step ->
            StepCard(step)
            if (index < howToSteps.lastIndex) {
                Box(
                    Modifier.fillMaxWidth().height(22.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        Icons.Default.KeyboardArrowDown,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.outline,
                        modifier = Modifier.size(18.dp)
                    )
                }
            }
        }

        Spacer(Modifier.height(18.dp))
        RulesCard()
    }
}

@Composable
private fun StepCard(step: HowToStep) {
    val container = if (step.mine) {
        MaterialTheme.colorScheme.primaryContainer
    } else {
        MaterialTheme.colorScheme.secondaryContainer
    }
    val onContainer = if (step.mine) {
        MaterialTheme.colorScheme.onPrimaryContainer
    } else {
        MaterialTheme.colorScheme.onSecondaryContainer
    }
    val badge = if (step.mine) {
        MaterialTheme.colorScheme.primary
    } else {
        MaterialTheme.colorScheme.secondary
    }

    Row(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(container)
            .padding(12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            Modifier
                .size(30.dp)
                .clip(CircleShape)
                .background(badge),
            contentAlignment = Alignment.Center
        ) {
            Text(
                step.num.toString(),
                color = MaterialTheme.colorScheme.onPrimary,
                fontWeight = FontWeight.Bold,
                fontSize = 14.sp
            )
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(
                step.title,
                style = MaterialTheme.typography.titleSmall,
                color = onContainer,
                fontWeight = FontWeight.Bold
            )
            Spacer(Modifier.height(2.dp))
            Text(
                step.desc,
                style = MaterialTheme.typography.bodySmall,
                color = onContainer
            )
        }
    }
}

@Composable
private fun RulesCard() {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp)) {
            Text("三条硬规则", style = MaterialTheme.typography.titleSmall)
            Spacer(Modifier.height(8.dp))
            RuleItem("1", "每轮都要重新交换公钥：程序每次启动都生成新密钥，上一轮的公钥已作废。")
            RuleItem("2", "双方必须同时在线：关掉程序私钥就没了，之后对方发来的密文解不开。")
            RuleItem("3", "消息带发送者签名：只有联系人公钥发来的消息才会被接受，伪造的消息会被拒绝。")
        }
    }
}

@Composable
private fun RuleItem(num: String, text: String) {
    Row(Modifier.padding(vertical = 4.dp)) {
        Text(
            "$num. ",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.primary,
            fontWeight = FontWeight.Bold
        )
        Text(
            text,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}
