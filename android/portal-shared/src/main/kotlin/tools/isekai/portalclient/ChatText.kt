package tools.isekai.portalclient

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * The prose of a reply: headings, lists, bold, italic and inline code, read
 * by [parseProse]. Press-and-hold Copy still gives the reply as the model
 * wrote it, markers included ([LongPressCopy]).
 */
@Composable
internal fun ReplyProse(text: String, streaming: Boolean) {
    val blocks = remember(text, streaming) { parseProse(text, streaming) }
    Column {
        blocks.forEachIndexed { i, block ->
            // Items of one list sit close together; everything else is apart.
            val tight = block is ProseBlock.Item && blocks.getOrNull(i - 1) is ProseBlock.Item
            val top = Modifier.padding(top = if (i == 0) 0.dp else if (tight) 4.dp else 10.dp)
            when (block) {
                is ProseBlock.Paragraph -> Body(block.content, top)
                is ProseBlock.Heading -> Text(
                    annotated(block.content),
                    style = when (block.level) {
                        1 -> MaterialTheme.typography.titleLarge
                        2 -> MaterialTheme.typography.titleMedium
                        else -> MaterialTheme.typography.titleSmall
                    },
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = top.semantics { heading() },
                )
                is ProseBlock.Item -> Row(
                    modifier = top.padding(start = (16 * block.depth).dp),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(
                        block.marker,
                        style = MaterialTheme.typography.bodyMedium,
                        color = IsekaiColors.TextMuted,
                        modifier = Modifier.widthIn(min = 14.dp),
                    )
                    Body(block.content, Modifier.weight(1f))
                }
                ProseBlock.Rule -> HorizontalDivider(
                    modifier = top.fillMaxWidth(),
                    color = MaterialTheme.colorScheme.outlineVariant,
                )
            }
        }
    }
}

@Composable
private fun Body(content: StyledText, modifier: Modifier) {
    Text(
        annotated(content),
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurface,
        modifier = modifier,
    )
}

// The code font runs wide, so it is set a little under the 14 sp body text.
private val InlineCode = SpanStyle(
    fontFamily = FontFamily.Monospace,
    fontSize = 12.5.sp,
    background = IsekaiColors.NavyLift,
)

private fun annotated(content: StyledText) = AnnotatedString(
    content.text,
    content.spans.map { span ->
        val style = when (span.style) {
            InlineStyle.Bold -> SpanStyle(fontWeight = FontWeight.Bold)
            InlineStyle.Italic -> SpanStyle(fontStyle = FontStyle.Italic)
            InlineStyle.Code -> InlineCode
        }
        AnnotatedString.Range(style, span.start, span.end)
    },
)
