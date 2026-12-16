package tools.isekai.cameraclient

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp

/**
 * Draws the privacy policy's Markdown as text people can read: headings,
 * paragraphs, lists and tables, with **bold**, `code` and links inside them.
 *
 * Not a Markdown library, on purpose. The policy (`docs/privacy-policy.*.md`,
 * compiled into the Rust core) is the only input, and it uses only these
 * pieces, so a small reader keeps the app free of a dependency that would
 * have to be reviewed for one screen. Anything it does not recognise is shown
 * as a paragraph, as written, so nothing in the policy can go missing.
 *
 * A copy of the portal apps' `PolicyMarkdown.kt` (android/portal-shared),
 * kept the same on purpose, like `PrivacyConsentScreen.kt` beside it.
 */
@Composable
fun PolicyMarkdown(markdown: String, modifier: Modifier = Modifier) {
    val blocks = remember(markdown) { PolicyMarkdownParser.parse(markdown) }
    val linkColor = MaterialTheme.colorScheme.primary
    Column(modifier = modifier, verticalArrangement = Arrangement.spacedBy(8.dp)) {
        for (block in blocks) {
            when (block) {
                is PolicyBlock.Heading ->
                    Text(
                        inline(block.text, linkColor),
                        style =
                            when (block.level) {
                                1 -> MaterialTheme.typography.titleLarge
                                2 -> MaterialTheme.typography.titleMedium
                                else -> MaterialTheme.typography.titleSmall
                            },
                        modifier = Modifier.padding(top = if (block.level == 1) 0.dp else 8.dp),
                    )
                is PolicyBlock.Paragraph ->
                    Text(inline(block.text, linkColor), style = MaterialTheme.typography.bodyMedium)
                is PolicyBlock.Item ->
                    Row(modifier = Modifier.fillMaxWidth().padding(start = 4.dp)) {
                        Text(
                            block.marker,
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.width(24.dp),
                        )
                        Text(
                            inline(block.text, linkColor),
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.weight(1f),
                        )
                    }
                is PolicyBlock.Table -> PolicyTable(block, linkColor)
            }
        }
    }
}

/**
 * Two columns side by side, as label and value. Wider tables would be too
 * narrow on a phone, so each row is shown as its own small group of
 * "header: value" lines instead.
 */
@Composable
private fun PolicyTable(table: PolicyBlock.Table, linkColor: androidx.compose.ui.graphics.Color) {
    val columns = table.rows.maxOfOrNull { it.size } ?: 0
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        HorizontalDivider()
        if (columns <= 2) {
            val rows = listOfNotNull(table.header) + table.rows
            for (row in rows) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text(
                        inline(row.getOrElse(0) { "" }, linkColor),
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.weight(0.4f),
                    )
                    Text(
                        inline(row.getOrElse(1) { "" }, linkColor),
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.weight(0.6f),
                    )
                }
            }
        } else {
            for (row in table.rows) {
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    row.forEachIndexed { i, cell ->
                        val label = table.header?.getOrNull(i).orEmpty()
                        Text(
                            buildAnnotatedString {
                                if (label.isNotEmpty()) {
                                    withStyle(SpanStyle(fontWeight = FontWeight.SemiBold)) { append(label) }
                                    append(": ")
                                }
                                append(inline(cell, linkColor))
                            },
                            style = MaterialTheme.typography.bodyMedium,
                        )
                    }
                }
                HorizontalDivider()
            }
        }
        if (columns <= 2) HorizontalDivider()
    }
}

/** `**bold**`, `` `code` `` and `[text](url)` inside one block. */
private fun inline(text: String, linkColor: androidx.compose.ui.graphics.Color): AnnotatedString =
    buildAnnotatedString {
        var i = 0
        while (i < text.length) {
            when {
                text.startsWith("**", i) && text.indexOf("**", i + 2) > i + 2 -> {
                    val end = text.indexOf("**", i + 2)
                    withStyle(SpanStyle(fontWeight = FontWeight.Bold)) { append(inline(text.substring(i + 2, end), linkColor)) }
                    i = end + 2
                }
                text[i] == '`' && text.indexOf('`', i + 1) > i -> {
                    val end = text.indexOf('`', i + 1)
                    withStyle(SpanStyle(fontFamily = FontFamily.Monospace)) { append(text.substring(i + 1, end)) }
                    i = end + 1
                }
                text[i] == '[' -> {
                    val close = text.indexOf("](", i)
                    val end = if (close > i) text.indexOf(')', close + 2) else -1
                    if (end > close) {
                        // The address stays visible: this text is only shown, not tapped.
                        withStyle(SpanStyle(color = linkColor)) { append(text.substring(i + 1, close)) }
                        append(" (" + text.substring(close + 2, end) + ")")
                        i = end + 1
                    } else {
                        append(text[i])
                        i++
                    }
                }
                else -> {
                    append(text[i])
                    i++
                }
            }
        }
    }

sealed class PolicyBlock {
    data class Heading(val level: Int, val text: String) : PolicyBlock()

    data class Paragraph(val text: String) : PolicyBlock()

    /** A list item; [marker] is "•" or the item's own number, such as "2.". */
    data class Item(val marker: String, val text: String) : PolicyBlock()

    /** [header] is null when the header row is empty, as in the policy's label/value tables. */
    data class Table(val header: List<String>?, val rows: List<List<String>>) : PolicyBlock()
}

object PolicyMarkdownParser {
    private val bullet = Regex("""^[-*]\s+(.*)$""")
    private val numbered = Regex("""^(\d+)\.\s+(.*)$""")
    private val heading = Regex("""^(#{1,6})\s+(.*)$""")
    private val separatorCell = Regex("""^:?-{3,}:?$""")

    fun parse(markdown: String): List<PolicyBlock> {
        val blocks = mutableListOf<PolicyBlock>()
        // The block being gathered: a paragraph or a list item, whose source
        // lines are wrapped at ~80 columns and are joined back here.
        var open: PolicyBlock? = null
        val lines = markdown.lines()

        fun close() {
            open?.let { blocks += it }
            open = null
        }

        var i = 0
        while (i < lines.size) {
            val raw = lines[i]
            val line = raw.trim()
            when {
                line.isEmpty() -> close()
                line.startsWith("|") -> {
                    close()
                    val rows = mutableListOf<List<String>>()
                    while (i < lines.size && lines[i].trim().startsWith("|")) {
                        rows += cells(lines[i].trim())
                        i++
                    }
                    i-- // the loop below steps past the last table line
                    val body = rows.filterNot { row -> row.all { separatorCell.matches(it) } }
                    val header = body.firstOrNull()
                    blocks +=
                        PolicyBlock.Table(
                            header = header?.takeIf { row -> row.any { it.isNotEmpty() } },
                            rows = body.drop(1),
                        )
                }
                heading.matches(line) -> {
                    close()
                    val m = heading.find(line)!!
                    blocks += PolicyBlock.Heading(m.groupValues[1].length, m.groupValues[2])
                }
                bullet.matches(line) && !raw.startsWith("  ") -> {
                    close()
                    open = PolicyBlock.Item("•", bullet.find(line)!!.groupValues[1])
                }
                numbered.matches(line) && !raw.startsWith("  ") -> {
                    close()
                    val m = numbered.find(line)!!
                    open = PolicyBlock.Item("${m.groupValues[1]}.", m.groupValues[2])
                }
                else ->
                    open =
                        when (val o = open) {
                            is PolicyBlock.Paragraph -> o.copy(text = join(o.text, line))
                            is PolicyBlock.Item -> o.copy(text = join(o.text, line))
                            else -> PolicyBlock.Paragraph(line)
                        }
            }
            i++
        }
        close()
        return blocks
    }

    private fun cells(row: String): List<String> =
        row.trim().removePrefix("|").removeSuffix("|").split("|").map { it.trim() }

    /**
     * Joins a wrapped line back on. Japanese has no spaces between words, so a
     * line break between two Japanese characters joins with nothing; anywhere
     * else it is a space, as Markdown reads it.
     */
    internal fun join(before: String, after: String): String {
        if (before.isEmpty()) return after
        val noSpace = isCjk(before.last()) && isCjk(after.first())
        return if (noSpace) before + after else "$before $after"
    }

    private fun isCjk(c: Char): Boolean = c.code in 0x2E80..0x9FFF || c.code in 0xF900..0xFAFF || c.code in 0xFF00..0xFFEF
}
