package tools.isekai.portalclient

import org.junit.Assert.assertEquals
import org.junit.Test

class PolicyMarkdownParserTest {
    private fun parse(s: String) = PolicyMarkdownParser.parse(s)

    @Test
    fun headingsParagraphsAndItems() {
        assertEquals(
            listOf(
                PolicyBlock.Heading(2, "Scope"),
                PolicyBlock.Paragraph("This policy covers the apps."),
                PolicyBlock.Item("•", "first"),
                PolicyBlock.Item("2.", "second"),
            ),
            parse("## Scope\n\nThis policy covers\nthe apps.\n\n- first\n2. second"),
        )
    }

    @Test
    fun aWrappedItemLineJoinsTheItem() {
        assertEquals(listOf(PolicyBlock.Item("•", "one two")), parse("- one\n  two"))
    }

    @Test
    fun japaneseLinesJoinWithoutASpace() {
        assertEquals(listOf(PolicyBlock.Paragraph("本ポリシーはアプリに適用されます。")), parse("本ポリシーは\nアプリに適用されます。"))
    }

    @Test
    fun joinPutsASpaceOnlyOutsideJapanese() {
        assertEquals("a b", PolicyMarkdownParser.join("a", "b"))
        assertEquals("日本", PolicyMarkdownParser.join("日", "本"))
        assertEquals("日 b", PolicyMarkdownParser.join("日", "b"))
        assertEquals("b", PolicyMarkdownParser.join("", "b"))
    }

    @Test
    fun aTableKeepsItsHeaderAndDropsTheSeparator() {
        assertEquals(
            listOf(PolicyBlock.Table(listOf("Data", "Kept"), listOf(listOf("Logs", "30 days"), listOf("Email", "Until deleted")))),
            parse("| Data | Kept |\n|---|:---:|\n| Logs | 30 days |\n| Email | Until deleted |"),
        )
    }

    @Test
    fun anEmptyHeaderRowMeansNoHeader() {
        assertEquals(
            listOf(PolicyBlock.Table(null, listOf(listOf("Operator", "SEERA Networks")))),
            parse("| | |\n|---|---|\n| Operator | SEERA Networks |"),
        )
    }

    @Test
    fun aTableEndsAtTheFirstNonTableLine() {
        val blocks = parse("| a | b |\n|---|---|\n| 1 | 2 |\nAfter.")
        assertEquals(2, blocks.size)
        assertEquals(PolicyBlock.Paragraph("After."), blocks[1])
    }

    @Test
    fun anythingElseIsKeptAsAParagraph() {
        assertEquals(listOf(PolicyBlock.Paragraph("> quoted [link](https://x)")), parse("> quoted [link](https://x)"))
    }
}
