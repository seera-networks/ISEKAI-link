package tools.isekai.portalclient

import org.junit.Assert.assertEquals
import org.junit.Test

class ChatMarkdownTest {
    private fun inline(s: String, streaming: Boolean = false) = parseInline(s, streaming)

    // ── parseInline ─────────────────────────────────────────────────────────

    @Test
    fun boldItalicAndCodeLoseTheirMarkers() {
        val t = inline("a **bold** and *it* and `code`")
        assertEquals("a bold and it and code", t.text)
        assertEquals(
            listOf(
                StyleSpan(2, 6, InlineStyle.Bold),
                StyleSpan(11, 13, InlineStyle.Italic),
                StyleSpan(18, 22, InlineStyle.Code),
            ),
            t.spans,
        )
    }

    @Test
    fun tripleMarkersAreBoldAndItalic() {
        val t = inline("***both***")
        assertEquals("both", t.text)
        assertEquals(
            setOf(StyleSpan(0, 4, InlineStyle.Bold), StyleSpan(0, 4, InlineStyle.Italic)),
            t.spans.toSet(),
        )
    }

    @Test
    fun thingsThatAreNotFormattingComeThroughUntouched() {
        for (s in listOf("2 * 3", "snake_case", "__init__", "a*b*c", "2**3")) {
            val t = inline(s)
            assertEquals(s, t.text)
            assertEquals("spans for \"$s\"", emptyList<StyleSpan>(), t.spans)
        }
    }

    @Test
    fun boldInsideJapaneseTextWithoutSpaces() {
        val t = inline("これは**重要**です")
        assertEquals("これは重要です", t.text)
        assertEquals(listOf(StyleSpan(3, 5, InlineStyle.Bold)), t.spans)
    }

    @Test
    fun backslashEscapesAMarker() {
        val t = inline("""\*not italic\*""")
        assertEquals("*not italic*", t.text)
        assertEquals(emptyList<StyleSpan>(), t.spans)
    }

    @Test
    fun markersInsideInlineCodeStayAsWritten() {
        val t = inline("`**x**`")
        assertEquals("**x**", t.text)
        assertEquals(listOf(StyleSpan(0, 5, InlineStyle.Code)), t.spans)
    }

    @Test
    fun oneSpaceEachSideOfInlineCodeIsDropped() {
        assertEquals("`a`", inline("`` `a` ``").text)
    }

    @Test
    fun whileStreamingAnOpenBoldCountsToTheEnd() {
        val t = inline("say **hel", streaming = true)
        assertEquals("say hel", t.text)
        assertEquals(listOf(StyleSpan(4, 7, InlineStyle.Bold)), t.spans)
    }

    @Test
    fun whileStreamingAnOpenCodeCountsToTheEnd() {
        val t = inline("run `ls -", streaming = true)
        assertEquals("run ls -", t.text)
        assertEquals(listOf(StyleSpan(4, 8, InlineStyle.Code)), t.spans)
    }

    @Test
    fun whileStreamingASingleStarWaitsForItsPair() {
        val t = inline("a *b", streaming = true)
        assertEquals("a *b", t.text)
        assertEquals(emptyList<StyleSpan>(), t.spans)
    }

    @Test
    fun whileStreamingAHalfWrittenMarkerAtTheEndIsHidden() {
        assertEquals("text ", inline("text **", streaming = true).text)
    }

    @Test
    fun aFinishedReplyShowsAnUnclosedMarkerAsWritten() {
        val t = inline("say **hel")
        assertEquals("say **hel", t.text)
        assertEquals(emptyList<StyleSpan>(), t.spans)
    }

    // ── parseProse ──────────────────────────────────────────────────────────

    @Test
    fun headingsCarryTheirLevel() {
        assertEquals(
            listOf(
                ProseBlock.Heading(1, StyledText("Title")),
                ProseBlock.Heading(3, StyledText("Sub")),
            ),
            parseProse("# Title\n### Sub ###"),
        )
    }

    @Test
    fun linesOfOneParagraphStayTogether() {
        assertEquals(
            listOf(
                ProseBlock.Paragraph(StyledText("one\ntwo")),
                ProseBlock.Paragraph(StyledText("three")),
            ),
            parseProse("one\ntwo\n\nthree"),
        )
    }

    @Test
    fun bulletsAndNumbersAreItems() {
        assertEquals(
            listOf(
                ProseBlock.Item("•", 0, StyledText("a")),
                ProseBlock.Item("•", 0, StyledText("b")),
                ProseBlock.Item("1.", 0, StyledText("c")),
                ProseBlock.Item("2)", 0, StyledText("d")),
            ),
            parseProse("- a\n* b\n1. c\n2) d"),
        )
    }

    @Test
    fun nestedListsGoDeeperButStopAtThree() {
        val depths = parseProse("- a\n  - b\n    - c\n      - d\n        - e")
            .map { (it as ProseBlock.Item).depth }
        assertEquals(listOf(0, 1, 2, 3, 3), depths)
    }

    @Test
    fun oneExtraSpaceIsNotANestedList() {
        val depths = parseProse("- a\n - b").map { (it as ProseBlock.Item).depth }
        assertEquals(listOf(0, 0), depths)
    }

    @Test
    fun aWrappedItemLineJoinsTheItem() {
        assertEquals(
            listOf(ProseBlock.Item("•", 0, StyledText("first\nsecond"))),
            parseProse("- first\n  second"),
        )
    }

    @Test
    fun starsWithSpacesAreARuleNotAnItem() {
        assertEquals(
            listOf(
                ProseBlock.Paragraph(StyledText("a")),
                ProseBlock.Rule,
                ProseBlock.Paragraph(StyledText("b")),
            ),
            parseProse("a\n\n* * *\n\nb"),
        )
    }

    @Test
    fun onlyTheLastBlockStreams() {
        val blocks = parseProse("**open\n\n**also open", streaming = true)
        assertEquals(ProseBlock.Paragraph(StyledText("**open")), blocks[0])
        assertEquals(
            ProseBlock.Paragraph(StyledText("also open", listOf(StyleSpan(0, 9, InlineStyle.Bold)))),
            blocks[1],
        )
    }
}
