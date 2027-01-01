package tools.isekai.portalclient

import org.junit.Assert.assertEquals
import org.junit.Test

class SplitReplyTest {
    private val fence = "```"

    @Test
    fun plainTextIsOneProsePart() {
        assertEquals(listOf(ReplyPart.Prose("hello\nworld")), splitReply("hello\nworld", streaming = false))
    }

    @Test
    fun aFencedBlockIsCodeWithItsLanguage() {
        val reply = "Try this:\n${fence}kotlin\nval x = 1\nprintln(x)\n$fence\nDone."
        assertEquals(
            listOf(
                ReplyPart.Prose("Try this:"),
                ReplyPart.Code("kotlin", "val x = 1\nprintln(x)"),
                ReplyPart.Prose("Done."),
            ),
            splitReply(reply, streaming = false),
        )
    }

    @Test
    fun aLongerFenceCanHoldAShorterOne() {
        val reply = "````md\n$fence\ninner\n$fence\n````"
        assertEquals(
            listOf(ReplyPart.Code("md", "$fence\ninner\n$fence")),
            splitReply(reply, streaming = false),
        )
    }

    @Test
    fun tripleBackticksAroundTextOnOneLineAreInlineCode() {
        val reply = "${fence}--force$fence is risky"
        assertEquals(listOf(ReplyPart.Prose(reply)), splitReply(reply, streaming = false))
    }

    @Test
    fun whileStreamingAnOpenBlockIsAlreadyCode() {
        assertEquals(
            listOf(ReplyPart.Prose("Here:"), ReplyPart.Code("sh", "ls -la")),
            splitReply("Here:\n${fence}sh\nls -la", streaming = true),
        )
    }

    @Test
    fun aFinishedReplyShowsAnUnclosedFenceAsText() {
        assertEquals(
            listOf(ReplyPart.Prose("Here:\n${fence}sh\nls -la")),
            splitReply("Here:\n${fence}sh\nls -la", streaming = false),
        )
    }
}
