package tools.isekai.portalclient

// The text of a reply, read as the little Markdown chat models use: headings,
// lists, bold, italic and inline code. No Android or Compose in here, so it
// can be run and checked on its own; ChatText.kt draws the result. Fenced
// code is split off before this (ChatCode.kt). Anything else (tables, links,
// quotes) is left as the model wrote it.

/** How a stretch of text is set. */
internal enum class InlineStyle { Bold, Italic, Code }

/** [style] applies to `text[start, end)` of the [StyledText] it belongs to. */
internal data class StyleSpan(val start: Int, val end: Int, val style: InlineStyle)

/** Text with its Markdown markers taken out, and what they said about it. */
internal data class StyledText(val text: String, val spans: List<StyleSpan> = emptyList())

/** A piece of prose, drawn as one block. */
internal sealed interface ProseBlock {
    /** Consecutive lines; the model's own line breaks are kept. */
    data class Paragraph(val content: StyledText) : ProseBlock

    /** [level] 1 to 6, the number of `#`. */
    data class Heading(val level: Int, val content: StyledText) : ProseBlock

    /** [marker] is "•" or the number as written ("3."); [depth] 0 is the outermost list. */
    data class Item(val marker: String, val depth: Int, val content: StyledText) : ProseBlock

    data object Rule : ProseBlock
}

private val HEADING = Regex("""^ {0,3}(#{1,6})[ \t]+(.*?)(?:[ \t]+#+)?[ \t]*$""")
private val RULE = Regex("""^ {0,3}([-*_])(?:[ \t]*\1){2,}[ \t]*$""")
private val BULLET = Regex("""^([ \t]*)[-*+•][ \t]+(\S.*)$""")
private val NUMBERED = Regex("""^([ \t]*)(\d{1,3}[.)])[ \t]+(\S.*)$""")

/** Past this, deeper lists stop moving right: a phone screen has no room. */
private const val MAX_DEPTH = 3

/**
 * Splits [text] into blocks. While [streaming], the last block is still being
 * written, and a marker opened in it counts (see [parseInline]).
 */
internal fun parseProse(text: String, streaming: Boolean = false): List<ProseBlock> {
    // Raw text first, styled at the end: an item or a paragraph goes on
    // growing, and only the last one is still open when a reply streams.
    class Raw(val build: (StyledText) -> ProseBlock, val text: StringBuilder, val grows: Boolean)

    val raws = mutableListOf<Raw?>() // null is a rule
    val indents = mutableListOf<Int>() // of the lists the current item is inside
    var afterBlank = true

    fun item(indent: Int, marker: String, body: String) {
        while (indents.isNotEmpty() && indents.last() > indent) indents.removeAt(indents.lastIndex)
        // One space more is sloppy typing, not a list inside a list.
        if (indents.isEmpty() || indent >= indents.last() + 2) indents += indent
        val depth = minOf(indents.size - 1, MAX_DEPTH)
        raws += Raw({ ProseBlock.Item(marker, depth, it) }, StringBuilder(body), grows = true)
    }

    for (line in text.split('\n')) {
        val heading = HEADING.matchEntire(line)
        val bullet = BULLET.matchEntire(line)
        val numbered = NUMBERED.matchEntire(line)
        val last = raws.lastOrNull()
        when {
            line.isBlank() -> {
                afterBlank = true
                continue
            }
            // Before bullets: "* * *" is a rule, not an item.
            RULE.matches(line) -> {
                raws += null
                indents.clear()
            }
            heading != null -> {
                val level = heading.groupValues[1].length
                raws += Raw({ ProseBlock.Heading(level, it) }, StringBuilder(heading.groupValues[2]), grows = false)
                indents.clear()
            }
            bullet != null -> item(width(bullet.groupValues[1]), "•", bullet.groupValues[2].trimEnd())
            numbered != null ->
                item(width(numbered.groupValues[1]), numbered.groupValues[2], numbered.groupValues[3].trimEnd())
            // The next line of the same paragraph or item.
            last != null && last.grows && !afterBlank -> last.text.append('\n').append(line.trim())
            // A second paragraph inside an item is indented under it.
            last != null && last.grows && indents.isNotEmpty() && line[0].isWhitespace() ->
                last.text.append("\n\n").append(line.trim())
            else -> {
                raws += Raw({ ProseBlock.Paragraph(it) }, StringBuilder(line.trimEnd()), grows = true)
                indents.clear()
            }
        }
        afterBlank = false
    }
    return raws.mapIndexed { i, raw ->
        raw?.build?.invoke(parseInline(raw.text.toString(), streaming && i == raws.lastIndex)) ?: ProseBlock.Rule
    }
}

private fun width(indent: String) = indent.length + 3 * indent.count { it == '\t' }

/**
 * Takes the markers out of one block: `**bold**`, `*italic*`, `***both***`,
 * the same with underscores, and `` `code` ``. What isn't a pair stays as
 * written, so `2 * 3`, `snake_case`, `__init__` and `a*b*c` come through
 * untouched.
 *
 * While [streaming], bold and code that have opened and not closed yet count
 * up to the end, as an open fence does in [splitReply], so the text doesn't
 * change when the closing marker arrives. A single `*` waits for its pair:
 * on its own it is as likely a footnote or a multiplication sign.
 */
internal fun parseInline(source: String, streaming: Boolean = false): StyledText {
    val out = StringBuilder()
    val spans = mutableListOf<StyleSpan>()
    emit(source, 0, source.length, streaming, out, spans)
    return StyledText(out.toString(), spans)
}

private fun emit(
    s: String,
    from: Int,
    to: Int,
    streaming: Boolean,
    out: StringBuilder,
    spans: MutableList<StyleSpan>,
) {
    fun styled(styles: List<InlineStyle>, body: () -> Unit) {
        val start = out.length
        body()
        if (out.length > start) for (style in styles) spans += StyleSpan(start, out.length, style)
    }

    var i = from
    while (i < to) {
        val c = s[i]
        if (c == '\\' && i + 1 < to && s[i + 1] in "\\`*_#") {
            out.append(s[i + 1])
            i += 2
            continue
        }
        if (c != '`' && c != '*' && c != '_') {
            out.append(c)
            i++
            continue
        }
        val run = runLength(s, i, to)
        val body = i + run
        if (c == '`') {
            val close = closingTicks(s, body, to, run)
            if (close >= 0 || (streaming && body < to)) {
                val end = if (close >= 0) close else to
                styled(listOf(InlineStyle.Code)) { out.append(codeText(s.substring(body, end))) }
                i = if (close >= 0) close + run else to
                continue
            }
        } else if (run <= 3 && opens(s, i, run, to)) {
            val close = closingRun(s, body, to, c, run)
            // A Python name, far more often than one bold word: `__init__`.
            if (c == '_' && run == 2 && close >= 0 && s.substring(body, close).all { it.isLetterOrDigit() || it == '_' }) {
                out.append(s, i, close + run)
                i = close + run
                continue
            }
            if (close >= 0 || (streaming && run >= 2)) {
                val styles = when (run) {
                    1 -> listOf(InlineStyle.Italic)
                    2 -> listOf(InlineStyle.Bold)
                    else -> listOf(InlineStyle.Bold, InlineStyle.Italic)
                }
                val end = if (close >= 0) close else to
                styled(styles) { emit(s, body, end, streaming && close < 0, out, spans) }
                i = if (close >= 0) close + run else to
                continue
            }
        }
        // Not a marker, or half of one: the reply has just got to it.
        val halfWritten = streaming && body == to && run <= 3
        if (!halfWritten) out.append(s, i, body)
        i = body
    }
}

private fun runLength(s: String, at: Int, to: Int): Int {
    var end = at
    while (end < to && s[end] == s[at]) end++
    return end - at
}

private fun closingTicks(s: String, from: Int, to: Int, run: Int): Int {
    var i = from
    while (i < to) {
        if (s[i] != '`') {
            i++
            continue
        }
        val n = runLength(s, i, to)
        if (n == run) return i
        i += n
    }
    return -1
}

/** One space each side is there to keep backticks apart, not part of the code. */
private fun codeText(code: String): String =
    if (code.length > 2 && code.startsWith(' ') && code.endsWith(' ') && code.isNotBlank()) {
        code.substring(1, code.length - 1)
    } else {
        code
    }

/**
 * Whether the markers at [at] can open: text must follow at once. Inside a
 * word only `**` may, and not between digits: Japanese has no spaces around
 * a bold word, but `a*b`, `snake_case` and `2**3` are not formatting.
 */
private fun opens(s: String, at: Int, run: Int, to: Int): Boolean {
    val next = s.getOrNull(at + run)?.takeIf { at + run < to } ?: return false
    if (next.isWhitespace()) return false
    val previous = s.getOrNull(at - 1) ?: return true
    if (!previous.isLetterOrDigit()) return true
    return s[at] == '*' && run >= 2 && !(previous.isDigit() && next.isDigit())
}

/** Where the [run] markers that close this start, or -1. Skips inline code. */
private fun closingRun(s: String, from: Int, to: Int, marker: Char, run: Int): Int {
    var i = from
    while (i < to) {
        when (s[i]) {
            '\\' -> i += 2
            '`' -> {
                val ticks = runLength(s, i, to)
                val close = closingTicks(s, i + ticks, to, ticks)
                i = if (close >= 0) close + ticks else i + ticks
            }
            marker -> {
                val n = runLength(s, i, to)
                val after = s.getOrNull(i + n)?.takeIf { i + n < to }
                // "***" can end an italic inside a bold and the bold itself.
                val fits = n == run || (n == 3 && run < 3)
                val insideWord = (marker == '_' || run == 1) && after != null && after.isLetterOrDigit()
                if (i > from && fits && !s[i - 1].isWhitespace() && !insideWord) return i + n - run
                i += n
            }
            else -> i++
        }
    }
    return -1
}
