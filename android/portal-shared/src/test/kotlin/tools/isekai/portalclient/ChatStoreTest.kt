package tools.isekai.portalclient

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.util.concurrent.CyclicBarrier
import kotlin.concurrent.thread

class ChatStoreTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val dir: File by lazy { File(tmp.root, "chats") }
    private val store by lazy { ChatStore(dir) }

    private fun chat(
        id: String = store.newId(),
        updated: Long = 1_000,
        title: String = "",
        log: List<Pair<String, String>> = listOf("you" to "What is QUIC?", "ollama" to "A transport."),
    ) = SavedChat(id, title, createdMs = 500, updatedMs = updated, service = "ollama", model = "qwen3", log = log)

    @Test
    fun aSavedChatLoadsBackTheSame() {
        val c = chat(log = listOf("you" to "line one\nline two", "ollama" to "«quotes» and 日本語", "error" to ""))
        store.save(c)
        assertEquals(c, store.load(c.id))
    }

    @Test
    fun saveCreatesTheFolderAndLeavesNoTemporaryFile() {
        val c = chat()
        store.save(c)
        assertEquals(listOf("${c.id}.json"), dir.list()!!.toList())
    }

    @Test
    fun savingAgainReplacesTheChat() {
        val c = chat()
        store.save(c)
        val later = c.copy(updatedMs = 2_000, log = c.log + ("you" to "And TCP?"))
        store.save(later)
        assertEquals(later, store.load(c.id))
        assertEquals(1, store.list().size)
    }

    @Test
    fun theListIsMostRecentlyUsedFirst() {
        val old = chat(updated = 1_000)
        val new = chat(updated = 3_000)
        val mid = chat(updated = 2_000)
        listOf(old, new, mid).forEach(store::save)
        assertEquals(listOf(new.id, mid.id, old.id), store.list().map { it.id })
    }

    @Test
    fun deleteRemovesOnlyThatChat() {
        val a = chat()
        val b = chat()
        store.save(a)
        store.save(b)
        store.delete(a.id)
        assertNull(store.load(a.id))
        assertEquals(listOf(b.id), store.list().map { it.id })
    }

    /** As on a full phone: the temporary file cannot be written. */
    @Test
    fun aSaveThatCannotBeWrittenSaysSoAndKeepsTheOldCopy() {
        val c = chat()
        assertTrue(store.save(c))
        // A folder in its place, with something in it so that it stays.
        val inTheWay = File(dir, "${c.id}.json.tmp/x").apply { mkdirs() }
        assertFalse(store.save(c.copy(updatedMs = 2_000)))
        assertEquals(c, store.load(c.id))

        inTheWay.parentFile!!.deleteRecursively()
        assertTrue(store.save(c.copy(updatedMs = 3_000)))
        assertEquals(3_000, store.load(c.id)!!.updatedMs)
    }

    @Test
    fun aSaveThatCannotBeRenamedIntoPlaceLeavesNoTemporaryFile() {
        val c = chat()
        File(dir, "${c.id}.json/x").mkdirs()
        assertFalse(store.save(c))
        assertEquals(listOf("${c.id}.json"), dir.list()!!.toList())
    }

    @Test
    fun deleteAlsoRemovesAHalfWrittenSave() {
        val c = chat()
        store.save(c)
        File(dir, "${c.id}.json.tmp").writeText("{ half")
        store.delete(c.id)
        assertEquals(emptyList<String>(), dir.list()!!.toList())
    }

    @Test
    fun anEmptyOrMissingFolderListsNothing() {
        assertEquals(emptyList<SavedChat>(), store.list())
    }

    @Test
    fun anIdThisStoreDidNotMakeCannotReachOutsideTheFolder() {
        val outside = File(tmp.root, "secret.json").apply { writeText("{}") }
        assertNull(store.load("../secret"))
        store.delete("../secret")
        assertTrue(outside.exists())
        store.save(chat(id = "../escape"))
        assertFalse(File(tmp.root, "escape.json").exists())
    }

    @Test
    fun aFileThatCannotBeReadIsSkippedNotFatal() {
        val good = chat()
        store.save(good)
        File(dir, "${store.newId()}.json").writeText("{ not json")
        assertEquals(listOf(good.id), store.list().map { it.id })
    }

    @Test
    fun aFileWhoseIdDoesNotMatchItsNameIsSkipped() {
        val c = chat()
        store.save(c)
        val renamed = File(dir, "${store.newId()}.json")
        File(dir, "${c.id}.json").copyTo(renamed)
        assertEquals(listOf(c.id), store.list().map { it.id })
        assertNull(store.load(renamed.name.removeSuffix(".json")))
    }

    @Test
    fun theTitleFallsBackToTheFirstQuestion() {
        assertEquals("What is QUIC?", chat().displayTitle)
        assertEquals("Mine", chat(title = "Mine").displayTitle)
        assertEquals("first line", chat(log = listOf("you" to "  first line  \nsecond")).displayTitle)
        assertEquals("x".repeat(60), chat(log = listOf("you" to "x".repeat(100))).displayTitle)
        assertEquals("New chat", chat(log = emptyList()).displayTitle)
        assertEquals("New chat", chat(log = listOf("ollama" to "hi"), title = " ").displayTitle)
    }

    /**
     * #557 review: two saves of one chat at once shared its temporary file,
     * and the one that lost the rename deleted the good copy. Each round
     * starts two saves together; the chat must be there after every round.
     */
    @Test
    fun overlappingSavesOfOneChatNeverLoseIt() {
        val id = store.newId()
        val big = List(400) { i -> (if (i % 2 == 0) "you" else "ollama") to "x".repeat(500) }
        val rounds = 200
        var lost = 0
        repeat(rounds) { round ->
            val barrier = CyclicBarrier(2)
            val savers = List(2) { n ->
                thread {
                    barrier.await()
                    store.save(chat(id = id, updated = round * 2L + n, log = big))
                }
            }
            savers.forEach { it.join() }
            if (store.load(id) == null) lost++
        }
        assertEquals("rounds that lost the chat", 0, lost)
        assertEquals(listOf("$id.json"), dir.list()!!.toList())
    }
}
