package tools.isekai.portalclient

import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.util.UUID

/**
 * One saved conversation (ISK-265).
 *
 * [log] is the chat as the screen holds it: `(who, text)` pairs, `who` being
 * "you", a backend's service name or "error". [title] is empty until the
 * person renames the chat; [displayTitle] falls back to the first question.
 */
internal data class SavedChat(
    val id: String,
    val title: String,
    val createdMs: Long,
    val updatedMs: Long,
    val service: String,
    val model: String,
    val log: List<Pair<String, String>>,
) {
    val displayTitle: String
        get() = title.ifBlank {
            log.firstOrNull { it.first == "you" }?.second?.lineSequence()?.firstOrNull()?.trim()
                ?.take(TITLE_MAX)?.ifBlank { null } ?: trOr(R.string.new_chat, "New chat")
        }
}

private const val TITLE_MAX = 60
private const val TAG = "ChatStore"

/**
 * Saved chats, on this phone only: one JSON file per chat in the app's own
 * storage (`files/chats/<id>.json`). Nothing here goes to the server -- the
 * servers keep no conversations anyway, and every request already carries
 * the whole chat, so switching chats is the app's business alone.
 *
 * Plain files rather than a database: a chat is read and written whole, the
 * list is short, and a file that cannot be read is skipped instead of taking
 * the others with it. Writes go to a temporary file first and are renamed
 * into place, so a crash mid-write leaves the old copy, not half a chat.
 *
 * Blocking file I/O: call off the main thread. [save] and [delete] take a
 * lock: two saves of one chat share its temporary file, and overlapping ones
 * could otherwise rename it away from each other and lose the chat.
 */
internal class ChatStore(private val dir: File) {

    fun newId(): String = UUID.randomUUID().toString()

    /** Every chat that can be read, the most recently used first. */
    fun list(): List<SavedChat> =
        (dir.listFiles { f -> f.isFile && f.name.endsWith(".json") } ?: emptyArray())
            .mapNotNull { read(it) }
            .sortedByDescending { it.updatedMs }

    fun load(id: String): SavedChat? = fileFor(id)?.let { read(it) }

    /**
     * Whether [chat] was written. When it was not -- the phone is full, say --
     * the copy saved before it is left as it was, and nothing is thrown: the
     * caller's scope has nobody to catch it, so it would end the app.
     */
    @Synchronized
    fun save(chat: SavedChat): Boolean {
        val file = fileFor(chat.id) ?: return false
        dir.mkdirs()
        val log = JSONArray()
        for ((who, text) in chat.log) log.put(JSONObject().put("who", who).put("text", text))
        val json = JSONObject()
            .put("v", 1)
            .put("id", chat.id)
            .put("title", chat.title)
            .put("created", chat.createdMs)
            .put("updated", chat.updatedMs)
            .put("service", chat.service)
            .put("model", chat.model)
            .put("log", log)
        val tmp = tmpFor(file)
        try {
            tmp.writeText(json.toString())
            // Replaces the old copy in one step, or leaves it.
            if (!tmp.renameTo(file)) throw IOException("could not rename ${tmp.name}")
        } catch (e: IOException) {
            Log.w(TAG, "could not save chat ${chat.id}", e)
            tmp.delete()
            return false
        }
        return true
    }

    @Synchronized
    fun delete(id: String) {
        val file = fileFor(id) ?: return
        file.delete()
        // Left behind when the app ended in the middle of a save.
        tmpFor(file).delete()
    }

    private fun tmpFor(file: File): File = File(dir, "${file.name}.tmp")

    /** Only ids this store made: a name from a file cannot point outside [dir]. */
    private fun fileFor(id: String): File? =
        if (ID_SHAPE.matches(id)) File(dir, "$id.json") else null

    private fun read(file: File): SavedChat? = try {
        val json = JSONObject(file.readText())
        val log = json.getJSONArray("log")
        SavedChat(
            id = json.getString("id"),
            title = json.optString("title", ""),
            createdMs = json.optLong("created", file.lastModified()),
            updatedMs = json.optLong("updated", file.lastModified()),
            service = json.optString("service", ""),
            model = json.optString("model", ""),
            log = (0 until log.length()).map { i ->
                val entry = log.getJSONObject(i)
                entry.getString("who") to entry.getString("text")
            },
        ).takeIf { it.id == file.name.removeSuffix(".json") }
    } catch (e: Exception) {
        Log.w(TAG, "skipping a chat that could not be read: ${file.name}", e)
        null
    }

    private companion object {
        val ID_SHAPE = Regex("[0-9a-f-]{36}")
    }
}
