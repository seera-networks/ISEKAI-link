package tools.isekai.portalclient

import androidx.compose.ui.res.stringResource
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.onClick
import androidx.compose.ui.semantics.onLongClick
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import java.text.DateFormat
import java.util.Calendar
import java.util.Date

/**
 * The Chats panel (ISK-265): New chat, then the saved chats, the most
 * recently used first, each with its title (the first question, unless
 * renamed), its date and the model it last used. Tap one to open it; press
 * and hold it, or use its ⋮, to rename or delete it.
 *
 * [enabled] false while a reply is being written: one reply at a time. The
 * chat on screen cannot be deleted then either, as that reply is still being
 * written into it; Stop it first.
 */
@Composable
internal fun ChatsPanel(
    chats: List<SavedChat>,
    currentId: String?,
    enabled: Boolean,
    onNewChat: () -> Unit,
    onOpen: (SavedChat) -> Unit,
    onRename: (SavedChat) -> Unit,
    onDelete: (SavedChat) -> Unit,
) {
    Column(
        modifier = Modifier.padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(stringResource(R.string.chats), style = MaterialTheme.typography.titleLarge)
        Button(onClick = onNewChat, enabled = enabled, modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.new_chat_plus)) }
        if (!enabled) {
            Text(
                stringResource(R.string.chats_wait),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        if (chats.isEmpty()) {
            Text(
                stringResource(R.string.chats_saved_here),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        LazyColumn(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            items(chats, key = { it.id }) { chat ->
                ChatRow(
                    chat = chat,
                    current = chat.id == currentId,
                    enabled = enabled,
                    onOpen = { onOpen(chat) },
                    onRename = { onRename(chat) },
                    onDelete = { onDelete(chat) },
                )
            }
        }
    }
}

@Composable
private fun ChatRow(
    chat: SavedChat,
    current: Boolean,
    enabled: Boolean,
    onOpen: () -> Unit,
    onRename: () -> Unit,
    onDelete: () -> Unit,
) {
    val haptics = LocalHapticFeedback.current
    var menuOpen by remember { mutableStateOf(false) }
    val title = chat.displayTitle
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 56.dp)
            .clip(RoundedCornerShape(12.dp))
            .background(if (current) MaterialTheme.colorScheme.secondaryContainer else Color.Transparent)
            .semantics {
                selected = current
                onClick(label = tr(R.string.a11y_open)) { if (enabled) onOpen(); enabled }
                onLongClick(label = tr(R.string.a11y_rename_or_delete)) { menuOpen = true; true }
            }
            .pointerInput(enabled, chat) {
                detectTapGestures(
                    onTap = { if (enabled) onOpen() },
                    onLongPress = {
                        haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                        menuOpen = true
                    },
                )
            }
            .padding(start = 12.dp, top = 8.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                title,
                style = MaterialTheme.typography.bodyLarge,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                color = if (enabled || current) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                listOf(chatDate(chat.updatedMs), chat.model).filter { it.isNotBlank() }.joinToString(" · "),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        Box {
            IconButton(
                onClick = { menuOpen = true },
                modifier = Modifier.semantics { contentDescription = tr(R.string.cd_more_for, title) },
            ) { Text("⋮", style = MaterialTheme.typography.titleMedium) }
            DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                DropdownMenuItem(text = { Text(stringResource(R.string.rename)) }, onClick = { menuOpen = false; onRename() })
                // Not the chat whose reply is still being written (#557 review).
                val canDelete = enabled || !current
                DropdownMenuItem(
                    text = {
                        Text(
                            if (canDelete) stringResource(R.string.delete) else stringResource(R.string.delete_stop_first),
                            color = if (canDelete) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    },
                    enabled = canDelete,
                    onClick = { menuOpen = false; onDelete() },
                )
            }
        }
    }
}

/** Today: the time. Otherwise the date. */
private fun chatDate(ms: Long): String {
    if (ms <= 0) return ""
    val then = Calendar.getInstance().apply { timeInMillis = ms }
    val now = Calendar.getInstance()
    val sameDay = then.get(Calendar.YEAR) == now.get(Calendar.YEAR) &&
        then.get(Calendar.DAY_OF_YEAR) == now.get(Calendar.DAY_OF_YEAR)
    val format = if (sameDay) DateFormat.getTimeInstance(DateFormat.SHORT) else DateFormat.getDateInstance(DateFormat.MEDIUM)
    return format.format(Date(ms))
}
