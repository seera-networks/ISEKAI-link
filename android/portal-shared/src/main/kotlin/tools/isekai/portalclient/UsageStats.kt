package tools.isekai.portalclient

import androidx.compose.ui.res.stringResource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import java.util.Locale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.portal_client_ffi.UsageStatus
import uniffi.portal_client_ffi.usageAnswer
import uniffi.portal_client_ffi.usageExplainer
import uniffi.portal_client_ffi.usageNeedsAsking
import uniffi.portal_client_ffi.usagePreview
import uniffi.portal_client_ffi.usageResetTotals
import uniffi.portal_client_ffi.usageStart
import uniffi.portal_client_ffi.usageStatus

/*
 * The usage statistics (docs/usage_stats_plan.md §4.5, S6b): the question
 * asked once after the privacy policy, and the section that changes the
 * answer. A copy of the camera app's own `UsageStats.kt`, kept the same on
 * purpose, as the consent screens are.
 *
 * **The default is not to share.** The question has nothing chosen; closing
 * it without answering records nothing, and it comes back at the next start.
 * "Share" is recorded only from the question, which shows the explainer.
 * "Don't share" is recorded wherever it is given, and is not asked again.
 */

/**
 * What the start and the section share, for the life of the process: the
 * section reads nothing before the start has made the run (`started`), and
 * reads again whenever an answer was recorded anywhere (`changes`) -- the
 * start's question included, so the switch below it follows.
 */
private object UsageStatsShared {
    var started by mutableStateOf(false)
    var changes by mutableStateOf(0)
}

/**
 * Starts the usage statistics -- **only past the privacy policy**, which is
 * where this is placed -- and asks the question once if it is due.
 */
@Composable
fun UsageStatsStart(proxyUrl: String) {
    var asking by remember { mutableStateOf(false) }
    // Asked about once per screen: a later change of the proxy URL (a field
    // in the camera app) only moves where reports go.
    var checked by remember { mutableStateOf(false) }
    LaunchedEffect(proxyUrl) {
        val due = withContext(Dispatchers.IO) {
            try {
                usageStart(proxyUrl.trim())
                UsageStatsShared.started = true
                !checked && usageNeedsAsking()
            } catch (e: Exception) {
                android.util.Log.w("PortalFFI", "usage statistics: ${e.message}")
                false
            }
        }
        checked = true
        if (due) asking = true
    }
    if (asking) {
        UsageStatsQuestion(onDone = { asking = false })
    }
}

/**
 * The question: the explainer in full, a preview of what would be sent, and
 * the two answers. Dismissing it records nothing.
 */
@Composable
fun UsageStatsQuestion(onDone: () -> Unit) {
    val explainer = remember { usageExplainer() }
    var japanese by remember { mutableStateOf(Locale.getDefault().language == "ja") }
    var preview by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()

    fun answer(share: Boolean) {
        scope.launch {
            val failed = withContext(Dispatchers.IO) {
                try {
                    usageAnswer(share, if (japanese) "ja" else "en")
                    null
                } catch (e: Exception) {
                    e.message ?: e.toString()
                }
            }
            if (failed == null) {
                UsageStatsShared.changes++
                onDone()
            } else {
                error = failed
            }
        }
    }

    AlertDialog(
        // Back, or a tap outside: no answer, so nothing is recorded.
        onDismissRequest = onDone,
        title = { Text("利用統計 / Usage statistics") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        "動作の統計を、1 日 1 回送りますか？ / " +
                            "Share statistics of how the app works, once a day?",
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(onClick = { japanese = !japanese }) {
                        Text(if (japanese) "English" else "日本語")
                    }
                }
                Text(
                    if (japanese) explainer.urlJa else explainer.urlEn,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.primary,
                )
                HorizontalDivider()
                SelectionContainer(
                    modifier = Modifier
                        .heightIn(max = 360.dp)
                        .verticalScroll(rememberScrollState()),
                ) {
                    PolicyMarkdown(
                        if (japanese) explainer.textJa else explainer.textEn,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                HorizontalDivider()
                OutlinedButton(onClick = {
                    scope.launch { preview = withContext(Dispatchers.IO) { previewText() } }
                }) { Text("送る内容の例を見る / See what would be sent") }
                error?.let {
                    Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                }
            }
        },
        // Neither is the default; "Don't share" is first.
        dismissButton = { TextButton(onClick = { answer(false) }) { Text("送らない / Don't share") } },
        confirmButton = { TextButton(onClick = { answer(true) }) { Text("送る / Share") } },
    )
    preview?.let { text -> UsageStatsPreview(text, onClose = { preview = null }) }
}

/** What would be sent, as the reports' own JSON. */
@Composable
private fun UsageStatsPreview(text: String, onClose: () -> Unit) {
    AlertDialog(
        onDismissRequest = onClose,
        title = { Text("送る内容 / What is sent") },
        text = {
            SelectionContainer(modifier = Modifier.verticalScroll(rememberScrollState())) {
                Text(text, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
            }
        },
        confirmButton = { TextButton(onClick = onClose) { Text("Close") } },
    )
}

private fun previewText(): String =
    try {
        usagePreview()
    } catch (e: Exception) {
        e.message ?: e.toString()
    }

/**
 * The settings section: the switch, where the record stands, a preview, and
 * the totals counted on this device.
 */
@Composable
fun UsageStatsSection() {
    var status by remember { mutableStateOf<UsageStatus?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var asking by remember { mutableStateOf(false) }
    var preview by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()
    val started = UsageStatsShared.started
    val changes = UsageStatsShared.changes

    LaunchedEffect(started, changes) {
        // Before the start has made the run there is nothing to read; this
        // runs again once it has.
        if (!started) return@LaunchedEffect
        withContext(Dispatchers.IO) {
            try {
                status = usageStatus()
                error = null
            } catch (e: Exception) {
                error = e.message ?: e.toString()
            }
        }
    }
    fun act(block: () -> Unit) {
        scope.launch {
            withContext(Dispatchers.IO) {
                try {
                    block()
                } catch (e: Exception) {
                    error = e.message ?: e.toString()
                }
            }
            UsageStatsShared.changes++
        }
    }

    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(stringResource(R.string.usage_statistics), style = MaterialTheme.typography.titleMedium)
        val current = status
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                "利用統計を 1 日 1 回送る / Share usage statistics, once a day",
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.weight(1f),
            )
            Switch(
                checked = current?.shares == true,
                enabled = current != null,
                onCheckedChange = { on ->
                    // On: recorded only from the question, which shows the
                    // explainer. Off: at once.
                    if (on) asking = true else act { usageAnswer(false, "en") }
                },
            )
        }
        if (current != null) {
            Text(
                when {
                    current.shares ->
                        stringResource(R.string.usage_shared_since, current.agreedAt.orEmpty(), current.agreedVersion.orEmpty())
                    current.outdated ->
                        stringResource(R.string.usage_changed)
                    else -> stringResource(R.string.usage_not_shared)
                },
                style = MaterialTheme.typography.bodySmall,
            )
            if (current.waiting.isNotEmpty()) {
                Text(stringResource(R.string.usage_waiting, current.waiting.joinToString(", ")), style = MaterialTheme.typography.bodySmall)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = {
                    scope.launch { preview = withContext(Dispatchers.IO) { previewText() } }
                }) { Text(stringResource(R.string.usage_see_sent)) }
                OutlinedButton(onClick = { act { usageResetTotals() } }) { Text(stringResource(R.string.usage_forget)) }
            }
            val since = current.totalsSince
            if (since != null && current.totals.isNotBlank()) {
                Text(stringResource(R.string.usage_counted_since, since), style = MaterialTheme.typography.bodySmall)
                Text(current.totals, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
            } else {
                Text(stringResource(R.string.usage_counted_nothing), style = MaterialTheme.typography.bodySmall)
            }
        }
        error?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
    }

    if (asking) {
        UsageStatsQuestion(onDone = { asking = false })
    }
    preview?.let { text -> UsageStatsPreview(text, onClose = { preview = null }) }
}
