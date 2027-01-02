package tools.isekai.portalclient

import android.Manifest
import android.app.ActivityManager
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.Window
import android.os.SystemClock
import android.provider.Settings
import android.util.Log
import android.graphics.Color as AndroidColor
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import java.io.IOException
import java.net.SocketTimeoutException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import uniffi.portal_client_ffi.PortalConfig
import uniffi.portal_client_ffi.PortalException
import uniffi.portal_client_ffi.checkKeyHistories
import uniffi.portal_client_ffi.PathStatus
import uniffi.portal_client_ffi.PortalSession
import uniffi.portal_client_ffi.SessionObserver
import uniffi.portal_client_ffi.SessionState
import uniffi.portal_client_ffi.connect as portalConnect
import uniffi.portal_client_ffi.KeyHistoryView
import uniffi.portal_client_ffi.OpenedEndpoint
import uniffi.portal_client_ffi.checkKeyHistoryPassword
import uniffi.portal_client_ffi.exportSealedNextKey
import uniffi.portal_client_ffi.forgetEndpoint
import uniffi.portal_client_ffi.issueKeyHistory
import uniffi.portal_client_ffi.keyHistory
import uniffi.portal_client_ffi.sendKeyHistoryAgain
import uniffi.portal_client_ffi.usageFlush
import uniffi.portal_client_ffi.openEndpoint
import uniffi.portal_client_ffi.pairWithCode
import java.io.File
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.Executors

// Hardcoded for this PoC -- pointed at one known portal-server. No settings
// UI, per the plan's minimal-UI scope.
internal const val IDENTITY_URL = "https://identity.isekai.tools:9443"
internal const val PROXY_URL = "https://link.isekai.tools:6443"
// portal-core's own default, the same one portal-server and portal-client use
// when started without --protocol, so the app reaches a server set up the way
// docs/portal.md says. It MUST match the server's protocol exactly: pairing
// succeeds either way (a Grant is protocol-scoped, but pairing doesn't check
// reachability), and every connect then fails with "nothing reachable".
//
// Until now this was "isekai-validator-v1", camera-client's old name, because
// in October the Identity API answered 403 protocol-not-allowed for
// isekai-portal-v1 on our tenant. What an account may use is the Identity
// server's ceiling -- INDIVIDUAL_PROTOCOLS for accounts without an
// organisation, DEFAULT_PROTOCOLS for organisation tenants, or a per-user row
// (ISEKAI-identity's README) -- so this only works for accounts whose ceiling
// carries isekai-portal-v1.
internal const val PROTOCOL = "isekai-portal-v1"

// The logcat tag `PortalApplication` and `Auth0Client` already write under,
// so one filter shows the whole app. Theirs is private to their files.
private const val TAG = "PortalFFI"

/**
 * Which LLM server on the Jetson the chat goes to. Each is its own entry in
 * portal-server's catalogue (android/localline/demo-catalogue.toml), and a
 * session forwards exactly one service, so switching means reconnecting --
 * the picker is only enabled while disconnected. Pairing is per Endpoint, not
 * per service, so one pairing covers both.
 *
 * Lemonade on the Jetson currently fronts the same Ollama as a "cloud"
 * provider, hence the `ollama.` prefix on its model id -- same weights, but
 * reached through Lemonade's OpenAI-style API instead of Ollama's own.
 *
 * `model` is only the first choice: once connected, the app lists the models
 * the server actually has (`listModels`) and the person picks one. It is kept
 * as the default because the demo and the guides name it, and a server that
 * has it gets it selected without anyone touching the picker.
 */
private enum class Backend(val label: String, val service: String, val model: String) {
    OLLAMA("Ollama", "ollama", "qwen3.5:4b"),
    LEMONADE("Lemonade", "lemonade", "ollama.qwen3.5:4b"),
}

/**
 * Something a session said, and which connect attempt it came from.
 *
 * **The id is not decoration.** A callback belongs to the attempt that
 * installed it, and attempts overlap: a redial can be in flight while the
 * session it is replacing is still reporting. Without the id, an `ENDED` from
 * the old one would clear the new one -- and a route from the old one would
 * describe the new one's.
 */
private sealed interface SessionNews {
    val attempt: Long

    data class State(
        override val attempt: Long,
        val state: SessionState,
        val detail: String,
    ) : SessionNews

    data class Route(override val attempt: Long, val status: PathStatus) : SessionNews

    data class Rtt(override val attempt: Long, val millis: Double) : SessionNews
}

/**
 * What to do about Identity's "could not verify" answer, or null for any other
 * error.
 *
 * Identity says that both for a bad signature and for an Endpoint it cannot
 * find in the tenant the Auth0 token names (rust/isekai-p2p's config.rs). On a
 * phone it is the second: this app's key was registered under one sign-in -- an
 * organization, or "Continue with personal account" -- and the current sign-in
 * is the other. Signing out keeps the key, so signing back in the other way is
 * enough to hit it. The raw text names neither way out and talks about
 * `--organization`, a flag this app does not have.
 */
/**
 * Identity's "could not verify", as `isekai-p2p` explains it: a bad signature,
 * or an Endpoint it does not find in the tenant the token names. Pairing
 * registers on it (#542); otherwise it is the sign-in hint below.
 */
private fun isIdentityCouldNotVerify(e: Throwable): Boolean =
    e.message?.contains("Identity could not verify") == true

private fun signInMismatchHint(e: Throwable): String? =
    if (isIdentityCouldNotVerify(e)) {
        // **Logged because this is where the original goes.** The status line
        // is the only place an error reaches a person, and the hint takes it
        // over -- so without this the Endpoint ID, and the other reading of
        // the same answer (a signature that really is bad), leave no trace.
        Log.w(TAG, "sign-in mismatch, answering with the hint: ${e.message}")
        tr(R.string.sign_in_mismatch)
    } else {
        null
    }

/** Green: direct. Blue: through a relay. */
private val DirectGreen = Color(0xFF2E9E5B)
private val RelayBlue = Color(0xFF2F7BE5)

/**
 * A dot and a few words saying how sharing is connected.
 *
 * Green is a direct path, blue the relay, a pulsing grey dot a connection
 * being made, red one that needs the person (signed out, paired with nobody,
 * or no path at all). **The words always say it too**, so the colour is never
 * the only sign.
 */
private data class ShareLook(val color: Color, val label: String, val pulsing: Boolean)

@Composable
private fun shareLook(state: ShareService.State, route: ShareService.Route?): ShareLook = when (state) {
    is ShareService.State.Off -> ShareLook(Color.Gray, stringResource(R.string.share_not_sharing), false)
    is ShareService.State.Connecting -> ShareLook(Color.Gray, stringResource(R.string.share_connecting), true)
    is ShareService.State.Stuck -> ShareLook(MaterialTheme.colorScheme.error, stringResource(R.string.share_not_connected), false)
    is ShareService.State.Sharing -> when (route) {
        ShareService.Route.DIRECT -> ShareLook(DirectGreen, stringResource(R.string.share_direct), false)
        ShareService.Route.RELAY -> ShareLook(RelayBlue, stringResource(R.string.share_relay), false)
        ShareService.Route.NONE -> ShareLook(MaterialTheme.colorScheme.error, stringResource(R.string.share_no_path), false)
        // Sharing has started; the core's first route is a moment behind.
        null -> ShareLook(Color.Gray, stringResource(R.string.connected), true)
    }
}

/** The dot itself, pulsing while a connection is being made. */
@Composable
private fun ShareDot(look: ShareLook) {
    val alpha = if (look.pulsing) {
        val pulse = rememberInfiniteTransition(label = "share status")
        pulse.animateFloat(
            initialValue = 1f,
            targetValue = 0.3f,
            animationSpec = infiniteRepeatable(tween(700), RepeatMode.Reverse),
            label = "share status alpha",
        ).value
    } else {
        1f
    }
    Box(
        Modifier
            .size(12.dp)
            .background(look.color.copy(alpha = look.color.alpha * alpha), CircleShape)
    )
}

@Composable
private fun ShareStatus(state: ShareService.State, route: ShareService.Route?, count: Int) {
    val look = shareLook(state, route)
    val label = if (state is ShareService.State.Off || count == 0) look.label
        else look.label + " · " + pluralStringResource(R.plurals.service_count, count, count)
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        modifier = Modifier.semantics(mergeDescendants = true) {},
    ) {
        ShareDot(look)
        Text(label, style = MaterialTheme.typography.labelLarge)
    }
}

/** Two overlapping sheets: copy. Drawn, as the app carries no icon set. */
@Composable
private fun CopyGlyph(color: Color) {
    androidx.compose.foundation.Canvas(Modifier.size(18.dp)) {
        val w = 1.8.dp.toPx()
        val r = androidx.compose.ui.geometry.CornerRadius(2.dp.toPx())
        val sheet = androidx.compose.ui.geometry.Size(size.width * 0.62f, size.height * 0.62f)
        val stroke = androidx.compose.ui.graphics.drawscope.Stroke(width = w)
        drawRoundRect(color, topLeft = androidx.compose.ui.geometry.Offset(w, w), size = sheet, cornerRadius = r, style = stroke)
        drawRoundRect(
            color,
            topLeft = androidx.compose.ui.geometry.Offset(size.width - sheet.width - w, size.height - sheet.height - w),
            size = sheet, cornerRadius = r, style = stroke,
        )
    }
}

/** A cross: remove. */
@Composable
private fun CloseGlyph(color: Color) {
    androidx.compose.foundation.Canvas(Modifier.size(14.dp)) {
        val w = 2.dp.toPx()
        drawLine(color, androidx.compose.ui.geometry.Offset(0f, 0f), androidx.compose.ui.geometry.Offset(size.width, size.height), w)
        drawLine(color, androidx.compose.ui.geometry.Offset(size.width, 0f), androidx.compose.ui.geometry.Offset(0f, size.height), w)
    }
}

/** "relay" or "direct", and the round trip once there is one. */
private fun routeLine(route: PathStatus?, rttMs: Double?): String? {
    val where = when {
        route == null -> return null
        route.onRelay -> if (route.relay == null) tr(R.string.route_no_route) else tr(R.string.route_relay)
        else -> tr(R.string.route_direct)
    }
    // **Said even without a number.** The route is the part a person can act
    // on (a direct path means the relay is out of the way); the round trip is
    // sampled every few seconds, so it arrives after the route does.
    return if (rttMs == null) where else tr(R.string.route_with_rtt, where, rttMs.toInt())
}

/**
 * The least time to wait before redialing a session that barely lived.
 *
 * **The 4-second poll was doing this too.** A session that ends the moment it
 * is adopted -- a Grant revoked just after the connect succeeded, a peer
 * connection that fails validation immediately -- used to be noticed a poll
 * interval later, which put a floor under the connect → end → redial cycle.
 * A push notices it at once, and the redialer starts each relaunch at
 * `attempt = 0`, so without this the cycle runs at connect latency against
 * Identity and the proxy and never reaches `RECONNECT_BACKOFF_MS`, because
 * every cycle counts as a success.
 *
 * It is the poll's own interval on purpose: this is the floor that was there
 * before, not a new judgement about how fast is too fast. Only a session that
 * ended *this* quickly waits -- a long one that ends is still redialed at
 * once, which is the whole point of the callback.
 */
private const val REDIAL_FLOOR_MS = 4_000L

/**
 * How long to wait before trying to reconnect again, by attempt.
 *
 * Capped rather than unbounded: the thing being waited for is usually a
 * network that is already back, and a wait that grows past a few seconds
 * starts to read as "broken" to whoever is holding the phone. The last entry
 * repeats for every attempt after it.
 */
private val RECONNECT_BACKOFF_MS = listOf(1_000L, 2_000L, 4_000L, 8_000L, 15_000L)

// A reply failing this soon after the default network moved is put down to the
// move. Longer than `CLOSE_TIMEOUT` in portal-client-ffi, the most the old
// session's close can take to reach the chat's socket.
private const val NETWORK_CHANGE_BLAME_MS = 15_000L

/**
 * What the chat shows for a failed request. Closing the session on a network
 * change (#211) ends any reply in progress, and what that looks like from here
 * is a bare `java.io.EOFException`, which tells a person nothing. A truncated
 * last line can also surface as a JSON error, so that counts as the cut only
 * when the network has just moved; otherwise it is a real complaint about what
 * the server sent, as is an HTTP error, and those keep their own text. The raw
 * exception goes to logcat.
 */
private fun chatFailureText(e: Exception, networkJustChanged: Boolean): String = when {
    e is SocketTimeoutException -> tr(R.string.chat_fail_timeout)
    networkJustChanged && (e is IOException || e is JSONException) ->
        tr(R.string.chat_fail_network_changed)
    e is IOException ->
        tr(R.string.chat_fail_lost)
    else -> e.message ?: e.toString()
}

/** What one connect attempt leaves behind, for the retry loop to read. */
private enum class Attempt {
    Connected,

    /** Worth another go: a network that was not there, a relay that was busy. */
    Failed,

    /**
     * Not worth another go until a person does something. Two of those: an
     * `AuthError` -- no token, or one that expired -- and the sign-in mismatch
     * `signInMismatchHint` recognises, where the key belongs to another
     * tenant. Retrying either every few seconds would spin forever and bury
     * the one message that says what to do.
     */
    GiveUp,
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        // targetSdk 35+ draws every app edge to edge whether it asks or not
        // (and 36 removes the opt-out), so ask for it here too, for the same
        // look on older Android. The insets themselves are handled in
        // Compose, below.
        //
        // **No platform title bar** (#531). Edge to edge, where the window
        // put it and where the content began did not agree, and
        // `safeDrawingPadding` knows the system bars, not the title bar:
        // LocalLine's connection panel was drawn under it, tappable only at
        // its bottom edge. The same bar is drawn in Compose instead
        // ([TitleBar]), where the insets are all in one place.
        requestWindowFeature(Window.FEATURE_NO_TITLE)
        //
        // Both bars sit over dark colour -- the title bar's navy at the top,
        // the app's navy background at the bottom -- so ask for light icons
        // on both. The default style would pick dark ones whenever the phone
        // is in light mode: dark on dark.
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(AndroidColor.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(AndroidColor.TRANSPARENT),
        )
        super.onCreate(savedInstanceState)
        handleIfAuthRedirect(intent)
        // What the platform's title bar showed: the activity's label.
        val appTitle = title.toString()
        setContent {
            IsekaiTheme {
                Surface(
                    modifier = Modifier.fillMaxSize().isekaiBackground(),
                    color = Color.Transparent,
                    // Explicit: a transparent Surface would otherwise hand
                    // its content the ambient default, black.
                    contentColor = MaterialTheme.colorScheme.onSurface,
                ) {
                    val context = LocalContext.current
                    val consent = remember { PrivacyConsentStore(context) }
                    // Over the top, and not dismissable -- using the service
                    // means an account and personal information, so this is
                    // what a new install sees first and the only thing it can
                    // act on. Nothing behind it runs until then: no sign-in,
                    // no Endpoint key, no connect. Same gate as the camera
                    // app's MainActivity.
                    // The title bar takes the top of the safe area -- the status
                    // bar and a cutout behind its navy -- and the content the
                    // rest: out from under the navigation bar, the sides of a
                    // cutout and the keyboard. The Surface behind still fills
                    // the whole window, so the bottom bar shows the app's own
                    // background.
                    Column(modifier = Modifier.fillMaxSize()) {
                        TitleBar(appTitle)
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxWidth()
                                .windowInsetsPadding(
                                    WindowInsets.safeDrawing.only(
                                        WindowInsetsSides.Bottom + WindowInsetsSides.Horizontal,
                                    ),
                                ),
                        ) {
                            if (consent.needsAgreement) {
                                PrivacyConsentScreen(consent)
                            } else {
                                PortalScreen(
                                    keyFile = File(filesDir, "endpoint_key.pem"),
                                    pairedFile = File(filesDir, "paired_endpoint"),
                                )
                                // Past the policy, and not before: starts
                                // keeping usage counts, and asks once
                                // whether to share them (S6b).
                                UsageStatsStart(PROXY_URL)
                            }
                        }
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIfAuthRedirect(intent)
    }

    /**
     * Catches a Custom Tab dismissed without ever producing a redirect (back
     * button, swipe-away, or Auth0 itself showing an error page instead of
     * redirecting) -- onNewIntent's handleRedirect() never runs in that case,
     * so nothing would otherwise complete Auth0CallbackBroker's deferred and
     * AuthStore.signIn() would suspend forever (isekai-link#178). Android
     * always delivers a redirect's onNewIntent before this onResume for the
     * same foreground transition, so by the time this runs, a completed
     * broker has already cleared `pending` and this is a no-op; only a
     * still-pending one -- meaning no redirect arrived -- gets cancelled.
     */
    override fun onResume() {
        super.onResume()
        Auth0CallbackBroker.cancelPending()
    }

    /**
     * Keeps what was counted so far: from the background the process may be
     * killed without notice, and the usage counts in memory with it. Off the
     * main thread, since it writes files under a lock. A no-op before the
     * usage statistics have started.
     */
    override fun onStop() {
        super.onStop()
        Thread { usageFlush() }.start()
    }

    /**
     * The Auth0 redirect lands here as a `VIEW` intent (see the intent-filter
     * in AndroidManifest.xml) because `singleTop` keeps this Activity from
     * being recreated -- Android delivers it to the already-running instance
     * via `onNewIntent` rather than `onCreate` in the common case. Handling
     * both anyway covers the app being killed while the Custom Tab was open.
     * Mirrors `cameraclient.MainActivity`'s own version of this exactly.
     */
    private fun handleIfAuthRedirect(intent: Intent?) {
        val uri: Uri = intent?.data ?: return
        if (uri.scheme == Auth0Config.callbackScheme(this)) {
            Auth0CallbackBroker.handleRedirect(uri)
        }
    }
}

/**
 * The window's title bar, drawn here rather than by the platform (#531): the
 * app's name on navy, as the platform bar showed it, with the status bar and
 * a cutout above it inside the same colour.
 */
@Composable
private fun TitleBar(title: String) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .background(IsekaiColors.Navy)
            .windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Top + WindowInsetsSides.Horizontal))
            .heightIn(min = 56.dp)
            .padding(horizontal = 16.dp),
        contentAlignment = Alignment.CenterStart,
    ) {
        Text(title, style = MaterialTheme.typography.titleLarge, color = IsekaiColors.Text)
    }
}

/**
 * Open this app's Endpoint. **Before anything that uses the key**, the share
 * service included.
 *
 * The key is a file the core keeps in this app's own directory, with its ID,
 * key history and sealed next key beside it (key continuity P8c). Before
 * that it was [legacyKeyFile] (`endpoint_key.pem`), and the first call moves
 * it in -- so this app stays the Endpoint it was -- and then removes the old
 * file: after a rotation it would be a retired key, and moving it in again
 * would bring back an Endpoint that cannot sign. A key already moved in is
 * kept, so calling this again is safe.
 */
internal fun openThisEndpoint(legacyKeyFile: File): OpenedEndpoint {
    val legacy = legacyKeyFile.takeIf { it.exists() }?.readText()
    val opened = openEndpoint(legacy)
    if (legacy != null) legacyKeyFile.delete()
    return opened
}

/**
 * Saved chats are written here, not in the screen's own scope: leaving the
 * app (Back, or swiping it away) disposes the screen and cancels that scope,
 * which would drop a write still in flight.
 *
 * One thread, so saves, renames and deletes run one at a time and in the
 * order they were asked for: an older save cannot land after a newer one,
 * nor a waiting save bring a deleted chat back (#557 review).
 */
private val chatWriteScope = CoroutineScope(
    SupervisorJob() + Executors.newSingleThreadExecutor { r -> Thread(r, "chat-writes").apply { isDaemon = true } }
        .asCoroutineDispatcher(),
)

/** A reply placeholder that has received nothing yet is not worth keeping. */
private fun List<Pair<String, String>>.withoutEmptyReply(): List<Pair<String, String>> =
    if (isNotEmpty() && last().first != "you" && last().second.isEmpty()) dropLast(1) else this

@Composable
fun PortalScreen(keyFile: File, pairedFile: File) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    // Which app this is: ISEKAI LocalLine (chat) or ISEKAI Companion.
    // Set per app module in res/values; see portal-shared/build.gradle.kts.
    val isCompanionApp = context.resources.getBoolean(R.bool.is_companion)
    val authStore = remember { AuthStore.shared(context) }

    // Endpoint key: a file the core keeps in this app's own directory, with
    // its ID and key history beside it (key continuity P8c) -- see
    // [openThisEndpoint]. Registering it is pairing's business: see [pair].
    var opened by remember { mutableStateOf(runCatching { openThisEndpoint(keyFile) }) }
    val endpointId = opened.getOrNull()?.endpointId.orEmpty()
    // Shown, with a way out: nothing that uses the key works until it opens,
    // and a key kept before that cannot be read fails the same way each start.
    val openError = opened.exceptionOrNull()?.let { it.message ?: it.toString() }

    val authTokens by authStore.tokens.collectAsState()
    val authWorking by authStore.isWorking.collectAsState()
    var authError by remember { mutableStateOf<String?>(null) }
    // The manual-paste field: a fallback for when Auth0 itself is
    // unreachable, same role as cameraclient's own "fallback" token field --
    // only consulted when not signed in, never persisted.
    var manualToken by remember { mutableStateOf("") }

    var pairingCode by remember { mutableStateOf("") }

    /**
     * The Endpoint this key is paired with, remembered across launches.
     *
     * **A Grant survives a restart; this is what it takes for the app to act
     * like it.** Pairing produces a standing Grant held by the control plane,
     * keyed on `(server, client, protocol)` with no listener id — which is
     * exactly why `portal-server` can restart without anyone re-pairing. The
     * app had no record of it: `config.expectedEndpoint` started empty and
     * `paired` started false on every launch, so Connect was disabled and the
     * only way forward was to pair again, for a Grant already held. The
     * comment on the pairing success path has said "the server's Endpoint ID
     * is what a restart cannot invalidate" the whole time; the value was
     * being thrown away one launch later.
     *
     * Plain internal storage beside `endpoint_key.pem`, not `SecureStore`:
     * the peer's Endpoint ID is an identifier, not a credential — the app
     * prints its own on screen — and `SecureStore` is scoped to the Auth0
     * session on purpose. The Grant itself is not here to be stolen; it lives
     * with the control plane and is bound to the key next to this file.
     */
    val pairedEndpoint = remember {
        runCatching { if (pairedFile.exists()) pairedFile.readText().trim() else "" }
            .getOrDefault("")
    }
    var config by remember {
        mutableStateOf(
            PortalConfig(
                identityUrl = IDENTITY_URL,
                proxyUrl = PROXY_URL,
                protocol = PROTOCOL,
                auth0Token = "",
                service = Backend.OLLAMA.service,
                expectedEndpoint = pairedEndpoint,
                register = false,
                /*
                 * Both of these were fixed inside the FFI and are this app's to
                 * choose now (p2p_sdk_design.md D6). They are passed as "keep
                 * what we did" rather than changed here: an empty name
                 * registers under the same `portal-client-android` as before,
                 * and no protocols means the token carries the ceiling it
                 * always has.
                 *
                 * Worth revisiting on purpose rather than by accident:
                 * `Build.MODEL` would let a person with two phones tell their
                 * registrations apart, and naming `PROTOCOL` here would stop a
                 * stolen token reaching anything else this user is entitled to.
                 * Both change what people see, so they are product decisions.
                 */
                deviceName = "",
                protocols = emptyList(),
            )
        )
    }
    var paired by remember { mutableStateOf(pairedEndpoint.isNotEmpty()) }
    var session by remember { mutableStateOf<PortalSession?>(null) }

    /**
     * Where the Rust side's `SessionObserver` puts what it has to say.
     *
     * Unlimited and `trySend`: the callback arrives on one of the session's
     * own threads and must not block there, and the states are a handful over
     * a session's life, not a stream. Replaces a 4-second
     * `isClosed()` poll -- which could only say *that* a session ended,
     * never which way.
     */
    val sessionEvents = remember { Channel<SessionNews>(Channel.UNLIMITED) }
    /** Numbers the connect attempts, so an event can name the one it is from. */
    val attempts = remember { java.util.concurrent.atomic.AtomicLong(0) }
    /** The attempt whose session is the one on screen. */
    var liveAttempt by remember { mutableStateOf(0L) }
    /** When that session was adopted, to tell a flap from an ordinary end. */
    var adoptedAt by remember { mutableStateOf(0L) }
    /**
     * Whether the last session ended inside [REDIAL_FLOOR_MS] of being
     * adopted. Read and cleared by the redialer, which waits out the floor
     * before trying again.
     */
    var flapped by remember { mutableStateOf(false) }
    /** Which paths the live session has, and the round trip of the one in use. */
    var route by remember { mutableStateOf<PathStatus?>(null) }
    var rttMs by remember { mutableStateOf<Double?>(null) }
    /**
     * Which attempt `route`/`rttMs` describe.
     *
     * **Held rather than filtered, because the first route can arrive too
     * early.** The loop that publishes it starts as soon as the forward is
     * bound, which is *inside* the `portalConnect` call -- so the collector
     * can see it before `connectSession` resumes and sets `liveAttempt`.
     * Dropping it there would be permanent: `on_path` is only called on a
     * change, so a session that connects over the relay and never gets a
     * direct path has exactly one route to report in its whole life. Kept
     * with its attempt id and shown once that attempt is the live one.
     */
    var newsAttempt by remember { mutableStateOf(0L) }
    /**
     * The last attempt reported ended, whether or not its session was adopted
     * by then.
     *
     * **This is the race a push has and a poll does not.** The background task
     * that reports `ENDED` is spawned just before `connect` returns, so a
     * session that was already dead can report it before the line that adopts
     * it has run -- and the collector, finding nothing adopted, would have
     * dropped the only notice there was. `connectSession` checks this after
     * adopting instead.
     */
    var endedAttempt by remember { mutableStateOf(0L) }
    var localPort by remember { mutableStateOf<Int?>(null) }
    // Says who the remembered pairing is with, at launch. Without it the only
    // visible difference a restored pairing makes is that Connect is enabled,
    // and a *stale* one -- `portal-server` reinstalled with a new key -- looks
    // identical to a good one until the connect fails. Naming the Endpoint is
    // what makes "this is not the server I am looking at" something a person
    // can notice, and re-pairing the obvious next move.
    var status by remember {
        mutableStateOf(if (pairedEndpoint.isEmpty()) "" else tr(R.string.paired_with, pairedEndpoint))
    }
    var statusIsError by remember { mutableStateOf(false) }

    // The two ways on from a key that would not open (#530).
    fun openAgain() {
        opened = runCatching { openThisEndpoint(keyFile) }
    }
    // A new Endpoint: the server has to be paired with again.
    fun startAsNewEndpoint() {
        opened = runCatching {
            keyFile.delete()
            forgetEndpoint()
            openThisEndpoint(keyFile)
        }
        if (opened.isSuccess) {
            // **The pairing goes with the old Endpoint**: the server's grant
            // names it, not this one. Left in place, LocalLine offered Connect
            // against a server this key was never paired with.
            runCatching { pairedFile.delete() }
            paired = false
            config = config.copy(expectedEndpoint = "")
            // Nor is "Paired with <the old server>" left on screen (#532).
            status = tr(R.string.new_endpoint_pair_again)
            statusIsError = false
        }
    }

    var busy by remember { mutableStateOf(false) }

    // The servers' key histories, cross-checked with Identity each time the
    // app comes to the front (key continuity P8b): the daily round
    // `portal-client` keeps in a process that runs all day. The core asks
    // only about servers last checked a day or more ago, so most resumes send
    // nothing. A fork it finds makes the next connect fail as `PairAgain`
    // anyway; this says so before anyone tries. Here, behind the privacy
    // consent, because it reaches the service.
    val crossChecking = remember { java.util.concurrent.atomic.AtomicBoolean(false) }
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    DisposableEffect(lifecycle) {
        val observer = LifecycleEventObserver { _, event ->
            if (event != Lifecycle.Event.ON_RESUME || !crossChecking.compareAndSet(false, true)) {
                return@LifecycleEventObserver
            }
            scope.launch {
                try {
                    val found = withContext(Dispatchers.IO) { checkKeyHistories(IDENTITY_URL) }
                    for (check in found) Log.i(TAG, "key history of ${check.endpoint}: ${check.detail}")
                    val forked = found.filter { it.pairAgain }
                    if (forked.isNotEmpty()) {
                        statusIsError = true
                        status = forked.joinToString("\n") { tr(R.string.pair_again_detail, it.endpoint, it.detail) }
                    }
                } finally {
                    crossChecking.set(false)
                }
            }
        }
        lifecycle.addObserver(observer)
        onDispose { lifecycle.removeObserver(observer) }
    }

    /**
     * The reply being streamed, while there is one: what Stop cancels.
     * `busy` is set for the same span, so Pair, Connect and the prompt
     * field stay locked out exactly as before.
     */
    var replyJob by remember { mutableStateOf<Job?>(null) }

    /**
     * Whether a session is wanted — true from Connect until Disconnect.
     *
     * **This is the intent `session == null` used to stand in for**, and the
     * substitution is the bug: a reconnect that has just failed leaves
     * `session` null too, so the one event that could have retried declined to.
     */
    var wanted by remember { mutableStateOf(false) }

    /**
     * Bumped whenever something happens that makes retrying worth doing now —
     * a network arriving, or Connect being tapped while a retry is waiting.
     * A retry sitting in its backoff watches this and stops waiting.
     */
    var wakeRetry by remember { mutableStateOf(0) }
    // When the default network last moved, so a reply that dies right after
    // can say why. Only ever read to choose the wording of an error.
    var lastNetworkChangeMs by remember { mutableStateOf(0L) }

    /**
     * Whether a connect attempt is in flight.
     *
     * Separate from `busy`, which Pair and Send also use: see
     * `connectSession`. Deliberately **not** what Disconnect is gated on —
     * stopping has to stay available while an attempt is running, or the only
     * way out of a retry is to kill the app.
     */
    var connecting by remember { mutableStateOf(false) }

    var backend by remember { mutableStateOf(Backend.OLLAMA) }

    // **The model is the tester's choice, not the app's.** A fixed model only
    // worked on servers that happened to have it; anyone else got an HTTP 404
    // from Ollama or Lemonade on the first Send. Listed from the server once
    // the session is up, remembered per backend across launches.
    val modelPrefs = remember { context.getSharedPreferences("chat_model", Context.MODE_PRIVATE) }
    var models by remember { mutableStateOf(listOf<String>()) }
    var model by remember { mutableStateOf(Backend.OLLAMA.model) }
    var modelsError by remember { mutableStateOf<String?>(null) }

    var prompt by remember { mutableStateOf("") }

    LaunchedEffect(localPort, backend) {
        val saved = modelPrefs.getString(backend.service, null)
        model = saved ?: backend.model
        val port = localPort
        if (port == null) {
            models = emptyList()
            modelsError = null
            return@LaunchedEffect
        }
        val listed = runCatching { withContext(Dispatchers.IO) { listModels(port, backend) } }
        models = listed.getOrDefault(emptyList())
        modelsError = listed.exceptionOrNull()?.let { tr(R.string.models_list_failed, it.message ?: it.toString()) }
        // Keep the saved choice if the server still has it, else the default
        // if it has that, else the first one it lists. An empty or failed list
        // leaves `model` alone: Send then says what the server answered.
        if (models.isNotEmpty() && model !in models) {
            model = if (backend.model in models) backend.model else models.first()
        }
    }
    var chatLog by remember { mutableStateOf(listOf<Pair<String, String>>()) } // (who, text)

    // Sent as Ollama's "system" field on every request -- see
    // assets/system_prompt.md for the instruction itself. Loaded once and
    // reused rather than per-request: it's static for the life of the app.
    val systemPrompt = remember {
        context.assets.open("system_prompt.md").bufferedReader().use { it.readText() }
    }

    // Resolves the token to use for the next Pair/Connect call: a real,
    // auto-refreshed Auth0 session when signed in, the manual-paste fallback
    // otherwise. Suspend because a stale access token means a live refresh
    // call first (see AuthStore.accessToken).
    suspend fun currentAuth0Token(): String =
        if (authStore.isSignedIn) {
            authStore.accessToken()
        } else {
            manualToken.trim().also {
                if (it.isEmpty()) throw AuthError.NotSignedIn
            }
        }

    val canAuthenticate = authStore.isSignedIn || manualToken.isNotBlank()

    val focusManager = LocalFocusManager.current
    val keyboardController = LocalSoftwareKeyboardController.current

    // Shared by the Connect button and the network-change auto-reconnect
    // below -- both need the exact same "get a token, call connect(), record
    // the session" sequence, and having two copies is how they'd drift.
    // `reason` only changes what's shown on failure, so a dropped network
    // mid-reconnect doesn't read as if the button itself failed.
    suspend fun connectSession(reason: String): Attempt {
        // **Its own flag, not `busy`.** `busy` is shared with Pair and Send,
        // and a Send stream can run for a minute. If the redialer cleared it
        // on the way out, the prompt would come back live while the first
        // stream was still collecting, and two concurrent `Send`s both edit
        // the last `chatLog` entry -- they would interleave into one line and
        // clobber each other's tokens.
        connecting = true
        try {
            val token = currentAuth0Token()
            val stored = authStore.tokens.value
            val attempt = attempts.incrementAndGet()
            val s = withContext(Dispatchers.IO) {
                portalConnect(
                    config = config.copy(auth0Token = token, service = backend.service),
                    refreshToken = stored?.refreshToken,
                    accessTokenExpiresAtUnix = ((stored?.expiresAt ?: 0L) / 1000).toULong(),
                    // Any free port: this screen reads it back with localPort().
                    listenPort = 0u,
                    // `CONNECTING` and `FORWARDING` arrive on this very thread,
                    // before the call returns; the terminal one on a session
                    // thread. Both only ever `trySend`, so neither blocks the
                    // core.
                    observer = object : SessionObserver {
                        override fun onState(state: SessionState, detail: String) {
                            sessionEvents.trySend(SessionNews.State(attempt, state, detail))
                        }

                        override fun onPath(status: PathStatus) {
                            sessionEvents.trySend(SessionNews.Route(attempt, status))
                        }

                        override fun onRtt(rttMs: Double) {
                            sessionEvents.trySend(SessionNews.Rtt(attempt, rttMs))
                        }
                    },
                )
            }
            if (!wanted) {
                // Stopped while this was in flight. `portalConnect` is a
                // blocking FFI call that cancellation cannot interrupt, so by
                // the time anyone could say stop it has already built a live
                // session -- adopting it would reconnect somebody who just
                // asked not to be. `NonCancellable` because this coroutine is
                // very likely already cancelled, and a session dropped without
                // `disconnect()` leaves the tunnel up on the far side.
                withContext(NonCancellable + Dispatchers.IO) { s.disconnect() }
                return Attempt.Failed
            }
            // **Asked before it is adopted** -- see `endedAttempt`. Both this
            // and the collector run on the main dispatcher, so this reads a
            // value the collector has finished writing, never a half-written
            // one. Before the check sat below the adoption, which wrote
            // "Connected -- forwarding to ..." over the collector's "Session
            // ended (...)" and then returned without replacing it: the
            // redialer's `val why = status` quoted "Connected" as the reason
            // it was reconnecting.
            if (endedAttempt == attempt) {
                flapped = true
                // Off the main thread and uncancellable, the same as the
                // "stopped while in flight" path above and for the same
                // reason: `disconnect()` waits, and a handle dropped without
                // it leaves `Drop` to do that wait on a thread nobody chose.
                withContext(NonCancellable + Dispatchers.IO) { s.disconnect() }
                return Attempt.Failed
            }
            session = s
            liveAttempt = attempt
            adoptedAt = SystemClock.elapsedRealtime()
            localPort = s.localPort().toInt()
            statusIsError = false
            status = tr(R.string.connected_forwarding, backend.service, localPort ?: 0)
            return Attempt.Connected
        } catch (e: CancellationException) {
            // Not a failure of the connect, and not the retry loop's business:
            // caught by the generic clause below it would be written to the
            // status and classified as worth another go, which is a lie about
            // what happened.
            throw e
        } catch (e: AuthError) {
            // Nothing out here will fix this one, so the retry stops and the
            // message stays put instead of being overwritten every few seconds.
            statusIsError = true
            status = tr(R.string.attempt_failed, reason, e.message ?: e.toString())
            return Attempt.GiveUp
        } catch (e: PortalException.PairAgain) {
            // The server cannot be held to the key kept for it (a forked or
            // broken key history, or no statement from a server pinned
            // before). It says the same every time until it is paired again,
            // which starts its record over -- so stop, as for AuthError.
            statusIsError = true
            status = tr(R.string.attempt_failed_pair_again, reason, e.message ?: e.toString())
            return Attempt.GiveUp
        } catch (e: Exception) {
            statusIsError = true
            val hint = signInMismatchHint(e)
            status = tr(R.string.attempt_failed, reason, hint ?: e.message ?: e.toString())
            // Retrying cannot fix a sign-in mismatch, so stop, as for AuthError.
            return if (hint != null) Attempt.GiveUp else Attempt.Failed
        } finally {
            connecting = false
        }
    }

    // **One place redials, and it keeps trying.**
    //
    // What this replaces: two separate paths each called `connectSession`
    // exactly once and gave up if it failed, and the network-change callback
    // then declined to help because it tested `session == null` -- which is
    // just as true after a failed reconnect as after a deliberate Disconnect.
    // So a Wi-Fi -> cellular switch *with a gap in the middle* -- the phone on
    // no usable network for a few seconds, the ordinary shape of a handover --
    // left the app sitting on "Reconnect failed" with a working network and
    // nothing retrying. Measured on an emulator: 87 seconds in, still stuck,
    // ping to the control plane fine, and one tap of Connect fixed it
    // instantly. A switch with no gap recovered on its own, which is why the
    // demo and every casual test looked right.
    //
    // `wanted` is the intent that `session == null` was standing in for, and
    // the two callbacks below now only ever *clear* a session. Having one
    // redialer also retires the `busy` dance the two of them needed, which was
    // a race rather than a fix.
    LaunchedEffect(wanted, session) {
        if (!wanted || session != null) return@LaunchedEffect
        var attempt = 0
        while (isActive && wanted && session == null) {
            // **The floor the poll used to supply** -- see `REDIAL_FLOOR_MS`.
            // Read and cleared here rather than in the collector so that a
            // session which flapped is waited out once, by whoever is about
            // to try again.
            if (flapped) {
                flapped = false
                delay(REDIAL_FLOOR_MS)
                if (!wanted || session != null) break
            }
            // **Read before the attempt, not after.** A wake that lands while
            // the attempt is in flight is the important one: the attempt was
            // begun with no network and is doomed, and the network arriving
            // mid-flight is exactly the news worth acting on. Sampling after
            // it returns folds that wake into the baseline and sleeps out the
            // whole backoff with a working network -- the symptom this change
            // exists to remove, just time-boxed.
            val waking = wakeRetry
            val outcome = connectSession(if (attempt == 0) tr(R.string.reason_connect) else tr(R.string.reason_reconnect))
            if (outcome == Attempt.Connected) break
            // Kept, because the countdown below is about to overwrite it in
            // this same continuation -- so without this the failure never
            // reaches a frame, and a connect that keeps failing shows nothing
            // but a timer.
            val why = status
            attempt++
            if (outcome == Attempt.GiveUp) {
                // **Waits instead of returning.** Breaking out would leave this
                // effect finished with `wanted` still true and `session` still
                // null -- neither key changes when Connect is tapped, so the
                // effect would never restart and the button would do nothing.
                // Waiting here keeps the one thing that redials alive and lets
                // a tap, or a network arriving after a sign-in, start it again.
                // The auth message stays on screen until then.
                snapshotFlow { wakeRetry }.first { it != waking }
                attempt = 0
                continue
            }
            val wait = RECONNECT_BACKOFF_MS[
                minOf(attempt - 1, RECONNECT_BACKOFF_MS.lastIndex)
            ]
            statusIsError = false
            status = tr(R.string.reconnecting_in, (wait / 1000).toInt(), why)
            // A network arriving is reason to stop waiting -- that wait is the
            // only thing left between a returning network and a working tunnel.
            // Raced against the delay rather than cancelling this effect on it:
            // a connect in flight is a blocking FFI call that cancellation
            // cannot actually stop, so a cancelled one would run to completion
            // and drop its session without disconnecting it.
            withTimeoutOrNull(wait) {
                snapshotFlow { wakeRetry }.first { it != waking }
            }
        }
    }

    // **A token arriving is a wake.** `connectSession` parks the redialer on
    // an `AuthError` rather than returning, precisely so a sign-in can start
    // it again -- but nothing was telling it one had happened, so the park
    // only ever ended on a tap or a network change.
    //
    // **Keyed on the tokens, not on `canAuthenticate`.** That boolean is an
    // OR, and the case this exists for hides inside it: with a token left in
    // the fallback field *and* an Auth0 session, an access token that expires
    // with no refresh token (this app asks for no `offline_access`, so that
    // is the ordinary ending) makes `AuthStore` sign out and throw
    // `SessionExpired`. The redialer parks -- and `canAuthenticate` never
    // moved, because the stale manual token still counts. Signing in again
    // would not move it either, so the one event this is here to notice would
    // be the one it slept through. `manualToken` by its blankness rather than
    // its text, or every keystroke while pasting a token would cut a backoff
    // short.
    LaunchedEffect(authTokens, manualToken.isNotBlank()) {
        if (canAuthenticate) wakeRetry++
    }

    // Notice when the OS moves the default network out from under a session
    // (Wi-Fi <-> cellular). The underlying QUIC connection does not survive
    // that on its own: the local socket a session opened dies with the network
    // it was on, and nothing today makes the session migrate -- so without
    // this, the UI sits on a stale "Connected" long after the tunnel is dead,
    // and the first sign anything is wrong is the next send failing with
    // "Failed to connect to /127.0.0.1:<port>" (#211). Handled here rather
    // than deeper in the Rust core because noticing a network change is
    // Android's job to report and the app's to act on -- and a plain redial is
    // enough because pairing produced a standing grant, not a one-shot
    // capability.
    DisposableEffect(Unit) {
        val connectivityManager = context.getSystemService(ConnectivityManager::class.java)
        // Plain var, not Compose state: this is bookkeeping the callback
        // itself owns, and giving it to Compose would trigger a recomposition
        // for every network blip whether or not a session cared.
        var lastNetwork: Network? = null
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val previous = lastNetwork
                lastNetwork = network
                // On the main thread, because everything it touches is Compose
                // state and this runs on a callback thread of the framework's
                // choosing.
                scope.launch {
                    // **Unconditionally**, before any of the tests below: a
                    // retry waiting out its backoff needs to hear that the
                    // ground moved even -- especially -- when there is no
                    // session left to replace.
                    wakeRetry++
                    // The very first call just reports the network already in
                    // use when the callback registers; nothing to recover from.
                    if (previous == null || previous == network) return@launch
                    lastNetworkChangeMs = SystemClock.elapsedRealtime()
                    val old = session ?: return@launch
                    statusIsError = false
                    status = tr(R.string.network_changed_reconnecting)
                    session = null
                    localPort = null
                    // Best-effort: the old session's transport is almost
                    // certainly already dead on the network that just went
                    // away, so this is tidying up local state, not something a
                    // failure here should block the reconnect on. Clearing
                    // `session` above is what starts the redial.
                    runCatching { withContext(Dispatchers.IO) { old.disconnect() } }
                }
            }
        }
        connectivityManager?.registerDefaultNetworkCallback(callback)
        onDispose { connectivityManager?.unregisterNetworkCallback(callback) }
    }

    // Notice a session that died for any *other* reason than a network change:
    // a relay leg the control plane moved elsewhere, or a direct path that
    // stalls with no working relay behind it (#212). Pushed from Rust now,
    // not polled: `LaunchedEffect(Unit)` because the channel outlives any one
    // session, and the attempt id is what tells them apart.
    LaunchedEffect(Unit) {
        for (news in sessionEvents) {
            // The route and the numbers are only about the session on screen.
            // An attempt that was never adopted, or one already replaced, has
            // nothing to describe.
            // **Kept against the attempt, not matched against the live one.**
            // See `newsAttempt`: the first route can arrive before the session
            // it describes has been adopted, and there may never be a second.
            // Anything from an attempt already superseded is dropped.
            if (news is SessionNews.Route) {
                if (news.attempt >= newsAttempt) {
                    if (news.attempt != newsAttempt) rttMs = null
                    newsAttempt = news.attempt
                    route = news.status
                }
                continue
            }
            if (news is SessionNews.Rtt) {
                if (news.attempt >= newsAttempt) {
                    if (news.attempt != newsAttempt) route = null
                    newsAttempt = news.attempt
                    rttMs = news.millis
                }
                continue
            }
            val event = news as SessionNews.State
            // `ENDED` is the only state this app has nothing else to learn it
            // from. `CONNECTING` and `FORWARDING` happen inside the
            // `portalConnect` call it is blocked on, and `CLOSED` is the
            // answer to Disconnect, which it asked for -- a UI that wanted a
            // progress line would use them, and this one has its own.
            if (event.state != SessionState.ENDED) continue
            // Recorded before anything is decided, so `connectSession` can see
            // it even for a session that ended before it was adopted.
            endedAttempt = event.attempt
            // Older news than the attempt now in flight. The redialer only
            // starts one after this collector has cleared the session it
            // replaces, so an `ENDED` from behind that point is about a
            // session already gone, and letting it write the status would
            // stomp the "Connecting..." of the one being built.
            if (event.attempt < attempts.get()) continue
            // `wanted` because Disconnect sets it false and only clears
            // `session` once `disconnect()` returns, which takes a few
            // seconds -- an `ENDED` inside that window would announce
            // "reconnecting..." about a session the person tore down. (The
            // Rust side reports `CLOSED` for that case, but a session can
            // genuinely end of its own accord in the same window.)
            if (!wanted) continue
            statusIsError = false
            status = tr(R.string.session_ended_reconnecting, event.detail)
            if (liveAttempt == event.attempt) {
                val ending = session
                session = null
                localPort = null
                flapped = SystemClock.elapsedRealtime() - adoptedAt < REDIAL_FLOOR_MS
                // **Dropping it is not free any more.** `ENDED` is reported
                // before the teardown, so this handle is still mid-close:
                // releasing the last reference leaves `Drop` to run
                // `close_and_wait`, whose wait is now a real one, on whichever
                // thread the bindings free the object from. `launch` rather
                // than awaited, because this loop has to stay on the channel
                // and the main thread cannot hold still for it.
                if (ending != null) {
                    launch { withContext(NonCancellable + Dispatchers.IO) { ending.disconnect() } }
                }
            }
        }
    }


    fun send() {
        val port = localPort ?: return
        val userPrompt = prompt
        // Captured before this turn's placeholder entries go in --
        // this is what makes Ollama remember earlier turns at all
        // (see askOllamaChatStream: it's resent as /api/chat's
        // `messages` array every time, since Ollama itself keeps
        // no state between requests).
        val history = chatLog
        // A placeholder "ollama" entry that gets filled in as tokens
        // stream back, instead of one entry appended only once the
        // whole response is done -- this is also what avoids the
        // long-silent-wait issue that killed non-streamed replies:
        // stream:true means real bytes keep crossing the tunnel the
        // whole time, rather than sitting quiet for a minute-plus.
        val who = backend.service
        val target = backend
        val targetModel = model
        chatLog = chatLog + ("you" to userPrompt) + (who to "")
        prompt = ""
        busy = true
        replyJob = scope.launch {
            try {
                val stream = when (target) {
                    Backend.OLLAMA -> askOllamaChatStream(port, targetModel, history, userPrompt, systemPrompt)
                    Backend.LEMONADE -> askLemonadeChatStream(port, targetModel, history, userPrompt, systemPrompt)
                }
                stream.collect { delta ->
                    // The chat may have been emptied meanwhile (New chat);
                    // then the rest of this reply has nowhere to go.
                    val last = chatLog.lastOrNull() ?: return@collect
                    chatLog = chatLog.dropLast(1) + (last.first to last.second + delta)
                }
            } catch (e: Exception) {
                // Stop: keep what arrived so far as the reply, and say
                // nothing more. An empty placeholder goes, so the
                // conversation does not show (or resend) a blank reply.
                //
                // `!isActive` as well as the exception's type: Stop closes
                // the connection (see closedOnCancel), so the stream can
                // end in the IOException that close causes rather than in
                // a CancellationException, and that is no lost connection.
                if (e is CancellationException || !isActive) {
                    val last = chatLog.lastOrNull()
                    if (last != null && last.first == who && last.second.isEmpty()) chatLog = chatLog.dropLast(1)
                    if (e is CancellationException) throw e
                    return@launch
                }
                // Emptied meanwhile (New chat): not this chat's error.
                val last = chatLog.lastOrNull() ?: return@launch
                val soFar = if (last.first == who) last.second else ""
                Log.w("PortalChat", "chat request failed", e)
                val networkJustChanged =
                    SystemClock.elapsedRealtime() - lastNetworkChangeMs < NETWORK_CHANGE_BLAME_MS
                chatLog = chatLog.dropLast(1) + (who to soFar) + ("error" to chatFailureText(e, networkJustChanged))
            } finally {
                busy = false
                replyJob = null
            }
        }
    }

    /** Stops the reply being streamed; see the cancellation path in [send]. */
    fun stopReply() {
        replyJob?.cancel()
    }

    fun pair() {
        status = ""
        busy = true
        scope.launch {
            try {
                val token = currentAuth0Token()
                val code = pairingCode.trim()
                val updated = withContext(Dispatchers.IO) {
                    // **Registered when Identity does not know it** (#542).
                    // Whether it needed registering used to live only in
                    // the launch that made the key, so a key made and not
                    // paired before a restart was never registered, and
                    // every pairing after it was refused -- shown as a
                    // sign-in mismatch.
                    //
                    // Not registering every time: an Endpoint Identity
                    // knows would then go through registration's own
                    // refusals (a rate limit, a tenant's limit) on the way
                    // to a re-pairing that only needs a token. So issue
                    // first, and register only on Identity's "could not
                    // verify" -- its answer for an Endpoint it cannot find.
                    // The code is not spent by then: the token is issued
                    // before it is sent. For a key registered in another
                    // tenant the second try answers the same, and the
                    // sign-in hint is right.
                    try {
                        pairWithCode(config = config.copy(auth0Token = token, register = false), code = code)
                    } catch (e: PortalException) {
                        if (!isIdentityCouldNotVerify(e)) throw e
                        Log.i(TAG, "Identity does not know this Endpoint; pairing again, registering it")
                        pairWithCode(config = config.copy(auth0Token = token, register = true), code = code)
                    }
                }
                config = updated
                paired = true
                // **Re-pairing is the documented recovery from a
                // stale pairing, so make it land.** The redialer
                // may be mid-backoff against the Endpoint that
                // just got replaced; without this it waits out the
                // rest of it and then tries the old config once
                // more, and the "Paired with ..." below is
                // overwritten by its countdown within a second --
                // so a re-pair that worked reads on screen as a
                // continuing failure.
                wakeRetry++
                // Written here rather than at connect time: this
                // is the one moment the Endpoint ID is known to
                // be the one a Grant was just made for.
                //
                // A failure is said out loud rather than
                // swallowed. The Grant is real either way -- it is
                // the control plane's, not this file's -- but a
                // silent failure would promise that the next
                // launch remembers, and then quietly want a
                // pairing code again with nothing explaining why.
                val kept = runCatching {
                    pairedFile.writeText(updated.expectedEndpoint)
                }.isSuccess
                if (!kept) {
                    // `writeText` truncates when it opens, so a
                    // failure part-way through leaves an empty
                    // file and the message below is true. A
                    // failure to open at all leaves the *previous*
                    // Endpoint sitting there -- so the next launch
                    // would restore a pairing this one replaced,
                    // name it on screen, and offer Connect against
                    // a server that may no longer exist. Remove it
                    // rather than let the message be a lie.
                    runCatching { pairedFile.delete() }
                }
                statusIsError = false
                // **Say that it just worked, and clear the code.** A
                // launch already shows "Paired with <ID>" for the
                // pairing it remembers, so writing those same words
                // here changed nothing on screen: re-pairing with the
                // same server looked like nothing happened, and the
                // spent code stayed in the box as if it were still
                // waiting (clean-install test, ISK-180). The code is
                // single use, so there is nothing left to keep it for.
                pairingCode = ""
                // A standing grant now -- no listener id to show;
                // the server's Endpoint ID is what a restart
                // cannot invalidate.
                val done = tr(
                    if (isCompanionApp) R.string.paired_now_companion else R.string.paired_now,
                    updated.expectedEndpoint,
                )
                status = if (kept) done else done + " " + tr(R.string.pair_not_saved)
            } catch (e: Exception) {
                statusIsError = true
                status = tr(R.string.pair_failed, signInMismatchHint(e) ?: e.message ?: e.toString())
            } finally {
                busy = false
            }
        }
    }

    fun connect() {
        status = ""
        // Says what is wanted; the redialer above does it. Waking
        // it too, so tapping Connect during a backoff tries now
        // rather than waiting the rest of it out -- and so the tap
        // does something visible even when `wanted` was already
        // true.
        wanted = true
        wakeRetry++
    }

    fun disconnect() {
        // **Before anything else.** This is the one thing that
        // stops the redialer, and it has to be false before
        // `session` goes null or it would read that as a session
        // to recover.
        wanted = false
        status = ""
        val s = session
        if (s == null) {
            // Retrying rather than connected. There is nothing to
            // tear down; clearing `wanted` above is the whole of
            // it, and saying so is what tells the person it
            // stopped.
            statusIsError = false
            status = tr(R.string.disconnected)
            return
        }
        busy = true
        scope.launch {
            // disconnect() now waits (bounded, up to a few
            // seconds) for the tunnel to actually report itself
            // torn down, not just for the cancel signal to be
            // sent -- run it off the main thread like every other
            // FFI call here, or this would freeze the UI for that
            // whole wait.
            withContext(Dispatchers.IO) { s.disconnect() }
            session = null
            localPort = null
            statusIsError = false
            status = tr(R.string.disconnected)
            busy = false
        }
    }

    // When each action is allowed. These were on the buttons themselves; they
    // are here because LocalLine reaches them from a menu and a dialog too.
    val canPair = !busy && !connecting && canAuthenticate &&
        pairingCode.isNotBlank() && session == null && openError == null
    // **`canAuthenticate` is new here, and it is not new in spirit.**
    // `paired` could previously only become true by way of a successful Pair,
    // which is gated on it -- so Connect was unreachable while signed out
    // without anyone saying so. A remembered pairing removes that accident:
    // without this the button would be live on a signed-out launch, spend an
    // attempt, and park on an auth error.
    val canConnect = !busy && !connecting && paired && canAuthenticate &&
        session == null
    // **`wanted` too, and not gated on `connecting`.** While the redialer is
    // retrying there is no session, so gating on one left the only way to
    // stop it being to kill the app.
    val canDisconnect = (session != null || wanted) && !busy
    val canSend = localPort != null && !busy && prompt.isNotBlank()

    fun signIn() {
        authError = null
        scope.launch {
            try {
                authStore.signIn(context)
            } catch (e: Exception) {
                authError = e.message
            }
        }
    }

    // Tap anywhere outside a field to drop focus and hide the keyboard. This
    // Activity has no back stack (singleTop, one Activity total), so BACK is
    // not a safe way to dismiss the keyboard here -- it can finish() the
    // Activity instead, and that can happen on a delay that makes it look
    // like a later, unrelated tap caused the app to exit.
    val dismissKeyboardOnTap = Modifier.pointerInput(Unit) {
        detectTapGestures(onTap = {
            focusManager.clearFocus()
            keyboardController?.hide()
        })
    }

    // Account, pairing and keys: one ⋮ menu and its dialogs, the same in
    // both apps.
    var menuOpen by remember { mutableStateOf(false) }
    var pairDialog by remember { mutableStateOf(false) }
    var tokenDialog by remember { mutableStateOf(false) }
    var idDialog by remember { mutableStateOf(false) }
    // Saveable: "Save sealed next key" leaves for the system's file picker,
    // and an Activity recreated meanwhile has to bring the dialog -- and the
    // launcher inside it that takes the picker's answer -- back.
    var keyHistoryDialog by rememberSaveable { mutableStateOf(false) }
    var usageDialog by remember { mutableStateOf(false) }
    val accountDialogs: @Composable () -> Unit = {
        if (pairDialog) {
            AlertDialog(
                onDismissRequest = { pairDialog = false },
                title = { Text(stringResource(R.string.pair_title)) },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(stringResource(R.string.pair_body), style = MaterialTheme.typography.bodyMedium)
                        LabeledField(stringResource(R.string.pairing_code), pairingCode, enabled = session == null) { pairingCode = it }
                    }
                },
                confirmButton = {
                    TextButton(onClick = { pairDialog = false; pair() }, enabled = canPair) { Text(stringResource(R.string.pair_button)) }
                },
                dismissButton = { TextButton(onClick = { pairDialog = false }) { Text(stringResource(R.string.cancel)) } },
            )
        }

        if (tokenDialog) {
            AlertDialog(
                onDismissRequest = { tokenDialog = false },
                title = { Text(stringResource(R.string.access_token_title)) },
                text = {
                    LabeledField(stringResource(R.string.access_token_label), manualToken) {
                        manualToken = it
                    }
                },
                confirmButton = { TextButton(onClick = { tokenDialog = false }) { Text(stringResource(R.string.done)) } },
            )
        }

        if (idDialog) {
            AlertDialog(
                onDismissRequest = { idDialog = false },
                title = { Text(stringResource(R.string.endpoint_id_title)) },
                text = {
                    Text(
                        if (openError != null) stringResource(R.string.endpoint_id_none) else endpointId,
                        style = MaterialTheme.typography.bodySmall,
                    )
                },
                confirmButton = {
                    TextButton(
                        onClick = {
                            context.getSystemService(ClipboardManager::class.java)
                                ?.setPrimaryClip(ClipData.newPlainText("Endpoint ID", endpointId))
                            idDialog = false
                        },
                        enabled = endpointId.isNotEmpty(),
                    ) { Text(stringResource(R.string.copy)) }
                },
                dismissButton = { TextButton(onClick = { idDialog = false }) { Text(stringResource(R.string.close)) } },
            )
        }

        // The same panel as Companion's (P8c covers both portal apps, #530), in a
        // dialog: LocalLine's screen is the chat.
        if (keyHistoryDialog) {
            AlertDialog(
                onDismissRequest = { keyHistoryDialog = false },
                text = {
                    Column(
                        modifier = Modifier.verticalScroll(rememberScrollState()),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        KeyHistorySection(config, endpointId, signedIn = authTokens != null) { currentAuth0Token() }
                    }
                },
                confirmButton = { TextButton(onClick = { keyHistoryDialog = false }) { Text(stringResource(R.string.close)) } },
            )
        }

        // The same section as Companion's, in a dialog for the same reason.
        if (usageDialog) {
            AlertDialog(
                onDismissRequest = { usageDialog = false },
                text = {
                    Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
                        UsageStatsSection()
                    }
                },
                confirmButton = { TextButton(onClick = { usageDialog = false }) { Text(stringResource(R.string.close)) } },
            )
        }
    }
    /** The menu items both apps have; [extra] goes between pairing and the ID. */
    val accountMenu: @Composable ColumnScope.(extra: @Composable ColumnScope.() -> Unit) -> Unit = { extra ->
        if (authTokens != null) {
            DropdownMenuItem(
                text = { Text(stringResource(R.string.menu_sign_out)) },
                onClick = { menuOpen = false; authStore.signOut() },
            )
        } else {
            DropdownMenuItem(
                text = { Text(stringResource(R.string.menu_sign_in_auth0)) },
                enabled = !authWorking,
                onClick = { menuOpen = false; signIn() },
            )
            DropdownMenuItem(
                text = { Text(stringResource(R.string.menu_use_token)) },
                onClick = { menuOpen = false; tokenDialog = true },
            )
        }
        DropdownMenuItem(
            text = { Text(stringResource(R.string.menu_pair_code)) },
            // Re-pairing replaces the Endpoint a live session is
            // using; Disconnect first, as the field always required.
            enabled = session == null,
            onClick = { menuOpen = false; pairDialog = true },
        )
        extra()
        DropdownMenuItem(
            text = { Text(stringResource(R.string.endpoint_id_title)) },
            onClick = { menuOpen = false; idDialog = true },
        )
        DropdownMenuItem(
            text = { Text(stringResource(R.string.key_history)) },
            onClick = { menuOpen = false; keyHistoryDialog = true },
        )
        DropdownMenuItem(
            text = { Text(stringResource(R.string.usage_statistics)) },
            onClick = { menuOpen = false; usageDialog = true },
        )
        DropdownMenuItem(
            text = { Text(stringResource(R.string.menu_send_feedback)) },
            onClick = { menuOpen = false; sendFeedback(context) },
        )
        DropdownMenuItem(
            text = { Text(stringResource(R.string.menu_service_status)) },
            onClick = { menuOpen = false; openServiceStatus(context) },
        )
    }

    if (isCompanionApp) {
        // The Companion app has one job, and it goes first, as the main glass
        // card; account and pairing follow in a second one. No heading: the
        // window's title bar already names the app.
        Column(
            modifier = Modifier
                .fillMaxSize()
                .then(dismissKeyboardOnTap)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            // One line on top: signed in and paired, or the one next step.
            // Account, pairing, the Endpoint ID and keys are in the ⋮ menu,
            // as in LocalLine.
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                val (dot, headline) = when {
                    openError != null -> MaterialTheme.colorScheme.error to stringResource(R.string.key_open_failed_headline)
                    !canAuthenticate -> MaterialTheme.colorScheme.outline to stringResource(R.string.not_signed_in)
                    !paired -> MaterialTheme.colorScheme.outline to stringResource(R.string.not_paired)
                    else -> IsekaiColors.Ok to stringResource(R.string.signed_in_paired)
                }
                Box(Modifier.weight(1f).glass()) {
                    Row(
                        modifier = Modifier.padding(start = 16.dp, end = 10.dp, top = 6.dp, bottom = 6.dp).heightIn(min = 40.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Box(Modifier.size(10.dp).background(dot, CircleShape))
                        Text(headline, style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f))
                        when {
                            openError != null -> {}
                            !canAuthenticate -> Button(onClick = { signIn() }, enabled = !authWorking) {
                                Text(if (authWorking) stringResource(R.string.signing_in) else stringResource(R.string.sign_in))
                            }
                            !paired -> Button(onClick = { pairDialog = true }) { Text(stringResource(R.string.pair_ellipsis)) }
                        }
                    }
                }
                Box {
                    TextButton(
                        onClick = { menuOpen = true },
                        modifier = Modifier.semantics { contentDescription = tr(R.string.cd_account_menu) },
                    ) {
                        Text("⋮", style = MaterialTheme.typography.titleLarge)
                    }
                    DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                        accountMenu {}
                    }
                }
            }

            // Errors stay on the screen, not in the menu.
            openError?.let { why ->
                EndpointOpenProblem(why, onTryAgain = ::openAgain, onStartNew = ::startAsNewEndpoint)
            }
            if (status.isNotBlank()) {
                Text(
                    status,
                    style = MaterialTheme.typography.bodySmall,
                    color = if (statusIsError) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            authError?.let {
                Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
            }

            Column(
                modifier = Modifier.fillMaxWidth().glass(strong = true).padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                ShareSection(paired = paired, signedIn = authTokens != null)
            }
        }
        accountDialogs()
        return
    }

    // --- ISEKAI LocalLine ------------------------------------------------
    // The screen is the chat. Above it, one panel says whether there is a
    // connection and offers the one next step (sign in, pair, connect or
    // disconnect); everything else -- account, pairing, this phone's Endpoint
    // ID -- is in the ⋮ menu.
    var detailsDialog by remember { mutableStateOf(false) }
    var modelDialog by remember { mutableStateOf(false) }

    // --- Saved chats (ISK-265) -------------------------------------------
    // Every chat is kept on this phone (ChatStore), so it survives closing
    // the app, and the Chats panel switches between them. The server is not
    // involved: it keeps no conversations, and each request already carries
    // the whole chat (`history` in send()), so a chat opened again simply
    // continues. New chat keeps the server and model.
    val chatStore = remember { ChatStore(File(context.filesDir, "chats")) }
    var savedChats by remember { mutableStateOf(listOf<SavedChat>()) }
    /** The chat on screen; null until its first message is saved. */
    var chatId by remember { mutableStateOf<String?>(null) }
    var chatTitle by remember { mutableStateOf("") }
    var chatCreatedMs by remember { mutableStateOf(0L) }
    /** What was last saved or loaded, so opening a chat does not re-save it as new. */
    var savedSnapshot by remember { mutableStateOf<Pair<List<Pair<String, String>>, String>?>(null) }
    var chatsLoaded by remember { mutableStateOf(false) }
    /** The last write of a chat failed; cleared by the next one that works. */
    var chatSaveFailed by remember { mutableStateOf(false) }
    val drawerState = rememberDrawerState(DrawerValue.Closed)
    var renaming by remember { mutableStateOf<SavedChat?>(null) }
    var deleting by remember { mutableStateOf<SavedChat?>(null) }

    LaunchedEffect(Unit) {
        val all = withContext(Dispatchers.IO) { chatStore.list() }
        savedChats = all
        // Reopen the chat used last, as if the app had never closed.
        val last = all.firstOrNull()
        if (last != null && chatLog.isEmpty()) {
            chatId = last.id
            chatTitle = last.title
            chatCreatedMs = last.createdMs
            chatLog = last.log
            savedSnapshot = last.log to last.title
        }
        chatsLoaded = true
    }

    // Not cancelled by the next change or by leaving the app: a chat
    // switched away from, or closed mid-reply, is still written.
    fun writeChat(chat: SavedChat) {
        chatWriteScope.launch { chatSaveFailed = !chatStore.save(chat) }
    }

    fun saveChat(log: List<Pair<String, String>>) {
        if (!chatsLoaded || log.isEmpty()) return
        if (savedSnapshot == (log to chatTitle)) return
        val now = System.currentTimeMillis()
        val id = chatId ?: chatStore.newId().also {
            chatId = it
            chatCreatedMs = now
        }
        val chat = SavedChat(id, chatTitle, chatCreatedMs, now, backend.service, model, log)
        savedSnapshot = chat.log to chat.title
        savedChats = listOf(chat) + savedChats.filter { it.id != id }
        writeChat(chat)
    }

    // Saved once a reply is done (not per streamed token), and after a rename.
    LaunchedEffect(chatLog, busy, chatTitle, chatsLoaded) {
        if (!busy) saveChat(chatLog)
    }
    // Mid-reply, the question is saved as soon as it is sent, and whatever
    // has arrived of the reply when the app leaves the screen, so closing
    // the app during a reply does not lose the turn.
    LaunchedEffect(busy) {
        if (busy) saveChat(chatLog.withoutEmptyReply())
    }
    DisposableEffect(lifecycle) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) saveChat(chatLog.withoutEmptyReply())
        }
        lifecycle.addObserver(observer)
        onDispose { lifecycle.removeObserver(observer) }
    }

    // One reply at a time: no switching while one is being written.
    val canSwitchChat = replyJob == null && !busy

    fun startNewChat() {
        chatId = null
        chatTitle = ""
        chatCreatedMs = 0L
        chatLog = emptyList()
        savedSnapshot = null
        prompt = ""
    }

    fun openChat(chat: SavedChat) {
        chatId = chat.id
        chatTitle = chat.title
        chatCreatedMs = chat.createdMs
        chatLog = chat.log
        savedSnapshot = chat.log to chat.title
        prompt = ""
    }

    fun renameChat(chat: SavedChat, title: String) {
        val clean = title.trim()
        if (chat.id == chatId) {
            chatTitle = clean // the save effect writes it
            return
        }
        val renamed = chat.copy(title = clean)
        savedChats = savedChats.map { if (it.id == chat.id) renamed else it }
        writeChat(renamed)
    }

    fun deleteChat(chat: SavedChat) {
        // Its reply is still being written into chatLog: Stop it first
        // (the panel does not offer Delete for it then).
        if (chat.id == chatId && !canSwitchChat) return
        savedChats = savedChats.filter { it.id != chat.id }
        chatWriteScope.launch { chatStore.delete(chat.id) }
        if (chat.id == chatId) startNewChat()
    }

    // `reverseScrolling`: 0 is the bottom, so the newest text stays in view
    // as a reply streams in, with nothing to recompute per token.
    val chatScroll = rememberScrollState()
    LaunchedEffect(chatLog.size) { chatScroll.animateScrollTo(0) }

    // Back closes the Chats panel, rather than leaving the app.
    BackHandler(enabled = drawerState.isOpen) { scope.launch { drawerState.close() } }

    ModalNavigationDrawer(
        drawerState = drawerState,
        drawerContent = {
            ModalDrawerSheet(drawerContainerColor = MaterialTheme.colorScheme.surfaceContainer) {
                ChatsPanel(
                    chats = savedChats,
                    currentId = chatId,
                    enabled = canSwitchChat,
                    onNewChat = { startNewChat(); scope.launch { drawerState.close() } },
                    onOpen = { openChat(it); scope.launch { drawerState.close() } },
                    onRename = { renaming = it },
                    onDelete = { deleting = it },
                )
            }
        },
    ) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .then(dismissKeyboardOnTap)
            .padding(horizontal = 16.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        // --- Connection status + menu -----------------------------------
        // One line: the state and the one next step. The detail behind it
        // (route, the last status message, the paired server) is under
        // "Connection details" in the menu.
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            // The Chats panel; a swipe from the left edge opens it too.
            IconButton(
                onClick = { scope.launch { drawerState.open() } },
                modifier = Modifier.semantics { contentDescription = tr(R.string.chats) },
            ) {
                Text("☰", style = MaterialTheme.typography.titleLarge)
            }
            val (dot, headline) = when {
                // First: nothing below it works until the key opens (#530).
                openError != null -> MaterialTheme.colorScheme.error to stringResource(R.string.key_open_failed_headline)
                !canAuthenticate -> MaterialTheme.colorScheme.outline to stringResource(R.string.not_signed_in)
                !paired -> MaterialTheme.colorScheme.outline to stringResource(R.string.not_paired)
                session != null -> IsekaiColors.Ok to stringResource(R.string.connected)
                wanted || connecting -> IsekaiColors.Pending to stringResource(R.string.connecting_ellipsis)
                else -> MaterialTheme.colorScheme.outline to stringResource(R.string.share_not_connected)
            }
            Box(Modifier.weight(1f).glass(strong = true)) {
                Row(
                    modifier = Modifier.padding(start = 16.dp, end = 10.dp, top = 6.dp, bottom = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Box(Modifier.size(10.dp).background(dot, CircleShape))
                    Text(headline, style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f))
                    when {
                        // The way out is offered just below the panel.
                        openError != null -> {}
                        !canAuthenticate -> Button(onClick = { signIn() }, enabled = !authWorking) {
                            Text(if (authWorking) stringResource(R.string.signing_in) else stringResource(R.string.sign_in))
                        }
                        !paired -> Button(onClick = { pairDialog = true }) { Text(stringResource(R.string.pair_ellipsis)) }
                        session != null || wanted ->
                            OutlinedButton(onClick = { disconnect() }, enabled = canDisconnect) { Text(stringResource(R.string.disconnect)) }
                        else -> Button(onClick = { connect() }, enabled = canConnect) { Text(stringResource(R.string.connect)) }
                    }
                }
            }
            Box {
                TextButton(onClick = { menuOpen = true }) {
                    Text("⋮", style = MaterialTheme.typography.titleLarge)
                }
                DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.new_chat)) },
                        enabled = canSwitchChat && chatLog.isNotEmpty(),
                        onClick = { menuOpen = false; startNewChat() },
                    )
                    HorizontalDivider()
                    accountMenu {
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.service_and_model)) },
                            onClick = { menuOpen = false; modelDialog = true },
                        )
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.connection_details)) },
                            onClick = { menuOpen = false; detailsDialog = true },
                        )
                    }
                }
            }
        }

        // Errors are not left in the menu: a failure the screen doesn't
        // mention reads as the app doing nothing.
        // **The key first** (#530): with it unopened the ID was blank and Pair
        // disabled, and nothing on screen said why or offered a way out.
        openError?.let { why ->
            EndpointOpenProblem(why, onTryAgain = ::openAgain, onStartNew = ::startAsNewEndpoint)
        }
        if (statusIsError && status.isNotBlank()) {
            Text(status, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
        }
        authError?.let {
            Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
        }

        // The service and model are chosen under "Service and model" in
        // the menu; a failure to list models stays on screen.
        modelsError?.let {
            Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
        }

        // Stays until a save works. Each one writes the whole chat, so the next
        // message in that chat makes up for the one that failed.
        if (chatSaveFailed) {
            Text(
                stringResource(R.string.chat_save_failed),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
            )
        }

        // --- Chat -----------------------------------------------------------
        Column(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .verticalScroll(chatScroll, reverseScrolling = true),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            if (chatLog.isEmpty()) {
                Text(
                    if (localPort == null) stringResource(R.string.chat_empty_connect) else stringResource(R.string.chat_empty_ask, model),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            for ((index, entry) in chatLog.withIndex()) {
                // The newest reply is still being written while a send is:
                // its fences are read as streaming, and it has no
                // press-and-hold Copy until it is done.
                ChatBubble(entry.first, entry.second, streaming = busy && index == chatLog.lastIndex)
            }
        }

        Row(
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            OutlinedTextField(
                value = prompt,
                onValueChange = { prompt = it },
                label = { Text(stringResource(R.string.prompt_label)) },
                modifier = Modifier.weight(1f),
                singleLine = true,
                enabled = localPort != null && !busy,
            )
            if (replyJob != null) {
                Button(onClick = { stopReply() }) { Text(stringResource(R.string.stop)) }
            } else {
                Button(onClick = { send() }, enabled = canSend) { Text(stringResource(R.string.send)) }
            }
        }
    }
    } // ModalNavigationDrawer

    renaming?.let { chat ->
        var newTitle by remember(chat.id) { mutableStateOf(if (chat.id == chatId) chatTitle.ifBlank { chat.displayTitle } else chat.displayTitle) }
        AlertDialog(
            onDismissRequest = { renaming = null },
            title = { Text(stringResource(R.string.rename_chat)) },
            text = { LabeledField(stringResource(R.string.name_label), newTitle) { newTitle = it } },
            confirmButton = {
                TextButton(
                    onClick = { renameChat(chat, newTitle); renaming = null },
                    enabled = newTitle.isNotBlank(),
                ) { Text(stringResource(R.string.rename)) }
            },
            dismissButton = { TextButton(onClick = { renaming = null }) { Text(stringResource(R.string.cancel)) } },
        )
    }

    deleting?.let { chat ->
        AlertDialog(
            onDismissRequest = { deleting = null },
            title = { Text(stringResource(R.string.delete_chat_q)) },
            text = { Text(stringResource(R.string.delete_chat_body, chat.displayTitle)) },
            confirmButton = {
                TextButton(onClick = { deleteChat(chat); deleting = null }) { Text(stringResource(R.string.delete)) }
            },
            dismissButton = { TextButton(onClick = { deleting = null }) { Text(stringResource(R.string.cancel)) } },
        )
    }

    if (modelDialog) {
        AlertDialog(
            onDismissRequest = { modelDialog = false },
            title = { Text(stringResource(R.string.service_and_model)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(stringResource(R.string.service), style = MaterialTheme.typography.titleSmall)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        for (b in Backend.entries) {
                            FilterChip(
                                selected = backend == b,
                                onClick = { backend = b },
                                label = { Text(b.label) },
                                // One service per session: pick before
                                // Connect, or Disconnect first to switch.
                                // `wanted`, not `session`: between reconnect
                                // attempts there is no session, and a switch
                                // then would quietly change what the retry
                                // dials.
                                enabled = !wanted && !busy,
                            )
                        }
                    }
                    if (wanted) {
                        Text(
                            stringResource(R.string.disconnect_to_switch),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Text(stringResource(R.string.model), style = MaterialTheme.typography.titleSmall)
                    when {
                        localPort == null -> Text(
                            stringResource(R.string.connect_to_see_models),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        models.isEmpty() -> Text(
                            modelsError ?: stringResource(R.string.no_models),
                            style = MaterialTheme.typography.bodySmall,
                            color = if (modelsError != null) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        else -> Column(Modifier.heightIn(max = 280.dp).verticalScroll(rememberScrollState())) {
                            for (m in models) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    RadioButton(
                                        selected = m == model,
                                        enabled = !busy,
                                        onClick = {
                                            model = m
                                            modelPrefs.edit().putString(backend.service, m).apply()
                                        },
                                    )
                                    Text(m, style = MaterialTheme.typography.bodyMedium)
                                }
                            }
                        }
                    }
                }
            },
            confirmButton = { TextButton(onClick = { modelDialog = false }) { Text(stringResource(R.string.done)) } },
        )
    }

    if (detailsDialog) {
        AlertDialog(
            onDismissRequest = { detailsDialog = false },
            title = { Text(stringResource(R.string.connection_details)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    // **Only while the session it describes is the live one.**
                    // A route with no session is either stale or about to be,
                    // and a line that lingers after the tunnel is gone is
                    // worse than no line -- while a route that arrived before
                    // its session was adopted is the only one there will be,
                    // so it is held until this is true rather than dropped.
                    val live = routeLine(route, rttMs)
                        ?.takeIf { session != null && newsAttempt == liveAttempt }
                    Text(
                        stringResource(R.string.details_path, live ?: stringResource(R.string.not_connected_lower)),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Text(stringResource(R.string.details_service, backend.service), style = MaterialTheme.typography.bodyMedium)
                    if (localPort != null) Text(stringResource(R.string.details_model, model), style = MaterialTheme.typography.bodyMedium)
                    if (status.isNotBlank()) {
                        Text(
                            status,
                            style = MaterialTheme.typography.bodySmall,
                            color = if (statusIsError) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Text(
                        if (config.expectedEndpoint.isNotEmpty()) stringResource(R.string.details_server, config.expectedEndpoint) else stringResource(R.string.details_server_not_paired),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            },
            confirmButton = { TextButton(onClick = { detailsDialog = false }) { Text(stringResource(R.string.close)) } },
        )
    }



    accountDialogs()
}

/**
 * This app's Endpoint key would not open: why, and the two ways on (#530).
 * Shared by both portal apps, so neither is left with a blank Endpoint ID and
 * a disabled Pair that nothing explains.
 *
 * **Starting over is asked first**, as the camera app's reset is (#522): it
 * deletes the key file -- one that might still be restored from somewhere --
 * and the key history beside it, and the server has to be paired with again.
 */
@Composable
private fun EndpointOpenProblem(why: String, onTryAgain: () -> Unit, onStartNew: () -> Unit) {
    var confirming by remember { mutableStateOf(false) }
    Text(
        stringResource(R.string.key_open_problem, why),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.error,
    )
    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Button(onClick = onTryAgain) { Text(stringResource(R.string.try_again)) }
        OutlinedButton(onClick = { confirming = true }) { Text(stringResource(R.string.start_new_endpoint)) }
    }
    if (confirming) {
        AlertDialog(
            onDismissRequest = { confirming = false },
            title = { Text(stringResource(R.string.start_new_endpoint_q)) },
            text = {
                Text(
                    stringResource(R.string.start_new_endpoint_body),
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    confirming = false
                    onStartNew()
                }) { Text(stringResource(R.string.start_over), color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { confirming = false }) { Text(stringResource(R.string.cancel)) } },
        )
    }
}

/**
 * One chat message. Your own prompts are bubbles on the right; replies are
 * plain text across the full width, with no bubble and no name label, so a
 * long answer fits more words a line (a bubble capped at 85% plus its own
 * padding left replies only ~70% of the screen). An error keeps a small
 * "error" label so it isn't told apart by colour alone.
 */
@Composable
private fun ChatBubble(who: String, text: String, streaming: Boolean = false) {
    val mine = who == "you"
    if (!mine) {
        val isError = who == "error"
        Column(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 2.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            if (isError) {
                Text(who, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.error)
            }
            if (isError || text.isEmpty()) {
                Text(
                    text.ifEmpty { "…" },
                    style = MaterialTheme.typography.bodyMedium,
                    color = if (isError) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
                )
            } else {
                // Fenced code (```) shows as a code block; the rest as text
                // with its headings, lists and bold drawn.
                LongPressCopy(text, enabled = !streaming) {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        val parts = splitReply(text, streaming)
                        parts.forEachIndexed { i, part ->
                            when (part) {
                                // Only the last part is still being written.
                                is ReplyPart.Prose -> ReplyProse(part.text, streaming && i == parts.lastIndex)
                                is ReplyPart.Code -> CodeBlock(part.lang, part.code)
                            }
                        }
                    }
                }
            }
        }
        return
    }
    val shape = RoundedCornerShape(topStart = 16.dp, topEnd = 16.dp, bottomStart = 16.dp, bottomEnd = 4.dp)
    Box(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.CenterEnd) {
        Box(Modifier.fillMaxWidth(0.85f).wrapContentWidth(Alignment.End)) {
            LongPressCopy(text, enabled = text.isNotEmpty()) {
                Column(
                    modifier = Modifier
                        .ownBubble(shape)
                        .padding(horizontal = 14.dp, vertical = 10.dp),
                ) {
                    Text(
                        text.ifEmpty { "…" },
                        style = MaterialTheme.typography.bodyMedium,
                        color = IsekaiColors.NavyDeep,
                    )
                }
            }
        }
    }
}

/**
 * A row being edited: the port as typed, so a half-typed one can be shown as an error.
 * [savedPort] is the port the row had when its field was last left, kept while the
 * field is half-typed so the row is not lost if Android ends the app then. It is not
 * updated on each key: deleting 13305 passes through 1330, a valid port. [id] keeps
 * a row's fields with it when another row is removed.
 */
/** What a person types into the other app: a web address, except for SSH. */
private fun shareAddress(f: ShareForward): String =
    if (f.service.trim().lowercase() == "ssh") "127.0.0.1:${f.port}" else "http://127.0.0.1:${f.port}"

/**
 * Starts and stops [ShareService]: services from the paired server, each on a
 * fixed 127.0.0.1 port, for other apps on this phone (Lemonade Mobile, an SSH
 * app, a browser) to use while this app is in the background. **Several at
 * once**: every line on the list is shared, over one connection.
 *
 * The lines are kept across launches. Adding or removing one means Stop,
 * change, Start: the services share one connection, so changing one
 * reconnects them all.
 */
@Composable
private fun ShareSection(paired: Boolean, signedIn: Boolean) {
    val context = LocalContext.current
    val state by ShareService.state.collectAsState()
    val route by ShareService.route.collectAsState()
    // Every line on the list is shared. A line someone had unticked before
    // there were no ticks is left out rather than shared unasked.
    var entries by remember {
        mutableStateOf(ShareService.savedEntries(context).filter { it.on })
    }
    val save: (List<ShareEntry>) -> Unit = { next ->
        entries = next
        ShareService.saveEntries(context, next)
    }
    /** The first port from the default up that no line has. */
    fun nextFreePort(list: List<ShareEntry>): Int {
        val used = list.map { it.port }.toSet()
        return (DEFAULT_SHARE_PORT..65535).firstOrNull { it !in used } ?: DEFAULT_SHARE_PORT
    }
    var newService by remember { mutableStateOf("") }
    var newPortText by remember { mutableStateOf(nextFreePort(entries).toString()) }
    val newPort = newPortText.toIntOrNull()?.takeIf { it in 1024..65535 }
    val portTaken = newPort != null && entries.any { it.port == newPort }
    val serviceTaken = entries.any { it.service == newService.trim() }
    val canAdd = newService.isNotBlank() && newPort != null && !portTaken && !serviceTaken
    val forwards = entries.map { ShareForward(it.service, it.port) }
    val canShare = entries.isNotEmpty()
    val on = state !is ShareService.State.Off

    // Both of these change while this screen is away (in Settings, or with
    // the service stopped behind it), so they're read again on every return.
    var resumes by remember { mutableStateOf(0) }
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    DisposableEffect(lifecycle) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) resumes++
        }
        lifecycle.addObserver(observer)
        onDispose { lifecycle.removeObserver(observer) }
    }
    val restricted = remember(resumes) {
        context.getSystemService(ActivityManager::class.java)?.isBackgroundRestricted == true
    }
    val stopped = remember(resumes, state) { ShareService.wasStopped(context) }
    var askAboutRestriction by remember { mutableStateOf(false) }
    val openAppInfo = {
        runCatching {
            context.startActivity(
                Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${context.packageName}"))
            )
        }
        Unit
    }

    // Android 13+ asks before an app may show notifications. Sharing works
    // either way; without it there is just no notification to stop it from.
    val askNotifications = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ -> ShareService.start(context, forwards) }

    val beginSharing = {
        if (Build.VERSION.SDK_INT >= 33) {
            askNotifications.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            ShareService.start(context, forwards)
        }
    }

    if (askAboutRestriction) {
        AlertDialog(
            onDismissRequest = { askAboutRestriction = false },
            title = { Text(stringResource(R.string.bg_title)) },
            text = {
                Text(
                    stringResource(R.string.bg_body_ask, stringResource(R.string.app_name))
                )
            },
            confirmButton = {
                TextButton(onClick = { askAboutRestriction = false; openAppInfo() }) { Text(stringResource(R.string.open_app_info)) }
            },
            dismissButton = {
                TextButton(onClick = { askAboutRestriction = false; beginSharing() }) { Text(stringResource(R.string.start_anyway)) }
            },
        )
    }

    Text(stringResource(R.string.share_heading), style = MaterialTheme.typography.titleMedium)
    Text(
        stringResource(R.string.share_body),
        style = MaterialTheme.typography.bodySmall,
    )
    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Button(
            onClick = { if (restricted) askAboutRestriction = true else beginSharing() },
            enabled = !on && paired && signedIn && canShare,
        ) { Text(stringResource(R.string.start_sharing)) }
        Button(onClick = { ShareService.stop(context) }, enabled = on) { Text(stringResource(R.string.stop)) }
    }
    ShareStatus(state, route, entries.size)
    when (val s = state) {
        is ShareService.State.Connecting -> if (s.why.isNotEmpty()) Text(s.why, style = MaterialTheme.typography.bodySmall)
        is ShareService.State.Stuck -> Text(s.why, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
        else -> {}
    }
    if (!signedIn) {
        Text(stringResource(R.string.share_needs_auth0), style = MaterialTheme.typography.bodySmall)
    }

    // One line per service: how it is connected, its address, copy, remove.
    val look = shareLook(state, route)
    val divider = MaterialTheme.colorScheme.outline.copy(alpha = 0.3f)
    Column {
        if (entries.isNotEmpty()) HorizontalDivider(color = divider)
        entries.forEach { e ->
            key(e.service, e.port) {
                val address = shareAddress(ShareForward(e.service, e.port))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp),
                ) {
                    Box(Modifier.semantics { contentDescription = look.label }) { ShareDot(look) }
                    Column(modifier = Modifier.weight(1f)) {
                        Text(e.service, style = MaterialTheme.typography.titleSmall)
                        Text(address, style = MaterialTheme.typography.bodyMedium, color = IsekaiColors.TextMuted)
                    }
                    IconButton(
                        onClick = {
                            context.getSystemService(ClipboardManager::class.java)
                                ?.setPrimaryClip(ClipData.newPlainText("Server address", address))
                        },
                        modifier = Modifier.semantics { contentDescription = tr(R.string.cd_copy_address, e.service) },
                    ) { CopyGlyph(IsekaiColors.Mint) }
                    IconButton(
                        onClick = { save(entries.filterNot { it == e }) },
                        enabled = !on,
                        modifier = Modifier.semantics { contentDescription = tr(R.string.cd_remove, e.service) },
                    ) { CloseGlyph(if (on) IsekaiColors.TextFaint.copy(alpha = 0.5f) else IsekaiColors.TextMuted) }
                }
                HorizontalDivider(color = divider)
            }
        }
    }

    // The one add line.
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedTextField(
            value = newService,
            onValueChange = { newService = it },
            label = { Text(stringResource(R.string.service)) },
            modifier = Modifier.weight(1f),
            singleLine = true,
            enabled = !on,
            isError = serviceTaken,
        )
        OutlinedTextField(
            value = newPortText,
            onValueChange = { v -> newPortText = v.filter(Char::isDigit).take(5) },
            label = { Text(stringResource(R.string.port)) },
            modifier = Modifier.width(88.dp),
            singleLine = true,
            enabled = !on,
            isError = newPortText.isNotEmpty() && (newPort == null || portTaken),
        )
        OutlinedButton(
            onClick = {
                val next = entries + ShareEntry(newService.trim(), newPort!!, on = true)
                save(next)
                newService = ""
                newPortText = nextFreePort(next).toString()
            },
            enabled = !on && canAdd,
        ) { Text(stringResource(R.string.add)) }
    }
    when {
        on -> Text(stringResource(R.string.stop_first), style = MaterialTheme.typography.bodySmall)
        portTaken -> Text(stringResource(R.string.port_taken, newPort ?: 0), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
        serviceTaken -> Text(stringResource(R.string.service_taken, newService.trim()), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
        newPortText.isNotEmpty() && newPort == null -> Text(stringResource(R.string.port_range), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
    }

    if (stopped) {
        Text(
            stringResource(R.string.share_stopped_bg, stringResource(R.string.app_name)),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.error,
        )
        TextButton(onClick = { ShareService.acknowledgeStopped(context); resumes++ }) { Text(stringResource(R.string.dismiss)) }
    }
    if (restricted) {
        Text(
            stringResource(R.string.bg_body_restricted, stringResource(R.string.app_name)),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.error,
        )
    }
    TextButton(onClick = openAppInfo) { Text(if (restricted) stringResource(R.string.open_app_info) else stringResource(R.string.battery_settings)) }
}

/** Mirrors cameraclient's `LabeledField`, for the same consistent field look. */
/**
 * This app's own key history (key continuity P8c): issuing it with a
 * password, checking that password, and saving the sealed next key off the
 * phone -- what `portal-client --key-log` offers, rotation aside (P8c-2).
 * Each read hands the history to the Proxy first if signed in and it has not
 * taken it yet.
 */
@Composable
private fun KeyHistorySection(
    config: PortalConfig,
    endpointId: String,
    signedIn: Boolean,
    token: suspend () -> String,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var view by remember { mutableStateOf<KeyHistoryView?>(null) }
    var said by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var password by remember { mutableStateOf("") }
    var again by remember { mutableStateOf("") }

    suspend fun withToken(): PortalConfig = config.copy(auth0Token = runCatching { token() }.getOrDefault(""))

    // **One read at a time, the latest** (#532 review): a read started for
    // the Endpoint before -- waiting on a token, say -- and finishing last
    // would put that Endpoint's answer back.
    var reading by remember { mutableStateOf<Job?>(null) }

    fun refresh() {
        reading?.cancel()
        reading = scope.launch {
            val signed = withToken()
            val read = withContext(Dispatchers.IO) { keyHistory(signed) }
            view = read
            if (read.said.isNotEmpty()) said = read.said.joinToString("\n")
        }
    }

    /** Off the main thread, one at a time, then read again. */
    fun act(work: suspend () -> String?) {
        if (busy) return
        busy = true
        scope.launch {
            try {
                work()?.let { said = it }
            } catch (e: Exception) {
                Log.e(TAG, "key history", e)
                said = e.message ?: e.toString()
            } finally {
                busy = false
            }
            refresh()
        }
    }

    // Again on signing in: that is when a history issued offline can be
    // handed over. And again when the Endpoint changes -- opened after a
    // failure, or started over -- or the panel goes on describing the key
    // that was not there (#532).
    LaunchedEffect(signedIn, endpointId) { refresh() }
    val saveSealed =
        rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
            if (uri == null) return@rememberLauncherForActivityResult
            act {
                withContext(Dispatchers.IO) {
                    // A name not there yet: the export never writes over a file.
                    val staged = File(context.cacheDir, "next-key-${System.nanoTime()}.json")
                    try {
                        exportSealedNextKey(staged.absolutePath)
                        context.contentResolver.openOutputStream(uri)?.use { out ->
                            staged.inputStream().use { it.copyTo(out) }
                        } ?: error("could not open the chosen file")
                    } finally {
                        staged.delete()
                    }
                }
                tr(R.string.kh_saved)
            }
        }

    Text(stringResource(R.string.key_history), style = MaterialTheme.typography.titleSmall)
    val current = view ?: run {
        Text(stringResource(R.string.reading), style = MaterialTheme.typography.bodySmall)
        return
    }
    Text(current.status, style = MaterialTheme.typography.bodySmall)
    current.rotation?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
    if (current.keyed && current.unissued) {
        Text(
            stringResource(R.string.kh_choose_password),
            style = MaterialTheme.typography.bodySmall,
        )
        PasswordField(stringResource(R.string.password), password) { password = it }
        PasswordField(stringResource(R.string.password_again), again) { again = it }
        Button(
            onClick = {
                val (first, second) = password to again
                password = ""
                again = ""
                act {
                    withContext(Dispatchers.IO) { issueKeyHistory(first, second) }
                    tr(R.string.kh_issued)
                }
            },
            enabled = !busy && password.isNotEmpty() && again.isNotEmpty(),
        ) { Text(stringResource(R.string.kh_issue)) }
    } else if (current.held) {
        PasswordField(stringResource(R.string.password), password) { password = it }
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Button(
                onClick = {
                    val typed = password
                    password = ""
                    act { withContext(Dispatchers.IO) { checkKeyHistoryPassword(typed) } }
                },
                enabled = !busy && password.isNotEmpty(),
            ) { Text(stringResource(R.string.kh_check_password)) }
            Button(onClick = { saveSealed.launch("isekai-next-key.json") }, enabled = !busy) {
                Text(stringResource(R.string.kh_save_sealed))
            }
        }
        if (current.refused) {
            Button(
                onClick = {
                    act {
                        val signed = withToken()
                        withContext(Dispatchers.IO) { sendKeyHistoryAgain(signed) }.joinToString("\n")
                    }
                },
                enabled = !busy,
            ) { Text(stringResource(R.string.send_again)) }
        }
    }
    if (busy) Text(stringResource(R.string.working), style = MaterialTheme.typography.bodySmall)
    said?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
}

@Composable
private fun PasswordField(
    label: String,
    value: String,
    onValueChange: (String) -> Unit,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label) },
        modifier = Modifier.fillMaxWidth(),
        singleLine = true,
        visualTransformation = PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
    )
}

@Composable
private fun LabeledField(
    label: String,
    value: String,
    enabled: Boolean = true,
    onValueChange: (String) -> Unit,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label) },
        modifier = Modifier.fillMaxWidth(),
        singleLine = true,
        enabled = enabled,
    )
}

/**
 * `content` as text, or "" when it is missing or JSON `null`. org.json's
 * `optString` turns a JSON `null` into the four letters "null", and
 * llama.cpp-backed Lemonade models open every stream with
 * `"delta":{"role":"assistant","content":null}`, which showed up as
 * "nullHello!" in the chat.
 */
private fun JSONObject.contentText(): String = if (isNull("content")) "" else optString("content", "")

/**
 * The chat models the server behind [port] has, by the name its chat API takes.
 *
 * Ollama: `/api/tags`, every pulled model. Lemonade: `/api/v1/models`, only
 * downloaded ones labelled `chat`, so embedding and speech models stay out of
 * a chat picker. Blocking; call it off the main thread.
 */
private fun listModels(port: Int, backend: Backend): List<String> {
    val path = when (backend) {
        Backend.OLLAMA -> "/api/tags"
        Backend.LEMONADE -> "/api/v1/models"
    }
    val conn = URL("http://127.0.0.1:$port$path").openConnection() as HttpURLConnection
    conn.connectTimeout = 10_000
    conn.readTimeout = 20_000
    try {
        val code = conn.responseCode
        if (code !in 200..299) throw RuntimeException("HTTP $code")
        val json = JSONObject(conn.inputStream.bufferedReader().use { it.readText() })
        val names = mutableListOf<String>()
        when (backend) {
            Backend.OLLAMA -> {
                val arr = json.optJSONArray("models") ?: JSONArray()
                for (i in 0 until arr.length()) {
                    arr.optJSONObject(i)?.optString("name")?.takeIf { it.isNotEmpty() }?.let(names::add)
                }
            }
            Backend.LEMONADE -> {
                val arr = json.optJSONArray("data") ?: JSONArray()
                for (i in 0 until arr.length()) {
                    val m = arr.optJSONObject(i) ?: continue
                    if (!m.optBoolean("downloaded", true)) continue
                    val labels = m.optJSONArray("labels")
                    val isChat = labels == null || (0 until labels.length()).any { labels.optString(it) == "chat" }
                    if (isChat) m.optString("id").takeIf { it.isNotEmpty() }?.let(names::add)
                }
            }
        }
        return names.sorted()
    } finally {
        conn.disconnect()
    }
}

/**
 * Streams Ollama's `/api/chat` (`stream: true`, the default) through the
 * local port the portal tunnel bound, emitting each response fragment as it
 * arrives rather than blocking for the whole reply. Ollama's streaming wire
 * format is newline-delimited JSON objects, one per fragment, the last one
 * carrying `"done": true`.
 *
 * `/api/chat` rather than `/api/generate`: Ollama itself keeps no state
 * between requests either way, so multi-turn memory only exists if the
 * client resends the conversation -- `history` (everything in `chatLog`
 * before this turn) is what makes that happen, translated into `/api/chat`'s
 * `messages` array (`"you"` -> `role: "user"`, `"ollama"` -> `role:
 * "assistant"`; `"error"` entries are skipped, they're not real conversation
 * content). Before this, every request sent only the current turn's text --
 * qwen had nothing to remember because nothing prior was ever sent to it.
 *
 * Streaming itself (vs. the one-shot `stream: false` this replaced first)
 * is what avoids the long-silent-wait issue that killed non-streamed
 * replies: real bytes keep crossing the tunnel the whole time generation
 * runs, rather than sitting quiet for a minute-plus.
 */
private fun askOllamaChatStream(
    port: Int,
    model: String,
    history: List<Pair<String, String>>,
    prompt: String,
    systemPrompt: String,
): Flow<String> = flow {
    val url = URL("http://127.0.0.1:$port/api/chat")
    val conn = url.openConnection() as HttpURLConnection
    conn.requestMethod = "POST"
    conn.doOutput = true
    conn.setRequestProperty("Content-Type", "application/json")
    conn.connectTimeout = 10_000
    // Per-read timeout, not for the whole reply -- each fragment arrives every
    // couple hundred ms at this model's token rate once the model is loaded,
    // so this only trips if a single fragment goes missing. Set high enough
    // to also cover the *first* fragment after Ollama has to cold-load the
    // model from scratch (idle timeout, a restart, or -- on this Jetson --
    // every time it was stopped to free memory for a build): that alone
    // measured ~38s once, and a client that gives up before it finishes
    // makes Ollama abort the load server-side too, so the failure is total,
    // not partial.
    conn.readTimeout = 90_000

    val messages = chatMessages(history, prompt, systemPrompt)

    val body = JSONObject()
        .put("model", model)
        .put("messages", messages)
        .put("stream", true)
        .put("think", false)
        .put("options", JSONObject().put("num_predict", 500))
        .toString()
    conn.closedOnCancel {
        conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }

        val code = conn.responseCode
        if (code !in 200..299) {
            val text = conn.errorStream?.bufferedReader()?.use { it.readText() } ?: ""
            throw RuntimeException("HTTP $code: $text")
        }

        conn.inputStream.bufferedReader().useLines { lines ->
            for (line in lines) {
                if (line.isBlank()) continue
                val obj = JSONObject(line)
                val fragment = obj.optJSONObject("message")?.contentText() ?: ""
                if (fragment.isNotEmpty()) emit(fragment)
                if (obj.optBoolean("done", false)) break
            }
        }
    }
}.flowOn(Dispatchers.IO)

/**
 * Runs [block], a blocking exchange on this connection, and closes the
 * connection the moment the calling coroutine is cancelled (Stop).
 *
 * Cancelling alone is not enough: [block] sits in a blocking read, which a
 * coroutine cancel cannot interrupt. That read only ends at the next
 * fragment, or never while the server is still loading the model (the
 * first fragment can take ~40 s then). Closing the connection from another
 * thread ends the read at once, and the server sees the client go, so it
 * stops generating too.
 */
private suspend fun <T> HttpURLConnection.closedOnCancel(block: suspend () -> T): T = coroutineScope {
    val closer = launch(start = CoroutineStart.UNDISPATCHED) {
        try {
            awaitCancellation()
        } finally {
            disconnect()
        }
    }
    try {
        block()
    } finally {
        closer.cancel()
    }
}

/**
 * The `messages` array both chat APIs take: system prompt, then the earlier
 * turns, then this one. Replies from either backend count as "assistant", so
 * history carries over when switching between them mid-conversation.
 */
private fun chatMessages(
    history: List<Pair<String, String>>,
    prompt: String,
    systemPrompt: String,
): JSONArray {
    val messages = JSONArray()
        .put(JSONObject().put("role", "system").put("content", systemPrompt))
    for ((who, text) in history) {
        val role = when (who) {
            "you" -> "user"
            "error" -> continue // not real conversation content
            else -> "assistant" // a Backend.service: "ollama" or "lemonade"
        }
        messages.put(JSONObject().put("role", role).put("content", text))
    }
    messages.put(JSONObject().put("role", "user").put("content", prompt))
    return messages
}

/**
 * Lemonade's counterpart to [askOllamaChatStream]: its OpenAI-compatible
 * `/api/v1/chat/completions`, streamed as server-sent events -- `data: {...}`
 * lines carrying `choices[0].delta.content`, ending with `data: [DONE]`.
 * Same read-timeout reasoning as the Ollama path (Lemonade forwards to the
 * same Ollama, so the same cold-load wait applies).
 *
 * `reasoning_effort: "none"` is what turns qwen3.5's thinking off on this
 * API; Ollama's own `think: false` isn't understood here. Without it the
 * first minute or so of the stream is reasoning-only deltas with empty
 * `content`.
 */
private fun askLemonadeChatStream(
    port: Int,
    model: String,
    history: List<Pair<String, String>>,
    prompt: String,
    systemPrompt: String,
): Flow<String> = flow {
    val url = URL("http://127.0.0.1:$port/api/v1/chat/completions")
    val conn = url.openConnection() as HttpURLConnection
    conn.requestMethod = "POST"
    conn.doOutput = true
    conn.setRequestProperty("Content-Type", "application/json")
    conn.setRequestProperty("Accept", "text/event-stream")
    conn.connectTimeout = 10_000
    conn.readTimeout = 90_000

    val body = JSONObject()
        .put("model", model)
        .put("messages", chatMessages(history, prompt, systemPrompt))
        .put("stream", true)
        .put("reasoning_effort", "none")
        .put("max_tokens", 500)
        .toString()
    conn.closedOnCancel {
        conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }

        val code = conn.responseCode
        if (code !in 200..299) {
            val text = conn.errorStream?.bufferedReader()?.use { it.readText() } ?: ""
            throw RuntimeException("HTTP $code: $text")
        }

        conn.inputStream.bufferedReader().useLines { lines ->
            for (line in lines) {
                if (!line.startsWith("data:")) continue
                val data = line.removePrefix("data:").trim()
                if (data == "[DONE]") break
                val obj = JSONObject(data)
                obj.optJSONObject("error")?.let { throw RuntimeException(it.optString("message", it.toString())) }
                val fragment = obj.optJSONArray("choices")?.optJSONObject(0)
                    ?.optJSONObject("delta")?.contentText() ?: ""
                if (fragment.isNotEmpty()) emit(fragment)
            }
        }
    }
}.flowOn(Dispatchers.IO)
