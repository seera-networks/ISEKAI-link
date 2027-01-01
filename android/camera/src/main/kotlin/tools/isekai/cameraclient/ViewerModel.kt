package tools.isekai.cameraclient

import android.app.Application
import android.content.Context
import android.content.pm.ApplicationInfo
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import android.os.Build
import android.util.Log
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import androidx.lifecycle.viewModelScope
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import uniffi.isekai_client_ffi.Camera
import uniffi.isekai_client_ffi.ClientConfig
import uniffi.isekai_client_ffi.ClientException
import uniffi.isekai_client_ffi.ConnectionState
import uniffi.isekai_client_ffi.FrameSink
import uniffi.isekai_client_ffi.PathStatus
import uniffi.isekai_client_ffi.ViewerSession
import uniffi.isekai_client_ffi.checkKeyHistories
import uniffi.isekai_client_ffi.connect
import uniffi.isekai_client_ffi.KeyHistoryView
import uniffi.isekai_client_ffi.checkKeyHistoryPassword as ffiCheckKeyHistoryPassword
import uniffi.isekai_client_ffi.exportSealedNextKey as ffiExportSealedNextKey
import uniffi.isekai_client_ffi.forgetEndpoint
import uniffi.isekai_client_ffi.issueKeyHistory as ffiIssueKeyHistory
import uniffi.isekai_client_ffi.keyHistory as ffiKeyHistory
import uniffi.isekai_client_ffi.openEndpoint
import uniffi.isekai_client_ffi.sendKeyHistoryAgain as ffiSendKeyHistoryAgain
import uniffi.isekai_client_ffi.listCameras
import uniffi.isekai_client_ffi.pairWithCode
import uniffi.isekai_client_ffi.videoIdleTimeoutSeconds

private const val TAG = "IsekaiFFI"

/** Reconnect backoff caps out at 30s; after this many tries, wait for a manual retry. */
private const val MAX_RECONNECT_ATTEMPTS = 5

enum class Phase { IDLE, CONNECTING, CONNECTED, STREAMING, RECONNECTING, CLOSED, FAILED }

data class ViewerUiState(
    val phase: Phase = Phase.IDLE,
    val statusDetail: String = "",
    val connectionId: String = "",
    val endpointId: String = "",
    val frame: Bitmap? = null,
    val frameCount: Int = 0,
    /** Which route the video is taking, and whether it could take another. */
    val paths: PathStatus? = null,
    val errorMessage: String? = null,
) {
    val statusText: String
        get() =
            when (phase) {
                Phase.IDLE -> "Idle"
                Phase.CONNECTING -> "Connecting…"
                Phase.CONNECTED -> "Connected — waiting for video"
                Phase.STREAMING -> "Streaming"
                Phase.RECONNECTING -> "Reconnecting…"
                Phase.CLOSED -> "Closed"
                Phase.FAILED -> "Failed"
            }
}

/**
 * Drives one viewer session: settings in, frames and status out. Mirrors the
 * iOS app's `ViewerModel`: Auth0 sign-in (falling back to a hand-pasted
 * token), the encrypted Endpoint key, and camera listing/pairing are all
 * task 6 additions on top of task 5's bare connect/status/video skeleton.
 */
class ViewerModel(application: Application) : AndroidViewModel(application) {
    /**
     * Whether "Skip TLS verification" exists at all: debuggable builds only.
     *
     * The switch turns off certificate checks for Identity, the control plane
     * and the peer, so on a release build anyone on the same network could
     * take the Auth0 token. A setting saved by a debug build of the same app
     * is ignored here rather than honoured.
     */
    val allowsInsecureTls: Boolean =
        (application.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0

    val auth = AuthStore(application)

    private val _settings = MutableStateFlow(ViewerSettings.load(application))
    val settings: StateFlow<ViewerSettings> = _settings.asStateFlow()

    /** Pasted by hand; only consulted when no Auth0 session is signed in. */
    private val _manualToken =
        MutableStateFlow(SecureStore.get(application, SecureStore.AUTH0_MANUAL_TOKEN) ?: "")
    val manualToken: StateFlow<String> = _manualToken.asStateFlow()

    private val _uiState = MutableStateFlow(ViewerUiState())
    val uiState: StateFlow<ViewerUiState> = _uiState.asStateFlow()

    private val _cameras = MutableStateFlow<List<Camera>?>(null)
    val cameras: StateFlow<List<Camera>?> = _cameras.asStateFlow()

    private val _cameraStatus = MutableStateFlow<String?>(null)
    val cameraStatus: StateFlow<String?> = _cameraStatus.asStateFlow()

    private val _isBusyWithCameras = MutableStateFlow(false)
    val isBusyWithCameras: StateFlow<Boolean> = _isBusyWithCameras.asStateFlow()

    private var session: ViewerSession? = null
    private var lastSeq: Long = -1

    // A drop the core reports on its own (network loss, server close, the
    // Doze idle-timeout documented in the setup notes' task 4 findings)
    // should be retried; a user tapping Disconnect should not resurrect
    // itself a second later. Both paths end at applyState/fail, so this
    // counter -- reset on a manual connect() and once video arrives -- is
    // what tells them apart.
    private var reconnectJob: Job? = null
    private var reconnectAttempt: Int = 0

    /**
     * The generation the core has already reported ended (`CLOSED`, `FAILED`,
     * `WRONG_PEER`). **That report can arrive before `connect` returns** --
     * the video handshake starts inside it, and a refused certificate is
     * answered in milliseconds -- and the session `connect` then hands back
     * is a dead one. Adopted, it blocked every later connect and showed
     * "Connected" for a connection that had failed (#517).
     *
     * Read and written on the main thread only: [ModelFrameSink.onState]
     * hands its report there, where the adoption after `connect` also runs,
     * so the two are ordered. Once set, the generation's later reports (the
     * `CLOSED` its teardown sends) are dropped: what ended it has already
     * been said and acted on.
     */
    private var endedGeneration: Int = -1

    /** Gives up on a connection that is up but brings no video (#536). */
    private var videoWatchdog: Job? = null

    // `ViewerSession.disconnect()` tears down asynchronously -- the core
    // itself calls back with `onState(Closed, ...)` once its shutdown
    // finishes (`isekai-client-ffi/src/lib.rs`'s `hold_shutdown.cancelled()`
    // await), same as an unrequested drop. Bumped on every disconnect() and
    // attemptConnect(), and stamped onto the ModelFrameSink created for that
    // attempt, so a callback arriving after its session has already been
    // superseded (by a manual disconnect, or a fresh connect() racing an old
    // one) is recognized as stale and ignored, rather than corrupting the
    // current session's state or triggering a bogus reconnect.
    private var sessionGeneration: Int = 0

    // Backpressure, mirroring iOS's ViewerSink: decoding can fall behind the
    // stream, so keep only the newest pending frame rather than a queue.
    private val pendingFrame = AtomicReference<Pair<ByteArray, ULong>?>(null)
    private val draining = AtomicBoolean(false)

    // Whether the current suspension was this model's own doing (backgrounded
    // while connected) rather than a user tapping Disconnect -- only the
    // former should reconnect automatically on foreground. Mirrors iOS's own
    // committed design (`docs/ios_camera_client_plan.md` risk R3: "iOS
    // suspends UDP sockets in the background... use scenePhase to
    // suspend/resume the connection") rather than fighting Android's
    // equivalent Doze/App Standby throttling (task 4's findings) with a
    // foreground service this project never designed for sustained
    // background streaming in the first place.
    private var suspendedForBackground = false

    private val appLifecycleObserver =
        object : DefaultLifecycleObserver {
            override fun onStop(owner: LifecycleOwner) = suspendForBackground()

            override fun onStart(owner: LifecycleOwner) = resumeFromForeground()
        }

    init {
        prepareEndpointId()
        ProcessLifecycleOwner.get().lifecycle.addObserver(appLifecycleObserver)
    }

    fun updateSettings(transform: (ViewerSettings) -> ViewerSettings) {
        val updated = transform(_settings.value)
        _settings.value = updated
        updated.save(getApplication())
    }

    fun updateManualToken(token: String) {
        _manualToken.value = token
        SecureStore.set(getApplication(), SecureStore.AUTH0_MANUAL_TOKEN, token)
    }

    /** [from]: the Activity the user tapped Sign in on, so the sign-in tab closes after (ISK-297). */
    fun signIn(from: Context? = null) {
        viewModelScope.launch {
            try {
                auth.signIn(from)
                _cameraStatus.value = null
            } catch (e: Auth0Client.Failure) {
                Log.e(TAG, "sign in failed", e)
                _cameraStatus.value = e.message
            }
        }
    }

    fun signOut() = auth.signOut()

    private fun prepareEndpointId() {
        viewModelScope.launch {
            try {
                val id = withContext(Dispatchers.IO) { openThisEndpoint() }
                _uiState.value = _uiState.value.copy(endpointId = id)
            } catch (e: Exception) {
                Log.e(TAG, "endpoint key", e)
                _uiState.value = _uiState.value.copy(errorMessage = "Endpoint key: ${e.message}")
            }
            refreshKeyHistory()
        }
    }

    /**
     * Open this app's Endpoint, and answer with its ID. **Before anything
     * that uses the key**, every time.
     *
     * The key lives in a file in the app's own directory, with its ID, key
     * history and sealed next key beside it (key continuity P8c). Before
     * that it was in [SecureStore], and the first call moves it into the
     * file -- so this app stays the Endpoint it was -- and then removes the
     * old copy: after a rotation it would be a retired key, and moving it in
     * again would bring back an Endpoint that cannot sign. A key already in
     * the file is kept, so calling this again is safe, and it is what stops
     * an operation racing the move from making a new key first.
     */
    private fun openThisEndpoint(): String {
        val app = getApplication<Application>()
        val legacy = SecureStore.get(app, SecureStore.ENDPOINT_KEY_PEM)
        val id = openEndpoint(legacy).endpointId
        if (legacy != null) SecureStore.delete(app, SecureStore.ENDPOINT_KEY_PEM)
        return id
    }

    /** Forget the Endpoint (its key and key history) so the next connect mints a new identity. */
    fun resetEndpointKey() {
        // **Not while a connection is being made, either** (#522 review):
        // `session` stays null for the whole dial, and a scheduled reconnect
        // dials on its own -- both with the key this would delete.
        val phase = _uiState.value.phase
        val settled = phase == Phase.IDLE || phase == Phase.CLOSED || phase == Phase.FAILED
        if (session != null || !settled || reconnectJob?.isActive == true) return
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) {
                    SecureStore.delete(getApplication(), SecureStore.ENDPOINT_KEY_PEM)
                    forgetEndpoint()
                }
                _uiState.value = _uiState.value.copy(errorMessage = null)
            } catch (e: Exception) {
                Log.e(TAG, "forget endpoint", e)
                _uiState.value = _uiState.value.copy(errorMessage = "Endpoint key: ${e.message}")
            }
            prepareEndpointId()
        }
    }

    // --- This Endpoint's own key history (key continuity P8c) -----------------

    private val _keyHistory = MutableStateFlow<KeyHistoryView?>(null)
    /** Where this app's key history stands; `null` until first read. */
    val keyHistory: StateFlow<KeyHistoryView?> = _keyHistory.asStateFlow()

    private val _keyHistoryMessage = MutableStateFlow<String?>(null)
    /** What the last key-history action said. */
    val keyHistoryMessage: StateFlow<String?> = _keyHistoryMessage.asStateFlow()

    private val _keyHistoryBusy = MutableStateFlow(false)
    val keyHistoryBusy: StateFlow<Boolean> = _keyHistoryBusy.asStateFlow()

    /**
     * Read where the key history stands -- handing it to the Proxy first, if
     * signed in and it has not taken it yet. At start, after issuing, and
     * after a connect.
     */
    fun refreshKeyHistory() {
        viewModelScope.launch {
            val token = runCatching { currentToken() }.getOrNull()
            val config = clientConfig(_settings.value)
            val view = withContext(Dispatchers.IO) {
                runCatching { openThisEndpoint() }
                ffiKeyHistory(config, token)
            }
            _keyHistory.value = view
            if (view.said.isNotEmpty()) _keyHistoryMessage.value = view.said.joinToString("\n")
        }
    }

    /** Off the main thread, one at a time, saying what it said. */
    private fun keyHistoryAction(work: suspend () -> String?) {
        if (_keyHistoryBusy.value) return
        _keyHistoryBusy.value = true
        viewModelScope.launch {
            try {
                val said = work()
                if (said != null) _keyHistoryMessage.value = said
            } catch (e: Exception) {
                Log.e(TAG, "key history", e)
                _keyHistoryMessage.value = e.message ?: e.toString()
            } finally {
                _keyHistoryBusy.value = false
            }
            refreshKeyHistory()
        }
    }

    /**
     * Issue the key history (seq 1), sealing the next key with [password]
     * typed twice. About a second of work on purpose; then handed over.
     */
    fun issueKeyHistory(password: String, again: String) =
        keyHistoryAction {
            withContext(Dispatchers.IO) {
                openThisEndpoint()
                ffiIssueKeyHistory(password, again)
            }
            "Issued. Save the sealed next key and keep it, with the password, off this phone."
        }

    /** Whether [password] opens the sealed next key. */
    fun checkKeyHistoryPassword(password: String) =
        keyHistoryAction { withContext(Dispatchers.IO) { ffiCheckKeyHistoryPassword(password) } }

    /**
     * Write the sealed next key to [dest], a document the person chose (the
     * system's file picker). It opens only with the password.
     */
    fun exportSealedNextKey(dest: Uri) =
        keyHistoryAction {
            val app = getApplication<Application>()
            withContext(Dispatchers.IO) {
                // A name not there yet: the export never writes over a file.
                val staged = File(app.cacheDir, "next-key-${System.nanoTime()}.json")
                try {
                    ffiExportSealedNextKey(staged.absolutePath)
                    app.contentResolver.openOutputStream(dest)?.use { out ->
                        staged.inputStream().use { it.copyTo(out) }
                    } ?: error("could not open the chosen file")
                } finally {
                    staged.delete()
                }
            }
            "Saved the sealed next key. Keep it, and the password, off this phone."
        }

    /** Hand the key history to every carrier again, those that refused it included. */
    fun sendKeyHistoryAgain() =
        keyHistoryAction {
            val token = currentToken()
            val config = clientConfig(_settings.value)
            withContext(Dispatchers.IO) { ffiSendKeyHistoryAgain(config, token) }.joinToString("\n")
        }

    // --- Cameras -----------------------------------------------------------

    private var crossChecking = false

    /**
     * Cross-check the paired cameras' key histories with Identity (key
     * continuity P8b): the daily round `camera-client` keeps in a task that
     * runs all day, asked for here each time the app comes to the front.
     * The core asks only about cameras last checked a day or more ago, so
     * most calls send nothing.
     *
     * What it settles is kept by the core, and a fork makes the next connect
     * to that camera fail as [ClientException.WrongPeer] anyway -- this is
     * what says so before anyone tries, with the one way on.
     *
     * Only called from the screen behind the privacy consent.
     */
    fun crossCheckKeyHistories() {
        if (crossChecking) return
        crossChecking = true
        val config = clientConfig(_settings.value)
        viewModelScope.launch {
            try {
                val found = withContext(Dispatchers.IO) { checkKeyHistories(config) }
                for (check in found) Log.i(TAG, "key history of ${check.endpoint}: ${check.detail}")
                val forked = found.filter { it.pairAgain }
                if (forked.isNotEmpty()) {
                    _cameraStatus.value =
                        forked.joinToString("\n") {
                            "Pair with ${cameraName(it.endpoint)} again: ${it.detail}"
                        }
                }
            } finally {
                crossChecking = false
            }
        }
    }

    /** A camera by the name it is listed under, or its Endpoint ID. */
    private fun cameraName(endpoint: String): String =
        _cameras.value?.firstOrNull { it.ownerEndpoint == endpoint }?.label?.takeIf { it.isNotBlank() }
            ?: endpoint

    /** Ask the proxy which cameras this Endpoint may connect to. */
    fun refreshCameras() {
        runControlPlane { config, token ->
            val found = listCameras(config, token)
            val apply: () -> Unit = {
                _cameras.value = found
                _cameraStatus.value =
                    if (found.isEmpty()) "No cameras yet — pair with one below." else null
                // A camera that has gone is not one to still be pointing at.
                if (found.none { it.listenerId == _settings.value.listenerId }) {
                    updateSettings { it.copy(listenerId = "", expectedEndpoint = "") }
                }
            }
            apply
        }
    }

    /**
     * What this device calls itself — to the camera's owner beside the grant,
     * and in its own Endpoint registration.
     *
     * **One string for both.** They answer different questions (one is the
     * grant's label, the other the Endpoint's name), but they are both "which
     * phone is this", and two different answers on the same server is how a
     * person ends up unable to match them up.
     */
    private val thisDevice = "${Build.MANUFACTURER} ${Build.MODEL}".trim()

    /** Redeem a code the camera server displayed (typed, or from a QR scan). */
    fun pair(rawCode: String) {
        val code = rawCode.trim()
        if (code.isEmpty()) return
        runControlPlane { config, token ->
            val paired = pairWithCode(config, token, code, thisDevice)
            val apply: () -> Unit = {
                _cameras.value = paired.cameras
                // Pairing worked and the grant stands either way, but if
                // nothing was written down then every later connection to
                // this camera reports itself unchecked -- and this is the
                // only place that can say why, so it is carried onto
                // whatever is shown. Mirrors iOS's own `unchecked` message.
                val unchecked =
                    paired.notRemembered?.let {
                        " This device could not remember which Endpoint ($it), so connections " +
                            "to it cannot be checked against the pairing."
                    } ?: ""
                val camera = paired.camera
                if (camera == null) {
                    // Paired with a camera that is not running. The code is
                    // spent and the grant stands; it appears here when it is
                    // next up.
                    _cameraStatus.value =
                        "Paired with ${paired.ownerEndpoint}, which is not running right now. " +
                        "It will appear here when it is." + unchecked
                } else {
                    _cameraStatus.value = "Paired with ${camera.label}." + unchecked
                    // Select it, and clear any capability: a grant is what
                    // authorizes this now, and a stale capability would be
                    // carried instead of it.
                    updateSettings {
                        it.copy(
                            listenerId = camera.listenerId,
                            expectedEndpoint = camera.ownerEndpoint,
                            capability = "",
                        )
                    }
                }
            }
            apply
        }
    }

    fun selectCamera(camera: Camera) {
        updateSettings {
            it.copy(
                listenerId = camera.listenerId,
                expectedEndpoint = camera.ownerEndpoint,
                capability = "",
            )
        }
    }

    /**
     * A listener typed in by hand, which is not the camera that was picked
     * from the list.
     *
     * The Endpoint that came with that pick no longer describes it, and left
     * standing it would refuse a perfectly good hand-carried connection while
     * naming a camera the user is not asking for. Mirrors iOS's own
     * `enterListenerByHand`.
     */
    fun enterListenerByHand(id: String) {
        updateSettings { it.copy(listenerId = id, expectedEndpoint = "") }
    }

    /**
     * One shape for both control-plane calls: gather inputs on the main
     * thread, do the blocking work off it, apply the result back on it. The
     * core blocks for an Identity round trip and a QUIC connection to the
     * proxy, so none of it can run on the main thread.
     */
    private fun runControlPlane(work: suspend (ClientConfig, String) -> () -> Unit) {
        if (_isBusyWithCameras.value) return
        _isBusyWithCameras.value = true
        _cameraStatus.value = null
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) { openThisEndpoint() }
                val token = currentToken()
                val config = clientConfig(_settings.value)
                val apply = withContext(Dispatchers.Default) { work(config, token) }
                apply()
            } catch (e: Exception) {
                Log.e(TAG, "control plane", e)
                _cameraStatus.value = e.message
            } finally {
                _isBusyWithCameras.value = false
            }
        }
    }

    // --- Connect -------------------------------------------------------------

    /** User-facing entry point: a fresh attempt, with a fresh backoff. */
    fun connect() {
        if (session != null) return
        reconnectJob?.cancel()
        reconnectJob = null
        reconnectAttempt = 0
        // After a failure -- the retries spent, say -- the listener may be
        // what failed, as for a retry.
        attemptConnect(lookUpListener = _uiState.value.phase == Phase.FAILED)
    }

    private fun attemptConnect(lookUpListener: Boolean) {
        val generation = ++sessionGeneration

        _uiState.value =
            _uiState.value.copy(
                phase = Phase.CONNECTING,
                statusDetail = "",
                errorMessage = null,
                frame = null,
                frameCount = 0,
                connectionId = "",
            )
        lastSeq = -1

        videoWatchdog?.cancel()
        videoWatchdog = null
        val settingsSnapshot = _settings.value
        settingsSnapshot.save(getApplication())

        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) { openThisEndpoint() }
                val token = currentToken()
                // What failed may be the listener itself, which a camera that
                // restarted has replaced (#536).
                val target = if (lookUpListener) currentListener(settingsSnapshot, token, generation) else settingsSnapshot
                if (generation != sessionGeneration) return@launch
                val config = clientConfig(target)
                val sink = ModelFrameSink(generation)
                // The core blocks for the Identity round trip and the QUIC
                // dial to the proxy, so this cannot run on the main thread.
                val newSession =
                    withContext(Dispatchers.Default) {
                        connect(config, token, null, sink)
                    }
                if (generation != sessionGeneration || generation == endedGeneration) {
                    // Superseded (disconnect(), or another connect()) while
                    // this dial was in flight, or already reported ended (see
                    // [endedGeneration]), which has said what happened and
                    // decided whether to try again. Tear it down quietly
                    // rather than adopting a session nothing is tracking.
                    newSession.disconnect()
                    return@launch
                }
                session = newSession
                // A camera reached through a grant binds by itself, within
                // seconds. A capability carried by hand waits for a person
                // to paste the connection ID on the camera, so it gets no
                // limit.
                if (config.capability.isEmpty()) watchForVideo(generation)
                // Connected, so signed in and online: the moment to hand the
                // key history over if a carrier has not taken it yet.
                refreshKeyHistory()
                val current = _uiState.value
                _uiState.value =
                    current.copy(
                        connectionId = newSession.connectionId(),
                        phase = if (current.phase == Phase.CONNECTING) Phase.CONNECTED else current.phase,
                    )
            } catch (e: Exception) {
                if (generation != sessionGeneration) return@launch
                Log.e(TAG, "connect failed", e)
                // Not a retry: the camera answered as an Endpoint other than
                // the one it was paired as, which is not transient and reads
                // the same every time until the pairing is redone -- so it
                // must not look like the failures worth trying again. Mirrors
                // the Rust core's own reasoning (`ClientError::WrongPeer`'s
                // doc comment) for why this is its own variant rather than a
                // `Connect` string.
                val retryable = e !is ClientException.WrongPeer
                fail(e.message ?: e.toString(), retryable)
            }
        }
    }

    /**
     * The settings to retry with: the paired camera's listener as the proxy
     * lists it now (#536).
     *
     * **A listener does not survive its camera restarting**; the camera's
     * Endpoint does. Retrying the listener picked before the restart reached
     * a listener the proxy still kept, and a connection nobody would answer.
     * So a retry reads the camera list again, keyed on the paired Endpoint,
     * and takes that camera's listener -- one other than the listener that
     * just failed, when the proxy still lists both. A camera that is not
     * listed is a failure to retry later, not a listener to try.
     *
     * Only for a camera picked from the list: a listener entered by hand, or
     * one reached with a capability, has no Endpoint to look it up by.
     */
    private suspend fun currentListener(
        s: ViewerSettings,
        token: String,
        generation: Int,
    ): ViewerSettings {
        val owner = s.expectedEndpoint.trim()
        if (owner.isEmpty() || s.capability.isNotBlank()) return s
        val found = withContext(Dispatchers.Default) { listCameras(clientConfig(s), token) }
        // **Nothing written once the attempt is over.** A Disconnect during
        // the lookup, then another camera picked or a listener typed, is the
        // user's choice; this answer is about the camera before it. The
        // caller drops the attempt on the same test.
        if (generation != sessionGeneration) return s
        _cameras.value = found
        val theirs = found.filter { it.ownerEndpoint == owner }
        val camera =
            theirs.firstOrNull { it.listenerId != s.listenerId.trim() }
                ?: theirs.firstOrNull()
                ?: throw IllegalStateException("${cameraName(owner)} is not running right now.")
        if (camera.listenerId == s.listenerId.trim()) return s
        Log.i(TAG, "the camera's listener is now ${camera.listenerId} (was ${s.listenerId})")
        val moved = s.copy(listenerId = camera.listenerId)
        // Only over the camera this looked up: the settings may have moved on
        // without the attempt ending (a field edited while it dials).
        updateSettings { if (it.expectedEndpoint.trim() == owner) it.copy(listenerId = camera.listenerId) else it }
        return moved
    }

    /**
     * Fail a connection that is up and brings no video within the core's idle
     * timeout, so the backoff goes on (#536).
     *
     * "Connected — waiting for video" had no limit. A connection to a
     * listener whose camera has gone -- the proxy keeps it for a while --
     * stayed there for good, with no error and no further attempt.
     */
    private fun watchForVideo(generation: Int) {
        videoWatchdog?.cancel()
        val limitSeconds = videoIdleTimeoutSeconds().toLong()
        videoWatchdog =
            viewModelScope.launch {
                delay(limitSeconds * 1000L)
                if (generation != sessionGeneration || generation == endedGeneration) return@launch
                if (_uiState.value.phase != Phase.CONNECTED) return@launch
                // Its own report of the teardown is not wanted: this one says
                // what happened.
                endedGeneration = generation
                session?.disconnect()
                fail(
                    "No video from the camera within $limitSeconds s. It may have restarted; " +
                        "trying it again.",
                )
            }
    }

    /**
     * Backs off 1s, 2s, 4s, 8s, 16s, capped at 30s, up to
     * [MAX_RECONNECT_ATTEMPTS] tries -- then leaves the phase as FAILED/CLOSED
     * for a manual retry rather than looping forever against, say, a
     * genuinely revoked capability.
     */
    private fun scheduleReconnect() {
        if (reconnectAttempt >= MAX_RECONNECT_ATTEMPTS) return
        reconnectJob?.cancel()
        val delaySeconds = 1L shl reconnectAttempt
        val delayMs = (delaySeconds * 1000L).coerceAtMost(30_000L)
        reconnectAttempt++
        _uiState.value =
            _uiState.value.copy(
                phase = Phase.RECONNECTING,
                statusDetail = "Reconnecting in ${delayMs / 1000}s… (attempt $reconnectAttempt of $MAX_RECONNECT_ATTEMPTS)",
            )
        reconnectJob =
            viewModelScope.launch {
                delay(delayMs)
                attemptConnect(lookUpListener = true)
            }
    }

    /** The signed-in session's access token, renewed if stale; falls back to the manual one. */
    private suspend fun currentToken(): String {
        if (auth.isSignedIn) return auth.accessToken()
        val manual = _manualToken.value.trim()
        if (manual.isEmpty()) throw AuthError.NotSignedIn
        return manual
    }

    private fun clientConfig(s: ViewerSettings) =
        ClientConfig(
            identityUrl = s.identityUrl.trim(),
            proxyUrl = s.proxyUrl.trim(),
            protocol = s.protocolName.trim(),
            capability = s.capability.trim(),
            listenerId = s.listenerId.trim(),
            expectedEndpoint = s.expectedEndpoint.trim(),
            register = s.register,
            // The name this app already tells the camera's owner, rather than
            // the `ios-camera-client` the Rust side falls back to -- which is
            // wrong on this platform and was never this app's to say.
            //
            // **Only new Endpoints see it.** The name reaches the wire at
            // registration, and a keypair that is already registered answers
            // `409`, so an install that has paired before keeps the name it
            // has. Nothing is renamed by this.
            deviceName = thisDevice,
            // Empty is the ceiling, which is what this app had. Naming the
            // protocol it uses would stop a stolen token reaching anything
            // else this user is entitled to -- worth doing, and a product
            // decision rather than a refactor's, because a narrowing that
            // misses is a session that cannot connect.
            protocols = emptyList(),
            insecureSkipVerify = allowsInsecureTls && s.insecureSkipVerify,
            enableMigration = s.enableMigration,
            logFilter = s.logFilter.trim(),
        )

    /** User-initiated: cancels any pending reconnect rather than racing it. */
    fun disconnect() {
        suspendedForBackground = false
        reconnectJob?.cancel()
        reconnectJob = null
        reconnectAttempt = 0
        sessionGeneration++
        session?.disconnect()
        session = null
        _uiState.value = _uiState.value.copy(phase = Phase.CLOSED, statusDetail = "", paths = null)
    }

    /**
     * Switch between the Isekai Link relay and a direct path. Mirrors iOS's
     * `ViewerModel.migrate()`.
     *
     * The switch is asynchronous -- `uiState.paths` updates when the
     * connection reports it (see [ModelFrameSink.onPath]), not here -- and if
     * the new path turns out to carry nothing the core returns to the relay
     * by itself after a few seconds.
     */
    fun migrate() {
        val current = session ?: return
        if (!current.migrate()) {
            _uiState.value = _uiState.value.copy(errorMessage = "No direct path is available yet.")
        }
    }

    /**
     * The whole app (not just this screen) left the foreground. Tears the
     * connection down deliberately rather than leaving it for Doze to kill
     * mid-handshake -- same call `disconnect()` makes, just remembering to
     * undo itself on [resumeFromForeground] since this wasn't the user
     * asking to stop.
     */
    private fun suspendForBackground() {
        val phase = _uiState.value.phase
        val wasActive =
            phase == Phase.CONNECTING || phase == Phase.CONNECTED ||
                phase == Phase.STREAMING || phase == Phase.RECONNECTING
        if (!wasActive) return
        suspendedForBackground = true
        reconnectJob?.cancel()
        reconnectJob = null
        sessionGeneration++
        session?.disconnect()
        session = null
        _uiState.value =
            _uiState.value.copy(
                phase = Phase.CLOSED,
                statusDetail = "Paused in background",
                paths = null,
            )
    }

    private fun resumeFromForeground() {
        if (!suspendedForBackground) return
        suspendedForBackground = false
        connect()
    }

    private fun fail(
        message: String,
        retryable: Boolean = true,
    ) {
        session = null
        _uiState.value =
            _uiState.value.copy(
                phase = Phase.FAILED,
                errorMessage = message,
                statusDetail = message,
                paths = null,
            )
        if (retryable) scheduleReconnect()
    }

    // Called by ModelFrameSink, on the main thread, for the current
    // generation -- [generation] is the reporting sink's own.
    private fun applyState(
        generation: Int,
        state: ConnectionState,
        detail: String,
    ) {
        val newPhase =
            when (state) {
                ConnectionState.CONNECTING -> Phase.CONNECTING
                ConnectionState.CONNECTED -> Phase.CONNECTED
                ConnectionState.STREAMING -> Phase.STREAMING
                ConnectionState.CLOSED -> Phase.CLOSED
                ConnectionState.FAILED -> Phase.FAILED
                ConnectionState.WRONG_PEER -> Phase.FAILED
            }
        val failed = state == ConnectionState.FAILED || state == ConnectionState.WRONG_PEER
        val terminal = state == ConnectionState.CLOSED || failed
        if (terminal) endedGeneration = generation
        val current = _uiState.value
        _uiState.value =
            current.copy(
                phase = newPhase,
                statusDetail = detail,
                connectionId = if (state == ConnectionState.CONNECTED && detail.isNotEmpty()) detail else current.connectionId,
                errorMessage = if (failed) detail else current.errorMessage,
                // The paths a session reported are that session's, not a
                // fact about the camera in general -- the next real
                // connection is what gets to say what they are next.
                paths = if (terminal) null else current.paths,
            )
        // Video arriving proves the backoff no longer applies. `CONNECTED`
        // does not: every attempt reaches it before the video handshake, so a
        // camera refused there reset the count on each try and was retried
        // without end (#517).
        if (state == ConnectionState.STREAMING) {
            reconnectAttempt = 0
        }
        // The core reporting a terminal state on its own -- not through
        // disconnect() -- leaves `session` pointing at a dead session unless
        // cleared here, which would otherwise permanently block every future
        // connect() via its `session != null` guard.
        if (terminal) {
            session = null
            // Not after a refusal: the camera is refused the same way every
            // time, and the detail says to pair again -- as a `WrongPeer`
            // from `connect` itself is not retried.
            if (state != ConnectionState.WRONG_PEER) scheduleReconnect()
        }
    }

    private fun presentFrame(
        bitmap: Bitmap?,
        seq: Long,
    ) {
        if (bitmap == null) return
        // Frames decode concurrently and hop back independently; drop one
        // that lost the race to a newer frame -- same rule as iOS.
        if (seq < lastSeq) return
        lastSeq = seq
        val current = _uiState.value
        _uiState.value =
            current.copy(
                frame = bitmap,
                frameCount = current.frameCount + 1,
                phase = if (current.phase == Phase.CONNECTED) Phase.STREAMING else current.phase,
            )
    }

    override fun onCleared() {
        ProcessLifecycleOwner.get().lifecycle.removeObserver(appLifecycleObserver)
        sessionGeneration++
        session?.disconnect()
        session = null
        super.onCleared()
    }

    /**
     * Receives the Rust core's callbacks. UniFFI invokes these on the tokio
     * runtime's worker threads, so nothing here may touch Compose state
     * directly -- everything goes through the model's StateFlow, which is
     * safe to write from any thread.
     */
    private inner class ModelFrameSink(private val generation: Int) : FrameSink {
        private fun isCurrent() = generation == sessionGeneration

        override fun onFrame(
            jpeg: ByteArray,
            seq: ULong,
        ) {
            if (!isCurrent()) return
            // Keep only the newest frame; drop older ones if decode falls
            // behind, mirroring iOS's ViewerSink.
            pendingFrame.set(jpeg to seq)
            if (draining.compareAndSet(false, true)) {
                viewModelScope.launch(Dispatchers.Default) { drain() }
            }
        }

        private suspend fun drain() {
            while (true) {
                val (jpeg, seq) = pendingFrame.getAndSet(null) ?: run {
                    draining.set(false)
                    return
                }
                if (!isCurrent()) continue
                val bitmap = BitmapFactory.decodeByteArray(jpeg, 0, jpeg.size)
                presentFrame(bitmap, seq.toLong())
            }
        }

        override fun onState(
            state: ConnectionState,
            detail: String,
        ) {
            // On the main thread, in the order reported: see [endedGeneration].
            viewModelScope.launch(Dispatchers.Main) {
                if (!isCurrent() || generation == endedGeneration) return@launch
                applyState(generation, state, detail)
            }
        }

        override fun onPath(status: PathStatus) {
            if (!isCurrent()) return
            _uiState.update { it.copy(paths = status) }
        }

        override fun onRtt(rttMs: Double) {
            // Not surfaced in the UI yet.
        }

        override fun onLog(line: String) {
            Log.d(TAG, "core: $line")
        }
    }
}
