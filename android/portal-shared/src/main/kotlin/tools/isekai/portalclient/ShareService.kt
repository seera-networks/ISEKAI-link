package tools.isekai.portalclient

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.os.Build
import android.os.IBinder
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.GlobalScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONArray
import org.json.JSONObject
import uniffi.portal_client_ffi.PathStatus
import uniffi.portal_client_ffi.PortalConfig
import uniffi.portal_client_ffi.PortalException
import uniffi.portal_client_ffi.PortalSession
import uniffi.portal_client_ffi.ServiceForward
import uniffi.portal_client_ffi.SessionObserver
import uniffi.portal_client_ffi.SessionState
import uniffi.portal_client_ffi.connectServices
import java.io.File

private const val TAG = "PortalShare"

/** The first port offered for a new row: an easy number, free on most phones. */
const val DEFAULT_SHARE_PORT = 8000
const val DEFAULT_SHARE_SERVICE = "lemonade"

/** One service shared on one local port. */
data class ShareForward(val service: String, val port: Int) {
    override fun toString() = "$service on 127.0.0.1:$port"
}

/**
 * A row on the share screen. Kept across launches (the screen used to forget
 * the service and go back to "lemonade" every time the app was opened), and
 * shared only when [on].
 */
data class ShareEntry(val service: String, val port: Int, val on: Boolean = true)

private const val CHANNEL_ID = "share"
private const val NOTIFICATION_ID = 1
private const val STOPPED_NOTIFICATION_ID = 2
private const val PREFS = "share"
/** True from Start until someone presses Stop, so it outlives this process. */
private const val KEY_WANTED = "wanted"
private const val ACTION_START = "tools.isekai.portalclient.SHARE_START"
private const val ACTION_STOP = "tools.isekai.portalclient.SHARE_STOP"
private const val KEY_ENTRIES = "entries"
private const val EXTRA_SERVICES = "services"
private const val EXTRA_PORTS = "ports"

/** Same cadence and backoff as the chat screen's own session, for the same reasons. */
private const val HEALTH_POLL_MS = 4_000L
private const val PORT_RELEASE_MS = 200L

/** How often a share waiting for a new pairing looks at `paired_endpoint`. */
private const val PAIRING_POLL_MS = 5_000L
private val BACKOFF_MS = listOf(1_000L, 2_000L, 4_000L, 8_000L, 15_000L)

/** Attempts in a row that find a port taken before the dot says stuck instead of connecting. */
private const val PORT_IN_USE_STUCK_AFTER = 3

/** Sharing was asked for with no server paired (the pairing went while sharing). */
private class NotPaired(message: String) : Exception(message)

/**
 * Keeps services from the paired `portal-server` on fixed local ports for
 * **other apps on this phone** -- several at once, each on its own port, over
 * one connection (`connectServices`): Lemonade Mobile configured with
 * `http://127.0.0.1:13305`, a browser, anything that takes a server address.
 *
 * **Why a foreground service and not the chat screen's session.** That session
 * lives in the Activity's composition, so it goes when the screen does, which
 * is exactly when another app is in front. A foreground service is what
 * Android keeps running while the person is in Lemonade Mobile; the
 * notification it has to show doubles as the "this is on" indicator and the
 * way to stop it.
 *
 * **`specialUse`, not `dataSync`.** Android 15 caps `dataSync` services at six
 * hours a day, and this one is meant to stay up for as long as sharing is on.
 *
 * Needs a signed-in Auth0 session (the manual-paste token lives only in the
 * screen's state, and would expire with nobody watching anyway) and a
 * remembered pairing. The port is 127.0.0.1 only, but **any app on the phone
 * can use it while sharing is on**, so a server worth protecting should have
 * its own API key as well.
 *
 * **What a foreground service does not survive.** If the app is restricted in
 * the background (Settings > Battery > Restricted, which Samsung's phones also
 * seem to apply to apps they consider unused), Android takes the foreground
 * status away as soon as the screen is left and stops the service about a
 * minute later, with no callback in between. The screen asks about this before
 * starting, and [KEY_WANTED] is how a stop nobody asked for gets reported.
 */
class ShareService : Service() {
    /** What the screen shows. One process, so a plain shared flow is enough. */
    sealed class State {
        object Off : State()
        /** [why] is empty on the first attempt, when nothing has gone wrong yet. */
        data class Connecting(val forwards: List<ShareForward>, val why: String) : State()
        data class Sharing(val forwards: List<ShareForward>) : State()
        data class Stuck(val forwards: List<ShareForward>, val why: String) : State()
    }

    /**
     * Which path the shared services are on, for the dot on the screen.
     *
     * **Kept apart from [State]** because the core reports it on its own
     * schedule: the first route can arrive before `connectServices` returns,
     * and later ones whenever the traffic moves, without the state changing.
     */
    enum class Route {
        /** A direct path between the phone and the server is carrying the traffic. */
        DIRECT,
        /** The relay is carrying it (a direct path may still be on the way). */
        RELAY,
        /** The relay leg went and nothing replaced it yet. */
        NONE,
    }

    companion object {
        private val _state = MutableStateFlow<State>(State.Off)
        val state: StateFlow<State> = _state.asStateFlow()

        private val _route = MutableStateFlow<Route?>(null)

        /**
         * Which dial a route belongs to. A session being closed in the
         * background after a network change can still report, and its route
         * must not paint the dot of the one that replaced it. **Here, with
         * [_route]**, not on the service instance, so the reports of an
         * instance that was stopped are refused too; and bumped whenever a
         * session is let go (see [letGo]), not only on the next dial.
         */
        private val dials = java.util.concurrent.atomic.AtomicLong()

        /** From now on, no route of the sessions dialled so far is shown. */
        private fun letGo() {
            dials.incrementAndGet()
        }
        /** `null` while not sharing, and while the core has not said yet. */
        val route: StateFlow<Route?> = _route.asStateFlow()

        /** Which [Route] a [PathStatus] is: the same reading as the chat screen's route line. */
        fun routeOf(status: PathStatus): Route = when {
            !status.onRelay -> Route.DIRECT
            status.relay == null -> Route.NONE
            else -> Route.RELAY
        }

        /** Shares every one of [forwards] at once; a second start replaces the first. */
        fun start(context: Context, forwards: List<ShareForward>) {
            require(forwards.isNotEmpty()) { "nothing to share" }
            acknowledgeStopped(context)
            prefs(context).edit().putBoolean(KEY_WANTED, true).apply()
            // Now rather than in onStartCommand, or the screen would see
            // "wanted but Off" for a moment and report a stop.
            _state.value = State.Connecting(forwards, why = "")
            val intent = Intent(context, ShareService::class.java)
                .setAction(ACTION_START)
                .putExtra(EXTRA_SERVICES, forwards.map { it.service }.toTypedArray())
                .putExtra(EXTRA_PORTS, forwards.map { it.port }.toIntArray())
            context.startForegroundService(intent)
        }

        /** The screen's rows as last saved, or the one default row. */
        fun savedEntries(context: Context): List<ShareEntry> {
            val json = prefs(context).getString(KEY_ENTRIES, null)
            val saved = runCatching {
                val array = JSONArray(json ?: "[]")
                (0 until array.length()).map { i ->
                    val o = array.getJSONObject(i)
                    ShareEntry(o.getString("service"), o.getInt("port"), o.optBoolean("on", true))
                }
            }.getOrElse {
                Log.w(TAG, "the saved share list could not be read; starting over: $it")
                emptyList()
            }
            // Nothing saved yet: one empty row, not ticked, so a first run does not
            // offer a service the person never chose.
            return saved.ifEmpty { listOf(ShareEntry("", DEFAULT_SHARE_PORT, on = false)) }
        }

        fun saveEntries(context: Context, entries: List<ShareEntry>) {
            val array = JSONArray()
            entries.forEach {
                array.put(JSONObject().put("service", it.service).put("port", it.port).put("on", it.on))
            }
            prefs(context).edit().putString(KEY_ENTRIES, array.toString()).apply()
        }

        fun stop(context: Context) {
            context.startService(Intent(context, ShareService::class.java).setAction(ACTION_STOP))
        }

        /** Sharing was on and now isn't, and nobody pressed Stop. */
        fun wasStopped(context: Context): Boolean =
            state.value is State.Off && prefs(context).getBoolean(KEY_WANTED, false)

        fun acknowledgeStopped(context: Context) {
            prefs(context).edit().putBoolean(KEY_WANTED, false).apply()
            context.getSystemService(NotificationManager::class.java)?.cancel(STOPPED_NOTIFICATION_ID)
        }

        private fun prefs(context: Context) =
            context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var loop: Job? = null

    /**
     * Set on the IO thread the moment `connect` returns, not after: a
     * cancelled `withContext` throws its result away, and a session nobody
     * holds keeps the port until the process dies. Whoever cancels [loop]
     * joins it and then closes whatever is here.
     */
    @Volatile
    private var session: PortalSession? = null

    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    /** Bumped by a network arriving or a sign-in, to cut a backoff short. */
    private val wake = MutableStateFlow(0)

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            acknowledgeStopped(this)
            stopSelf()
            return START_NOT_STICKY
        }
        val services = intent?.getStringArrayExtra(EXTRA_SERVICES)
        val ports = intent?.getIntArrayExtra(EXTRA_PORTS)
        val forwards = if (services != null && ports != null && services.size == ports.size && services.isNotEmpty()) {
            services.zip(ports.toList()).map { (s, p) -> ShareForward(s, p) }
        } else {
            listOf(ShareForward(DEFAULT_SHARE_SERVICE, DEFAULT_SHARE_PORT))
        }

        // Within a few seconds of startForegroundService, or Android kills the app.
        ServiceCompat.startForeground(
            this,
            NOTIFICATION_ID,
            notification(tr(R.string.notif_connecting, names(forwards))),
            if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0,
        )
        watchNetwork()
        // Before the first connect returns, which can take a while: until now
        // the screen would still read Off, with Start enabled and Stop not.
        _state.value = State.Connecting(forwards, why = "")
        // A second Start (other services or ports) replaces the running one.
        val previous = loop
        loop = scope.launch {
            previous?.let { it.cancel(); it.join() }
            closeSession()
            shareLoop(forwards)
        }
        // Not sticky: restarting after Android killed the process would need
        // the pairing and a fresh token with nobody there to fix either.
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        networkCallback?.let {
            getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(it)
        }
        val running = loop
        scope.cancel()
        // disconnect() can block for up to its close timeout, and a session
        // dropped without it leaves the tunnel up on the far side, so it gets
        // to finish after this service object is gone. The join waits out a
        // connect still in flight, whose session lands in [session] after
        // the cancel above.
        @OptIn(kotlinx.coroutines.DelicateCoroutinesApi::class)
        GlobalScope.launch(Dispatchers.IO + NonCancellable) {
            running?.join()
            session?.disconnect()
            session = null
        }
        // Here and not after the join: by then a new instance may have
        // dialled, and it is that session's routes this would refuse.
        letGo()
        _state.value = State.Off
        _route.value = null
        // The ongoing notification goes with the service, and the person is
        // probably in the other app, wondering why it stopped working.
        if (wasStopped(this)) notifyStopped()
        super.onDestroy()
    }

    private suspend fun shareLoop(forwards: List<ShareForward>) {
        // The screen's own instance: a sign-in there is seen here, and the two
        // never refresh against each other.
        val authStore = AuthStore.shared(applicationContext)
        var attempt = 0
        // Consecutive attempts that found a port taken.
        var portInUse = 0
        while (scope.isActive) {
            val waking = wake.value
            val why = try {
                val s = connectOnce(authStore, forwards)
                attempt = 0
                portInUse = 0
                publish(State.Sharing(forwards), tr(R.string.notif_sharing, forwards.joinToString { tr(R.string.share_forward, it.service, it.port) }))
                Log.i(TAG, "sharing $forwards")
                // Until it ends on its own (a revoked Grant, a dead peer) or a
                // network change takes it away (the callback below). A wake
                // ends the wait early, so that redial doesn't sit out a poll.
                while (scope.isActive && session === s && !s.isClosed()) {
                    val seen = wake.value
                    withTimeoutOrNull(HEALTH_POLL_MS) { wake.first { it != seen } }
                }
                if (session === s) {
                    closeSession()
                    tr(R.string.why_session_ended)
                } else {
                    // The old session's listener goes as soon as its close
                    // starts, on another thread. Give that a moment, or this
                    // redial finds the port still taken.
                    delay(PORT_RELEASE_MS)
                    tr(R.string.why_network_changed)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: AuthError) {
                // Nothing here fixes this one: wait for a sign-in in the app.
                publish(State.Stuck(forwards, e.message ?: "sign in again"), tr(R.string.notif_sign_in, getString(R.string.app_name)))
                authStore.tokens.first { it != null && authStore.isSignedIn }
                continue
            } catch (e: PortalException.PairAgain) {
                // Nothing here fixes this one either: the server cannot be
                // held to the key kept for it until it is paired again, which
                // starts its record over. Redialing with backoff would spin
                // forever, so wait for a pairing -- the app rewrites
                // `paired_endpoint` -- and only then try again.
                publish(State.Stuck(forwards, e.message ?: "pair again"), tr(R.string.notif_pair_again, getString(R.string.app_name)))
                val paired = File(filesDir, "paired_endpoint")
                val seen = paired.lastModified()
                while (scope.isActive && paired.lastModified() == seen) delay(PAIRING_POLL_MS)
                attempt = 0
                continue
            } catch (e: NotPaired) {
                // The screen does not start unpaired, so the pairing went
                // while sharing. Waiting does not help: say so, and wait for
                // a new one the same way as above.
                publish(State.Stuck(forwards, e.message ?: "not paired"), tr(R.string.notif_pair, getString(R.string.app_name)))
                val paired = File(filesDir, "paired_endpoint")
                val seen = paired.lastModified()
                while (scope.isActive && paired.lastModified() == seen) delay(PAIRING_POLL_MS)
                attempt = 0
                portInUse = 0
                continue
            } catch (e: PortalException.PortInUse) {
                portInUse++
                // The message names the port, which matters with several.
                e.message ?: "a port is already in use"
            } catch (e: Exception) {
                e.message ?: e.toString()
            }
            if (why == tr(R.string.why_session_ended) || why == tr(R.string.why_network_changed)) portInUse = 0
            attempt++
            val wait = BACKOFF_MS[minOf(attempt - 1, BACKOFF_MS.lastIndex)]
            // A wake already in (a network change, a sign-in) means no wait at all.
            val now = wake.value != waking
            Log.w(TAG, "share $forwards: $why; " + if (now) "retrying now" else "retrying in ${wait}ms")
            // Another app holding a port for good looks like this: still
            // retried, in case it lets go, but shown as stuck once it has
            // held through a few attempts, since waiting is unlikely to help.
            if (portInUse >= PORT_IN_USE_STUCK_AFTER) {
                publish(State.Stuck(forwards, why), tr(R.string.notif_port_taken, why))
            } else {
                publish(State.Connecting(forwards, why), tr(R.string.notif_reconnecting, why))
            }
            withTimeoutOrNull(wait) { wake.first { it != waking } }
        }
    }

    private suspend fun connectOnce(authStore: AuthStore, forwards: List<ShareForward>): PortalSession {
        val pairedEndpoint = File(filesDir, "paired_endpoint").takeIf { it.exists() }?.readText()?.trim().orEmpty()
        if (pairedEndpoint.isEmpty()) {
            throw NotPaired("not paired yet: pair in ${getString(R.string.app_name)} first")
        }
        withContext(Dispatchers.IO) { openThisEndpoint(File(filesDir, "endpoint_key.pem")) }
        val token = authStore.accessToken()
        val stored = authStore.tokens.value
        return withContext(Dispatchers.IO) {
            connectServices(
                config = PortalConfig(
                    identityUrl = IDENTITY_URL,
                    proxyUrl = PROXY_URL,
                    protocol = PROTOCOL,
                    auth0Token = token,
                    // Not read by connectServices: `forwards` says which.
                    service = forwards.first().service,
                    expectedEndpoint = pairedEndpoint,
                    register = false,
                    // Same as the chat screen: keep the old registration name
                    // and the token's ceiling (see MainActivity).
                    deviceName = "",
                    protocols = emptyList(),
                ),
                refreshToken = stored?.refreshToken,
                accessTokenExpiresAtUnix = ((stored?.expiresAt ?: 0L) / 1000).toULong(),
                // Only the route is read here. Ends of sessions are still
                // noticed by polling isClosed(), as before.
                observer = routeObserver(dials.incrementAndGet()),
                forwards = forwards.map { ServiceForward(it.service, it.port.toUShort()) },
            ).also { session = it }
        }
    }

    /** Hands the core's routes for dial [dial] to [route], while that dial is the latest. */
    private fun routeObserver(dial: Long) = object : SessionObserver {
        override fun onState(state: SessionState, detail: String) {}

        // Called on the core's threads; a StateFlow is safe to set from any.
        override fun onPath(status: PathStatus) {
            if (dials.get() == dial) _route.value = routeOf(status)
        }

        override fun onRtt(rttMs: Double) {}
    }

    private suspend fun closeSession() {
        val s = session ?: return
        session = null
        letGo()
        withContext(Dispatchers.IO + NonCancellable) { s.disconnect() }
    }

    /**
     * A network change kills the session's socket (the chat screen's comment
     * on #211 has the detail), so close it here and let the loop redial; a
     * network arriving also cuts a backoff short.
     *
     * **The close runs alongside the redial, not ahead of it.** It reports the
     * connection closed to the proxy and drains for up to a few seconds over a
     * network that has just gone, and the port stays down for no reason if the
     * redial waits for that. The chat screen has always done it this way.
     */
    private fun watchNetwork() {
        if (networkCallback != null) return
        var last: Network? = null
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val previous = last
                last = network
                scope.launch {
                    if (previous == null || previous == network) {
                        wake.value++
                        return@launch
                    }
                    val old = session
                    // Before the wake: the loop tells this case from a session
                    // that ended on its own by `session` no longer being its.
                    session = null
                    if (old != null) letGo()
                    wake.value++
                    if (old == null) return@launch
                    Log.i(TAG, "default network changed: closing the session and redialling")
                    // Not in `scope`: stopping the service must not abandon a
                    // close that is reporting to the proxy.
                    @OptIn(kotlinx.coroutines.DelicateCoroutinesApi::class)
                    GlobalScope.launch(Dispatchers.IO + NonCancellable) {
                        runCatching { old.disconnect() }
                        Log.i(TAG, "the previous session has finished closing")
                    }
                }
            }
        }
        getSystemService(ConnectivityManager::class.java)?.registerDefaultNetworkCallback(callback)
        networkCallback = callback
    }

    private fun names(forwards: List<ShareForward>) = forwards.joinToString { "\"${it.service}\"" }

    /**
     * Shows [state] on the screen, and [text] in the notification.
     *
     * **Not for a loop that was cancelled**: both belong to whoever shares now,
     * which after Stop and Start is another instance. Cancelling does not stop
     * a connect in flight, and when that fails (the port is the new session's
     * by then) it is with its own exception, so the loop gets as far as this
     * to say it is reconnecting (#605).
     */
    private suspend fun publish(state: State, text: String) {
        currentCoroutineContext().ensureActive()
        _state.value = state
        // Not on `Sharing`: its route may already have arrived (see [route]).
        if (state !is State.Sharing) _route.value = null
        getSystemService(NotificationManager::class.java)?.notify(NOTIFICATION_ID, notification(text))
    }

    /**
     * Creates the channel, or renames the one that is there: its name is in the
     * language it was last given. What the person chose for it is kept.
     */
    private fun ensureChannel() {
        getSystemService(NotificationManager::class.java)?.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, getString(R.string.channel_sharing), NotificationManager.IMPORTANCE_LOW)
        )
    }

    private fun openApp() = PendingIntent.getActivity(
        this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE,
    )

    private fun notifyStopped() {
        ensureChannel()
        getSystemService(NotificationManager::class.java)?.notify(
            STOPPED_NOTIFICATION_ID,
            NotificationCompat.Builder(this, CHANNEL_ID)
                .setSmallIcon(android.R.drawable.stat_notify_error)
                .setContentTitle(getString(R.string.notif_stopped_title, getString(R.string.app_name)))
                .setContentText(getString(R.string.notif_stopped_text))
                .setAutoCancel(true)
                .setContentIntent(openApp())
                .build(),
        )
    }

    private fun notification(text: String): Notification {
        ensureChannel()
        val stop = PendingIntent.getService(
            this, 1, Intent(this, ShareService::class.java).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_upload_done)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setOngoing(true)
            .setContentIntent(openApp())
            .addAction(0, getString(R.string.stop), stop)
            .build()
    }
}
