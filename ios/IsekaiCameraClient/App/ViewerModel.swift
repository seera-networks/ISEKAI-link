import Combine
import Foundation
import UIKit

/// Drives one viewer session: settings in, frames and status out.
@MainActor
final class ViewerModel: ObservableObject {
    enum Phase: Equatable {
        case idle
        case connecting
        case connected
        case streaming
        case closed
        case failed
    }

    @Published var settings = ViewerSettings.load()
    /// Pasted by hand in Phase 2; Phase 3 of the plan replaces this with an
    /// `ASWebAuthenticationSession` login. Only consulted when no Auth0 session
    /// is signed in.
    @Published var auth0Token = ""

    /// The signed-in Auth0 session, when there is one.
    let auth: AuthStore

    @Published private(set) var phase: Phase = .idle
    @Published private(set) var statusDetail = ""
    @Published private(set) var connectionID = ""
    @Published private(set) var endpointID = ""
    @Published private(set) var frame: UIImage?
    @Published private(set) var frameCount = 0
    /// Which route the video is taking, and whether it could take another.
    @Published private(set) var paths: PathStatus?
    /// Latest round-trip time in milliseconds, sampled about once a second.
    @Published private(set) var rttMs: Double?
    /// Recent log lines from the core, newest last. Bounded — this is a
    /// diagnostic view, not a record.
    @Published private(set) var logLines: [String] = []
    @Published private(set) var errorMessage: String?

    /// The cameras this Endpoint may connect to, or nil before the proxy has
    /// been asked. "none" and "not asked yet" have to look different: someone
    /// who paired yesterday should not be shown a bare "none" and conclude the
    /// camera is gone.
    @Published private(set) var cameras: [Camera]?
    /// What the last listing or pairing said, shown under the picker.
    @Published private(set) var cameraStatus: String?
    @Published private(set) var isBusyWithCameras = false

    /// What this device calls itself — to the camera's owner beside the grant,
    /// and in its own Endpoint registration.
    ///
    /// **One string for both.** They answer different questions (one is the
    /// grant's label, the other the Endpoint's name), but they are both "which
    /// device is this", and two different answers on the same server is how a
    /// person ends up unable to match them up.
    private let thisDevice = UIDevice.current.name

    private var session: ViewerSession?
    private var sink: ViewerSink?
    private var lastSeq: UInt64 = 0

    private var authObserver: AnyCancellable?

    /// The store is built in the body rather than as a default argument: Swift
    /// evaluates default arguments outside the main actor, and `AuthStore` is
    /// isolated to it. Passing one in stays available for tests.
    init(auth: AuthStore? = nil) {
        let auth = auth ?? AuthStore()
        self.auth = auth
        // SwiftUI observes the object a view was handed, not the ones it owns,
        // so forward the store's changes or signing in leaves the UI stale.
        authObserver = auth.objectWillChange.sink { [weak self] _ in
            self?.objectWillChange.send()
        }
    }

    var isConnected: Bool { session != nil }

    /// Whether the Endpoint key can be reset now: not while a connection is
    /// up, nor while one is being made -- `session` stays nil for the whole
    /// dial, which uses the key a reset would delete (#522 review).
    var canResetEndpoint: Bool { session == nil && phase != .connecting }

    /// A camera and a credential are enough. The capability is not required —
    /// leaving it empty is what connects on the standing grant that pairing
    /// creates, and filling it in is the older hand-carried route.
    var canConnect: Bool {
        session == nil
            && !settings.listenerID.isBlank
            && (auth.isSignedIn || !auth0Token.isBlank)
    }

    var canUseControlPlane: Bool {
        !isBusyWithCameras && (auth.isSignedIn || !auth0Token.isBlank)
    }

    // MARK: - Cameras

    /// Ask the proxy which cameras this Endpoint may connect to.
    func refreshCameras() {
        runControlPlane { config, token in
            let found = try listCameras(config: config, auth0Token: token)
            return { model in
                model.cameras = found
                model.cameraStatus = found.isEmpty ? "No cameras yet — pair with one below." : nil
                // A camera that has gone is not one to still be pointing at —
                // and the clearing has to be saved, or the next launch restores
                // a selection that is not on the list.
                if !found.contains(where: { $0.listenerId == model.settings.listenerID }) {
                    model.settings.listenerID = ""
                    model.settings.expectedEndpoint = ""
                    model.settings.save()
                }
            }
        }
    }

    /// Redeem a code the camera displayed. Accepts what was typed and what a QR
    /// scan produced; the core takes the code out of either.
    func pair(with code: String) {
        let code = code.trimmed
        guard !code.isEmpty else { return }
        // Read out here rather than reached for through `self` inside the
        // closure: the closure escapes, and everything else it needs arrives
        // as a parameter for exactly that reason.
        let device = thisDevice
        runControlPlane { config, token in
            // Pairing answers with the list as well, so there is no second
            // round trip to read back what it just changed.
            let paired = try pairWithCode(
                config: config,
                auth0Token: token,
                code: code,
                label: device
            )
            return { model in
                model.cameras = paired.cameras
                // Pairing worked and the grant stands either way, but if
                // nothing was written down then every later connection to this
                // camera reports itself unchecked — and this is the only place
                // that can say why, so it is carried onto whatever is shown.
                let unchecked = paired.notRemembered.map {
                    " This device could not remember which Endpoint (\($0)), so connections "
                    + "to it cannot be checked against the pairing."
                } ?? ""
                guard let camera = paired.camera else {
                    // Paired with a camera that is not running. The code is
                    // spent and the grant stands; it appears here when it is
                    // next up. Saying "failed" would invite trying the code
                    // again, and a code works once.
                    model.cameraStatus = "Paired with \(paired.ownerEndpoint), which is not "
                        + "running right now. It will appear here when it is." + unchecked
                    return
                }
                model.cameraStatus = "Paired with \(camera.label)." + unchecked
                // Select it, and clear any capability: a grant is what
                // authorizes this now, and a stale capability would be carried
                // instead of it.
                model.settings.listenerID = camera.listenerId
                model.settings.expectedEndpoint = camera.ownerEndpoint
                model.settings.capability = ""
                model.settings.save()
            }
        }
    }

    /// A listener typed in by hand, which is not the camera that was picked
    /// from the list.
    ///
    /// The Endpoint that came with that pick no longer describes it, and left
    /// standing it would refuse a perfectly good hand-carried connection while
    /// naming a camera the user is not asking for.
    func enterListenerByHand(_ id: String) {
        settings.listenerID = id
        settings.expectedEndpoint = ""
    }

    func select(camera: Camera) {
        settings.listenerID = camera.listenerId
        // Which Endpoint that listener is said to belong to, kept so connecting
        // can hold the proxy's answer against it.
        settings.expectedEndpoint = camera.ownerEndpoint
        settings.capability = ""
        settings.save()
    }

    /// One shape for both control-plane calls: gather the settings on the main
    /// actor, do the blocking work off it, apply the result back on it.
    ///
    /// The core blocks for an Identity round trip and a QUIC connection to the
    /// proxy, so none of it can run on the main thread.
    private func runControlPlane(
        _ work: @escaping (ClientConfig, String) throws -> (ViewerModel) -> Void
    ) {
        guard !isBusyWithCameras else { return }
        do {
            try EndpointKeyStore.open()
        } catch {
            cameraStatus = "Endpoint key: \(error.shownMessage)"
            return
        }
        let config = clientConfig()
        isBusyWithCameras = true
        cameraStatus = nil
        // Each of these calls builds a tokio runtime and a msquic registration
        // and drops them, without the drain this workspace does at exit. The
        // numbers on either side are how anyone without a Mac can see whether
        // that comes back down — press Refresh twenty times and read the log.
        let before = ProcessStats.sample()
        Task {
            do {
                let token = try await self.currentToken()
                let apply = try await Task.detached(priority: .userInitiated) {
                    try work(config, token)
                }.value
                apply(self)
            } catch {
                self.cameraStatus = error.shownMessage
            }
            self.isBusyWithCameras = false
            self.append(log: "control plane: before \(before.summary), "
                + "after \(ProcessStats.sample().summary)")
            // Reclaiming is not instant, and "did it come back down" is the
            // whole question — a reading taken the moment the call returns
            // cannot answer it. Three seconds turned out to be too short on a
            // device: the count was still at its peak then and had dropped by
            // the time the next call started.
            Task {
                try? await Task.sleep(for: .seconds(10))
                self.append(log: "control plane: settled \(ProcessStats.sample().summary)")
            }
        }
    }

    var statusText: String {
        switch phase {
        case .idle: return "Idle"
        case .connecting: return "Connecting…"
        case .connected: return "Connected — waiting for video"
        case .streaming: return "Streaming"
        case .closed: return "Closed"
        case .failed: return "Failed"
        }
    }

    /// Load the Endpoint identity and the saved token. Safe to call repeatedly.
    func prepare() {
        do {
            endpointID = try EndpointKeyStore.open()
        } catch {
            errorMessage = "Endpoint key: \(error.shownMessage)"
        }
        // The hand-pasted fallback, if one was ever used. `try?` flattens the
        // throwing call's optional result, so this binds only when a token was
        // actually stored.
        if let stored = try? KeychainStore.string(for: KeychainStore.auth0TokenAccount) {
            auth0Token = stored
        }
        crossCheckKeyHistories()
        refreshOwnKeyHistory()
    }

    private var isCrossChecking = false

    /// Cross-check the paired cameras' key histories with Identity (key
    /// continuity P8b): the daily round `camera-client` keeps in a task that
    /// runs all day, asked for here at launch and each time the app comes to
    /// the front. The core asks only about cameras last checked a day or more
    /// ago, so most calls send nothing.
    ///
    /// What it settles is kept by the core, and a fork makes the next connect
    /// to that camera fail anyway -- this is what says so before anyone tries,
    /// with the one way on.
    ///
    /// **Not before the privacy policy is agreed to**: launch runs this
    /// whether or not the consent cover is up, and it reaches the service.
    func crossCheckKeyHistories() {
        guard !isCrossChecking, PrivacyConsentStore.hasAgreed() else { return }
        isCrossChecking = true
        let config = clientConfig()
        Task {
            let found = await Task.detached(priority: .utility) {
                checkKeyHistories(config: config)
            }.value
            for check in found {
                self.append(log: "key history of \(check.endpoint): \(check.detail)")
            }
            let forked = found.filter { $0.pairAgain }
            if !forked.isEmpty {
                self.cameraStatus = forked.map { check in
                    let name = self.cameras?.first { $0.ownerEndpoint == check.endpoint }?.label
                    return "Pair with \(name.flatMap { $0.isEmpty ? nil : $0 } ?? check.endpoint) again: \(check.detail)"
                }.joined(separator: "\n")
            }
            self.isCrossChecking = false
        }
    }

    func connect() {
        guard session == nil else { return }

        errorMessage = nil
        frame = nil
        frameCount = 0
        lastSeq = 0
        connectionID = ""
        statusDetail = ""
        phase = .connecting

        settings.save()

        do {
            try EndpointKeyStore.open()
        } catch {
            fail("Endpoint key: \(error.shownMessage)")
            return
        }

        let config = clientConfig()
        let sink = ViewerSink(model: self)
        self.sink = sink

        // Getting a token can mean a round trip to Auth0 to renew it, so the
        // rest of connect waits on that first.
        Task {
            do {
                let token = try await self.currentToken()
                // Only a signed-in session can renew. A hand-pasted token has
                // nothing behind it, so the core keeps using it and the session
                // ends with it, as it always did.
                let provider = self.auth.isSignedIn
                    ? Auth0TokenBridge(
                        auth: self.auth,
                        initial: token,
                        expiresAt: self.auth.expiresAt
                    )
                    : nil
                self.startConnecting(
                    config: config,
                    token: token,
                    provider: provider,
                    sink: sink
                )
            } catch {
                self.fail(error.shownMessage)
            }
        }
    }

    /// Whether "Skip TLS verification" exists at all: Debug builds only. On a
    /// release build anyone on the same network could otherwise take the Auth0
    /// token, so a value saved by a Debug build is ignored rather than honoured.
    static let allowsInsecureTLS: Bool = {
        #if DEBUG
        return true
        #else
        return false
        #endif
    }()

    /// The settings as the core wants them, shared by connecting and by the
    /// control-plane calls so the two cannot describe the same session
    /// differently.
    private func clientConfig() -> ClientConfig {
        ClientConfig(
            identityUrl: settings.identityURL.trimmed,
            proxyUrl: settings.proxyURL.trimmed,
            protocol: settings.protocolName.trimmed,
            capability: settings.capability.trimmed,
            listenerId: settings.listenerID.trimmed,
            expectedEndpoint: settings.expectedEndpoint.trimmed,
            register: settings.register,
            // The name this app already tells the camera's owner, rather than
            // the `ios-camera-client` the Rust side falls back to.
            //
            // **Only new Endpoints see it.** The name reaches the wire at
            // registration, and a keypair that is already registered answers
            // `409`, so an install that has paired before keeps the name it
            // has. Nothing is renamed by this.
            deviceName: thisDevice,
            // Empty is the ceiling, which is what this app had. Naming the
            // protocol it uses would stop a stolen token reaching anything
            // else this user is entitled to — worth doing, and a product
            // decision rather than a refactor's, because a narrowing that
            // misses is a session that cannot connect.
            protocols: [],
            insecureSkipVerify: Self.allowsInsecureTLS && settings.insecureSkipVerify,
            enableMigration: settings.enableMigration,
            logFilter: settings.logFilter.trimmed
        )
    }

    /// The signed-in session's access token, renewed if it has gone stale.
    /// Falls back to a hand-pasted one so the app still works before the Auth0
    /// application's callback URL is registered.
    private func currentToken() async throws -> String {
        if auth.isSignedIn {
            return try await auth.accessToken()
        }
        let manual = auth0Token.trimmed
        guard !manual.isEmpty else { throw AuthError.notSignedIn }
        try? KeychainStore.set(manual, for: KeychainStore.auth0TokenAccount)
        return manual
    }

    private func startConnecting(
        config: ClientConfig,
        token: String,
        provider: Auth0TokenProvider?,
        sink: ViewerSink
    ) {
        // The core blocks for the control-plane exchange and the relay-leg
        // setup before it returns, so this cannot run on the main thread.
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result {
                try startSession(
                    config: config,
                    auth0Token: token,
                    auth0Provider: provider,
                    sink: sink
                )
            }
            // Bound to a constant after the blocking call: the model is not
            // retained while connecting, and the hop back to the main actor
            // captures a `let` rather than the enclosing closure's `self`.
            guard let model = self else { return }
            Task { @MainActor in
                switch result {
                case .success(let session):
                    model.attach(session, from: sink)
                case .failure(let error):
                    model.fail(error.shownMessage)
                }
            }
        }
    }

    func disconnect() {
        session?.disconnect()
        releaseSession()
        phase = .closed
    }

    /// Let go of a session that has already ended.
    ///
    /// Ending it and letting go of it are two things, and only the first was
    /// being done when a connection stopped on its own. `connect()` refuses
    /// while a session is held, and `isConnected` — which is just "a session is
    /// held" — disables the whole settings form and shows a Disconnect button.
    /// So a connection that died left the app offering to end something already
    /// over, and the way back was to press that and *then* Connect: two actions
    /// for something nobody chose.
    ///
    /// Nothing is reported to the proxy here, unlike `disconnect()`. The state
    /// that brought us here is terminal, so there is nothing left to say — and
    /// dropping the session is what stops it renewing that connection's lease,
    /// which is the part that matters.
    ///
    /// The phase and any error are left alone: what happened is still worth
    /// showing.
    private func releaseSession() {
        session = nil
        sink = nil
        paths = nil
        rttMs = nil
    }

    // MARK: - App lifecycle

    /// When the app was last put into the background, if it still is.
    ///
    /// `ContinuousClock` rather than `Date`, because this is a measurement and
    /// not a time. A wall clock steps backwards when the network corrects it or
    /// somebody sets it, and a negative interval reads as "barely away" — which
    /// puts the app straight back into the stuck state this exists to prevent,
    /// occasionally and for no visible reason. `ContinuousClock` only goes
    /// forwards and keeps counting while the device sleeps, which is exactly
    /// the span being asked about.
    private var backgroundedAt: ContinuousClock.Instant?

    /// The app went away. Remember when, because that is the only thing it will
    /// know on the way back.
    ///
    /// This is when it was *backgrounded*, which is a little before it was
    /// suspended and the connection actually went quiet — so a long enough
    /// background can be declared lost while the connection was in fact still
    /// alive. That way round on purpose: being early costs a needless "lost"
    /// and one press of Connect, being late costs the stuck state, and nobody
    /// should tighten this without knowing which side to err on.
    func didEnterBackground() {
        backgroundedAt = ContinuousClock.now
    }

    /// The app came back.
    ///
    /// **A suspended app is told nothing while it is away, and is not told
    /// promptly on return either.** The connection is closed by its idle
    /// timeout, but this app only hears about it when the core's receive loop
    /// next gets to run and errors out — some moment after the foreground, not
    /// at it. Until then the app still believes it is connected: Disconnect
    /// where Connect should be, and the settings form locked.
    ///
    /// That window is what a person walks into. Two returns after the same two
    /// minutes away behaved differently on device, purely by whether the report
    /// had landed yet.
    ///
    /// So this does not wait to be told. Away for longer than the idle timeout
    /// means the connection is gone, and that much the app can work out for
    /// itself. It stops there rather than reconnecting: coming back to a phone
    /// in a pocket should not open a camera and spend data on it.
    func willEnterForeground() {
        crossCheckKeyHistories()
        guard let since = backgroundedAt else { return }
        backgroundedAt = nil
        let away = ContinuousClock.now - since
        guard session != nil, away >= Self.idleTimeout else { return }

        releaseSession()
        phase = .failed
        statusDetail =
            "Connection lost while the app was in the background (\(away.components.seconds)s)."
        errorMessage = statusDetail
    }

    /// How long a connection survives with nothing watching it.
    ///
    /// Asked of the core rather than written down here. It is the video
    /// connection's own idle timeout, and the same number in two places is the
    /// same number only until somebody moves one of them.
    private static let idleTimeout = Duration.seconds(videoIdleTimeoutSeconds())

    /// Forget the Endpoint key and mint a new identity. Any capability the
    /// camera server issued for the old Endpoint ID stops matching.
    func resetEndpointKey() {
        guard canResetEndpoint else { return }
        do {
            try EndpointKeyStore.reset()
            endpointID = try EndpointKeyStore.open()
            errorMessage = nil
        } catch {
            errorMessage = "Endpoint key: \(error.shownMessage)"
        }
        refreshOwnKeyHistory()
    }

    // MARK: - This Endpoint's own key history (key continuity P8c)

    /// Where this app's key history stands; `nil` until first read.
    @Published private(set) var ownKeyHistory: KeyHistoryView?
    /// What the last key-history action said.
    @Published private(set) var ownKeyHistoryMessage: String?
    @Published private(set) var isBusyWithKeyHistory = false

    /// Read where the key history stands -- handing it to the Proxy first, if
    /// signed in and it has not taken it yet. At start, after issuing, and
    /// after a connect.
    func refreshOwnKeyHistory() {
        let config = clientConfig()
        Task {
            let token = try? await self.currentToken()
            let view = await Task.detached(priority: .utility) { () -> KeyHistoryView in
                _ = try? EndpointKeyStore.open()
                return keyHistory(config: config, auth0Token: token)
            }.value
            self.ownKeyHistory = view
            if !view.said.isEmpty {
                self.ownKeyHistoryMessage = view.said.joined(separator: "\n")
            }
        }
    }

    /// Off the main thread, one at a time, then read again.
    private func keyHistoryAction(_ work: @escaping @Sendable (String?) throws -> String?) {
        guard !isBusyWithKeyHistory else { return }
        isBusyWithKeyHistory = true
        Task {
            let token = try? await self.currentToken()
            do {
                let said = try await Task.detached(priority: .userInitiated) {
                    try work(token)
                }.value
                if let said { self.ownKeyHistoryMessage = said }
            } catch {
                self.ownKeyHistoryMessage = error.shownMessage
            }
            self.isBusyWithKeyHistory = false
            self.refreshOwnKeyHistory()
        }
    }

    /// Issue the key history (seq 1), sealing the next key with `password`
    /// typed twice. About a second of work on purpose; then handed over.
    func issueOwnKeyHistory(password: String, again: String) {
        keyHistoryAction { _ in
            try EndpointKeyStore.open()
            try issueKeyHistory(password: password, again: again)
            return "Issued. Export the sealed next key and keep it, with the password, off this phone."
        }
    }

    /// Whether `password` opens the sealed next key.
    func checkOwnKeyHistoryPassword(_ password: String) {
        keyHistoryAction { _ in checkKeyHistoryPassword(password: password) }
    }

    /// Write the sealed next key to a temporary file for the share sheet,
    /// answering with it. It opens only with the password.
    func stageSealedNextKey() throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("isekai-next-key.json")
        try? FileManager.default.removeItem(at: url)
        try exportSealedNextKey(dest: url.path)
        return url
    }

    /// Hand the key history to every carrier again, those that refused it
    /// included.
    func sendOwnKeyHistoryAgain() {
        let config = clientConfig()
        keyHistoryAction { token in
            guard let token else { throw AuthError.notSignedIn }
            return sendKeyHistoryAgain(config: config, auth0Token: token).joined(separator: "\n")
        }
    }

    // MARK: - Called by ViewerSink

    func apply(state: ConnectionState, detail: String, from sink: ViewerSink) {
        // A report from a sink this model is no longer listening to. The core's
        // loop unwinds after the session is dropped, so a `.closed` can arrive
        // *after* `willEnterForeground` has already said what happened — and it
        // would blank that message and walk `.failed` back to `.closed`. Worse,
        // if the person has reconnected in between, it would be describing the
        // old connection over the new one's state.
        //
        // Identity, because the sink is set at the top of `connect()` and stays
        // for the whole attempt: this holds during connecting, when there is a
        // sink and not yet a session. Only state is guarded — frames, paths and
        // RTT are display values that the next real one replaces.
        guard sink === self.sink else { return }
        switch state {
        case .connecting:
            phase = .connecting
            statusDetail = detail
        case .connected:
            phase = .connected
            statusDetail = ""
            // The core passes the connection id here — the value the camera
            // server needs in order to bind its own relay leg.
            if !detail.isEmpty { connectionID = detail }
        case .streaming:
            phase = .streaming
            statusDetail = ""
        // Both terminal, and both have to let go of the session. The camera
        // stopping, the network going, or this app being suspended past the
        // video connection's 30s idle timeout all arrive here.
        case .closed:
            phase = .closed
            statusDetail = ""
            releaseSession()
        // A refused camera (#517) ends as a failure does; the detail says
        // whether pairing again is the way on. This app does not reconnect on
        // its own, so there is no retry to hold back.
        case .failed, .wrongPeer:
            phase = .failed
            statusDetail = detail
            errorMessage = detail
            releaseSession()
        }
    }

    func apply(paths status: PathStatus) {
        paths = status
    }

    func apply(rtt ms: Double) {
        rttMs = ms
    }

    func append(log line: String) {
        logLines.append(line)
        if logLines.count > 500 {
            logLines.removeFirst(logLines.count - 500)
        }
    }

    /// The log as one blob, for sharing out of the app.
    var logText: String { logLines.joined(separator: "\n") }

    /// Switch between the Isekai Link relay and a direct path.
    ///
    /// The switch is asynchronous — `paths` updates when the connection reports
    /// it, not here — and if the new path turns out to carry nothing the core
    /// returns to the relay by itself after a few seconds.
    func migrate() {
        guard let session else { return }
        if !session.migrate() {
            errorMessage = "No direct path is available yet."
        }
    }

    func present(_ image: UIImage?, seq: UInt64) {
        guard let image else { return }
        // Frames decode concurrently and hop back independently; drop one that
        // lost the race to a newer frame.
        guard seq >= lastSeq else { return }
        lastSeq = seq
        frame = image
        frameCount += 1
        if phase == .connected { phase = .streaming }
    }

    // MARK: -

    private func attach(_ session: ViewerSession, from sink: ViewerSink) {
        // **The core can report the session ended before `connect` returns**
        // -- the video handshake starts inside it, and a refused certificate
        // is answered in milliseconds (#517). That report has already let go
        // of the sink; adopting the dead session now would block every later
        // `connect()` behind its `session == nil` guard.
        guard sink === self.sink else {
            session.disconnect()
            return
        }
        self.session = session
        connectionID = session.connectionId()
        // `onState(.connected)` may have landed already; do not walk it back.
        if phase == .connecting { phase = .connected }
        // Connected, so signed in and online: the moment to hand the key
        // history over if a carrier has not taken it yet.
        refreshOwnKeyHistory()
    }

    private func fail(_ message: String) {
        errorMessage = message
        phase = .failed
        releaseSession()
    }
}

/// Calls the FFI's free `connect`.
///
/// It lives out here because `ViewerModel.connect()` shadows the global of the
/// same base name for every call made from inside the type.
private func startSession(
    config: ClientConfig,
    auth0Token: String,
    auth0Provider: Auth0TokenProvider?,
    sink: FrameSink
) throws -> ViewerSession {
    try connect(
        config: config,
        auth0Token: auth0Token,
        auth0Provider: auth0Provider,
        sink: sink
    )
}

extension String {
    var trimmed: String { trimmingCharacters(in: .whitespacesAndNewlines) }
    var isBlank: Bool { trimmed.isEmpty }
}

extension Error {
    /// What to show the person about this error.
    ///
    /// The core's `ClientError` says its message as it is. Its
    /// `localizedDescription` is uniffi's `String(reflecting:)` -- the type
    /// and case around the message, `ClientError.WrongPeer(message: "...")`
    /// -- which is not for a person (#518). Anything else says what it says.
    var shownMessage: String {
        guard let error = self as? ClientError else { return localizedDescription }
        switch error {
        case .InvalidKey(let message), .InvalidArgument(let message), .Connect(let message),
             .WrongPeer(let message), .Runtime(let message), .KeyHistory(let message),
             .UsageStats(let message):
            return message
        }
    }
}
