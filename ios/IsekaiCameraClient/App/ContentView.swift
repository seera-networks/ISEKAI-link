import SwiftUI

/// The viewer: pick a camera, connect, watch.
///
/// Pairing replaced the exchange this screen used to be built around — an
/// Endpoint ID read off the phone, a capability and a listener id typed back
/// in. Those fields are still here, under "Enter a listener by hand", for a
/// proxy without grants and for working around anything the automatic path
/// gets wrong.
struct ContentView: View {
    @StateObject private var model = ViewerModel()
    /// The usage statistics' question and section (S6c).
    @StateObject private var usage = UsageStatsStore()
    /// Whether the privacy policy is agreed to: the usage statistics start
    /// only then.
    @EnvironmentObject private var consent: PrivacyConsentStore
    @Environment(\.scenePhase) private var scenePhase
    @State private var signInError: String?
    @State private var pairingCode = ""
    @State private var isScanning = false
    /// Asked before the Endpoint key is reset (#522).
    @State private var confirmingReset = false

    var body: some View {
        NavigationStack {
            Form {
                streamSection
                connectionSection
                camerasSection
                serverSection
                authSection
                KeyHistorySection(model: model)
                UsageStatsSection(store: usage)
                manualTokenSection
                developmentSection
                logSection
            }
            .navigationTitle("ISEKAI Viewer")
            // Swiping it away records nothing; it comes back at the next start.
            .sheet(isPresented: $usage.asking) {
                UsageStatsQuestion(store: usage)
            }
        }
        .task { model.prepare() }
        // **Not before the privacy policy is agreed to** -- the consent cover
        // is up over this view, and `.task` runs whether or not it is. Runs
        // again once the cover has closed (so the question's sheet is not
        // asked for while it is still going), and when the Proxy URL
        // changes, which only moves where reports go.
        .task(id: UsageStart(agreed: consent.isPast, proxyURL: model.settings.proxyURL.trimmed)) {
            guard consent.isPast else { return }
            await usage.start(proxyURL: model.settings.proxyURL)
        }
        // A connection does not survive the app being suspended, and the app is
        // not told so on the way back — `willEnterForeground` is where it works
        // that out for itself. `.inactive` is deliberately not treated as
        // leaving: the app keeps running through a notification banner or the
        // app switcher, and so does the connection.
        .onChange(of: scenePhase) { phase in
            switch phase {
            case .background:
                model.didEnterBackground()
                // What was counted since the last time goes to the files: a
                // suspended app can be ended without being told.
                UsageStatsStore.flush()
            case .active: model.willEnterForeground()
            default: break
            }
        }
        .sheet(isPresented: $isScanning) {
            QRScannerView(
                onCode: { code in
                    isScanning = false
                    // Straight to pairing. Retyping what the camera already
                    // showed and the phone already read would be the one step
                    // scanning exists to remove.
                    model.pair(with: code)
                },
                onCancel: { isScanning = false }
            )
        }
    }

    private var streamSection: some View {
        Section("Stream") {
            ZStack {
                Color.black
                if let frame = model.frame {
                    Image(uiImage: frame)
                        .resizable()
                        .scaledToFit()
                } else {
                    Text("No video")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }
            .aspectRatio(4.0 / 3.0, contentMode: .fit)
            .frame(maxWidth: .infinity)
            .listRowInsets(EdgeInsets())

            LabeledContent("Frames", value: "\(model.frameCount)")
            if let rtt = model.rttMs {
                LabeledContent("RTT", value: String(format: "%.0f ms", rtt))
            }
            if let paths = model.paths {
                PathRow(
                    label: "Isekai Link",
                    path: paths.relay,
                    active: paths.onRelay
                )
                PathRow(
                    label: "Direct",
                    path: paths.direct,
                    active: !paths.onRelay
                )
                Button(paths.onRelay ? "Switch to direct path" : "Switch to Isekai Link") {
                    model.migrate()
                }
                .disabled(!paths.canMigrate)
            }
        }
    }

    // A title string and a footer cannot be combined in one Section
    // initialiser, so the sections with footers spell their header out.
    private var connectionSection: some View {
        Section {
            LabeledContent("Status", value: model.statusText)
            if !model.statusDetail.isEmpty {
                Text(model.statusDetail)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            if !model.connectionID.isEmpty {
                CopyableValue(label: "Connection ID", value: model.connectionID)
            }
            if let error = model.errorMessage {
                Text(error)
                    .font(.footnote)
                    .foregroundStyle(.red)
            }

            if model.isConnected {
                Button("Disconnect", role: .destructive) { model.disconnect() }
            } else {
                Button("Connect") { model.connect() }
                    .disabled(!model.canConnect)
            }
        } header: {
            Text("Connection")
        } footer: {
            Text("Hand the Connection ID to the camera server so it can bind its relay leg.")
        }
    }

    private var camerasSection: some View {
        Section {
            switch model.cameras {
            case .none:
                Text("Not read yet").foregroundStyle(.secondary)
            case .some(let cameras) where cameras.isEmpty:
                Text("None — pair with a camera below.").foregroundStyle(.secondary)
            case .some(let cameras):
                ForEach(cameras, id: \.listenerId) { camera in
                    Button {
                        model.select(camera: camera)
                    } label: {
                        HStack {
                            Text(camera.label).foregroundStyle(.primary)
                            Spacer()
                            if camera.listenerId == model.settings.listenerID {
                                Image(systemName: "checkmark").foregroundStyle(.tint)
                            }
                        }
                    }
                    .disabled(model.isConnected)
                }
            }

            Button("Refresh") { model.refreshCameras() }
                .disabled(!model.canUseControlPlane)

            HStack {
                TextField("Pairing code", text: $pairingCode)
                    .textInputAutocapitalization(.characters)
                    .autocorrectionDisabled()
                Button("Pair") {
                    model.pair(with: pairingCode)
                    pairingCode = ""
                }
                .disabled(pairingCode.trimmed.isEmpty || !model.canUseControlPlane)
            }

            Button {
                isScanning = true
            } label: {
                Label("Scan the code", systemImage: "qrcode.viewfinder")
            }
            .disabled(!model.canUseControlPlane)

            if let status = model.cameraStatus {
                Text(status).font(.footnote).foregroundStyle(.secondary)
            }
        } header: {
            Text("Cameras")
        } footer: {
            Text("Pair once with the code the camera shows; after that it stays on this list, "
                 + "even when the camera restarts.")
        }
    }

    private var serverSection: some View {
        Section("Server") {
            LabeledField("Protocol", text: $model.settings.protocolName)
            LabeledField("Identity URL", text: $model.settings.identityURL, keyboard: .URL)
            LabeledField("Proxy URL", text: $model.settings.proxyURL, keyboard: .URL)
            Toggle("Register Endpoint", isOn: $model.settings.register)

            DisclosureGroup("Enter a listener by hand") {
                LabeledField("Capability", text: $model.settings.capability)
                LabeledField("Listener ID", text: Binding(
                    get: { model.settings.listenerID },
                    set: { model.enterListenerByHand($0) }
                ))
                CopyableValue(label: "Endpoint ID", value: model.endpointID)
                // **Asked first** (#522): one tap threw away the Endpoint, its
                // pairings and its key history, with nothing to undo it.
                Button("Reset Endpoint key", role: .destructive) { confirmingReset = true }
                    .disabled(!model.canResetEndpoint)
                    .alert("Reset the Endpoint key?", isPresented: $confirmingReset) {
                        Button("Reset", role: .destructive) { model.resetEndpointKey() }
                        Button("Cancel", role: .cancel) {}
                    } message: {
                        Text(resetWarning(
                            endpointID: model.endpointID,
                            // nil until the history has been read: then it is
                            // not known whether one was issued, and it says so.
                            issued: model.ownKeyHistory.map { $0.keyed && !$0.unissued }
                        ))
                    }
                Text("An empty Capability connects on a standing grant, which is what pairing "
                     + "creates. The Endpoint ID is what a camera needs before it can issue a "
                     + "capability; pairing does not need it.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder
    private var authSection: some View {
        Section {
            if model.auth.isSignedIn {
                LabeledContent("Signed in", value: expiryText)
                Button("Sign out", role: .destructive) { model.auth.signOut() }
                    .disabled(model.isConnected)
            } else {
                Button("Sign in with Auth0") { signIn() }
                    .disabled(model.auth.isWorking)
            }
            if let error = signInError {
                Text(error)
                    .font(.footnote)
                    .foregroundStyle(.red)
            }
        } header: {
            Text("Account")
        } footer: {
            Text(model.auth.isSignedIn
                ? "The token is renewed automatically while the session lasts."
                : "Opens Auth0 in Safari. The app never sees your password.")
        }
    }

    /// A hand-pasted token, kept as a deliberate way in for when Auth0 is
    /// unreachable. Ignored once signed in.
    @ViewBuilder
    private var manualTokenSection: some View {
        if !model.auth.isSignedIn {
            Section {
                LabeledField("Token", text: $model.auth0Token, lineLimit: 1 ... 4)
            } header: {
                Text("Auth0 access token (fallback)")
            } footer: {
                Text("Only used when not signed in.")
            }
        }
    }

    private var expiryText: String {
        guard let expiresAt = model.auth.expiresAt else { return "—" }
        let formatter = RelativeDateTimeFormatter()
        formatter.unitsStyle = .full
        return "expires \(formatter.localizedString(for: expiresAt, relativeTo: Date()))"
    }

    private func signIn() {
        signInError = nil
        Task {
            do {
                try await model.auth.signIn()
            } catch let failure as Auth0Client.Failure where failure == .cancelled {
                // The user backed out; not worth reporting.
            } catch {
                signInError = error.shownMessage
            }
        }
    }

    private var developmentSection: some View {
        Section {
            // Debug builds only: it turns off certificate checks for Identity,
            // the control plane and the peer (ViewerModel.allowsInsecureTLS).
            if ViewerModel.allowsInsecureTLS {
                Toggle("Skip TLS verification", isOn: $model.settings.insecureSkipVerify)
            }
            Toggle("Direct path", isOn: $model.settings.enableMigration)
                .disabled(model.isConnected)
            TextField("Log filter", text: $model.settings.logFilter)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .font(.caption.monospaced())
        } header: {
            Text("Development")
        } footer: {
            Text("Skip TLS verification accepts self-signed proxy and Identity certificates; never enable it against a real deployment. Turning off Direct path makes the session relay-only. The log filter takes RUST_LOG syntax — camera_core=debug,isekai_p2p_core=debug,channel_masque=debug covers the whole relay path; leave it empty for no logging. It applies from the next connect.")
        }
    }

    @ViewBuilder
    private var logSection: some View {
        if !model.logLines.isEmpty {
            Section {
                ScrollView {
                    Text(model.logText)
                        .font(.caption2.monospaced())
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .textSelection(.enabled)
                }
                .frame(maxHeight: 220)
                ShareLink(item: model.logText) {
                    Label("Share log", systemImage: "square.and.arrow.up")
                }
            } header: {
                Text("Log")
            }
        }
    }
}

/// What starts the usage statistics again: the agreement, and where reports go.
private struct UsageStart: Hashable {
    let agreed: Bool
    let proxyURL: String
}

/// A monospaced, selectable value with a copy button — for the ids that have to
/// move between this app and the camera server by hand.
private struct CopyableValue: View {
    let label: String
    let value: String

    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            VStack(alignment: .leading, spacing: 2) {
                Text(label)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text(value.isEmpty ? "—" : value)
                    .font(.system(.footnote, design: .monospaced))
                    .textSelection(.enabled)
            }
            Spacer(minLength: 8)
            Button {
                UIPasteboard.general.string = value
            } label: {
                Image(systemName: "doc.on.doc")
            }
            .buttonStyle(.borderless)
            .disabled(value.isEmpty)
        }
    }
}

/// A labelled text field that does not fight the pasted values it receives.
private struct LabeledField: View {
    let label: String
    @Binding var text: String
    var keyboard: UIKeyboardType = .default
    var lineLimit: ClosedRange<Int> = 1 ... 1

    init(_ label: String, text: Binding<String>, keyboard: UIKeyboardType = .default, lineLimit: ClosedRange<Int> = 1 ... 1) {
        self.label = label
        self._text = text
        self.keyboard = keyboard
        self.lineLimit = lineLimit
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
            TextField(label, text: $text, axis: .vertical)
                .lineLimit(lineLimit)
                .font(.system(.footnote, design: .monospaced))
                .keyboardType(keyboard)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
        }
    }
}

/// One route the video can take, marked when it is the one in use.
private struct PathRow: View {
    let label: String
    let path: PathInfo?
    let active: Bool

    var body: some View {
        LabeledContent(active ? "▶ \(label)" : label) {
            if let path {
                Text("\(path.local) → \(path.remote)")
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
            } else {
                Text("not available")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }
}

/// This phone's own key history (key continuity P8c): issuing it with a
/// password, checking that password, and sharing the sealed next key off the
/// phone -- what `camera-client`'s "Key history" panel offers, rotation aside
/// (P8c-2).
private struct KeyHistorySection: View {
    @ObservedObject var model: ViewerModel
    @State private var password = ""
    @State private var again = ""
    @State private var sealedFile: URL?
    @State private var exportError: String?

    var body: some View {
        Section("Key history") {
            if let view = model.ownKeyHistory {
                Text(view.status).font(.footnote)
                if let rotation = view.rotation {
                    Text(rotation).font(.footnote)
                }
                if view.keyed && view.unissued {
                    Text("Choose a password for this phone's next key. It is needed to replace "
                         + "the key one day, and cannot be recovered: write it down.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    SecureField("Password", text: $password)
                    SecureField("Password again", text: $again)
                    Button("Issue key history") {
                        model.issueOwnKeyHistory(password: password, again: again)
                        password = ""
                        again = ""
                    }
                    .disabled(model.isBusyWithKeyHistory || password.isEmpty || again.isEmpty)
                } else if view.held {
                    SecureField("Password", text: $password)
                    Button("Check password") {
                        model.checkOwnKeyHistoryPassword(password)
                        password = ""
                    }
                    .disabled(model.isBusyWithKeyHistory || password.isEmpty)
                    Button("Prepare the sealed next key") {
                        do {
                            sealedFile = try model.stageSealedNextKey()
                            exportError = nil
                        } catch {
                            exportError = error.shownMessage
                        }
                    }
                    .disabled(model.isBusyWithKeyHistory)
                    if let sealedFile {
                        ShareLink(item: sealedFile) {
                            Label("Share the sealed next key", systemImage: "square.and.arrow.up")
                        }
                        Text("Keep it, and the password, off this phone.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                    if view.refused {
                        Button("Send again") { model.sendOwnKeyHistoryAgain() }
                            .disabled(model.isBusyWithKeyHistory)
                    }
                }
            } else {
                Text("Reading…").font(.footnote)
            }
            if model.isBusyWithKeyHistory {
                ProgressView()
            }
            if let said = exportError ?? model.ownKeyHistoryMessage {
                Text(said).font(.footnote)
            }
        }
    }
}

/// What resetting the Endpoint key throws away, said before it is done
/// (#522). Mirrors Android's `resetWarning`.
private func resetWarning(endpointID: String, issued: Bool?) -> String {
    var said = "This phone becomes a new Endpoint, and cannot become this one again. "
    said += endpointID.isEmpty ? "This Endpoint is gone, " : "\(endpointID) is gone, "
    said += "and with it every pairing: each camera has to be paired again."
    switch issued {
    case true?:
        said += " Its key history goes too, and the sealed next key saved for it -- "
            + "on this phone or elsewhere -- is of no use any more."
    case nil:
        said += " If a key history was issued for it, that goes too, and the sealed next key "
            + "saved for it -- on this phone or elsewhere -- is of no use any more."
    case false?:
        break
    }
    return said
}
