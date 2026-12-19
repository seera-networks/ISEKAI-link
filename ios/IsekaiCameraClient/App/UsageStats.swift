import SwiftUI
import UIKit

// The usage statistics (docs/usage_stats_plan.md §4.5, S6c): the question
// asked once after the privacy policy, and the section that changes the
// answer. The same screens as Android's `UsageStats.kt`, over the same FFI
// (`usage_*` in isekai-client-ffi).
//
// **The default is not to share.** The question has nothing chosen; closing
// it without answering records nothing, and it comes back at the next start.
// "Share" is recorded only from the question, which shows the explainer.
// "Don't share" is recorded wherever it is given, and is not asked again.

/// What the start, the question and the section share, for the life of the
/// view: the section reads nothing before the start has made the run, and
/// reads again after every answer -- the start's question included, so the
/// switch follows it.
@MainActor
final class UsageStatsStore: ObservableObject {
    /// `usage_start` has made the run; nothing is read before.
    @Published private(set) var started = false
    /// What the section shows; `nil` until first read.
    @Published private(set) var status: UsageStatus?
    /// What the last call said when it failed.
    @Published private(set) var error: String?
    /// The question is up -- from the start, or from the section's switch.
    @Published var asking = false
    /// Moves at each re-read, so a preview on screen, which was what would
    /// have been sent then, is put away rather than left out of date.
    @Published private(set) var revision = 0

    let explainer = usageExplainer()

    /// Asked about once per run: a later change of the Proxy URL only moves
    /// where reports go.
    private var checked = false
    /// The Proxy URL the next `usage_start` is to take, while one is running.
    private var wanted: String?
    private var starting = false

    /// Starts the usage statistics, and asks the question if it is due.
    /// **Only once the privacy policy is agreed to, and its cover has
    /// closed**; the caller sees to that.
    ///
    /// **One `usage_start` at a time, and the last URL asked for wins.** It
    /// is called at each edit of the Proxy URL, and a cancelled `.task` does
    /// not stop the call it was waiting on: run side by side, an earlier,
    /// half-typed URL could finish last and stay where reports go.
    func start(proxyURL: String) async {
        wanted = proxyURL.trimmed
        guard !starting else { return }
        starting = true
        defer { starting = false }
        while let url = wanted {
            wanted = nil
            let check = !checked
            let due: Bool
            do {
                due = try await Task.detached(priority: .utility) {
                    try usageStart(proxyUrl: url)
                    return check && usageNeedsAsking()
                }.value
            } catch {
                self.error = error.shownMessage
                continue
            }
            checked = true
            started = true
            // What an earlier, failed start said no longer holds.
            error = nil
            await refresh()
            if due {
                asking = true
            }
        }
    }

    /// Reads the status from the files again. Leaves `error` alone when it
    /// works: what an action said must stay on screen after the re-read.
    func refresh() async {
        guard started else { return }
        do {
            status = try await Task.detached(priority: .utility) { try usageStatus() }.value
            revision += 1
        } catch {
            self.error = error.shownMessage
        }
    }

    /// Records the answer, and closes the question if it was up. `share`
    /// only from the question, which shows the explainer.
    func answer(share: Bool, japanese: Bool) async {
        let language = japanese ? "ja" : "en"
        error = nil
        do {
            try await Task.detached(priority: .userInitiated) {
                try usageAnswer(share: share, language: language)
            }.value
            asking = false
        } catch {
            self.error = error.shownMessage
        }
        await refresh()
    }

    /// Forgets the totals on this device; the choice and the unsent days stay.
    func resetTotals() async {
        error = nil
        do {
            try await Task.detached(priority: .userInitiated) { try usageResetTotals() }.value
        } catch {
            self.error = error.shownMessage
        }
        await refresh()
    }

    /// What would be sent, as the reports' own JSON -- or what went wrong.
    func preview() async -> String {
        await Task.detached(priority: .userInitiated) { () -> String in
            do {
                return try usagePreview()
            } catch {
                return error.shownMessage
            }
        }.value
    }

    /// Adds what was counted since the last time to the files. A phone app
    /// is suspended, and then may be ended, without being told: this is
    /// called each time it goes to the background, and asks iOS for the
    /// moment it takes.
    static func flush() {
        let application = UIApplication.shared
        var task = UIBackgroundTaskIdentifier.invalid
        task = application.beginBackgroundTask(withName: "usage-stats-flush") {
            application.endBackgroundTask(task)
            task = .invalid
        }
        DispatchQueue.global(qos: .utility).async {
            usageFlush()
            DispatchQueue.main.async {
                if task != .invalid {
                    application.endBackgroundTask(task)
                    task = .invalid
                }
            }
        }
    }
}

/// The question: the explainer in full, a preview of what would be sent, and
/// the two answers. Swiping it away records nothing.
struct UsageStatsQuestion: View {
    @ObservedObject var store: UsageStatsStore
    /// Japanese when the device asks for it, English otherwise, as the
    /// privacy policy's screen.
    @State private var showJapanese = Locale.preferredLanguages.first?.hasPrefix("ja") ?? false
    @State private var preview: String?
    @State private var answering = false

    private var text: String {
        showJapanese ? store.explainer.textJa : store.explainer.textEn
    }

    private var link: String {
        showJapanese ? store.explainer.urlJa : store.explainer.urlEn
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("利用統計 / Usage statistics")
                    .font(.headline)
                Spacer()
                Button(showJapanese ? "English" : "日本語") {
                    showJapanese.toggle()
                }
            }

            Text("動作の統計を、1 日 1 回送りますか？ / "
                 + "Share statistics of how the app works, once a day?")
                .font(.caption)
                .foregroundStyle(.secondary)

            if let url = URL(string: link) {
                Link(link, destination: url).font(.caption)
            }

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    Text(text)
                        .font(.system(.footnote, design: .monospaced))
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .textSelection(.enabled)
                    UsageStatsPreview(
                        label: "送る内容の例を見る / See what would be sent",
                        store: store,
                        shown: $preview
                    )
                }
            }

            if let error = store.error {
                Text(error)
                    .font(.footnote)
                    .foregroundStyle(.red)
            }

            Divider()

            // Neither is the default -- both look the same -- and "Don't
            // share" comes first.
            HStack(spacing: 12) {
                Button {
                    answer(false)
                } label: {
                    Text("送らない / Don't share").frame(maxWidth: .infinity)
                }
                Button {
                    answer(true)
                } label: {
                    Text("送る / Share").frame(maxWidth: .infinity)
                }
            }
            .buttonStyle(.bordered)
            .disabled(answering)
        }
        .padding()
    }

    private func answer(_ share: Bool) {
        answering = true
        Task {
            await store.answer(share: share, japanese: showJapanese)
            answering = false
        }
    }
}

/// A button that shows what would be sent, as text, below itself.
private struct UsageStatsPreview: View {
    let label: String
    @ObservedObject var store: UsageStatsStore
    @Binding var shown: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Button(shown == nil ? label : "Hide") {
                if shown == nil {
                    Task { shown = await store.preview() }
                } else {
                    shown = nil
                }
            }
            .buttonStyle(.borderless)
            if let shown {
                Text(shown)
                    .font(.caption2.monospaced())
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
            }
        }
        .onChange(of: store.revision) { _ in shown = nil }
    }
}

/// The settings section: the switch, where the record stands, a preview, and
/// the totals counted on this device.
struct UsageStatsSection: View {
    @ObservedObject var store: UsageStatsStore
    @State private var preview: String?

    var body: some View {
        Section {
            Toggle("Share usage statistics, once a day", isOn: Binding(
                get: { store.status?.shares == true },
                set: { on in
                    // On: recorded only from the question, which shows the
                    // explainer. Off: at once.
                    if on {
                        store.asking = true
                    } else {
                        Task { await store.answer(share: false, japanese: false) }
                    }
                }
            ))
            .disabled(store.status == nil)

            if let status = store.status {
                Text(describe(status)).font(.footnote)
                if !status.waiting.isEmpty {
                    Text("Not sent yet: \(status.waiting.joined(separator: ", "))")
                        .font(.footnote)
                }
                UsageStatsPreview(label: "See what is sent", store: store, shown: $preview)
                if let since = status.totalsSince, !status.totals.isBlank {
                    Text("Counted on this device since \(since):").font(.footnote)
                    Text(status.totals)
                        .font(.caption2.monospaced())
                        .textSelection(.enabled)
                } else {
                    Text("Counted on this device: nothing yet.").font(.footnote)
                }
                Button("Forget the totals") {
                    Task { await store.resetTotals() }
                }
            } else if !store.started {
                Text("Starts once the privacy policy is agreed to.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            if let error = store.error {
                Text(error)
                    .font(.footnote)
                    .foregroundStyle(.red)
            }
        } header: {
            Text("Usage statistics")
        } footer: {
            Text("Sent once a day, only if chosen. What is in it, and why, is in the "
                 + "explainer the question shows.")
        }
    }

    private func describe(_ status: UsageStatus) -> String {
        if status.shares {
            return "Shared since \(status.agreedAt ?? "—"), agreeing to the explainer of "
                + "\(status.agreedVersion ?? "—")."
        }
        if status.outdated {
            return "What is sent has changed; nothing is sent until this is chosen again."
        }
        return "Not shared."
    }
}
