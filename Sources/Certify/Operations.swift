import SwiftUI

private func timestamp(_ value: String) -> String {
    ISO8601DateFormatter.withMilliseconds.date(from: value)?.formatted(date: .abbreviated, time: .shortened) ?? "No run recorded"
}

struct ActionCenter: View {
    @EnvironmentObject var library: Library
    @State private var host = ""
    @State private var guide = false
    private var health: JSON { library.health }
    private var beat: JSON { health["heartbeat"] as? JSON ?? [:] }
    private var problems: [Certificate] { library.certificates.filter { $0.status != "Healthy" } }

    private func watch(_ value: String, remove: Bool = false) {
        library.perform("Updating website…") {
            try await library.api("websites", ["host": value, "remove": remove])
            if value == host { host = "" }
        }
    }

    private func retry(_ obj: Any?) -> String {
        guard let r = obj as? JSON, let date = ISO8601DateFormatter.withMilliseconds.date(from: r.string("at")) else { return "" }
        return " · Retry in \(max(0, Int(ceil(date.timeIntervalSinceNow / 60)))) min"
    }

    var body: some View {
        Form {
            Section("Background checks") {
                LabeledContent("Schedule", value: library.installed ? "Daily at " + library.schedule.string("time") :
                    health.flag("needed") ? "Waiting for scheduler · Refresh to check" : "No scheduled tasks")
                if !library.scheduler.isEmpty { Text(library.scheduler).foregroundStyle(.orange) }
                if health.flag("stale") {
                    Label("No check in the past hour. If this Mac has been awake, save the schedule again in Settings.", systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
                }
                LabeledContent("Last run", value: timestamp(beat.string("at")))
                LabeledContent("Last successful check", value: timestamp(beat.string("success")))
                Button("Setup guide") { guide = true }
            }
            Section("Needs attention · \(problems.count)") {
                if problems.isEmpty { Label("No certificate issues", systemImage: "checkmark.circle") }
                ForEach(problems) { cert in
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text(cert.name).bold()
                            Text(cert.status).foregroundStyle(cert.color)
                            Spacer()
                            Button("Review certificate") { library.selection = cert }
                        }
                        Text(cert.data.string("guidance")).foregroundStyle(.secondary)
                        ForEach(["lastError", "monitorError", "exportError"], id: \.self) { key in
                            if !cert.data.string(key).isEmpty {
                                Text(cert.data.string(key) + (key == "exportError" ? retry(cert.data["exportRetry"]) : ""))
                            }
                        }
                        ForEach(cert.failures.indices, id: \.self) { index in
                            let d = cert.failures[index]
                            Text(d.string("host") + " · " + d.string("error") + retry(d["retry"]))
                        }
                        if cert.canDeploy {
                            DeliveryButton(cert: cert, rows: cert.destinations.filter { ["Failed","Out of date"].contains(cert.health($0)) }, title: "Review deployment…")
                        }
                    }
                }
            }
            Section("Website monitoring") {
                Text("Daily HTTPS checks with alerts for TLS errors and expiry within 14 days. No certificate file needed.").foregroundStyle(.secondary)
                HStack {
                    FormInput("Website", text: $host, hint: "www.example.com:443")
                    Button("Add and check") { watch(host) }.disabled(host.isEmpty)
                }
                ForEach(health.rows("sites").indices, id: \.self) { i in
                    let row = health.rows("sites")[i]
                    HStack {
                        VStack(alignment: .leading) {
                            Text(row.string("host")).bold()
                            if row.string("error").isEmpty {
                                Text("Expires " + timestamp(row.string("expires")))
                            } else { Text(row.string("error")).foregroundStyle(.orange) }
                            Text("Checked " + timestamp(row.string("checked"))).font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Check now") { watch(row.string("host")) }
                        Button("Stop monitoring") { watch(row.string("host"), remove: true) }
                    }
                }
            }
            Section("Expiry timeline · next 90 days") {
                ForEach(library.certificates.filter { !$0.data.flag("revoked") }) { c in
                    if let days = c.days, let expiry = c.expiry {
                        VStack(alignment: .leading) {
                            LabeledContent(c.name, value: days > 0 ? "\(days) days left" : "Expired")
                            ProgressView(value: Double(min(90, max(0, days))), total: 90).tint(c.color)
                            Text("Expires " + expiry.formatted() + " · " + (c.data.flag("autoRenew") ? "Renewal due " + timestamp(c.data.string("renewAt")) : "Manual renewal"))
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }.formStyle(.grouped).sheet(isPresented: $guide) { SetupGuide() }
    }
}

struct SetupGuide: View {
    @EnvironmentObject var library: Library
    @Environment(\.dismiss) var dismiss
    @AppStorage("guideStep") private var step = 0
    private let steps = [("Add a certificate", "Request one from a certificate authority or import an existing file.", Page.request),
                         ("Connect a server", "Save a server profile, then test the connection in Deployments.", Page.servers),
                         ("Stay informed", "Choose where to receive renewal and website alerts.", Page.alerts)]
    private func open(_ page: Page) {
        step = (step + 1) % steps.count
        dismiss()
        if page == .tools { library.showImport() } else { library.page = page }
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Text("Setup · Step \(step + 1) of 3").foregroundStyle(.secondary)
            ProgressView(value: Double(step + 1), total: 3)
            Text(steps[step].0).font(.title.bold())
            Text(steps[step].1)
            Text("Return to the setup guide in Action center to continue.").font(.caption)
            HStack {
                Button("Close") { dismiss() }
                Button("Skip") { step = (step + 1) % steps.count }
                Spacer()
                if step == 0 { Button("Import file") { open(.tools) } }
                Button(steps[step].2.rawValue) { open(steps[step].2) }.buttonStyle(.borderedProminent)
            }
        }.padding(26).frame(width: 480)
    }
}

struct DeliveryButton: View {
    @EnvironmentObject var library: Library
    let cert: Certificate
    let rows: [JSON]
    let title: String
    @State private var confirm = false
    var body: some View {
        if !rows.isEmpty {
            Button(title) { confirm = true }
                .dropDestination(for: String.self) { items, _ in
                    guard !library.busy, items == [cert.id] else { library.notice = "Choose a destination linked to this certificate."; return false }
                    confirm = true
                    return true
                }
                .alert("Deploy \(cert.name)?", isPresented: $confirm) {
                    Button("Cancel", role: .cancel) {}
                    Button("Deploy", role: .destructive) {
                        library.perform("Deploying…") {
                            try await library.api("manage/" + cert.id + "/batch", ["ids": rows.map { $0.string("id") }])
                            library.notice = "Deployment complete."
                        }
                    }
                } message: {
                    Text("Send this certificate and private key to " + rows.map { $0.string("host") + " · " + $0.string("target") }.joined(separator: ", ") + "?")
                }
        }
    }
}

struct VersionHistory: View {
    @EnvironmentObject var library: Library
    let cert: Certificate
    @State private var versions: [JSON] = []
    @State private var selected: JSON = [:]
    @State private var confirm = false
    @State private var restored = false
    var body: some View {
        Section("Previous versions") {
            Button("Find backups") {
                library.perform("Checking previous versions…") {
                    versions = try await library.api("manage/" + cert.id + "/versions", [:]).rows("versions")
                    if versions.isEmpty { library.notice = "No other valid backup with a matching key was found." }
                }
            }
            ForEach(versions.indices, id: \.self) { i in
                let v = versions[i]
                HStack {
                    VStack(alignment: .leading) {
                        Text(v.string("saved") + " · Expires " + timestamp(v.string("expires")))
                        Text(v.string("fingerprint")).font(.caption.monospaced())
                    }
                    Spacer()
                    Button("Restore…") { selected = v; confirm = true }
                }
            }
            if restored && cert.canDeploy { DeliveryButton(cert: cert, rows: cert.destinations, title: "Deploy restored certificate…") }
        }.alert("Restore previous certificate?", isPresented: $confirm) {
            Button("Cancel", role: .cancel) {}
            if cert.canDeploy && !cert.destinations.isEmpty {
                Button("Restore and deploy to all", role: .destructive) {
                    library.perform("Restoring and deploying…") {
                        try await library.api("manage/" + cert.id + "/rollback", ["id": selected.string("id"), "fingerprint": selected.string("fingerprint"), "before": cert.data.string("fingerprint")])
                        versions = []
                        restored = true
                        try await library.api("manage/" + cert.id + "/batch", ["ids": cert.destinations.map { $0.string("id") }])
                        library.notice = "Restored and deployed."
                    }
                }
            }
            Button("Restore locally", role: .destructive) {
                library.perform("Restoring files…") {
                    try await library.api("manage/" + cert.id + "/rollback", ["id": selected.string("id"), "fingerprint": selected.string("fingerprint"), "before": cert.data.string("fingerprint")])
                    versions = []
                    restored = true
                    library.notice = "Previous version restored. Review DNS names before deploying."
                }
            }
        } message: { Text("Current files will be backed up. Deploying sends the restored private key to all saved destinations immediately.") }
    }
}

struct ArchiveSettings: View {
    @AppStorage("appearance") private var appearance = "System"
    @EnvironmentObject var library: Library
    @State private var password = ""
    @State private var confirm = ""
    private func run(_ backup: Bool) {
        var file: String?
        if backup {
            let panel = NSSavePanel()
            panel.nameFieldStringValue = "Certify-\(Int(Date().timeIntervalSince1970)).certify"
            if panel.runModal() == .OK { file = panel.url?.path }
        } else { file = chooseFile() }
        guard let file else { return }
        library.perform("Processing archive…") {
            defer { password = ""; confirm = "" }
            library.notice = try await library.api("archive", ["file":file, "password":password, "action":backup ? "backup" : "restore"]).string("message")
        }
    }
    var body: some View {
        Section("Appearance") {
            Picker("Theme", selection: $appearance) { ForEach(["System","Light","Dark"], id: \.self) { Text($0) } }
                .pickerStyle(.segmented)
        }
        Section("Encrypted certificate archive") {
            Text("Move active production and imported certificates, private keys, email, reminders and destination targets. Excludes logins, scripts and monitoring. Restore only trusted archives. Copies are added as manual imports.").foregroundStyle(.secondary)
            FormInput("Archive password", text: $password, hint: "At least 12 characters", secure: true)
            FormInput("Confirm for backup", text: $confirm, hint: "Repeat when creating an archive", secure: true)
            HStack {
                Button("Create archive…") { run(true) }.disabled(password.count < 12 || password != confirm)
                Button("Restore copies…") { run(false) }.disabled(password.count < 12)
            }
        }
    }
}
