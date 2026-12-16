import SwiftUI

private func when(_ value: String) -> String? {
    ISO8601DateFormatter.withMilliseconds.date(from: value)?.formatted(date: .abbreviated, time: .shortened)
}

/// ACME certificate profile offered by the CA's directory (classic, tlsserver, shortlived…).
struct ProfilePicker: View {
    @EnvironmentObject var library: Library
    @Binding var profile: String
    let ca: String
    let environment: String
    @State private var offered: [JSON] = []
    @State private var failure = ""

    private var about: String {
        switch profile {
        case "": return "The certificate authority's default, currently 90-day certificates for most CAs."
        case "classic": return "90-day certificates with the long-standing defaults."
        case "tlsserver": return "Server-only certificates following the newer baseline. Let’s Encrypt plans to shorten lifetimes through this profile first."
        case "shortlived": return "Six-day certificates. Use only with automatic renewal and deployment; Certify then renews several times a week."
        default: return "Offered by this certificate authority."
        }
    }

    var body: some View {
        Picker("Certificate profile", selection: $profile) {
            Text("Default").tag("")
            ForEach(offered.indices, id: \.self) { i in
                Text(offered[i].string("name")).tag(offered[i].string("name"))
            }
            if !profile.isEmpty && !offered.contains(where: { $0.string("name") == profile }) { Text(profile).tag(profile) }
        }
        .task(id: ca + environment) {
            do {
                let result = try await library.api("acme-profiles?ca=\(ca)&env=\(environment)")
                offered = result.rows("profiles")
                failure = result.string("error")
            } catch { failure = error.localizedDescription }
        }
        Text(failure.isEmpty ? about : "Could not load profiles: " + failure)
            .font(.callout).foregroundStyle(failure.isEmpty ? AnyShapeStyle(.secondary) : AnyShapeStyle(.orange))
            .fixedSize(horizontal: false, vertical: true)
        if let link = offered.first(where: { $0.string("name") == profile })?.string("about"), let url = URL(string: link), !link.isEmpty {
            Link("About the \(profile) profile", destination: url).font(.callout)
        }
    }
}

/// When the certificate renews next and why.
struct RenewalSchedule: View {
    let data: JSON
    var body: some View {
        if let next = when(data.string("renewAt")), data.flag("autoRenew") {
            let source = data.string("renewSource") == "ari" ? "the renewal window suggested by the certificate authority" : "two-thirds of the certificate’s lifetime"
            Label("Renews around \(next), based on \(source).", systemImage: "calendar.badge.clock")
                .fixedSize(horizontal: false, vertical: true)
        }
        if let window = data["renewalWindow"] as? JSON, let start = when(window.string("start")), let end = when(window.string("end")) {
            Text("Suggested window: \(start) – \(end)").font(.callout).foregroundStyle(.secondary)
            if let url = URL(string: window.string("explanationURL")), !window.string("explanationURL").isEmpty {
                Link("Why the certificate authority changed the window", destination: url).font(.callout)
            }
        }
        if let retry = data["renewRetry"] as? JSON {
            if let at = when(retry.string("at")) {
                Label("Renewal failed. Retry \(retry["count"] as? Int ?? 1) of 5 at \(at).", systemImage: "arrow.clockwise")
                    .foregroundStyle(.orange)
            } else {
                Label("Renewal retries used up. Certify tries again at the next daily check.", systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.red)
            }
        }
        if let pending = data["adcsPending"] as? JSON {
            Label("Renewal request #\(pending["requestId"] as? Int ?? 0) awaits approval on the CA.", systemImage: "hourglass")
                .foregroundStyle(.orange)
        }
    }
}

/// Free-form tags and notes stored with the certificate.
struct NotesSection: View {
    @EnvironmentObject var library: Library
    let cert: Certificate
    @State private var tags = ""
    @State private var notes = ""
    var body: some View {
        Section("Tags and notes") {
            FormInput("Tags", text: $tags, hint: "Customer A, production, web")
            Text("Separate tags with commas. Search on the dashboard finds tags and notes.").font(.callout).foregroundStyle(.secondary)
            FormInput("Notes", text: $notes, hint: "Owner, purpose, where it is installed…", multiline: true)
            Button("Save tags and notes") {
                library.perform("Saving…") {
                    try await library.api("manage/" + cert.id + "/annotate", ["tags": tags, "notes": notes])
                    library.notice = "Tags and notes saved."
                }
            }.disabled(tags == cert.tags.joined(separator: ", ") && notes == cert.data.string("notes"))
        }
        .onAppear {
            tags = cert.tags.joined(separator: ", ")
            notes = cert.data.string("notes")
        }
    }
}

/// Automatic renewal for certificates issued by Microsoft AD CS.
struct AdcsRenewalSection: View {
    @EnvironmentObject var library: Library
    let cert: Certificate
    @State private var host = ""
    @State private var ca = ""
    @State private var template = ""
    @State private var user = ""
    @State private var password = ""
    private var data: JSON { cert.data }
    private var enabled: Bool { data.flag("autoRenew") }

    private func save(_ on: Bool) {
        let body: JSON = on ? ["host": host, "ca": ca, "template": template, "user": user, "password": password, "autoRenew": true] : ["autoRenew": false]
        password = ""
        library.perform(on ? "Saving AD CS renewal…" : "Turning off renewal…") {
            try await library.api("manage/" + cert.id + "/adcs-renewal", body)
            library.notice = on ? "Automatic AD CS renewal is on." : "Automatic AD CS renewal is off."
        }
    }

    var body: some View {
        Section("Automatic AD CS renewal") {
            Text("Certify submits a new request with a new key when a third of the lifetime remains. Requests that need approval are retrieved daily. The Windows login is stored in the Keychain.")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            FormInput("CA server", text: $host, hint: "ca.example.com:5986")
            FormInput("CA common name", text: $ca, hint: "Contoso Issuing CA")
            FormInput("Template short name", text: $template, hint: "WebServer")
            FormInput("Windows username", text: $user, hint: enabled ? "Saved — enter to replace" : "user@example.com")
            FormInput("Password", text: $password, hint: enabled ? "Saved — enter to replace" : "Stored in the Keychain", secure: true)
            RenewalSchedule(data: data)
            HStack {
                Button(enabled ? "Save changes" : "Turn on automatic renewal") { save(true) }
                    .buttonStyle(.borderedProminent)
                    .disabled([host, ca, template].contains("") || (!enabled && (user.isEmpty || password.isEmpty)))
                if enabled {
                    Button("Renew now") {
                        library.perform("Renewing through AD CS…") {
                            let result = try await library.api("certificates/" + cert.id + "/renew", [:])
                            library.notice = result.string("message").isEmpty ? "Renewed successfully." : result.string("message")
                        }
                    }
                    Button("Turn off", role: .destructive) { save(false) }
                }
            }
        }
        .onAppear {
            let saved = data["adcs"] as? JSON ?? [:]
            host = saved.string("host"); ca = saved.string("ca"); template = saved.string("template")
            if template.isEmpty { template = "WebServer" }
        }
    }
}

/// Shows what a deployment will change, then deploys on confirmation.
struct DeploymentPreview: View {
    @EnvironmentObject var library: Library
    @Environment(\.dismiss) private var dismiss
    let cert: Certificate
    let ids: [String]
    @State private var plan: JSON = [:]
    @State private var failure = ""

    private var blockers: [String] { plan["blockers"] as? [String] ?? [] }
    private var items: [JSON] { plan.rows("items") }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Deploy \(cert.name)?").font(.title2.bold())
            Text("Each destination below receives the certificate and its private key.").foregroundStyle(.secondary)
            if plan.isEmpty && failure.isEmpty { ProgressView("Checking…").frame(maxWidth: .infinity) }
            if !failure.isEmpty { Text(failure).foregroundStyle(.red) }
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    ForEach(blockers, id: \.self) { Label($0, systemImage: "xmark.octagon.fill").foregroundStyle(.red) }
                    ForEach(items.indices, id: \.self) { i in
                        let item = items[i]
                        let warnings = item["warnings"] as? [String] ?? []
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Image(systemName: warnings.isEmpty ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                                    .foregroundStyle(warnings.isEmpty ? .green : .orange)
                                Text(destinationNames[item.string("kind")] ?? item.string("kind")).fontWeight(.semibold)
                                Text([item.string("host"), item.string("target")].filter { !$0.isEmpty }.joined(separator: " · "))
                                    .foregroundStyle(.secondary).textSelection(.enabled)
                            }
                            Text(item.string("change")).font(.callout.bold())
                            let fields = item.rows("comparison")
                            if !fields.isEmpty {
                                DisclosureGroup("Compare with last deployment") {
                                    ForEach(fields.indices, id: \.self) { index in
                                        let field = fields[index]
                                        VStack(alignment: .leading) {
                                            Text(field.string("label")).bold()
                                            Text(field.string("before").isEmpty ? "Earlier value unavailable" : field.string("before")).foregroundStyle(.secondary)
                                            Text("→ " + field.string("after")).foregroundStyle(field.flag("changed") ? Color.accentColor : .primary)
                                        }.font(.caption).frame(maxWidth: .infinity, alignment: .leading).textSelection(.enabled)
                                    }
                                }
                            }
                            Text(item.string("effect")).font(.callout)
                            Text(item.string("verify")).font(.callout).foregroundStyle(.secondary)
                            ForEach(warnings, id: \.self) { Text("⚠︎ " + $0).font(.callout).foregroundStyle(.orange) }
                        }
                        .padding(10).frame(maxWidth: .infinity, alignment: .leading)
                        .background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 8))
                    }
                }
            }
            HStack {
                if !items.isEmpty && blockers.isEmpty && !plan.flag("ready") {
                    Text("Review the warnings before deploying.").font(.callout).foregroundStyle(.orange)
                }
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Deploy to \(items.count)", role: .destructive) {
                    dismiss()
                    library.perform("Deploying \(cert.name)…") {
                        try await library.api("manage/" + cert.id + "/batch", ["ids": ids])
                        library.notice = "Deployed to \(ids.count) destination\(ids.count == 1 ? "" : "s")."
                    }
                }
                .buttonStyle(.borderedProminent).disabled(items.isEmpty || !blockers.isEmpty)
            }
        }
        .padding(20).frame(width: 560, height: 480)
        .task {
            do { plan = try await library.api("manage/" + cert.id + "/preview", ["ids": ids]) }
            catch { failure = error.localizedDescription }
        }
    }
}

extension Certificate {
    var tags: [String] { data["tags"] as? [String] ?? [] }
}
