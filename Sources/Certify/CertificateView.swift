import SwiftUI

struct CertificateView: View {
    @EnvironmentObject var library: Library
    @Environment(\.dismiss) var dismiss
    let initial: Certificate
    @State private var details = ""
    @State private var action = ""
    @State private var provider = ""
    @State private var email = ""
    @State private var renew = false
    @State private var monitor = ""
    @State private var reminders = ""
    @State private var profile = ""
    @State private var tab: Int

    init(initial: Certificate, initialTab: Int = 0) {
        self.initial = initial
        _tab = State(initialValue: initialTab)
    }
    @State private var password = ""
    @State private var remember = false
    var cert: Certificate { library.certificates.first { $0.id == initial.id } ?? initial }
    var data: JSON { cert.data }
    var route: String { "manage/" + initial.id + "/" }
    var managed: Bool { data.string("env") != "imported" && !data.flag("revoked") }
    func load() {
        provider = data.string("providerId")
        email = data.string("email")
        renew = data.flag("autoRenew")
        let previous = data["warnDays"] as? Int ?? 0
        reminders = (data["reminders"] as? [Int] ?? (previous > 0 ? [previous] : [])).map(String.init).joined(separator: ", ")
        monitor = data.string("monitor")
        remember = data.flag("pfx")
        profile = data.string("profile")
    }

    func save() {
        library.perform("Saving…") {
            try await library.api(route + "save", ["providerId": provider, "autoRenew": renew, "email": email,
                "monitor": monitor, "warnDays": 0, "reminders": reminders, "profile": profile])
            library.notice = "Settings saved."
        }
    }

    func perform(_ operation: String) {
        library.perform("Working…") {
            switch operation {
            case "Remove":
                try await library.api("certificates/" + initial.id, method: "DELETE")
                dismiss()
            case "Renew":
                try await library.api("certificates/" + initial.id + "/renew", [:])
                library.notice = "Renewed successfully."
            case "Export":
                let result = try await library.api(route + "export", ["password": password, "remember": remember])
                password = ""
                showFile(URL(fileURLWithPath: result.string("file")))
                library.notice = "Exported PFX alongside the PEM files."
            default:
                try await library.api(route + operation.lowercased(), [:])
                if operation == "Forget" { remember = false }
                library.notice = operation == "Dry" ? "Staging test passed." : operation + " completed."
            }
        }
    }

    var overview: some View {
        Form {
            Section("Certificate") {
                Text(cert.domains.joined(separator: ", ")).textSelection(.enabled)
                HStack {
                    Text(cert.inventoryLabel).foregroundStyle(.secondary)
                    Spacer()
                    Text(cert.status).bold().foregroundStyle(cert.color)
                }
                if !details.isEmpty { Text(details).font(.callout.monospaced()).textSelection(.enabled) }
                ForEach(cert.issues.indices, id: \.self) { i in Text(cert.issues[i]).foregroundStyle(.red).textSelection(.enabled) }
                if data.string("env") == "imported" {
                    Button("Replace certificate…") { tab = 4 }.buttonStyle(.borderedProminent)
                }
                Button("Show files in Finder") { showFile(cert.directory) }
            }
            if !cert.data.flag("revoked") { VersionHistory(cert: cert) }
            NotesSection(cert: cert)
            Section("Windows PFX") {
                FormInput("Password", text: $password, hint: "Enter password", secure: true)
                if managed { Toggle("Remember in Keychain for renewals", isOn: $remember) }
                HStack {
                    Button("Export PFX") { perform("Export") }.disabled(password.isEmpty)
                    if data.flag("pfx") { Button("Forget stored password") { perform("Forget") } }
                }
            }
            Section {
                HStack {
                    Button("Remove from library", role: .destructive) { action = "Remove" }
                    Spacer()
                    if managed { Button("Revoke certificate", role: .destructive) { action = "Revoke" } }
                }
            }
        }
    }

    var automation: some View {
        Form {
            if data.string("ca") == "adcs" && !data.flag("revoked") { AdcsRenewalSection(cert: cert) }
            if managed {
                Section("Renewal") {
                    ProviderPicker(provider: $provider)
                    FormInput("Contact email", text: $email, hint: "admin@example.com")
                    Toggle("Renew automatically", isOn: $renew).disabled(provider.isEmpty)
                        .onChange(of: provider) { if $0.isEmpty { renew = false } }
                    ProfilePicker(profile: $profile, ca: data.string("ca").isEmpty ? "letsencrypt" : data.string("ca"), environment: data.string("env"))
                    Text("Certify checks every 15 minutes for the certificate authority’s renewal window, and daily at \(library.schedule.string("time")). Failed renewals retry after 1, 2, 4, 8 and 16 hours. A staging test creates real DNS records and discards the test certificate.").foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    RenewalSchedule(data: data)
                    HStack {
                        Button("Test saved settings") { perform("Dry") }
                        Button("Renew now") { action = "Renew" }
                    }.disabled(data.string("providerId").isEmpty)
                }
            }
            if !data.flag("revoked") {
                Section("Monitoring") {
                    FormInput("Reminder days", text: $reminders, hint: "30, 14, 7, 1")
                    Text("Days before expiry, separated by commas. Leave blank to disable.").foregroundStyle(.secondary)
                    FormInput("TLS server", text: $monitor, hint: "www.example.com:443")
                    Text("Checks trust, hostname and whether the server presents this exact certificate. Leave blank to disable.").foregroundStyle(.secondary)
                    if !data.string("checkedAt").isEmpty { Text("Last check: " + data.string("checkedAt")) }
                    Button("Check saved server") { perform("Monitor") }.disabled(data.string("monitor").isEmpty)
                }
                Button("Save settings") { save() }.buttonStyle(.borderedProminent)
            } else { Text("Revoked certificates cannot be renewed.") }
        }
    }

    var body: some View {
        VStack {
            HStack {
                Text(cert.name).font(.title2.bold())
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.cancelAction)
            }
            TabView(selection: $tab) {
                overview.tabItem { Text("Details") }.tag(0)
                automation.tabItem { Text("Automation") }.tag(1)
                if cert.canDeploy { Form { DestinationSection(cert: cert) }.tabItem { Text("Deployment") }.tag(2) }
                if data.string("env") == "imported" {
                    Form { ReplacementForm(cert: cert) }.tabItem { Text("Replace") }.tag(4)
                }
                Form {
                    let rows = data.rows("history")
                    if rows.isEmpty { Text("No events yet.") }
                    ForEach(rows.indices, id: \.self) { i in
                        VStack(alignment: .leading) {
                            Text(rows[i].string("action")).bold()
                            Text(rows[i].string("at")).foregroundStyle(.secondary)
                            if !rows[i].string("detail").isEmpty { Text(rows[i].string("detail")).font(.caption) }
                            if !rows[i].string("error").isEmpty { Text(rows[i].string("error")).foregroundStyle(.red) }
                        }.textSelection(.enabled)
                    }
                }.tabItem { Text("History") }.tag(3)
            }.formStyle(.grouped)
            Feedback()
        }
        .padding(20).frame(width: 690, height: 620).disabled(library.busy)
        .interactiveDismissDisabled(library.busy)
        .onAppear { load() }
        .onDisappear { library.notice = "" }
        .task(id: data.string("fingerprint")) {
            do { details = try await library.api(route + "inspect", [:]).pretty }
            catch { details = error.localizedDescription }
        }
        .alert(action + " " + cert.name + "?", isPresented: Binding(get: { !action.isEmpty }, set: { if !$0 { action = "" } })) {
            Button(action, role: .destructive) { perform(action) }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(["Revoke": "This permanently invalidates the certificate with its issuing authority.",
                  "Remove": "Files remain on disk. Automation and stored passwords will be removed.",
                  "Renew": "Uses the saved settings and may trigger deployment."][action] ?? "")
        }
    }
}
