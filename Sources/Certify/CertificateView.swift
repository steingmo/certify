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
    @State private var days = 0
    @State private var kind = ""
    @State private var host = ""
    @State private var target = ""
    @State private var user = ""
    @State private var secret = ""
    @State private var password = ""
    @State private var remember = false
    let destinations = ["": "Disabled", "sftp": "SFTP", "nginx": "Nginx", "apache": "Apache",
                        "iis": "Windows IIS", "rds": "Remote Desktop Services", "azure": "Azure Key Vault",
                        "synology": "Synology DSM", "script": "Custom executable"]
    let prompts = ["sftp": "Existing remote directory", "nginx": "Existing remote directory",
                   "apache": "Existing remote directory", "iis": "HTTPS binding hostname",
                   "azure": "Certificate name", "synology": "Existing certificate description"]
    var cert: Certificate { library.certificates.first { $0.id == initial.id } ?? initial }
    var data: JSON { cert.data }
    var route: String { "manage/" + initial.id + "/" }
    var managed: Bool { data.string("env") != "imported" && !data.flag("revoked") }
    var saved: JSON { data["delivery"] as? JSON ?? [:] }

    func load() {
        provider = data.string("providerId")
        email = data.string("email")
        renew = data.flag("autoRenew")
        days = data["warnDays"] as? Int ?? 0
        monitor = data.string("monitor")
        kind = saved.string("kind")
        host = saved.string("host")
        target = saved.string("target")
        remember = data.flag("pfx")
    }

    func save() {
        library.perform("Saving…") {
            try await library.api(route + "save", ["providerId": provider, "autoRenew": renew, "email": email,
                "monitor": monitor, "warnDays": days, "kind": kind, "host": host, "target": target,
                "user": user, "password": secret])
            secret = ""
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
                Text(data.string("env").capitalized + " · " + data.string("provider") + " · " + cert.status)
                if !details.isEmpty { Text(details).font(.callout.monospaced()).textSelection(.enabled) }
                ForEach(cert.issues.indices, id: \.self) { i in Text(cert.issues[i]).foregroundStyle(.red).textSelection(.enabled) }
                Button("Show files in Finder") { showFile(cert.directory) }
            }
            Section("Windows PFX") {
                SecureField("Password", text: $password)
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
            if managed {
                Section("Renewal") {
                    ProviderPicker(provider: $provider)
                    TextField("Contact email", text: $email)
                    Toggle("Renew automatically", isOn: $renew)
                    Text("Certify checks at login and daily at 03:17. A staging test creates real DNS records and discards the test certificate.").foregroundStyle(.secondary)
                    HStack {
                        Button("Test saved settings") { perform("Dry") }
                        Button("Renew now") { action = "Renew" }
                    }.disabled(data.string("providerId").isEmpty)
                }
            }
            if !data.flag("revoked") {
                Section("Monitoring") {
                    Stepper(days == 0 ? "Expiry alerts off" : days == 1 ? "Warn one day before expiry" : "Warn \(days) days before expiry", value: $days, in: 0...365)
                    TextField("TLS server", text: $monitor, prompt: Text("www.example.com:443"))
                    Text("Checks trust, hostname and whether the server presents this exact certificate. Leave blank to disable.").foregroundStyle(.secondary)
                    if !data.string("checkedAt").isEmpty { Text("Last check: " + data.string("checkedAt")) }
                    Button("Check saved server") { perform("Monitor") }.disabled(data.string("monitor").isEmpty)
                }
                Button("Save settings") { save() }.buttonStyle(.borderedProminent)
            } else { Text("Revoked certificates cannot be renewed.") }
        }
    }

    var deployment: some View {
        Form {
            Section("After successful renewal") {
                Picker("Destination", selection: $kind) {
                    ForEach(destinations.keys.sorted(), id: \.self) { key in Text(destinations[key]!).tag(key) }
                }.onChange(of: kind) { new in
                    guard new != saved.string("kind") else { host = saved.string("host"); target = saved.string("target"); return }
                    host = ""; target = new == "rds" ? "RDGateway" : ""
                }
                if kind == "script" {
                    HStack {
                        TextField("Executable", text: $target)
                        Button("Choose…") { if let path = chooseFile() { target = path } }
                    }
                    Text("Only choose an executable you trust. It runs as you with the certificate folder and primary domain as arguments.")
                } else if !kind.isEmpty {
                    TextField(kind == "azure" ? "Vault name" : kind == "synology" ? "DSM host:port" : "SSH user@host", text: $host)
                    if kind == "rds" {
                        Picker("Role", selection: $target) {
                            ForEach(["RDGateway", "RDWebAccess", "RDPublishing", "RDRedirector"], id: \.self) { Text($0) }
                        }
                    } else { TextField(prompts[kind] ?? "Target", text: $target) }
                    if kind == "synology" {
                        TextField("DSM username", text: $user)
                        SecureField("DSM password", text: $secret)
                    } else if kind == "azure" { Text("Requires a signed-in Azure CLI.") }
                    else { Text("Requires noninteractive SSH and a trusted host key. Web server presets also test and reload the service.") }
                }
                Text("Saving enables automatic delivery on future renewals. Deploy now sends the current certificate and private key to the saved destination.").foregroundStyle(.secondary)
                HStack {
                    Button("Save settings") { save() }.buttonStyle(.borderedProminent)
                    Button("Deploy now") { action = "Deploy" }
                        .disabled(kind.isEmpty || kind != saved.string("kind") || host != saved.string("host") || target != saved.string("target"))
                }
            }
        }
    }

    var body: some View {
        VStack {
            HStack {
                Text(cert.name).font(.title2.bold())
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.cancelAction)
            }
            TabView {
                overview.tabItem { Text("Details") }
                automation.tabItem { Text("Automation") }
                if data.string("env") != "staging" && !data.flag("revoked") { deployment.tabItem { Text("Deployment") } }
                Form {
                    let rows = data.rows("history")
                    if rows.isEmpty { Text("No events yet.") }
                    ForEach(rows.indices, id: \.self) { i in
                        VStack(alignment: .leading) {
                            Text(rows[i].string("action")).bold()
                            Text(rows[i].string("at")).foregroundStyle(.secondary)
                            if !rows[i].string("error").isEmpty { Text(rows[i].string("error")).foregroundStyle(.red) }
                        }.textSelection(.enabled)
                    }
                }.tabItem { Text("History") }
            }.formStyle(.grouped)
            Feedback()
        }
        .padding(20).frame(width: 690, height: 620).disabled(library.busy)
        .interactiveDismissDisabled(library.busy)
        .onAppear { load() }
        .onDisappear { library.notice = "" }
        .task(id: data.string("notAfter")) {
            do { details = try await library.api(route + "inspect", [:]).pretty }
            catch { details = error.localizedDescription }
        }
        .alert(action + " " + cert.name + "?", isPresented: Binding(get: { !action.isEmpty }, set: { if !$0 { action = "" } })) {
            Button(action, role: .destructive) { perform(action) }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(["Revoke": "This permanently invalidates the certificate at Let’s Encrypt.",
                  "Remove": "Files remain on disk. Automation and stored passwords will be removed.",
                  "Renew": "Uses the saved settings and may trigger deployment.",
                  "Deploy": "Send the certificate and private key to the saved destination?"][action] ?? "")
        }
    }
}
