import SwiftUI
import UniformTypeIdentifiers

struct ToolsView: View {
    @EnvironmentObject var library: Library
    @State private var action = "inspect"
    @State private var file = ""
    @State private var key = ""
    @State private var password = ""
    @State private var exportPassword = ""
    @State private var includeKey = false
    @State private var domains = ""
    @State private var host = ""
    @State private var output = ""
    let choices = ["inspect": "Inspect and verify", "import": "Import to dashboard", "pem": "Export PEM",
                   "pfx": "Export Windows PFX", "der": "Export DER", "cer": "Export CER", "csr": "Generate CSR", "tls": "Check remote TLS"]
    func run() {
        var path = ""
        if !["inspect", "tls", "import"].contains(action) {
            let panel = NSSavePanel()
            panel.nameFieldStringValue = "certificate." + action
            guard panel.runModal() == .OK, let url = panel.url else { return }
            path = url.path
        }
        library.perform("Processing…") {
            let result = try await library.api("tools", ["action": action, "file": file, "keyFile": key,
                "password": password, "exportPassword": exportPassword, "includeKey": includeKey,
                "domains": domains, "host": host, "output": path])
            output = result.pretty
            password = ""; exportPassword = ""
            if action == "import" { library.page = .dashboard; library.notice = result.string("message") }
        }
    }
    var body: some View {
        Form {
            Section("Operation") {
                Picker("Tool", selection: $action) {
                    ForEach(choices.keys.sorted(), id: \.self) { value in Text(choices[value]!).tag(value) }
                }.onChange(of: action) { _ in output = "" }
                if action == "tls" { TextField("Server", text: $host, prompt: Text("www.example.com:443")) }
                else if action == "csr" { TextField("DNS names", text: $domains, prompt: Text("example.com, *.example.com")) }
                else {
                    HStack {
                        TextField("Certificate", text: $file, prompt: Text("Drop a PEM, PFX, DER or CER file here"))
                        Button("Choose…") { if let path = chooseFile() { file = path; output = "" } }
                    }
                    HStack {
                        TextField("Private key", text: $key, prompt: Text("Optional separate PEM file"))
                        Button("Choose…") { if let path = chooseFile() { key = path } }
                    }
                    SecureField("Input password", text: $password)
                    if action == "pfx" { SecureField("Export password", text: $exportPassword) }
                    if action == "pem" { Toggle("Include unencrypted private key", isOn: $includeKey) }
                    if action == "import" { Text("Copies the certificate and any supplied key to Application Support. Imported keys are stored unencrypted with owner-only permissions.") }
                }
                Button(choices[action]!) { run() }.buttonStyle(.borderedProminent)
            }
            if !output.isEmpty {
                Section("Result") { Text(output).font(.body.monospaced()).textSelection(.enabled) }
            }
        }.formStyle(.grouped)
        .dropDestination(for: URL.self) { urls, _ in
            guard let first = urls.first, first.isFileURL else { return false }
            action = "inspect"; file = first.path; key = ""; password = ""; output = ""
            run()
            return true
        }
    }
}

struct NotificationsView: View {
    @EnvironmentObject var library: Library
    @State private var fields: [String: String] = [:]
    @State private var clear = false
    func send(_ body: JSON, _ message: String) {
        library.perform("Updating notifications…") {
            try await library.api("notifications", body)
            library.notice = message
            fields = [:]
        }
    }
    var body: some View {
        Form {
            Section("Scheduled alerts") {
                Text("Certify posts macOS notifications for scheduled renewals, expiring certificates and failed TLS checks. Set the warning period and monitored server on each certificate.")
                Text("Saving replaces all external destinations in Keychain. Saved secrets are never displayed.").foregroundStyle(.secondary)
            }
            Section("HTTPS destinations") {
                SecureField("Slack webhook", text: $fields.field("slack"))
                SecureField("Teams webhook", text: $fields.field("teams"))
                SecureField("Custom webhook", text: $fields.field("webhook"))
            }
            Section("Email") {
                TextField("SMTP server", text: $fields.field("smtp"), prompt: Text("smtp.example.com:587"))
                TextField("Sender / username", text: $fields.field("user"))
                SecureField("Password", text: $fields.field("password"))
                TextField("Recipient", text: $fields.field("to"))
            }
            Section {
                HStack {
                    Button("Save destinations") { send(fields, "Destinations saved.") }.buttonStyle(.borderedProminent)
                    Button("Send test to saved destinations") { send(["test": true], "Test sent.") }
                    Spacer()
                    Button("Clear saved destinations", role: .destructive) { clear = true }
                }
            }
        }.formStyle(.grouped)
        .confirmationDialog("Clear all external notification settings?", isPresented: $clear) {
            Button("Clear", role: .destructive) { send(["clear": true], "Destinations cleared.") }
        }
    }
}
