import SwiftUI
import UniformTypeIdentifiers

struct ToolsView: View {
    @EnvironmentObject var library: Library
    @State private var replacementID = ""
    @State private var action = "inspect"
    @State private var returnToDeployments = false
    @State private var file = ""
    @State private var key = ""
    @State private var password = ""
    @State private var exportPassword = ""
    @State private var includeKey = false
    @State private var domains = ""
    @State private var host = ""
    @State private var output = ""
    let choices = ["replace": "Replace existing certificate", "inspect": "Inspect and verify", "import": "Import to dashboard", "pem": "Export PEM",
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
            if action != "inspect" { password = "" }
            exportPassword = ""
            if action == "import" {
                library.page = returnToDeployments ? .deployments : .dashboard
                library.notice = result.string("message")
            }
        }
    }
    var body: some View {
        Form {
            Section("Operation") {
                Picker("Tool", selection: $action) {
                    ForEach(choices.keys.sorted(), id: \.self) { value in Text(choices[value]!).tag(value) }
                }.onChange(of: action) { _ in output = "" }
                if action == "replace" {
                    Picker("Imported certificate", selection: $replacementID) {
                        Text("Choose a certificate").tag("")
                        ForEach(library.certificates.filter { $0.data.string("env") == "imported" }) { c in
                            Text(c.name + " · " + String(c.data.string("notAfter").prefix(10))).tag(c.id)
                        }
                    }
                } else if action == "tls" { FormInput("Server", text: $host, hint: "www.example.com:443") }
                else if action == "csr" { FormInput("DNS names", text: $domains, hint: "example.com, *.example.com") }
                else {
                    HStack {
                        FormInput("Certificate", text: $file, hint: "Drop a PEM, PFX, DER or CER file here")
                        Button("Choose…") { if let path = chooseFile() { file = path; output = "" } }
                    }
                    HStack {
                        FormInput("Private key", text: $key, hint: "Optional separate PEM file")
                        Button("Choose…") { if let path = chooseFile() { key = path } }
                    }
                    FormInput("Input password", text: $password, hint: "If encrypted, enter the file password", secure: true)
                    if action == "pfx" { FormInput("Export password", text: $exportPassword, hint: "Create a password for the PFX", secure: true) }
                    if action == "pem" { Toggle("Include unencrypted private key", isOn: $includeKey) }
                    if action == "import" { Text("Copies the certificate and any supplied key to Application Support. Imported keys are stored unencrypted with owner-only permissions.") }
                }
                if action != "replace" { HStack {
                    Button(choices[action]!) { run() }.buttonStyle(.borderedProminent)
                        .disabled(action == "tls" ? host.isEmpty : action == "csr" ? domains.isEmpty : file.isEmpty)
                    if action == "inspect" && !file.isEmpty {
                        Button("Import to dashboard…") { action = "import" }
                    }
                }
                }
            }
            if action == "replace", let c = library.certificates.first(where: { $0.id == replacementID }) {
                ReplacementForm(cert: c).id(c.id)
            }
            if !output.isEmpty {
                Section("Result") { Text(output).font(.body.monospaced()).textSelection(.enabled) }
            }
        }.formStyle(.grouped)
        .onAppear {
            if let source = library.importSource {
                returnToDeployments = source == .deployments
                action = "import"
                library.importSource = nil
            }
        }
        .onChange(of: file) { _ in output = ""; password = "" }
        .onChange(of: key) { _ in output = "" }
        .dropDestination(for: URL.self) { urls, _ in
            guard let first = urls.first, first.isFileURL else { return false }
            if action == "replace" { return false }
            if action != "import" { action = "inspect" }
            file = first.path; key = ""; password = ""; output = ""
            if action == "inspect", !["pfx", "p12"].contains(first.pathExtension.lowercased()) { run() }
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
                FormInput("Slack webhook", text: $fields.field("slack"), hint: "https://hooks.slack.com/…", secure: true)
                FormInput("Teams webhook", text: $fields.field("teams"), hint: "Paste your Teams workflow URL", secure: true)
                FormInput("Custom webhook", text: $fields.field("webhook"), hint: "https://example.com/alerts", secure: true)
            }
            Section("Email") {
                FormInput("SMTP server", text: $fields.field("smtp"), hint: "smtp.example.com:587")
                FormInput("Sender / username", text: $fields.field("user"), hint: "alerts@example.com")
                FormInput("Password", text: $fields.field("password"), hint: "Enter password", secure: true)
                FormInput("Recipient", text: $fields.field("to"), hint: "team@example.com")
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
