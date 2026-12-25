import SwiftUI
import UniformTypeIdentifiers

struct ToolsView: View {
    @EnvironmentObject var library: Library
    @State private var replacementID = ""
    @State private var action = "inspect"
    @State private var returnToDeployments = false
    @State private var source = ""
    @State private var file = ""
    @State private var key = ""
    @State private var password = ""
    @State private var exportPassword = ""
    @State private var includeKey = false
    @State private var csrNames = ""
    @State private var host = ""
    @State private var output: JSON = [:]
    let choices = ["replace": "Replace existing certificate", "inspect": "Inspect and verify", "import": "Import to dashboard", "pem": "Export PEM",
                   "pfx": "Export Windows PFX", "der": "Export DER", "cer": "Export CER", "csr": "Create CSR", "tls": "Check remote TLS"]
    /// Everything except import, replace, CSR and TLS can read a dashboard certificate.
    var usesSource: Bool { ["inspect", "pem", "pfx", "der", "cer"].contains(action) }
    var saved: Certificate? { usesSource ? library.certificates.first { $0.id == source } : nil }
    func run() {
        let saved = saved
        var path = ""
        if !["inspect", "tls", "import"].contains(action) {
            let panel = NSSavePanel()
            panel.nameFieldStringValue = (saved?.fileName ?? "certificate") + "." + action
            guard panel.runModal() == .OK, let url = panel.url else { return }
            path = url.path
        }
        library.perform("Processing…") {
            var body: JSON = ["action": action, "exportPassword": exportPassword, "includeKey": includeKey,
                              "host": host, "output": path]
            if let saved { body["certificateId"] = saved.id }
            else { body["file"] = file; body["keyFile"] = key; body["password"] = password }
            let result = try await library.api("tools", body)
            output = result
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
            Section("Certificate tools") {
                Picker("Tool", selection: $action) {
                    ForEach(["inspect", "import", "replace", "pem", "pfx", "der", "cer", "csr", "tls"], id: \.self) { value in Text(choices[value]!).tag(value) }
                }.onChange(of: action) { _ in output = [:] }
                if action == "replace" {
                    Picker("Imported certificate", selection: $replacementID) {
                        Text("Choose a certificate").tag("")
                        ForEach(library.certificates.filter { $0.data.string("env") == "imported" }) { c in
                            Text(c.name + " · " + String(c.data.string("notAfter").prefix(10))).tag(c.id)
                        }
                    }
                } else if action == "tls" { FormInput("Server", text: $host, hint: "www.example.com:443") }
                else if action == "csr" { CSRForm(names: csrNames).id(csrNames) }
                else {
                    if action == "import" {
                        Label("Choose a file or drop it here. Include its matching private key if you plan to deploy it.", systemImage: "square.and.arrow.down")
                            .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                    if usesSource && !library.certificates.isEmpty {
                        Picker("Certificate from", selection: $source) {
                            Text("A file").tag("")
                            ForEach(library.certificates) { c in
                                Text(c.name + " · " + c.originLabel + " · " + String(c.data.string("notAfter").prefix(10))).tag(c.id)
                            }
                        }
                    }
                    if saved == nil {
                        HStack {
                            FormInput("Certificate", text: $file, hint: "Drop a PFX, P12, PEM, DER or CER file here")
                            Button("Choose…") { if let path = chooseFile() { file = path; output = [:] } }
                        }
                        HStack {
                            FormInput("Private key", text: $key, hint: "Optional separate PEM file")
                            Button("Choose…") { if let path = chooseFile() { key = path } }
                        }
                        FormInput("File password", text: $password, hint: "If encrypted, enter the file password", secure: true)
                    } else {
                        Text("Uses the certificate and private key saved by Certify.").foregroundStyle(.secondary)
                    }
                    if action == "pfx" { FormInput("Export password", text: $exportPassword, hint: "Create a password for the PFX", secure: true) }
                    if action == "pem" { Toggle("Include unencrypted private key", isOn: $includeKey) }
                    if action == "import" { Text("Copies the certificate and any supplied key to Application Support. Imported keys are stored unencrypted with owner-only permissions.") }
                }
                if action != "replace" && action != "csr" { HStack {
                    Button(choices[action]!) { run() }.buttonStyle(.borderedProminent)
                        .disabled(action == "tls" ? host.isEmpty : (saved == nil && file.isEmpty) || (action == "pfx" && exportPassword.isEmpty))
                    if action == "inspect" && saved == nil && !file.isEmpty {
                        Button("Import to dashboard…") { action = "import" }
                    }
                }
                }
            }
            if action == "replace", let c = library.certificates.first(where: { $0.id == replacementID }) {
                ReplacementForm(cert: c).id(c.id)
            }
            if !output.isEmpty {
                Section("Result") {
                    ForEach(output.keys.sorted(), id: \.self) { field in
                        let names = ["validFrom": "Valid from", "validUntil": "Valid until", "keyMatch": "Key match", "names": "DNS names"]
                        LabeledContent(names[field] ?? field.capitalized) {
                            Text(String(describing: output[field] ?? "")).textSelection(.enabled)
                                .multilineTextAlignment(.trailing).fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
            }
        }.formStyle(.grouped)
        .onAppear {
            if let names = library.csrNames {
                csrNames = names
                action = "csr"
                library.csrNames = nil
            } else if let source = library.importSource {
                returnToDeployments = source == .deployments
                action = "import"
                library.importSource = nil
            }
        }
        .onChange(of: source) { _ in output = [:] }
        .onChange(of: file) { _ in output = [:]; password = ""; key = "" }
        .onChange(of: key) { _ in output = [:] }
        .dropDestination(for: URL.self) { urls, _ in
            guard let first = urls.first, first.isFileURL else { return false }
            if action == "replace" || action == "csr" { return false }
            if action != "import" { action = "inspect" }
            source = ""
            file = first.path; key = ""; password = ""; output = [:]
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
            if body["test"] == nil { fields = [:] }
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
            Section("Test a saved webhook") {
                HStack {
                    Button("Test Slack") { send(["test": true, "channel": "slack"], "Slack accepted the test.") }
                    Button("Test Teams") { send(["test": true, "channel": "teams"], "Teams accepted the test.") }
                }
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

private struct CSRForm: View {
    @EnvironmentObject var library: Library
    @State private var fields: [String:String]
    @State private var bits = 2048
    @State private var password = ""
    @State private var confirm = ""
    @State private var result: JSON = [:]

    init(names: String) {
        let parts = names.split { $0.isWhitespace || $0 == "," || $0 == ";" }
        _fields = State(initialValue: ["commonName": parts.first.map(String.init) ?? "",
                                       "domains": parts.dropFirst().joined(separator: "\n")])
    }

    private func save() {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [UTType(filenameExtension: "csr") ?? .data]
        panel.nameFieldStringValue = "certificate.csr"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        var body: JSON = fields
        body["action"] = "csr"
        body["output"] = url.path
        body["keySize"] = bits
        body["keyPassword"] = password
        library.perform("Creating signing request…") {
            result = try await library.api("tools", body)
            password = ""
            confirm = ""
        }
    }

    var body: some View {
        if result.isEmpty {
            Text("Certificate signing request").font(.headline)
            FormInput("Common name", text: $fields.field("commonName"), hint: "www.example.com or *.example.com")
            FormInput("Alternative names", text: $fields.field("domains"), hint: "Optional DNS names or IP addresses, one per line", multiline: true)
            Text("The common name is included automatically.").foregroundStyle(.secondary)
            Group {
                Text("Organization details · optional").font(.headline)
                FormInput("Organization", text: $fields.field("organization"), hint: "Registered company name")
                FormInput("Department", text: $fields.field("department"), hint: "IT")
                FormInput("City", text: $fields.field("city"), hint: "Tórshavn")
                FormInput("State or province", text: $fields.field("state"), hint: "Streymoy")
                FormInput("Country code", text: $fields.field("country"), hint: "FO")
            }
            Group {
                Picker("RSA key size", selection: $bits) {
                    ForEach([2048,3072,4096], id: \.self) { size in Text(String(size) + " bits").tag(size) }
                }
                FormInput("Key password", text: $password, hint: "Optional · at least 8 characters", secure: true)
                if !password.isEmpty {
                    FormInput("Confirm password", text: $confirm, hint: "Repeat key password", secure: true)
                    if password != confirm { Text("Passwords must match.").foregroundStyle(.orange) }
                }
                Text("The .csr.key file is saved beside the request. Without a password it is unencrypted. Keep it private.").foregroundStyle(.secondary)
                Button("Create CSR…") { save() }.buttonStyle(.borderedProminent)
                    .disabled(fields["commonName", default:""].isEmpty || (!password.isEmpty && confirm != password))
            }
        } else {
            Label("Request created and signature verified", systemImage: "checkmark.seal.fill").foregroundStyle(.green)
            Text("Send only the CSR to your certificate authority. Keep the key for importing the signed certificate.")
            Text(result.string("output")).textSelection(.enabled)
            Text((result.flag("encrypted") ? "Encrypted key · " : "Unencrypted key · ") + result.string("keyFile")).textSelection(.enabled)
            HStack {
                Button("Copy CSR") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(result.string("request"), forType: .string)
                    library.notice = "CSR copied."
                }.buttonStyle(.borderedProminent)
                Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: result.string("output"))]) }
                Button("New request") { result = [:] }
            }
            Text(result.string("request")).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
        }
    }
}
