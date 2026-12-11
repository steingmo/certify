import SwiftUI

struct ProviderPicker: View {
    @EnvironmentObject var library: Library
    @Binding var provider: String
    var body: some View {
        Picker("DNS validation", selection: $provider) {
            Text("Manual TXT records").tag("")
            ForEach(library.providers.indices, id: \.self) { i in
                Text(library.providers[i].string("name")).tag(library.providers[i].string("id"))
            }
        }
    }
}

struct RequestView: View {
    @EnvironmentObject var library: Library
    @State private var domains = ""
    @State private var email = ""
    @State private var environment = "staging"
    @State private var folder = ""
    @State private var provider = ""
    @State private var renew = true
    @State private var order = ""
    @State private var records: [JSON] = []
    @State private var checked = ""
    @State private var confirm = false

    func issued(_ result: JSON) async throws {
        try await library.refresh()
        library.page = .dashboard
        library.selection = library.certificates.first { $0.id == result.string("certificateId") }
        library.notice = "Certificate issued. You can remove any manual challenge records."
    }

    func submit() {
        library.perform("Requesting certificate…") {
            let body: JSON = ["domains": domains, "email": email, "environment": environment,
                              "saveFolder": folder, "providerId": provider, "autoRenew": renew]
            let result = try await library.api(provider.isEmpty ? "order" : "auto-issue", body)
            if provider.isEmpty {
                records = result.rows("records")
                order = result.string("id")
            } else { try await issued(result) }
        }
    }

    var body: some View {
        Form {
            if order.isEmpty {
                Section("Certificate details") {
                    TextField("Domains", text: $domains, prompt: Text("example.com\n*.example.com"), axis: .vertical)
                        .lineLimit(3...8)
                    Text("Enter one domain per line. The first names the output folder.").foregroundStyle(.secondary)
                    TextField("Contact email", text: $email)
                    Picker("Let’s Encrypt", selection: $environment) {
                        Text("Staging").tag("staging")
                        Text("Production").tag("production")
                    }.pickerStyle(.segmented)
                    if environment == "staging" { Text("Test certificates are untrusted and saved under .staging.").foregroundStyle(.secondary) }
                    HStack {
                        TextField("Save folder", text: $folder, prompt: Text("Application Support/Certify/certs"))
                        Button("Choose…") { if let path = chooseFile(folder: true) { folder = path } }
                    }
                }
                Section("Validation") {
                    ProviderPicker(provider: $provider)
                    if !provider.isEmpty { Toggle("Renew automatically", isOn: $renew) }
                    else { Text("You’ll need to add DNS TXT records at your provider.").foregroundStyle(.secondary) }
                }
                Section {
                    Link("Let’s Encrypt subscriber agreement", destination: URL(string: "https://letsencrypt.org/repository/")!)
                    Text("By continuing you agree to the subscriber agreement. Reissuing to an existing folder replaces its files and resets its automation settings.")
                    Button("Continue") { if environment == "production" { confirm = true } else { submit() } }
                        .buttonStyle(.borderedProminent).disabled(domains.isEmpty || email.isEmpty)
                }
            } else {
                Section("Add these TXT records, then check DNS") {
                    ForEach(records.indices, id: \.self) { i in
                        let rec = records[i]
                        if rec.string("status") == "valid" {
                            Text(rec.string("domain") + " is already validated.")
                        } else {
                            ForEach(["name", "value"], id: \.self) { key in
                                HStack {
                                    Text(rec.string(key)).font(.body.monospaced()).textSelection(.enabled)
                                    Spacer()
                                    Button("Copy " + key) {
                                        NSPasteboard.general.clearContents()
                                        NSPasteboard.general.setString(rec.string(key), forType: .string)
                                    }
                                }
                            }
                        }
                    }
                    if !checked.isEmpty { Text(checked) }
                    HStack {
                        Button("Start over") { order = ""; checked = "" }
                        Spacer()
                        Button("Check DNS") {
                            library.perform("Checking DNS…") {
                                let result = try await library.api("check-dns?id=" + order)
                                let missing = result.rows("results").filter { !$0.flag("found") }
                                checked = missing.isEmpty ? "All records visible." : "Waiting for " + missing.map { $0.string("name") }.joined(separator: ", ")
                            }
                        }
                        Button("Verify and issue") {
                            library.perform("Verifying…") { try await issued(library.api("issue", ["id": order])) }
                        }.buttonStyle(.borderedProminent)
                    }
                }
            }
        }.formStyle(.grouped)
        .confirmationDialog("Request a production certificate? Let’s Encrypt rate limits apply.", isPresented: $confirm) {
            Button("Request production certificate") { submit() }
        }
    }
}

struct ProvidersView: View {
    @EnvironmentObject var library: Library
    @State private var type = "cloudflare"
    @State private var name = ""
    @State private var values: [String: String] = [:]
    @State private var domain = ""
    @State private var remove = ""
    var definition: JSON { library.types.first { $0.string("type") == type } ?? [:] }
    var body: some View {
        Form {
            Section("Accounts") {
                if library.providers.isEmpty { Text("No DNS accounts yet.").foregroundStyle(.secondary) }
                ForEach(library.providers.indices, id: \.self) { i in
                    let item = library.providers[i]
                    HStack {
                        Text(item.string("name")).bold()
                        Text(item.string("type")).foregroundStyle(.secondary)
                        Spacer()
                        Button("Test") {
                            library.perform("Testing DNS access…") {
                                let answer = try await library.api("providers/" + item.string("id") + "/test", ["domain": domain])
                                library.notice = answer.string("message")
                            }
                        }.disabled(domain.isEmpty)
                        Button("Remove", role: .destructive) { remove = item.string("id") }
                    }
                }
                if !library.providers.isEmpty {
                    TextField("Test domain", text: $domain, prompt: Text("example.com"))
                    Text("Test creates and removes a temporary TXT record.").foregroundStyle(.secondary)
                }
            }
            Section("Add account") {
                Picker("Provider", selection: $type) {
                    ForEach(library.types.indices, id: \.self) { i in
                        Text(library.types[i].string("label")).tag(library.types[i].string("type"))
                    }
                }.onChange(of: type) { _ in values = [:] }
                TextField("Account name", text: $name, prompt: Text(definition.string("label")))
                if !definition.string("hint").isEmpty { Text(definition.string("hint")).foregroundStyle(.secondary) }
                ForEach(definition.rows("fields").indices, id: \.self) { i in
                    let field = definition.rows("fields")[i]
                    let binding = $values.field(field.string("key"))
                    if field.flag("secret") { SecureField(field.string("label"), text: binding) }
                    else { TextField(field.string("label"), text: binding) }
                }
                Button("Save account") {
                    library.perform("Saving to Keychain…") {
                        try await library.api("providers", ["type": type, "name": name, "values": values])
                        values = [:]; name = ""; library.notice = "DNS account saved."
                    }
                }.buttonStyle(.borderedProminent)
            }
        }.formStyle(.grouped)
        .alert("Remove DNS account?", isPresented: Binding(get: { !remove.isEmpty }, set: { if !$0 { remove = "" } })) {
            Button("Remove", role: .destructive) {
                let id = remove
                library.perform("Removing…") { try await library.api("providers/" + id, method: "DELETE") }
            }
            Button("Cancel", role: .cancel) {}
        }
    }
}
