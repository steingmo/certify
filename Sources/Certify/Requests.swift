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

private struct RequestStep: View {
    let number: Int
    let title: String
    var body: some View {
        HStack(spacing: 9) {
            Text(String(number)).font(.headline).foregroundStyle(Color.certifyAccent)
                .frame(width: 24, height: 24).background(Color.certifyAccent.opacity(0.12), in: RoundedRectangle(cornerRadius: 7))
            Text(title).font(.headline)
        }
    }
}

struct RequestView: View {
    @EnvironmentObject var library: Library
    @State private var domains = ""
    @State private var email = ""
    @State private var ca = "letsencrypt"
    @State private var environment = "staging"
    @State private var folder = ""
    @State private var provider = ""
    @State private var renew = true
    @State private var profile = ""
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
            let env = ca == "zerossl" ? "production" : environment
            let body: JSON = ["domains": domains, "email": email, "ca": ca, "environment": env,
                              "saveFolder": folder, "providerId": provider, "autoRenew": !provider.isEmpty && renew, "profile": profile]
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
                Section {
                    HStack {
                        Text("Ordering from DigiCert or another certificate authority?")
                        Spacer()
                        Button("Create CSR…") { library.csrNames = domains; library.page = .tools }
                    }
                }
                Section {
                    FormInput("Domains", text: $domains, hint: "example.com\n*.example.com", multiline: true)
                    Text("Enter one domain per line. The first names the output folder.").foregroundStyle(.secondary)
                    Picker("Certificate authority", selection: $ca) {
                        Text("Let’s Encrypt").tag("letsencrypt")
                        Text("ZeroSSL").tag("zerossl")
                    }.pickerStyle(.segmented).onChange(of: ca) { next in
                        environment = next == "zerossl" ? "production" : "staging"
                    }
                    if ca == "letsencrypt" {
                        Picker("Environment", selection: $environment) {
                            Text("Staging").tag("staging")
                            Text("Production").tag("production")
                        }.pickerStyle(.segmented)
                        Text(environment == "staging" ? "Staging tests the setup and saves an untrusted certificate under .staging. Choose Production for a live server." : "Production requests a trusted certificate and counts toward issuance limits.")
                            .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    } else {
                        Text(library.zerosslConfigured ? "ZeroSSL issues production 90-day certificates using your saved EAB credentials." : "ZeroSSL requires EAB credentials. Save your EAB KID and HMAC Key in Settings first.")
                            .foregroundStyle(library.zerosslConfigured ? AnyShapeStyle(.secondary) : AnyShapeStyle(.orange))
                        if !library.zerosslConfigured {
                            Button("Open Settings…") { library.page = .preferences }.buttonStyle(.link)
                        }
                    }
                    ProfilePicker(profile: $profile, ca: ca, environment: ca == "zerossl" ? "production" : environment)
                        .onChange(of: ca) { _ in profile = "" }
                    HStack {
                        FormInput("Save folder", text: $folder, hint: "Application Support/Certify/certs")
                        Button("Choose…") { if let path = chooseFile(folder: true) { folder = path } }
                    }
                } header: { RequestStep(number: 1, title: "Certificate details") }
                Section {
                    FormInput("Contact email", text: $email, hint: "admin@example.com")
                    ProviderPicker(provider: $provider)
                    Toggle("Renew automatically", isOn: Binding(get: { !provider.isEmpty && renew }, set: { renew = $0 }))
                        .disabled(provider.isEmpty)
                    Text(provider.isEmpty
                         ? "You’ll add TXT records manually for each request. Save an account under DNS providers to enable automatic renewal."
                         : "Certify can create and remove DNS records through this provider.")
                        .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                } header: { RequestStep(number: 2, title: "Verification and renewal") }
                Section {
                    if ca == "zerossl" {
                        Link("ZeroSSL subscriber agreement", destination: URL(string: "https://zerossl.com/terms-of-service/")!)
                    } else {
                        Link("Let’s Encrypt subscriber agreement", destination: URL(string: "https://letsencrypt.org/repository/")!)
                    }
                    Text("By continuing you agree to the subscriber agreement. Reissuing to an existing folder replaces its files and resets its automation settings.")
                    Button(provider.isEmpty ? "Get DNS records" : environment == "staging" ? "Request test certificate" : "Request certificate") { if ca == "zerossl" || environment == "production" { confirm = true } else { submit() } }
                        .buttonStyle(.borderedProminent).disabled(domains.isEmpty || email.isEmpty || (ca == "zerossl" && !library.zerosslConfigured))
                }
            } else {
                Section {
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
                } header: { RequestStep(number: 3, title: "Add these TXT records, then check DNS") }
            }
        }.formStyle(.grouped)
        .confirmationDialog(ca == "zerossl" ? "Request a production certificate from ZeroSSL?" : "Request a production certificate from Let’s Encrypt? Rate limits apply.", isPresented: $confirm) {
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
                    FormInput("Test domain", text: $domain, hint: "example.com")
                    Text("Test creates and removes a temporary TXT record.").foregroundStyle(.secondary)
                }
            }
            Section("Add account") {
                Picker("Provider", selection: $type) {
                    ForEach(library.types.indices, id: \.self) { i in
                        Text(library.types[i].string("label")).tag(library.types[i].string("type"))
                    }
                }.onChange(of: type) { _ in values = [:] }
                FormInput("Account name", text: $name, hint: definition.string("label"))
                if !definition.string("hint").isEmpty { Text(definition.string("hint")).foregroundStyle(.secondary) }
                ForEach(definition.rows("fields").indices, id: \.self) { i in
                    let field = definition.rows("fields")[i]
                    let binding = $values.field(field.string("key"))
                    FormInput(field.string("label"), text: binding, hint: "Enter " + field.string("label"), secure: field.flag("secret"))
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
