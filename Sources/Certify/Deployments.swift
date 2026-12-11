import SwiftUI

private let destinationNames = [
    "sftp": "SFTP", "nginx": "Nginx", "apache": "Apache", "iis": "Windows IIS",
    "rds": "Remote Desktop Services", "azure": "Azure Key Vault",
    "synology": "Synology DSM", "script": "Custom executable"
]

extension Certificate {
    var canDeploy: Bool { data.string("env") != "staging" && !data.flag("revoked") }
    var destinations: [JSON] { data.rows("destinations") }
}

struct DeploymentsView: View {
    @EnvironmentObject var library: Library
    @State private var query = ""
    private var eligible: [Certificate] { library.certificates.filter(\.canDeploy) }
    private var matches: [Certificate] {
        eligible.filter { cert in
            let names = cert.domains + cert.destinations.flatMap { [$0.string("host"), $0.string("target"), destinationNames[$0.string("kind")] ?? ""] }
            return query.isEmpty || names.contains { $0.localizedCaseInsensitiveContains(query) }
        }
    }
    var body: some View {
        Form {
            Section {
                HStack(spacing: 14) {
                    Image(systemName: "server.rack").font(.largeTitle).foregroundStyle(.tint)
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Server destinations").font(.headline)
                        Text("Add servers to a production or imported certificate. Each server can be updated separately.")
                            .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer()
                    Button { library.showImport() } label: { Label("Import certificate", systemImage: "square.and.arrow.down") }
                        .buttonStyle(.borderedProminent)
                }.padding(.vertical, 6)
            }
            if eligible.isEmpty {
                Section("Get started") {
                    Text("Import a PFX or PEM with its private key, or request a production certificate. Staging and revoked certificates cannot be deployed.")
                    Button("New certificate…") { library.page = .request }
                }
            } else if matches.isEmpty {
                Text("No certificates or servers match your search.").foregroundStyle(.secondary)
            }
            ForEach(matches) { cert in
                DestinationSection(cert: cert)
            }
        }.formStyle(.grouped).searchable(text: $query, prompt: "Find a certificate or server")
    }
}

private struct DestinationAction: Identifiable {
    let id: String
    let name: String
    let remove: Bool
}

struct DestinationSection: View {
    @EnvironmentObject var library: Library
    let cert: Certificate
    @State private var editing: String?
    @State private var confirmation: DestinationAction?
    private var route: String { "manage/" + cert.id + "/" }

    private func confirm(_ action: DestinationAction) {
        library.perform(action.remove ? "Removing destination…" : "Deploying to " + action.name + "…") {
            try await library.api(route + (action.remove ? "remove-destination" : "deploy"), ["destinationId": action.id])
            library.notice = action.remove ? "Destination removed." : "Deployed to " + action.name + "."
        }
    }

    private func row(_ item: JSON) -> some View {
        let id = item.string("id")
        let name = [item.string("host"), item.string("target")].filter { !$0.isEmpty }.joined(separator: " · ")
        let error = item.string("error")
        return HStack(spacing: 10) {
            Image(systemName: !error.isEmpty ? "exclamationmark.triangle.fill" : item.string("lastRun").isEmpty ? "server.rack" : "checkmark.circle.fill")
                .foregroundStyle(!error.isEmpty ? Color.red : item.string("lastRun").isEmpty ? Color.secondary : Color.green)
            VStack(alignment: .leading, spacing: 3) {
                Text(destinationNames[item.string("kind")] ?? item.string("kind")).fontWeight(.semibold)
                Text(name).textSelection(.enabled).foregroundStyle(.secondary)
                if !error.isEmpty {
                    Text(error).foregroundStyle(.red).textSelection(.enabled)
                } else if let date = ISO8601DateFormatter.withMilliseconds.date(from: item.string("lastRun")) {
                    Text("Deployed " + date.formatted(date: .abbreviated, time: .shortened)).font(.caption).foregroundStyle(.secondary)
                } else { Text("No deployment recorded").font(.caption).foregroundStyle(.secondary) }
            }
            Spacer()
            Button("Edit") { editing = id }
            Button(error.isEmpty ? "Deploy now" : "Retry") { confirmation = DestinationAction(id: id, name: name, remove: false) }
                .buttonStyle(.borderedProminent)
            Button(role: .destructive) { confirmation = DestinationAction(id: id, name: name, remove: true) } label: {
                Image(systemName: "trash")
            }.help("Remove destination").accessibilityLabel("Remove destination")
        }.padding(.vertical, 5)
    }

    var body: some View {
        Section {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text(cert.name).font(.headline)
                    Text(cert.data.string("env") == "imported" ? "Imported · Manual deployment" :
                            cert.data.flag("autoRenew") ? "Production · Deploys after automatic renewal" : "Production · Automatic renewal off")
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if editing == nil {
                    Button { editing = "" } label: { Label("Add destination", systemImage: "plus") }
                }
            }
            if let editing {
                DestinationEditor(cert: cert, initial: cert.destinations.first { $0.string("id") == editing } ?? [:]) {
                    self.editing = nil
                }.id(editing)
            } else {
                ForEach(cert.destinations.indices, id: \.self) { index in row(cert.destinations[index]) }
                if cert.destinations.isEmpty { Text("No destinations configured.").foregroundStyle(.secondary) }
            }
        }
        .alert(item: $confirmation) { action in
            Alert(title: Text(action.remove ? "Remove destination?" : "Deploy \(cert.name)?"),
                  message: Text(action.remove ? "Stop delivery to \(action.name). Files on the server will stay in place." :
                        "This sends the certificate and its private key to \(action.name)."),
                  primaryButton: .destructive(Text(action.remove ? "Remove" : "Deploy")) { confirm(action) },
                  secondaryButton: .cancel())
        }
    }
}

private struct DestinationEditor: View {
    @EnvironmentObject var library: Library
    let cert: Certificate
    let initial: JSON
    let close: () -> Void
    @State private var kind: String
    @State private var host: String
    @State private var target: String
    @State private var user = ""
    @State private var secret = ""

    init(cert: Certificate, initial: JSON, close: @escaping () -> Void) {
        self.cert = cert
        self.initial = initial
        self.close = close
        _kind = State(initialValue: initial["kind"] as? String ?? "sftp")
        _host = State(initialValue: initial.string("host"))
        _target = State(initialValue: initial.string("target"))
    }

    private var canKeepLogin: Bool { initial.string("kind") == "synology" && initial.string("host") == host }
    private var ready: Bool {
        guard !target.isEmpty, kind == "script" || !host.isEmpty else { return false }
        return kind != "synology" || (!user.isEmpty && !secret.isEmpty) || (canKeepLogin && user.isEmpty && secret.isEmpty)
    }
    private func save() {
        library.perform("Saving destination…") {
            try await library.api("manage/" + cert.id + "/destination", ["destinationId": initial.string("id"),
                "kind": kind, "host": host, "target": target, "user": user, "password": secret])
            try await library.refresh()
            close()
            library.notice = "Destination saved. Use Deploy now to send the current certificate."
        }
    }

    var body: some View {
        Picker("Destination type", selection: $kind) {
            ForEach(destinationNames.keys.sorted(), id: \.self) { key in Text(destinationNames[key]!).tag(key) }
        }.onChange(of: kind) { new in
            host = ""; user = ""; secret = ""; target = new == "rds" ? "RDGateway" : ""
        }
        if kind == "script" {
            HStack {
                FormInput("Executable", text: $target, hint: "/path/to/deploy.sh")
                Button("Choose…") { if let path = chooseFile() { target = path } }
            }
            Text("Choose a trusted executable. It runs as you and receives the certificate directory and domain.").foregroundStyle(.secondary)
        } else if kind == "azure" {
            FormInput("Vault name", text: $host, hint: "my-key-vault")
            FormInput("Certificate name", text: $target, hint: "web-certificate")
            Text("Requires a signed-in Azure CLI.").foregroundStyle(.secondary)
        } else if kind == "synology" {
            FormInput("DSM host", text: $host, hint: "nas.example.com:5001")
            FormInput("Certificate description", text: $target, hint: "Existing DSM description")
            FormInput("DSM username", text: $user, hint: canKeepLogin ? "Leave blank to keep login" : "Enter username")
            FormInput("DSM password", text: $secret, hint: canKeepLogin ? "Leave blank to keep login" : "Enter password", secure: true)
        } else {
            FormInput("SSH login", text: $host, hint: "user@server.example.com")
            if kind == "rds" {
                Picker("Role", selection: $target) {
                    ForEach(["RDGateway", "RDWebAccess", "RDPublishing", "RDRedirector"], id: \.self) { Text($0) }
                }
            } else if kind == "iis" {
                FormInput("HTTPS binding", text: $target, hint: "www.example.com")
            } else {
                FormInput("Remote directory", text: $target, hint: "/etc/ssl/example.com")
            }
            Text("Requires noninteractive SSH and a trusted host key." + (["nginx", "apache"].contains(kind) ? " Certify tests and reloads the web server." : "")).foregroundStyle(.secondary)
        }
        if cert.data.string("env") != "imported" { Text("Saving enables delivery to this destination after each renewal.").foregroundStyle(.secondary) }
        HStack {
            Button("Save destination") { save() }.buttonStyle(.borderedProminent).disabled(!ready)
            Button("Cancel", action: close)
        }
    }
}

private extension ISO8601DateFormatter {
    static let withMilliseconds: ISO8601DateFormatter = {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter
    }()
}
