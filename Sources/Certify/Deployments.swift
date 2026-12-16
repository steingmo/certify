import SwiftUI

struct IntegrationFields: Decodable {
    let name, host, hint, target, example, note: String
    let choices: [String]?
    let secret, user: String?
}

let integrations: [String: IntegrationFields] = {
    guard let url = Bundle.main.resourceURL?.appendingPathComponent("server/destinations.json"),
          let data = try? Data(contentsOf: url) else { return [:] }
    return (try? JSONDecoder().decode([String: IntegrationFields].self, from: data)) ?? [:]
}()

private func defaultTarget(_ kind: String) -> String {
    if kind == "rds" || kind == "winrm-rds" { return "RDGateway" }
    return integrations[kind]?.choices?.first ?? ""
}

struct IntegrationLogin: View {
    let fields: IntegrationFields
    @Binding var host: String
    @Binding var user: String
    @Binding var password: String
    let keep: Bool
    var fixedHost = false
    var body: some View {
        FormInput(fields.host, text: $host, hint: fields.hint).disabled(fixedHost)
        if let label = fields.user {
            FormInput(label, text: $user, hint: keep ? "Leave blank to keep login" : "Enter username")
        }
        if let label = fields.secret {
            FormInput(label, text: $password, hint: keep ? "Leave blank to keep login" : "Required", secure: true)
        }
    }
}

let destinationNames = [
    "cloudflare":"Cloudflare custom SSL", "fortigate":"FortiGate", "pfsense":"pfSense REST API v2", "unifi":"UniFi Network (Linux)",
    "sftp": "SFTP", "nginx": "Nginx", "apache": "Apache", "iis": "Windows IIS (SSH)",
    "rds": "Remote Desktop Services (SSH)", "winrm-iis": "Windows IIS (WinRM)",
    "winrm-rds": "Remote Desktop Services (WinRM)", "azure": "Azure Key Vault",
    "synology": "Synology DSM", "script": "Custom executable"
].merging(integrations.mapValues { $0.name }) { existing, _ in existing }

func isWinRM(_ kind: String) -> Bool { kind == "winrm-iis" || kind == "winrm-rds" }
func usesLogin(_ kind: String) -> Bool { integrations[kind]?.secret != nil || devices[kind] != nil || kind == "synology" || isWinRM(kind) }

extension Certificate {
    var canDeploy: Bool { data.string("env") != "staging" && !data.flag("revoked") }
    var destinations: [JSON] { data.rows("destinations") }
}

struct DeploymentsView: View {
    @EnvironmentObject var library: Library
    @State private var byServer = false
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
            Picker("Group", selection: $byServer) {
                Text("By certificate").tag(false)
                Text("By server").tag(true)
            }.labelsHidden().pickerStyle(.segmented)
            if byServer { ServerInventory(query: query) }
            else if eligible.isEmpty {
                Section("Get started") {
                    Text("Import a PFX or PEM with its private key, or request a production certificate. Staging and revoked certificates cannot be deployed.")
                    Button("New certificate…") { library.page = .request }
                }
            } else if matches.isEmpty {
                Text("No certificates or servers match your search.").foregroundStyle(.secondary)
            }
            if !byServer { ForEach(matches) { cert in DestinationSection(cert: cert) } }
        }.formStyle(.grouped).searchable(text: $query, prompt: "Find a certificate or server")
    }
}

private struct DestinationAction: Identifiable {
    let id: String
    let name: String
    let remove: Bool
    var ids: [String] = []
}

struct DestinationSection: View {
    @EnvironmentObject var library: Library
    let cert: Certificate
    @State private var editing: String?
    @State private var confirmation: DestinationAction?
    @State private var reviewing: DestinationAction?
    private var route: String { "manage/" + cert.id + "/" }

    private func confirm(_ action: DestinationAction) {
        library.perform(action.remove ? "Removing destination…" : "Deploying to " + action.name + "…") {
            if action.remove {
                try await library.api(route + "remove-destination", ["destinationId": action.id])
            } else {
                try await library.api(route + "batch", ["ids": action.ids.isEmpty ? [action.id] : action.ids])
            }
            library.notice = action.remove ? "Destination removed." : "Deployed to " + action.name + "."
        }
    }

    private func row(_ item: JSON) -> some View {
        let id = item.string("id")
        let name = [item.string("host"), item.string("target")].filter { !$0.isEmpty }.joined(separator: " · ")
        let error = item.string("error")
        return HStack(spacing: 10) {
            if !library.activeTarget.isEmpty && library.activeTarget.contains(name) {
                ProgressView().controlSize(.small)
            } else {
                Image(systemName: !error.isEmpty ? "exclamationmark.triangle.fill" : cert.health(item) == "Verified live" ? "checkmark.seal.fill" : "server.rack")
                    .foregroundStyle(cert.tint(item))
            }
            VStack(alignment: .leading, spacing: 3) {
                Text(destinationNames[item.string("kind")] ?? item.string("kind")).fontWeight(.semibold)
                Text(name).textSelection(.enabled).foregroundStyle(.secondary)
                Text(cert.health(item) + (item.string("endpoint").isEmpty ? "" : " · " + item.string("endpoint")))
                    .font(.caption.bold()).foregroundStyle(cert.tint(item))
                if let retry = item["retry"] as? JSON, let at = ISO8601DateFormatter.withMilliseconds.date(from: retry.string("at")) {
                    Text("Retry after " + at.formatted(date: .abbreviated, time: .shortened)).font(.caption)
                }
                if !error.isEmpty {
                    Text(error).foregroundStyle(.red).textSelection(.enabled)
                    Text(item.string("advice")).font(.callout)

                } else if let date = ISO8601DateFormatter.withMilliseconds.date(from: item.string("lastRun")) {
                    Text("Deployed " + date.formatted(date: .abbreviated, time: .shortened)).font(.caption).foregroundStyle(.secondary)
                }
            }
            Spacer()
            if let trace = item["timeline"] as? JSON { DeploymentTrace(trace: trace) }
            if !item.string("endpoint").isEmpty {
                Button("Verify") { verify([item]) }
            }
            Button("Edit") { editing = id }
            Button(error.isEmpty ? "Deploy now" : "Retry") { reviewing = DestinationAction(id: id, name: name, remove: false) }
                .buttonStyle(.borderedProminent)
            Button(role: .destructive) { confirmation = DestinationAction(id: id, name: name, remove: true) } label: {
                Image(systemName: "trash")
            }.help("Remove destination").accessibilityLabel("Remove destination")
        }.padding(.vertical, 5)
    }

    private func verify(_ rows: [JSON]) {
        library.perform("Verifying live certificates…") {
            try await library.api(route + "batch", ["ids": rows.map { $0.string("id") }, "verify": true])
            library.notice = "Live certificates verified."
        }
    }

    private func batch(_ rows: [JSON]) {
        let names = rows.map { [$0.string("host"), $0.string("target")].filter { !$0.isEmpty }.joined(separator: " · ") }
        reviewing = DestinationAction(id: "batch", name: names.joined(separator: "\n"), remove: false, ids: rows.map { $0.string("id") })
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
                if !cert.destinations.isEmpty {
                    DeploymentSchedule(cert: cert).id(cert.id)
                    HStack {
                        Button("Deploy all (\(cert.destinations.count))") { batch(cert.destinations) }
                        if !cert.failures.isEmpty { Button("Retry failed (\(cert.failures.count))") { batch(cert.failures) } }
                        if !cert.verifiable.isEmpty { Button("Verify all (\(cert.verifiable.count))") { verify(cert.verifiable) } }
                    }
                }
                ForEach(cert.destinations.indices, id: \.self) { index in row(cert.destinations[index]) }
                if cert.destinations.isEmpty { Text("No destinations configured.").foregroundStyle(.secondary) }
            }
        }
        .sheet(item: $reviewing) { action in
            DeploymentPreview(cert: cert, ids: action.ids.isEmpty ? [action.id] : action.ids).environmentObject(library)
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
    @State private var profileID = ""
    @State private var healthPath = ""
    @State private var endpoint = ""
    @State private var targets: [JSON] = []
    @State private var retryScript = false
    private var profile: JSON? { library.profiles.first { $0.string("id") == profileID } }

    init(cert: Certificate, initial: JSON, close: @escaping () -> Void) {
        self.cert = cert
        self.initial = initial
        self.close = close
        _profileID = State(initialValue: initial.string("profileId"))
        _healthPath = State(initialValue: initial.string("healthPath"))
        _endpoint = State(initialValue: initial.string("endpoint"))
        _retryScript = State(initialValue: initial.flag("retryScript"))
        _kind = State(initialValue: initial["kind"] as? String ?? "sftp")
        _host = State(initialValue: initial.string("host"))
        _target = State(initialValue: initial.string("target"))
    }

    private var canKeepLogin: Bool { initial.string("profileId").isEmpty && usesLogin(initial.string("kind")) && initial.string("kind") == service && initial.string("host") == host }
    private var ready: Bool {
        guard !target.isEmpty, service == "script" || !address.isEmpty else { return false }
        return !usesLogin(service) || profile != nil || ((devices[service] != nil || integrations[service]?.user == nil && integrations[service]?.secret != nil || !user.isEmpty) && !secret.isEmpty) || (canKeepLogin && user.isEmpty && secret.isEmpty)
    }
    private var service: String { profile?.string("kind") ?? kind }
    private var address: String { profile?.string("host") ?? host }
    private var input: JSON {
        ["destinationId": initial.string("id"), "kind": service, "host": address, "target": target, "user": (devices[service] != nil || (integrations[service]?.user == nil && integrations[service]?.secret != nil)) && !secret.isEmpty ? "api" : user,
         "password": secret, "profileId": profileID, "endpoint": endpoint, "healthPath": healthPath, "retryScript": retryScript]
    }
    private func save() {
        library.perform("Saving destination…") {
            try await library.api("manage/" + cert.id + "/destination", input)
            try await library.refresh()
            close()
            library.notice = "Destination saved. Use Deploy now to send the current certificate."
        }
    }

    var body: some View {
        DisclosureGroup("Setup guide · " + (destinationNames[service] ?? service)) {
            Text("1. Choose a server profile or enter a custom connection.")
            if ["tomcat","sftp","nginx","apache","docker","haproxy","qnap","traefik","unifi","iis","rds"].contains(service) {
                Text("2. Confirm the host fingerprint and key-based SSH login. Check write permissions and any required non-interactive sudo rules.")
                if service == "tomcat" { Text("Use the existing keystore under conf, its password and alias. Check keytool and both Tomcat restart scripts.") }
            } else {
                Text("2. Check the account or CLI profile and grant access to this target.")
            }
            Text("3. Test connection below. Add a TLS address to verify the live certificate, save, then rehearse before deploying.")
        }.font(.callout)
        Picker("Server profile", selection: $profileID) {
            Text("Custom connection").tag("")
            ForEach(library.profiles.indices, id: \.self) { i in
                Text(library.profiles[i].string("name")).tag(library.profiles[i].string("id"))
            }
        }.onChange(of: profileID) { _ in
            user = ""; secret = ""; target = defaultTarget(service)
            if profileID.isEmpty { host = "" }
        }
        if let profile {
            Text((destinationNames[service] ?? service) + " · " + profile.string("host")).foregroundStyle(.secondary)
        } else {
        Picker("Destination type", selection: $kind) {
            ForEach(destinationNames.keys.sorted(), id: \.self) { key in Text(destinationNames[key]!).tag(key) }
        }.onChange(of: kind) { new in
            host = ""; user = ""; secret = ""; target = defaultTarget(new)
        }
        }
        if service == "script" {
            HStack {
                FormInput("Executable", text: $target, hint: "/path/to/deploy.sh")
                Button("Choose…") { if let path = chooseFile() { target = path } }
            }
            Text("Choose a trusted executable. It runs as you and receives the certificate directory and domain.").foregroundStyle(.secondary)
        } else if let fields = integrations[service] {
            if profile == nil {
                IntegrationLogin(fields: fields, host: $host, user: $user, password: $secret, keep: canKeepLogin)
            }
            if let options = fields.choices {
                Picker(fields.target, selection: $target) {
                    ForEach(options, id: \.self) { Text($0) }
                }
            } else {
                FormInput(fields.target, text: $target, hint: fields.example)
            }
            Text(fields.note).foregroundStyle(.secondary)
        } else if let device = devices[service] {
            if profile == nil {
                FormInput(device.host, text:$host, hint:device.hint)
                FormInput(device.secret, text:$secret, hint:canKeepLogin ? "Leave blank to keep saved secret" : "Required", secure:true)
            }
            FormInput(device.target,text:$target,hint:device.example)
            Text(device.note).foregroundStyle(.secondary)
        } else if service == "azure" {
            if profile == nil { FormInput("Vault name", text: $host, hint: "my-key-vault") }
            FormInput("Certificate name", text: $target, hint: "web-certificate")
            Text("Requires a signed-in Azure CLI.").foregroundStyle(.secondary)
        } else if service == "synology" {
            if profile == nil { FormInput("DSM host", text: $host, hint: "nas.example.com:5001") }
            FormInput("Certificate description", text: $target, hint: "Existing DSM description")
            if profile == nil { FormInput("DSM username", text: $user, hint: canKeepLogin ? "Leave blank to keep login" : "Enter username") }
            if profile == nil { FormInput("DSM password", text: $secret, hint: canKeepLogin ? "Leave blank to keep login" : "Enter password", secure: true) }
        } else if isWinRM(service) {
            if profile == nil { FormInput("WinRM host", text: $host, hint: "server.example.com:5986") }
            if service == "winrm-rds" {
                Picker("Role", selection: $target) {
                    ForEach(["RDGateway", "RDWebAccess", "RDPublishing", "RDRedirector"], id: \.self) { Text($0) }
                }
            } else {
                FormInput("HTTPS binding", text: $target, hint: "www.example.com")
            }
            if profile == nil { FormInput("Windows username", text: $user, hint: canKeepLogin ? "Leave blank to keep login" : "Administrator or DOMAIN\\admin") }
            if profile == nil { FormInput("Windows password", text: $secret, hint: canKeepLogin ? "Leave blank to keep login" : "Enter password", secure: true) }
            Button("Discover targets") {
                library.perform("Reading Windows configuration…") {
                    targets = try await library.api("manage/" + cert.id + "/discover", input).rows("targets")
                    if targets.isEmpty { library.notice = "No targets found." }
                }
            }.disabled(address.isEmpty)
            .onChange(of: address + service + profileID) { _ in targets = [] }
            ForEach(targets.indices, id: \.self) { index in
                let row = targets[index]
                Button(row.string("label") + (row.flag("available") ? "" : " (ambiguous or unnamed)")) {
                    target = row.string("target")
                }.disabled(!row.flag("available"))
            }
            Text("Connects over WinRM HTTPS (default port 5986) using NTLM or Basic authentication.").foregroundStyle(.secondary)
        } else {
            if profile == nil { FormInput("SSH login", text: $host, hint: "user@server.example.com") }
            if service == "rds" {
                Picker("Role", selection: $target) {
                    ForEach(["RDGateway", "RDWebAccess", "RDPublishing", "RDRedirector"], id: \.self) { Text($0) }
                }
            } else if service == "iis" {
                FormInput("HTTPS binding", text: $target, hint: "www.example.com")
            } else {
                FormInput("Remote directory", text: $target, hint: "/etc/ssl/example.com")
            }
            Text("Requires noninteractive SSH and a trusted host key." + (["nginx", "apache"].contains(service) ? " Certify tests and reloads the web server." : "")).foregroundStyle(.secondary)
        }
        FormInput("Verify TLS at", text: $endpoint, hint: "Optional · www.example.com:443")
        FormInput("HTTPS health path", text: $healthPath, hint: "Optional · /health · requires TLS and HTTP 2xx")
        if service == "script" {
            Toggle("Allow automatic retry of this script after renewal", isOn: $retryScript)
        }
        if cert.data.string("env") != "imported" { Text("Saving enables delivery to this destination after each renewal.").foregroundStyle(.secondary) }
        HStack {
            Button("Save destination") { save() }.buttonStyle(.borderedProminent).disabled(!ready)
            Button("Test connection") {
                library.perform("Testing connection…") {
                    library.notice = try await library.api("manage/" + cert.id + "/preflight", input).string("message")
                }
            }.disabled(!ready)
            Button("Cancel", action: close)
        }
    }
}

extension ISO8601DateFormatter {
    static let withMilliseconds: ISO8601DateFormatter = {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter
    }()
}

private struct DeploymentSchedule: View {
    @EnvironmentObject var library: Library
    let cert: Certificate
    @State private var start: String
    @State private var end: String
    @State private var paused: Bool
    @State private var sequential: Bool
    @State private var confirm = false
    init(cert: Certificate) {
        self.cert = cert
        let policy = cert.data["policy"] as? JSON ?? [:]
        _start = State(initialValue: policy.string("start"))
        _end = State(initialValue: policy.string("end"))
        _paused = State(initialValue: policy.flag("paused"))
        _sequential = State(initialValue: policy.flag("sequential"))
    }
    var body: some View {
        DisclosureGroup(paused ? "Automatic deployments paused" : "Deployment schedule · " + (start.isEmpty ? "Any time" : start + " – " + end)) {
            Toggle("Pause automatic deployments and retries", isOn: $paused)
            Toggle("Deploy to one server at a time", isOn: $sequential)
            FormInput("Start", text: $start, hint: "23:00")
            FormInput("End", text: $end, hint: "05:00")
            Text("Daily, local time. Leave both blank for any time. Allow at least 15 minutes for a scheduled check. Renewal and manual deployments continue.").font(.caption)
            Button("Save schedule") {
                library.perform("Saving schedule…") {
                    try await library.api("manage/" + cert.id + "/policy", ["start": start, "end": end, "paused": paused, "sequential": sequential])
                    library.notice = "Deployment schedule saved."
                }
            }
        }
        Button("Rehearse deployment…") { confirm = true }
            .alert("Check all destinations?", isPresented: $confirm) {
                Button("Cancel", role: .cancel) {}
                Button("Rehearse") {
                    library.perform("Checking deployment…") {
                        try await library.api("manage/" + cert.id + "/batch", ["ids": cert.destinations.map { $0.string("id") }, "rehearse": true])
                        library.notice = "Rehearsal passed. No live files were replaced."
                    }
                }
            } message: {
                Text("Checks certificate files and destination access. Tomcat receives the private key over SSH for a temporary keystore import. No services restart or scripts run.")
            }
    }
}

private struct DeploymentTrace: View {
    let trace: JSON
    @State private var show = false
    var body: some View {
        Button { show = true } label: { Image(systemName: "clock.arrow.circlepath") }
            .help("Deployment timeline").accessibilityLabel("Deployment timeline")
            .popover(isPresented: $show) {
                VStack(alignment: .leading, spacing: 10) {
                    Text("Last deployment").font(.headline)
                    Text(timestamp(trace.string("at"))).foregroundStyle(.secondary)
                    let steps = trace.rows("steps")
                    ForEach(steps.indices, id: \.self) { i in
                        HStack {
                            Text(steps[i].string("label"))
                            Spacer()
                            Text(String(format: "+%.2f s", (steps[i]["elapsed"] as? Double ?? 0) / 1000)).monospacedDigit()
                        }
                    }
                }.padding().frame(width: 330)
            }
    }
}
