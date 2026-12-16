import SwiftUI

struct ServerInventory: View {
    @EnvironmentObject var library: Library
    var query = ""
    var entries: [ServerBinding] {
        library.certificates.filter(\.canDeploy).flatMap { c in
            c.destinations.map { ServerBinding(cert: c, row: $0) }
        }.filter { query.isEmpty || ($0.host + " " + $0.cert.name + " " + $0.row.string("target")).localizedCaseInsensitiveContains(query) }
    }
    var body: some View {
        let groups = Dictionary(grouping: entries, by: \.host)
        Section("Server health") {
            HStack(spacing: 20) {
                Label("\(groups.count) servers", systemImage: "server.rack")
                Label("\(entries.filter { $0.status == "Verified live" }.count) verified", systemImage: "checkmark.seal").foregroundStyle(.green)
                Label("\(entries.filter { $0.status == "Out of date" }.count) outdated", systemImage: "clock").foregroundStyle(.orange)
                Label("\(entries.filter { $0.status == "Failed" }.count) failed", systemImage: "exclamationmark.triangle").foregroundStyle(.red)
            }
            let checks = entries.filter { !$0.row.string("endpoint").isEmpty }
            if !checks.isEmpty {
                Button("Check live services (\(checks.count))") {
                    library.perform("Checking services…") {
                        var failures = [String]()
                        for entry in checks {
                            do { try await library.api("manage/" + entry.cert.id + "/batch", ["ids": [entry.row.string("id")], "verify": true]) }
                            catch { failures.append(entry.host) }
                        }
                        library.notice = failures.isEmpty ? "All selected services verified." : "Check failed for " + failures.joined(separator: ", ")
                    }
                }
            }
            if entries.isEmpty { Text("Add a destination under Deployments to see server health.").foregroundStyle(.secondary) }
        }
        ForEach(groups.keys.sorted(), id: \.self) { host in
            Section(host) {
                ForEach(groups[host] ?? []) { binding in
                    HStack {
                        VStack(alignment: .leading) {
                            Button(binding.cert.name) { library.selection = binding.cert }.buttonStyle(.link)
                            Text((destinationNames[binding.row.string("kind")] ?? "") + " · " + binding.row.string("target")).foregroundStyle(.secondary)
                            if !binding.row.string("checkedAt").isEmpty { Text("Checked " + timestamp(binding.row.string("checkedAt"))).font(.caption) }
                            if !binding.row.string("advice").isEmpty { Text(binding.row.string("advice")).font(.callout) }
                            if !binding.row.string("error").isEmpty { Text(binding.row.string("error")).foregroundStyle(.red) }
                        }
                        Spacer()
                        Text(binding.status).foregroundStyle(binding.cert.tint(binding.row))
                        Button("Test") {
                            library.perform("Checking server…") {
                                var input = binding.row
                                input["destinationId"] = binding.row.string("id")
                                library.notice = try await library.api("manage/" + binding.cert.id + "/preflight", input).string("message")
                            }
                        }
                    }
                }
            }
        }
    }
}

struct ServerBinding: Identifiable {
    let cert: Certificate
    let row: JSON
    var host: String { row.string("host").isEmpty ? "Local scripts" : row.string("host") }
    var status: String { cert.health(row) }
    var id: String { cert.id + "/" + row.string("id") }
}

struct ServersView: View {
    @EnvironmentObject var library: Library
    @State private var editing: String?
    @State private var query = ""
    @State private var remove = ""
    var body: some View {
        Form {
            Section("Reusable profiles") {
                Text("Save a server once. Choose the profile in Deployments and set the path or binding for each certificate. SSH uses your Mac’s SSH configuration.").foregroundStyle(.secondary)
                ForEach(library.profiles.indices, id: \.self) { i in
                    let p = library.profiles[i]
                    HStack {
                        Text(p.string("name")).bold()
                        Text((destinationNames[p.string("kind")] ?? "") + " · " + p.string("host")).foregroundStyle(.secondary)
                        Spacer()
                        Button("Edit") { editing = p.string("id") }
                        Button("Remove", role: .destructive) { remove = p.string("id") }
                    }
                }
                if editing == nil { Button("New server profile…") { editing = "" }.buttonStyle(.borderedProminent) }
            }
            if let editing {
                ProfileEditor(initial: library.profiles.first { $0.string("id") == editing } ?? [:]) { self.editing = nil }.id(editing)
            }
            ServerInventory(query: query)
        }
        .formStyle(.grouped).searchable(text: $query, prompt: "Find server bindings")
        .alert("Remove server profile?", isPresented: Binding(get: { !remove.isEmpty }, set: { if !$0 { remove = "" } })) {
            Button("Remove", role: .destructive) {
                let id = remove
                library.perform("Removing…") { try await library.api("profiles", ["id": id, "remove": true]); editing = nil }
            }
            Button("Cancel", role: .cancel) {}
        }
    }
}

private struct ProfileEditor: View {
    @EnvironmentObject var library: Library
    let initial: JSON
    let close: () -> Void
    @State private var name = ""
    @State private var kind = "sftp"
    @State private var host = ""
    @State private var user = ""
    @State private var password = ""
    var body: some View {
        Section(initial.isEmpty ? "New profile" : "Edit profile") {
            FormInput("Profile name", text: $name, hint: "Production web server")
            Picker("Service", selection: $kind) {
                ForEach(destinationNames.keys.filter { $0 != "script" }.sorted(), id: \.self) { key in Text(destinationNames[key]!).tag(key) }
            }.disabled(!initial.isEmpty).onChange(of:kind) { _ in user = ""; password = "" }
            if let fields = integrations[kind] {
                IntegrationLogin(fields: fields, host: $host, user: $user, password: $password, keep: !initial.isEmpty, fixedHost: !initial.isEmpty)
                Text(fields.note).foregroundStyle(.secondary)
            } else if let device = devices[kind] {
                FormInput(device.host,text:$host,hint:device.hint).disabled(!initial.isEmpty)
                FormInput(device.secret,text:$password,hint:initial.isEmpty ? "Required" : "Leave blank to keep saved secret",secure:true)
                Text(device.note).foregroundStyle(.secondary)
            } else {
            FormInput(kind == "azure" ? "Vault name" : kind == "synology" ? "DSM host" : isWinRM(kind) ? "WinRM host" : "SSH login", text: $host,
                      hint: kind == "azure" ? "my-vault" : kind == "synology" ? "nas.example.com:5001" : isWinRM(kind) ? "server.example.com:5986" : "admin@server.example.com").disabled(!initial.isEmpty)
            if usesLogin(kind) {
                FormInput("Username", text: $user, hint: isWinRM(kind) ? "Administrator or DOMAIN\\admin" : "DSM user")
                FormInput("Password", text: $password, hint: isWinRM(kind) ? "Windows password" : "DSM password", secure: true)
                Text("Credentials are shared by linked certificates. Leave both fields empty to keep saved credentials.").foregroundStyle(.secondary)
            }
            }
            if !initial.isEmpty { Text("For a different host or service, create a new profile.").foregroundStyle(.secondary) }
            HStack {
                Button("Save profile") {
                    library.perform("Saving server…") {
                        try await library.api("profiles", ["id": initial.string("id"), "name": name, "host": host, "kind": kind, "user": (devices[kind] != nil || kind == "rest") && !password.isEmpty ? "api" : user, "password": password])
                        close()
                        library.notice = "Server profile saved."
                    }
                }.buttonStyle(.borderedProminent).disabled(host.isEmpty || name.isEmpty)
                Button("Cancel", action: close)
            }
        }.onAppear {
            name = initial.string("name"); host = initial.string("host")
            if !initial.isEmpty { kind = initial.string("kind") }
        }
    }
}
