import SwiftUI

struct DeviceFields {
    let host, hint, target, example, secret, note: String
}
let devices: [String: DeviceFields] = [
    "cloudflare": .init(host:"Zone ID", hint:"32-character zone ID", target:"Custom certificate ID", example:"32-character certificate ID", secret:"Cloudflare API token", note:"Updates an existing custom edge certificate."),
    "fortigate": .init(host:"FortiGate host", hint:"firewall.example.com:443", target:"Local certificate name", example:"office-web", secret:"FortiGate API token", note:"Imports a global certificate. Existing objects are never deleted. Assign the new certificate to services on the device."),
    "pfsense": .init(host:"pfSense host", hint:"gateway.example.com", target:"Certificate reference ID", example:"Existing server certificate refid", secret:"REST API key", note:"Requires the pfSense REST API v2 package. Reload affected services on the device."),
    "unifi": .init(host:"SSH login", hint:"admin@controller.example.com", target:"Keystore path", example:"/var/lib/unifi/keystore", secret:"Keystore password", note:"Self-hosted Linux Network Server only. Requires Java keytool, RSA and permission to restart the unifi service.")
]

struct TeamView: View {
    @State private var tab = 0
    var body: some View {
        VStack(spacing: 0) {
            Picker("Workspace", selection: $tab) {
                Text("Server fleet").tag(0)
                Text("Microsoft AD CS").tag(1)
                Text("Team access").tag(2)
                Text("Deployment audit").tag(3)
            }.labelsHidden().pickerStyle(.segmented).padding()
            Form {
                switch tab {
                case 0: FleetView()
                case 1: EnrollmentView()
                case 2: AccessView()
                default: AuditView()
                }
            }.formStyle(.grouped)
        }
    }
}

private struct FleetView: View {
    @EnvironmentObject var library: Library
    @State private var selected = Set<String>()
    @State private var review: [JSON] = []
    @State private var confirm = false
    private var rows: [JSON] { library.team.rows("rows") }
    private var chosen: [JSON] { rows.filter { selected.contains($0.string("id")) } }
    private var checks: [JSON] { chosen.filter { !$0.string("endpoint").isEmpty } }
    private func run(_ mode: String, _ items: [JSON]) {
        let ids = items.map { $0.string("id") }
        library.perform("Processing servers…") {
            library.notice = try await library.api("team/batch", ["mode":mode, "ids":ids]).string("message")
            selected.removeAll()
        }
    }
    var body: some View {
        Section("Manage servers · \(chosen.count) selected") {
            HStack {
                Button(chosen.count == rows.count ? "Clear selection" : "Select all") {
                    selected = chosen.count == rows.count ? [] : Set(rows.map { $0.string("id") })
                }
                Button("Failed or outdated") {
                    selected = Set(rows.filter { ["Failed","Out of date"].contains($0.string("status")) }.map { $0.string("id") })
                }
                Spacer()
                Button("Test connections") { run("check",chosen) }.disabled(chosen.isEmpty)
                Button("Verify TLS (\(checks.count))") { run("verify", checks) }.disabled(checks.isEmpty)
            }
            if rows.isEmpty { Text("Add a destination in Deployments to manage it here.").foregroundStyle(.secondary) }
            ForEach(rows.indices,id: \.self) { i in
                let row = rows[i]
                let id = row.string("id")
                HStack {
                    Toggle(isOn: Binding(get: { selected.contains(id) }, set: { value in
                        if value { selected.insert(id) } else { selected.remove(id) }
                    })) {
                        VStack(alignment: .leading,spacing: 4) {
                            Text(row.string("domain")).bold()
                            Text([destinationNames[row.string("kind")] ?? "",row.string("host"),row.string("target")].joined(separator: " · ")).foregroundStyle(.secondary)
                        }
                    }.toggleStyle(.checkbox)
                    Spacer()
                    Text(row.string("status")).foregroundStyle(row.string("status") == "Failed" ? Color.red : .secondary)
                }
            }
            Button("Review deployment…") { review = chosen; confirm = true }
                .buttonStyle(.borderedProminent).disabled(chosen.isEmpty)
        }.sheet(isPresented: $confirm) {
            VStack(alignment: .leading,spacing: 16) {
                Text("Send certificates and private keys?").font(.title2.bold())
                Text("Configured scripts and service restarts will run.")
                List(review.indices,id: \.self) { i in
                    let row = review[i]
                    Text(row.string("domain") + " → " + row.string("host") + " · " + row.string("target"))
                }
                HStack {
                    Button("Cancel") { confirm = false }
                    Spacer()
                    Button("Deploy to \(review.count)", role: .destructive) { confirm = false; run("deploy",review) }
                }
            }.padding(22).frame(width:520,height:370)
        }
    }
}

private struct EnrollmentView: View {
    @EnvironmentObject var library: Library
    @State private var host = ""
    @State private var ca = ""
    @State private var template = "WebServer"
    @State private var domains = ""
    @State private var user = ""
    @State private var password = ""
    @State private var renew = true
    @State private var confirm = false
    @State private var discard = ""
    private var pending: [JSON] { library.team.rows("pending") }
    private func submit(_ id: String = "", remove: Bool = false) {
        let data: JSON = ["id":id,"discard":remove,"host":host,"ca":ca,"template":template,
                          "domains":domains,"user":user,"password":remove ? "" : password,"autoRenew":!remove && renew]
        password = ""
        library.perform("Updating AD CS request…") {
            library.notice = try await library.api("team/enroll",data).string("message")
        }
    }
    var body: some View {
        Section("Request an internal certificate") {
            Text("Connect directly to the issuing CA over WinRM HTTPS. The RSA key stays on this Mac. Use a server template that accepts DNS names in the request.").foregroundStyle(.secondary)
            FormInput("CA server",text:$host,hint:"ca.example.com:5986")
            FormInput("CA common name",text:$ca,hint:"Contoso Issuing CA")
            FormInput("Template short name",text:$template,hint:"WebServer")
            FormInput("DNS names",text:$domains,hint:"app.example.com, internal.example.com")
        }
        Section("Windows credentials for submission or retrieval") {
            FormInput("Windows username",text:$user,hint:"user@example.com")
            FormInput("Password",text:$password,hint:renew ? "Stored in the Keychain for renewal" : "Used once",secure:true)
            Toggle("Renew automatically",isOn:$renew)
            Text(renew ? "Certify stores this login in the Keychain and requests a replacement when a third of the lifetime remains." : "You'll request a replacement yourself before expiry.")
                .font(.callout).foregroundStyle(.secondary)
            Button("Review request…") { confirm = true }.buttonStyle(.borderedProminent)
                .disabled([user,password,host,ca,template,domains].contains(""))
                .alert("Submit to Microsoft AD CS?",isPresented:$confirm) {
                    Button("Cancel",role:.cancel) {}
                    Button("Submit") { submit() }
                } message: { Text(domains + " → " + host + " · " + ca + " · " + template) }
        }
        Section("Pending approval") {
            if pending.isEmpty { Text("No pending requests.").foregroundStyle(.secondary) }
            ForEach(pending.indices,id: \.self) { i in
                let p = pending[i]
                HStack {
                    Text((p["names"] as? [String] ?? []).joined(separator:", ") + " · " + p.string("host") + " · #\(p["requestId"] as? Int ?? 0)")
                    Spacer()
                    Button("Retrieve") { submit(p.string("id")) }.disabled(user.isEmpty || password.isEmpty)
                    Button("Discard…") { discard = p.string("id") }
                }
            }
        }.alert("Discard the pending private key?",isPresented:Binding(get:{!discard.isEmpty},set:{if !$0 {discard=""}})) {
            Button("Cancel",role:.cancel) {}
            Button("Discard",role:.destructive) { submit(discard,remove:true) }
        } message: { Text("The CA request will stay in place.") }
    }
}

private struct AccessView: View {
    @EnvironmentObject var library: Library
    @State private var address = "127.0.0.1"
    @State private var hostname = ""
    @State private var port = "8443"
    @State private var id = ""
    @State private var name = ""
    @State private var role = "Viewer"
    @State private var token = ""
    @State private var revoke = ""
    private var members: [JSON] { library.team.rows("members") }
    private var url: String { library.team.string("url") }
    var body: some View {
        Section("HTTPS dashboard") {
            Text("Available while Certify runs. Point DNS at the selected interface and use a trusted certificate for that name. Restart sharing after certificate rotation.").foregroundStyle(.secondary)
            if url.isEmpty {
                Picker("Listen on",selection:$address) {
                    ForEach(library.team["addresses"] as? [String] ?? ["127.0.0.1"],id:\.self) { Text($0) }
                }
                FormInput("Dashboard DNS name",text:$hostname,hint:"certify.example.com")
                FormInput("Port",text:$port,hint:"8443")
                Picker("TLS certificate",selection:$id) {
                    Text("Choose certificate").tag("")
                    ForEach(library.certificates.filter(\.canDeploy)) { c in
                        Text(c.name + " · " + String(c.data.string("notAfter").prefix(10))).tag(c.id)
                    }
                }
                Button("Start HTTPS dashboard") {
                    library.perform("Starting dashboard…") {
                        try await library.api("team/share",["address":address,"hostname":hostname,"id":id,"port":port])
                    }
                }.disabled(hostname.isEmpty || id.isEmpty).buttonStyle(.borderedProminent)
            } else {
                Text(url).textSelection(.enabled)
                Button("Stop sharing") { library.perform("Stopping…") { try await library.api("team/share",["stop":true]) } }
            }
        }
        Section("Team members") {
            Text("Viewers see certificate and server status. Operators can also verify configured TLS endpoints. Only this desktop can deploy or manage access. Tokens expire after 30 days.").foregroundStyle(.secondary)
            FormInput("Member name",text:$name,hint:"Name or email")
            Picker("Permission",selection:$role) { Text("Viewer").tag("Viewer"); Text("Operator").tag("Operator") }
            Button("Create token") {
                library.perform("Creating access…") {
                    token = try await library.api("team/member",["name":name,"role":role]).string("token")
                    name = ""
                }
            }.disabled(name.isEmpty)
            ForEach(members.indices,id:\.self) { i in
                let m = members[i]
                HStack {
                    Text(m.string("name") + " · " + m.string("role") + " · Expires " + String(m.string("expires").prefix(10)))
                    Spacer()
                    Button("Revoke") { revoke = m.string("id") }
                }
            }
        }.alert("Revoke dashboard access?", isPresented:Binding(get:{!revoke.isEmpty},set:{if !$0 {revoke=""}})) {
            Button("Cancel",role:.cancel) {}
            Button("Revoke",role:.destructive) {
                let memberID = revoke
                library.perform("Revoking…") { try await library.api("team/member",["remove":true,"id":memberID]) }
            }
        }.sheet(isPresented:Binding(get:{!token.isEmpty},set:{if !$0 {token=""}})) {
            VStack(alignment:.leading,spacing:16) {
                Text("Copy this token now").font(.title2.bold())
                Text("Shown once. Share privately with this member.")
                Text(token).font(.body.monospaced()).textSelection(.enabled)
                Button("Done") {token=""}
            }.padding(24)
        }
    }
}

private struct AuditView: View {
    @EnvironmentObject var library: Library
    @State private var events: [JSON] = []
    private func load() async {
        do { events = try await library.api("team/events").rows("events") }
        catch { if !Task.isCancelled { library.error = error.localizedDescription } }
    }
    var body: some View {
        Section("Deployment audit") {
            Text("Latest 100 events. Export checks the links and hashes in the full local history.").foregroundStyle(.secondary)
            HStack {
                Button("Refresh") { Task { await load() } }
                Button("Verify and export all…") {
                    let panel = NSSavePanel()
                    panel.nameFieldStringValue = "certify-audit-\(Int(Date().timeIntervalSince1970)).jsonl"
                    guard panel.runModal() == .OK, let file = panel.url?.path else { return }
                    library.perform("Checking history…") { library.notice = try await library.api("team/export",["file":file]).string("message") }
                }
            }
            if events.isEmpty { Text("No deployments recorded yet.") }
            ForEach(events.indices,id:\.self) { i in
                let e = events[i]
                VStack(alignment:.leading,spacing:5) {
                    Text([e.string("domain"),e.string("action"),e.string("result")].joined(separator:" · ")).bold()
                    Text(e.string("host") + " · " + e.string("target"))
                    Text([e.string("at"),e.string("actor"),e.string("source")].joined(separator:" · ")).foregroundStyle(.secondary)
                    Text(e.string("fingerprint")).font(.caption.monospaced()).textSelection(.enabled)
                    if !e.string("error").isEmpty { Text(e.string("error")).foregroundStyle(.red) }
                }
            }
        }.task { await load() }
    }
}
