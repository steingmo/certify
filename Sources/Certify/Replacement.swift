import SwiftUI

struct ReplacementForm: View {
    @EnvironmentObject var library: Library
    let cert: Certificate
    @State private var file = ""
    @State private var key = ""
    @State private var password = ""
    @State private var preview: JSON = [:]
    @State private var accept = false
    @State private var confirm = false
    @State private var replaced = false
    private var old: JSON { preview["current"] as? JSON ?? [:] }
    private var new: JSON { preview["replacement"] as? JSON ?? [:] }
    private var removed: [String] { preview["removed"] as? [String] ?? [] }
    private func reset() { preview = [:]; accept = false; replaced = false }

    private func submit(apply: Bool) {
        library.perform(apply ? "Replacing certificate…" : "Comparing certificates…") {
            let result = try await library.api("manage/" + cert.id + "/replacement",
                ["file": file, "keyFile": key, "password": password, "apply": apply, "acceptRemoved": accept,
                 "before": old.string("fingerprint"), "after": new.string("fingerprint")])
            if apply {
                password = ""; preview = [:]; replaced = true
                library.notice = "Replacement saved. Servers have not been changed."
            } else { preview = result }
        }
    }

    var body: some View {
        Section("Replace " + cert.name) {
            Text("Keep destinations, monitoring and history. Import a matching key with the new certificate. The previous files will be backed up.").foregroundStyle(.secondary)
            HStack {
                FormInput("Certificate", text: $file, hint: "Drop a PFX or PEM here")
                Button("Choose…") { if let path = chooseFile() { file = path } }
            }
            .dropDestination(for: URL.self) { urls, _ in
                guard let url = urls.first, url.isFileURL else { return false }
                file = url.path; key = ""; password = ""
                return true
            }
            HStack {
                FormInput("Private key", text: $key, hint: "Optional separate PEM")
                Button("Choose…") { if let path = chooseFile() { key = path } }
            }
            FormInput("Password", text: $password, hint: "Password for encrypted files", secure: true)
            Button("Compare certificates") { submit(apply: false) }.disabled(file.isEmpty)
        }
        .onChange(of: file) { _ in reset(); password = ""; key = "" }
        .onChange(of: key) { _ in reset() }
        if !preview.isEmpty {
            Section("Review changes") {
                Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 10) {
                    GridRow { Text(""); Text("Current").bold(); Text("Replacement").bold() }
                    ForEach(["issuer", "validUntil", "names", "serial", "fingerprint"], id: \.self) { field in
                        GridRow {
                            Text(field == "validUntil" ? "Expires" : field.capitalized).foregroundStyle(.secondary)
                            Text(old.string(field))
                            Text(new.string(field))
                        }
                    }
                }.font(.callout).textSelection(.enabled)
                if !removed.isEmpty {
                    Toggle("I understand these names will lose coverage: " + removed.joined(separator: ", "), isOn: $accept).foregroundStyle(.orange)
                }
                Button("Replace certificate…") { confirm = true }.buttonStyle(.borderedProminent)
                    .disabled(!removed.isEmpty && !accept)
                    .alert("Replace \(cert.name)?", isPresented: $confirm) {
                        Button("Replace", role: .destructive) { submit(apply: true) }
                        Button("Cancel", role: .cancel) {}
                    } message: { Text("This updates the local certificate and key. Deploy separately after reviewing your servers.") }
            }
        }
        if replaced { DestinationSection(cert: cert) }
    }
}
