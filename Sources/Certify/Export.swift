import SwiftUI

extension Certificate {
    /// Folder name on disk, which is already safe for wildcards.
    var fileName: String { data.string("outDir").isEmpty ? "certificate" : directory.lastPathComponent }
}

/// Saves a dashboard certificate in any format offered by Certificate tools.
struct ExportSheet: View {
    @EnvironmentObject var library: Library
    @Environment(\.dismiss) var dismiss
    let cert: Certificate
    @State private var format = "pfx"
    @State private var password = ""
    @State private var includeKey = false
    private let hints = [
        "pfx": "Certificate, chain and private key for Windows, IIS and RDS.",
        "pem": "Certificate and chain as text for Linux, nginx and Apache.",
        "der": "The certificate only, in binary form.",
        "cer": "The certificate only, in binary form with a Windows file extension."]

    private func save() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = cert.fileName + "." + format
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let body: JSON = ["action": format, "certificateId": cert.id, "output": url.path,
                          "exportPassword": format == "pfx" ? password : "", "includeKey": format == "pem" && includeKey]
        // Close first so an error can be shown by the main window.
        dismiss()
        library.perform("Exporting…") {
            library.notice = try await library.api("tools", body).string("message")
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section("Export " + cert.name) {
                    Picker("Format", selection: $format) {
                        Text("Windows PFX").tag("pfx")
                        Text("PEM").tag("pem")
                        Text("DER").tag("der")
                        Text("CER").tag("cer")
                    }
                    Text(hints[format] ?? "").foregroundStyle(.secondary)
                    if format == "pfx" { FormInput("Export password", text: $password, hint: "Create a password for the PFX", secure: true) }
                    if format == "pem" { Toggle("Include unencrypted private key", isOn: $includeKey) }
                }
            }.formStyle(.grouped)
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Export…") { save() }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
                    .disabled(library.busy || (format == "pfx" && password.isEmpty))
            }.padding(16)
        }.frame(width: 500, height: 290)
    }
}
