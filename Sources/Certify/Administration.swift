import SwiftUI

extension Certificate {
    var expiry: Date? { parsedExpiry }
    var failures: [JSON] { destinations.filter { !$0.string("error").isEmpty } }
    var verifiable: [JSON] { destinations.filter { !$0.string("endpoint").isEmpty } }

    func health(_ d: JSON) -> String {
        if (d["retry"] as? JSON)?.flag("queued") == true { return "Queued" }
        if !d.string("error").isEmpty { return "Failed" }
        let fingerprint = data.string("fingerprint")
        if fingerprint.isEmpty { return "Missing files" }
        if d.string("verified") == fingerprint { return "Verified live" }
        if d.string("fingerprint") == fingerprint { return "Deployed" }
        return d.string("lastRun").isEmpty ? "Not deployed" : "Out of date"
    }

    func tint(_ d: JSON) -> Color {
        switch health(d) {
        case "Failed", "Missing files": return .red
        case "Verified live": return .green
        case "Deployed": return .blue
        case "Out of date": return .orange
        default: return .secondary
        }
    }
}

struct ExpiryCalendar: View {
    @EnvironmentObject var library: Library
    @State private var month = Date()
    @State private var selected: Date?
    private let cal = Calendar.current
    private var start: Date { cal.dateInterval(of: .month, for: month)!.start }
    private var offset: Int { (cal.component(.weekday, from: start) - cal.firstWeekday + 7) % 7 }
    private var count: Int { cal.range(of: .day, in: .month, for: start)!.count }
    private struct Event: Identifiable {
        let cert: Certificate
        let date: Date
        let label: String
        let id: String
        var tint: Color { label == "Expires" ? cert.color : .accentColor }
    }
    private var monthEvents: [Event] {
        var events = [Event]()
        let parser = ISO8601DateFormatter.withMilliseconds
        for cert in library.certificates {
            for (index,item) in cert.data.rows("calendar").enumerated() {
                guard let date = parser.date(from: item.string("at")), cal.isDate(date, equalTo: start, toGranularity: .month) else { continue }
                events.append(Event(cert: cert, date: date, label: item.string("label"), id: cert.id + String(index)))
            }
        }
        return events.sorted { $0.date < $1.date }
    }
    private func move(_ by: Int) {
        month = cal.date(byAdding: .month, value: by, to: start) ?? Date()
        selected = nil
    }
    private func dayCell(_ day: Int, _ events: [Event]) -> some View {
        let date = cal.date(byAdding: .day, value: day - 1, to: start)!
        let matching = events.filter { cal.isDate($0.date, inSameDayAs: date) }
        let active = selected == date
        return Button { selected = active ? nil : date } label: {
            VStack(alignment: .leading, spacing: 5) {
                Text(String(day)).fontWeight(cal.isDateInToday(date) ? .heavy : .medium)
                    .foregroundStyle(cal.isDateInToday(date) ? Color.accentColor : Color.primary)
                if let event = matching.first {
                    Text(matching.count == 1 ? event.label : "\(matching.count) events")
                        .lineLimit(1).font(.caption.bold()).foregroundStyle(event.tint)
                }
            }
            .padding(8).frame(maxWidth: .infinity, minHeight: 56, alignment: .topLeading)
            .background(active ? Color.accentColor.opacity(0.19) : Color.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 7))
        }.buttonStyle(.plain)
    }
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack {
                    Text(month.formatted(.dateTime.month(.wide).year())).font(.title.bold())
                    Spacer()
                    Button("Today") { month = Date(); selected = nil }
                    Button { move(-1) } label: { Image(systemName: "chevron.left") }.help("Previous month")
                    Button { move(1) } label: { Image(systemName: "chevron.right") }.help("Next month")
                }
                let events = monthEvents
                Text("Renewals and deployments are estimates in local time. Paused deployments have no scheduled date.").font(.caption).foregroundStyle(.secondary)
                LazyVGrid(columns: Array(repeating: GridItem(.flexible()), count: 7)) {
                    ForEach(0..<7, id: \.self) { i in
                        Text(cal.shortWeekdaySymbols[(cal.firstWeekday - 1 + i) % 7]).foregroundStyle(.secondary)
                    }
                    ForEach(0..<offset, id: \.self) { _ in Color.clear.frame(height: 1) }
                    ForEach(1..<(count + 1), id: \.self) { day in dayCell(day, events) }
                }
                Divider()
                Text(selected == nil ? "This month" : "Selected day").font(.headline)
                let visible = events.filter { selected == nil || cal.isDate($0.date, inSameDayAs: selected!) }
                if visible.isEmpty { Text("No events in this period.").foregroundStyle(.secondary) }
                ForEach(visible) { event in
                    Button { library.selection = event.cert } label: {
                        HStack {
                            Text(event.label).foregroundStyle(event.tint)
                            Text(event.cert.name).bold()
                            Spacer()
                            Text(event.date.formatted(date: .abbreviated, time: .shortened))
                            Image(systemName: "chevron.right")
                        }.contentShape(Rectangle())
                    }.buttonStyle(.plain)
                }
            }.padding(24)
        }
    }
}

struct ActivityView: View {
    @EnvironmentObject var library: Library
    @State private var query = ""
    @State private var failures = false
    var body: some View {
        VStack(alignment: .leading) {
            HStack {
                Toggle("Failures only", isOn: $failures)
                Spacer()
                Button("Refresh") { library.perform("Refreshing activity…") {} }
            }
            let events = library.events.filter { event in
                (!failures || !event.string("error").isEmpty) && (query.isEmpty || event.pretty.localizedCaseInsensitiveContains(query))
            }
            if events.isEmpty { Text("No matching activity.").foregroundStyle(.secondary).padding() }
            List(events.indices, id: \.self) { i in
                let event = events[i]
                HStack(alignment: .top) {
                    Image(systemName: event.string("error").isEmpty ? "clock" : "exclamationmark.triangle.fill")
                        .foregroundStyle(event.string("error").isEmpty ? Color.secondary : Color.red)
                    VStack(alignment: .leading, spacing: 4) {
                        HStack {
                            Text(event.string("action")).bold()
                            Spacer()
                            Text(event.string("at")).font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                        }
                        if !event.string("domain").isEmpty { Text(event.string("domain")) }
                        if !event.string("detail").isEmpty { Text(event.string("detail")).foregroundStyle(.secondary) }
                        if !event.string("error").isEmpty { Text(event.string("error")).foregroundStyle(.red) }
                    }.textSelection(.enabled)
                }.padding(.vertical, 6)
            }
        }.padding(20).searchable(text: $query, prompt: "Domain, operation or error")
    }
}

struct PreferencesView: View {
    @EnvironmentObject var library: Library
    @State private var time = Date()
    @State private var reminders = ""
    @State private var zerosslKid = ""
    @State private var zerosslHmac = ""
    @State private var restore = ""
    @State private var confirm = false
    private var clock: DateFormatter {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "HH:mm"
        return f
    }
    func load() {
        time = clock.date(from: library.schedule.string("time")) ?? Date()
        reminders = (library.schedule["reminders"] as? [Int] ?? []).map(String.init).joined(separator: ", ")
    }
    func save(_ body: JSON, message: String) {
        library.perform("Updating settings…") {
            try await library.api("settings", body)
            try await library.refresh()
            load()
            library.notice = message
        }
    }
    var body: some View {
        Form {
            ArchiveSettings()
            Section("Renewal and monitoring") {
                DatePicker("Daily check, local time", selection: $time, displayedComponents: .hourAndMinute)
                FormInput("Default reminders", text: $reminders, hint: "30, 14, 7, 1")
                Text("Days before expiry for new certificates. Leave blank to disable. Change individual reminders under Automation. Failed tasks are checked every 15 minutes.").foregroundStyle(.secondary)
                Button("Save schedule") { save(["action": "schedule", "time": clock.string(from: time), "reminders": reminders], message: "Schedule saved.") }.buttonStyle(.borderedProminent)
                if !library.scheduler.isEmpty { Text(library.scheduler).foregroundStyle(.red) }
            }
            Section("ZeroSSL ACME credentials") {
                Text(library.zerosslConfigured ? "ZeroSSL EAB credentials are saved in Keychain. Enter new values to replace them." : "Generate EAB credentials in your ZeroSSL dashboard under Developer → EAB Credentials for ACME Clients.").foregroundStyle(.secondary)
                FormInput("EAB KID", text: $zerosslKid, hint: "ZeroSSL EAB KID")
                FormInput("EAB HMAC Key", text: $zerosslHmac, hint: "ZeroSSL EAB HMAC Key", secure: true)
                HStack {
                    Button("Save ZeroSSL credentials") {
                        save(["action": "zerossl", "kid": zerosslKid, "hmacKey": zerosslHmac], message: "ZeroSSL EAB credentials saved.")
                        zerosslKid = ""; zerosslHmac = ""
                    }.buttonStyle(.borderedProminent).disabled(zerosslKid.isEmpty || zerosslHmac.isEmpty)
                    if library.zerosslConfigured {
                        Button("Clear", role: .destructive) { save(["action": "zerossl", "clear": true], message: "ZeroSSL credentials cleared.") }
                    }
                }
            }
            Section("Settings backup") {
                Text("Back up certificate references, history, provider settings, destinations, profiles and the schedule. Keep the backup private. Certificate files, private keys and Keychain secrets stay on this Mac.")
                Text("Restore accepts only an unchanged backup from this installation. It replaces settings and can reactivate automatic deployments and scripts.").foregroundStyle(.secondary)
                HStack {
                    Button("Back up settings…") {
                        let panel = NSSavePanel()
                        panel.nameFieldStringValue = "Certify-settings.json"
                        if panel.runModal() == .OK, let url = panel.url {
                            save(["action": "backup", "file": url.path], message: "Saved settings to " + url.path)
                        }
                    }
                    Button("Restore…") { if let file = chooseFile() { restore = file; confirm = true } }
                }
            }
            Section("Inventory") {
                Button("Export CSV…") { library.exportInventory() }
                Text("Includes domains, expiration dates, destinations and verification status.").foregroundStyle(.secondary)
            }
        }.formStyle(.grouped).onAppear { load() }
        .alert("Replace current settings?", isPresented: $confirm) {
            Button("Restore", role: .destructive) { save(["action": "restore", "file": restore], message: "Settings restored. Review credentials and server paths.") }
            Button("Cancel", role: .cancel) {}
        } message: { Text("Restore from \(restore)? A copy of current settings will be saved first. Previously configured scripts and deployments may run on the next renewal.") }
    }
}

extension Library {
    func exportInventory() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "Certify-inventory.csv"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        var lines = ["Domains,Environment,Expires,Renewal,Server,Type,Target,Status,TLS endpoint,Last deployment"]
        func quote(_ text: String) -> String {
            let safe = "=+-@".contains(text.trimmingCharacters(in: .whitespacesAndNewlines).prefix(1)) && !text.isEmpty ? "'" + text : text
            return "\"" + safe.replacingOccurrences(of: "\"", with: "\"\"") + "\""
        }
        for cert in certificates {
            for d in cert.destinations.isEmpty ? [JSON()] : cert.destinations {
                let values = [cert.domains.joined(separator: " "), cert.data.string("env"), cert.data.string("notAfter"),
                              cert.data.flag("autoRenew") ? "Automatic" : "Manual", d.string("host"), d.string("kind"),
                              d.string("target"), d.isEmpty ? cert.status : cert.health(d), d.string("endpoint"), d.string("lastRun")]
                lines.append(values.map(quote).joined(separator: ","))
            }
        }
        do { try lines.joined(separator: "\r\n").write(to: url, atomically: true, encoding: .utf8); notice = "Inventory exported." }
        catch { self.error = error.localizedDescription }
    }
}
