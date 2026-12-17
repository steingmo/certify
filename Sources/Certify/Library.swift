import SwiftUI

typealias JSON = [String: Any]

extension Dictionary where Key == String, Value == Any {
    func string(_ key: String) -> String { self[key] as? String ?? "" }
    func flag(_ key: String) -> Bool { self[key] as? Bool ?? false }
    func rows(_ key: String) -> [JSON] { self[key] as? [JSON] ?? [] }
    var pretty: String {
        let labels = ["validFrom": "Valid from", "validUntil": "Valid until", "keyMatch": "Key match", "names": "DNS names"]
        return keys.sorted().map { "\(labels[$0] ?? $0.capitalized)    \(self[$0]!)" }.joined(separator: "\n")
    }
}

struct Certificate: Identifiable {
    let data: JSON
    let parsedExpiry: Date?
    init(data: JSON) {
        self.data = data
        self.parsedExpiry = ISO8601DateFormatter.withMilliseconds.date(from: data.string("notAfter"))
    }
    var id: String { data.string("id") }
    var domains: [String] { data["domains"] as? [String] ?? [] }
    var name: String { domains.first ?? "Unknown" }
    var directory: URL { URL(fileURLWithPath: data.string("outDir")) }
    var issues: [String] {
        ["lastError", "exportError", "deploymentError", "monitorError"].compactMap { key in
            let value = data.string(key)
            return value.isEmpty ? nil : value
        }
    }
    var days: Int? {
        parsedExpiry.map { Int(ceil($0.timeIntervalSinceNow / 86400)) }
    }
    var status: String {
        if data.flag("revoked") { return "Revoked" }
        guard let days else { return "Missing" }
        if days <= 0 { return "Expired" }
        if !issues.isEmpty { return "Check failed" }
        if days <= 7 { return "Critical" }
        if destinations.contains(where: { health($0) == "Out of date" }) { return "Out of date" }
        if data.flag("due") || days <= (data["warnDays"] as? Int ?? 0) { return "Due soon" }
        return "Healthy"
    }
    var color: Color { status == "Healthy" ? .green : ["Due soon", "Out of date"].contains(status) ? .orange : .red }
}

enum Page: String, CaseIterable {
    case team = "Team & fleet"
    case health = "Action center"
    case dashboard = "Certificates", request = "New certificate", deployments = "Deployments", providers = "DNS providers"
    case servers = "Servers", calendar = "Renewal calendar", activity = "Activity", preferences = "Settings"
    case tools = "Certificate tools", alerts = "Notifications"
    var icon: String {
        switch self {
        case .team: return "person.2"
        case .health: return "heart.text.square"
        case .dashboard: return "checkmark.seal"
        case .request: return "plus.circle"
        case .deployments: return "server.rack"
        case .providers: return "network"
        case .servers: return "externaldrive.connected.to.line.below"
        case .calendar: return "calendar"
        case .activity: return "clock.arrow.circlepath"
        case .preferences: return "gearshape"
        case .tools: return "wrench.and.screwdriver"
        case .alerts: return "bell"
        }
    }
}

struct APIError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

@MainActor
final class Library: ObservableObject {
    @Published var page: Page? = .dashboard { didSet { notice = "" } }
    @Published var focusSearch = false
    @Published var certificates: [Certificate] = [] {
        didSet {
            inventoryCounts = Dictionary(uniqueKeysWithValues: InventoryFilter.allCases.map { filter in
                (filter, certificates.lazy.filter(filter.includes).count)
            })
            failedCount = certificates.reduce(0) { $0 + $1.failures.count }
        }
    }
    private(set) var inventoryCounts: [InventoryFilter: Int] = [:]
    @Published var providers: [JSON] = []
    @Published var types: [JSON] = []
    @Published var profiles: [JSON] = []
    @Published var team: JSON = [:]
    @Published var health: JSON = [:]
    @Published var installed = false
    @Published var schedule: JSON = [:]
    @Published var zerosslConfigured = false
    @Published var events: [JSON] = []
    @Published var activeTarget = ""
    private(set) var failedCount = 0
    @Published var scheduler = ""
    var initialTab = 0
    @Published var selection: Certificate? { didSet { if selection == nil { initialTab = 0 } } }
    @Published var busy = false
    @Published var progress = ""
    @Published var error: String?
    @Published var notice = ""
    var csrNames: String?
    var importSource: Page?
    func showImport() {
        importSource = page
        page = .tools
    }
    var server: ServerManager?
    @Published private(set) var lastRefreshed: Date?
    var attention: Int { inventoryCounts[.attention, default: 0] }

    private func makeRequest(_ route: String, _ body: JSON? = nil, method: String? = nil) throws -> URLRequest {
        guard let server, let base = server.url, let url = URL(string: "api/" + route, relativeTo: base) else {
            throw APIError(message: "Server unavailable.")
        }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 180)
        request.setValue("Bearer " + server.token, forHTTPHeaderField: "Authorization")
        request.httpMethod = method ?? (body == nil ? "GET" : "POST")
        if let body {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = try JSONSerialization.data(withJSONObject: body)
        }
        return request
    }

    private func updateProgress(_ state: JSON, route: String) async {
        let log = state["log"] as? [String] ?? []
        let message = log.last ?? "Working…"
        if progress != message { progress = message }
        guard route.hasSuffix("/batch") else { return }
        let target = log.last { $0.hasPrefix("Deploying to ") || $0.hasPrefix("Checking ") } ?? ""
        if activeTarget != target { activeTarget = target }
        // perform() always refreshes at completion, including on failure.
        if state.string("status") == "running", Date().timeIntervalSince(lastRefreshed ?? .distantPast) >= 5 {
            try? await refresh()
        }
    }

    private func streamJob(_ job: String, route: String) async throws -> JSON? {
        var request = try makeRequest("jobs/" + job + "/stream")
        request.timeoutInterval = 900
        let (bytes, response) = try await URLSession.shared.bytes(for: request)
        guard (response as? HTTPURLResponse)?.statusCode == 200 else { return nil }
        for try await line in bytes.lines {
            guard line.hasPrefix("data: ") else { continue }
            guard let raw = line.dropFirst(6).data(using: .utf8),
                  let state = try? JSONSerialization.jsonObject(with: raw) as? JSON else { continue }
            await updateProgress(state, route: route)
            if state.string("status") == "error" { throw APIError(message: state.string("error")) }
            if state.string("status") == "done" { return state["result"] as? JSON ?? [:] }
        }
        return nil
    }

    @discardableResult
    func api(_ route: String, _ body: JSON? = nil, method: String? = nil) async throws -> JSON {
        let request = try makeRequest(route, body, method: method)
        let (data, response) = try await URLSession.shared.data(for: request)
        let result = try JSONSerialization.jsonObject(with: data) as? JSON ?? [:]
        guard (response as? HTTPURLResponse)?.statusCode == 200 else {
            throw APIError(message: result.string("error"))
        }
        if let job = result["jobId"] as? String {
            if let streamed = try await streamJob(job, route: route) {
                return streamed
            }
            // Fallback polling if SSE stream closed early.
            while true {
                try await Task.sleep(nanoseconds: 500_000_000)
                let state = try await api("jobs/" + job)
                await updateProgress(state, route: route)
                if state.string("status") == "error" { throw APIError(message: state.string("error")) }
                if state.string("status") == "done" { return state["result"] as? JSON ?? [:] }
            }
        }
        return result
    }

    func refresh(force: Bool = true) async throws {
        if !force, let lastRefreshed, Date().timeIntervalSince(lastRefreshed) < 3 {
            if page == .activity {
                events = try await api("activity?limit=500").rows("events")
            }
            return
        }
        async let bootstrapReq = api("bootstrap")
        async let activityReq: JSON? = page == .activity ? api("activity?limit=500") : nil
        let (bootstrap, activity) = try await (bootstrapReq, activityReq)
        profiles = bootstrap.rows("profiles")
        schedule = bootstrap["schedule"] as? JSON ?? [:]
        zerosslConfigured = bootstrap.flag("zerosslConfigured")
        providers = bootstrap.rows("providers")
        types = bootstrap.rows("types")
        let sched = bootstrap["scheduler"] as? JSON ?? [:]
        team = bootstrap["team"] as? JSON ?? [:]
        health = bootstrap["health"] as? JSON ?? [:]
        installed = sched.flag("installed")
        scheduler = sched.string("error")
        certificates = bootstrap.rows("certificates").map(Certificate.init).sorted { ($0.parsedExpiry ?? .distantPast) < ($1.parsedExpiry ?? .distantPast) }
        if let activity { events = activity.rows("events") }
        lastRefreshed = Date()
    }

    func perform(_ title: String, _ operation: @escaping @MainActor () async throws -> Void) {
        guard !busy else { return }
        busy = true
        progress = title
        notice = ""
        Task {
            defer { busy = false; activeTarget = "" }
            do { try await operation() } catch { self.error = error.localizedDescription }
            do { try await refresh() } catch { self.error = error.localizedDescription }
        }
    }
}

func chooseFile(folder: Bool = false) -> String? {
    let panel = NSOpenPanel()
    panel.canChooseDirectories = folder
    panel.canChooseFiles = !folder
    panel.canCreateDirectories = true
    return panel.runModal() == .OK ? panel.url?.path : nil
}

func showFile(_ url: URL) {
    NSWorkspace.shared.activateFileViewerSelecting([url])
}

struct Feedback: View {
    @EnvironmentObject var library: Library
    var body: some View {
        if library.busy {
            HStack { ProgressView().controlSize(.small); Text(library.progress).lineLimit(3) }
                .padding(10)
        } else if !library.notice.isEmpty {
            HStack {
                Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                Text(library.notice).textSelection(.enabled)
                Spacer()
                Button("Dismiss") { library.notice = "" }.buttonStyle(.link)
            }.padding(12)
        }
    }
}

struct Errors: ViewModifier {
    var inSheet = false
    @EnvironmentObject var library: Library
    func body(content: Content) -> some View {
        content.alert("Certify", isPresented: Binding(get: { library.error != nil && (library.selection != nil) == inSheet }, set: { if !$0 { library.error = nil } })) {
            Button("OK") { library.error = nil }
        } message: { Text(library.error ?? "") }
    }
}

extension Binding where Value == [String: String] {
    func field(_ key: String) -> Binding<String> {
        Binding<String>(get: { wrappedValue[key] ?? "" }, set: { wrappedValue[key] = $0 })
    }
}
