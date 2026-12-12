import SwiftUI

@main
struct CertifyApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var appDelegate
    @StateObject private var server = ServerManager()
    @StateObject private var library = Library()
    @StateObject private var updater = UpdaterViewModel()
    @Environment(\.openWindow) private var openWindow

    var body: some Scene {
        Window("Certify", id: "main") {
            Group {
                if server.url != nil {
                    Workspace().environmentObject(library)
                } else if let message = server.errorMessage {
                    Label(message, systemImage: "exclamationmark.triangle")
                } else { ProgressView("Starting Certify…") }
            }
            .frame(minWidth: 920, minHeight: 680)
            .onAppear {
                appDelegate.openWindow = openWindow
                appDelegate.server = server
                library.server = server
                server.start()
            }
        }
        .defaultSize(width: 1080, height: 760)
        .commands {
            CheckForUpdatesCommand(updater: updater)
            CommandGroup(replacing: .newItem) {
                Button("New Certificate") { openWindow(id: "main"); library.page = .request }
                    .keyboardShortcut("n").disabled(library.busy)
                Button("Refresh Certificates") { library.perform("Refreshing…") {} }
                    .keyboardShortcut("r").disabled(library.busy)
            }
        }
        MenuBarExtra {
            Text("\(library.certificates.count) certificates · \(library.attention) need attention")
            if library.failedCount > 0 {
                Button("⚠︎ \(library.failedCount) failed destinations") {
                    openWindow(id: "main")
                    NSApp.activate(ignoringOtherApps: true)
                    library.page = .deployments
                }
            }
            ForEach(library.certificates.prefix(8)) { c in
                Button("\(c.name) — \(c.status)") {
                    openWindow(id: "main")
                    NSApp.activate(ignoringOtherApps: true)
                    library.page = .dashboard
                    library.selection = c
                }.disabled(library.busy)
            }
            Divider()
            Button("Show Certify") { openWindow(id: "main"); NSApp.activate(ignoringOtherApps: true) }
            Button("Quit Certify") { NSApp.terminate(nil) }.keyboardShortcut("q")
        } label: {
            Image(systemName: library.attention > 0 ? "exclamationmark.triangle.fill" : "checkmark.seal")
        }
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    var server: ServerManager?
    var openWindow: OpenWindowAction?

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        // The menu bar keeps the app alive even after SwiftUI releases the window.
        guard let openWindow else { return true }
        openWindow(id: "main")
        sender.activate(ignoringOtherApps: true)
        return false
    }

    func applicationWillTerminate(_ notification: Notification) { server?.stop() }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
}

struct Workspace: View {
    @EnvironmentObject var library: Library
    var body: some View {
        NavigationSplitView {
            List(Page.allCases, id: \.self, selection: $library.page) { page in
                Label(page.rawValue, systemImage: page.icon).tag(page)
            }.navigationSplitViewColumnWidth(min: 185, ideal: 210)
        } detail: {
            VStack(spacing: 0) {
                Group {
                    switch library.page ?? .dashboard {
                    case .dashboard: Dashboard()
                    case .request: RequestView()
                    case .deployments: DeploymentsView()
                    case .providers: ProvidersView()
                    case .calendar: ExpiryCalendar()
                    case .servers: ServersView()
                    case .activity: ActivityView()
                    case .preferences: PreferencesView()
                    case .tools: ToolsView()
                    case .alerts: NotificationsView()
                    }
                }.frame(maxWidth: .infinity, maxHeight: .infinity)
                 .disabled(library.busy && ![Page.dashboard, .calendar, .activity].contains(library.page ?? .dashboard))
                Feedback()
            }.navigationTitle(library.page?.rawValue ?? "Certify")
        }
        .sheet(item: $library.selection) { cert in
            CertificateView(initial: cert).environmentObject(library).modifier(Errors(inSheet: true))
        }
        .modifier(Errors())
        .task(id: library.page) {
            var first = true
            while !Task.isCancelled {
                if !library.busy {
                    do { try await library.refresh(force: !first) }
                    catch { if !Task.isCancelled { library.error = error.localizedDescription } }
                }
                first = false
                try? await Task.sleep(nanoseconds: 60_000_000_000)
            }
        }
    }
}

struct Dashboard: View {
    @EnvironmentObject var library: Library
    @State private var query = ""
    @State private var filter = 0
    var filtered: [Certificate] {
        library.certificates.filter { c in
            let matches = (c.domains + [c.data.string("provider"), c.data.string("env")]).joined(separator: " ")
            return (query.isEmpty || matches.localizedCaseInsensitiveContains(query)) &&
                (filter == 0 || (filter == 1 ? c.status != "Healthy" : c.data.flag("autoRenew")))
        }
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                Picker("Filter", selection: $filter) {
                    Text("All (\(library.certificates.count))").tag(0)
                    Text("Needs attention (\(library.attention))").tag(1)
                    Text("Automatic").tag(2)
                }.labelsHidden().pickerStyle(.segmented).fixedSize()
                Spacer()
                Button("Export CSV…") { library.exportInventory() }
                Button { library.page = .request } label: { Label("New certificate", systemImage: "plus") }
                    .buttonStyle(.borderedProminent)
            }
            if !library.scheduler.isEmpty { Label(library.scheduler, systemImage: "exclamationmark.triangle").foregroundStyle(.orange) }
            if filtered.isEmpty {
                VStack(spacing: 12) {
                    Image(systemName: "checkmark.seal").font(.system(size: 44)).foregroundStyle(.tint)
                    Text(library.certificates.isEmpty ? "No certificates yet" : "No matching certificates").font(.title2.bold())
                    if library.certificates.isEmpty {
                        Text("Request a certificate or import an existing PEM or PFX file.").foregroundStyle(.secondary)
                        Button("Import a certificate…") { library.showImport() }
                    }
                }.frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                List(filtered) { cert in
                    Button { library.notice = ""; library.selection = cert } label: {
                        HStack(spacing: 14) {
                            Image(systemName: cert.status == "Healthy" ? "checkmark.seal.fill" : "exclamationmark.triangle.fill")
                                .font(.title2).foregroundStyle(cert.color)
                            VStack(alignment: .leading, spacing: 5) {
                                Text(cert.name).font(.headline)
                                Text(cert.data.string("env").capitalized + " · " + cert.data.string("provider")).foregroundStyle(.secondary)
                            }
                            Spacer()
                            if cert.data.flag("autoRenew") { Image(systemName: "arrow.triangle.2.circlepath").help("Automatic renewal enabled") }
                            VStack(alignment: .trailing, spacing: 5) {
                                Text(cert.status).foregroundStyle(cert.color).bold()
                                Text(cert.days.map { $0 > 0 ? "\($0) days left" : "Expired" } ?? "Check files").foregroundStyle(.secondary)
                            }
                            Image(systemName: "chevron.right").foregroundStyle(.tertiary)
                        }.padding(.vertical, 9).contentShape(Rectangle())
                    }.buttonStyle(.plain)
                    .contextMenu { Button("Show in Finder") { showFile(cert.directory) } }
                }.listStyle(.inset).clipShape(RoundedRectangle(cornerRadius: 10))
            }
        }.padding(24).searchable(text: $query, prompt: "Domain, environment or provider")
    }
}
