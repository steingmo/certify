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
                    Workspace().environmentObject(library).environmentObject(updater)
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
                Button("Find Certificate") {
                    openWindow(id: "main")
                    library.page = .dashboard
                    library.focusSearch = true
                }.keyboardShortcut("k").disabled(library.selection != nil || library.certificates.isEmpty)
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
    @AppStorage("appearance") private var appearance = "System"
    @EnvironmentObject var library: Library
    var body: some View {
        NavigationSplitView {
            WorkspaceSidebar()
                .navigationSplitViewColumnWidth(min: 198, ideal: 218, max: 260)
        } detail: {
            VStack(spacing: 0) {
                Group {
                    switch library.page ?? .dashboard {
                    case .team: TeamView()
                    case .health: ActionCenter()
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
        .tint(Color.certifyAccent)
        .sheet(item: $library.selection) { cert in
            CertificateView(initial: cert, initialTab: library.initialTab).environmentObject(library).tint(Color.certifyAccent).modifier(Errors(inSheet: true))
        }
        .preferredColorScheme(appearance == "System" ? nil : appearance == "Dark" ? .dark : .light)
        .modifier(Errors())
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didUnhideNotification)) { _ in
            guard !library.busy else { return }
            Task { try? await library.refresh(force: false) }
        }
        .task(id: library.page) {
            var first = true
            while !Task.isCancelled {
                let due = Date().timeIntervalSince(library.lastRefreshed ?? .distantPast) >= 300
                if !library.busy && (first || !NSApp.isHidden || due) {
                    do { try await library.refresh(force: !first) }
                    catch { if !Task.isCancelled { library.error = error.localizedDescription } }
                }
                first = false
                try? await Task.sleep(nanoseconds: 60_000_000_000)
            }
        }
    }
}
