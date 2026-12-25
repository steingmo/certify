import SwiftUI

extension Color {
    static let certifyAccent = Color(nsColor: NSColor(name: nil) { appearance in
        appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            ? NSColor(srgbRed: 0.25, green: 0.81, blue: 0.73, alpha: 1)
            : NSColor(srgbRed: 0.03, green: 0.48, blue: 0.46, alpha: 1)
    })
    static let certifyMint = Color(red: 0.42, green: 0.91, blue: 0.82)
    static let certifyNavy = Color(red: 0.067, green: 0.14, blue: 0.22)
}

struct WorkspaceSidebar: View {
    @EnvironmentObject private var library: Library
    @EnvironmentObject private var updater: UpdaterViewModel
    @State private var hovered: Page?

    private func group(_ title: String, _ pages: [Page]) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title.uppercased()).font(.system(size: 10, weight: .semibold)).tracking(1.2)
                .foregroundStyle(.white.opacity(0.65)).padding(.horizontal, 12).padding(.bottom, 4)
            ForEach(pages, id: \.self) { page in
                let selected = library.page == page
                let count = page == .dashboard ? library.attention : page == .deployments ? library.failedCount : 0
                Button {
                    if !selected { library.page = page }
                } label: {
                    HStack(spacing: 10) {
                        Image(systemName: page.icon).font(.system(size: 15)).frame(width: 19)
                        Text(page.rawValue).fontWeight(selected ? .semibold : .regular)
                        Spacer(minLength: 0)
                        if count > 0 {
                            Text(String(count)).font(.caption.bold()).foregroundStyle(Color.certifyNavy)
                                .padding(.horizontal, 6).padding(.vertical, 2)
                                .background(Color(red: 1, green: 0.82, blue: 0.78), in: Capsule())
                        }
                    }
                    .padding(.horizontal, 10).frame(height: 34)
                    .foregroundStyle(selected ? Color.certifyMint : .white.opacity(0.86))
                    .background(selected ? Color.certifyMint.opacity(0.15) : .white.opacity(hovered == page ? 0.08 : 0),
                                in: RoundedRectangle(cornerRadius: 8))
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(selected ? .isSelected : [])
                .onHover { hovered = $0 ? page : nil }
            }
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                Image(systemName: "checkmark.shield").font(.system(size: 21, weight: .medium))
                    .frame(width: 34, height: 34).foregroundStyle(Color.certifyNavy)
                    .background(Color.certifyMint, in: RoundedRectangle(cornerRadius: 10))
                Text("Certify").font(.title2.bold())
                Spacer()
                Text("v" + (Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? ""))
                    .font(.caption).foregroundStyle(.white.opacity(0.7))
            }.padding(.horizontal, 9).padding(.vertical, 8)
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    group("Workspace", [.dashboard, .request, .health, .deployments])
                    group("Infrastructure", [.providers, .servers, .team])
                    group("Management", [.calendar, .activity, .tools, .alerts, .preferences])
                }.padding(.vertical, 3)
            }
            Divider().overlay(.white.opacity(0.13))
            VStack(alignment: .leading, spacing: 14) {
                Button { library.perform("Refreshing…") {} } label: {
                    Label("Refresh", systemImage: "arrow.clockwise")
                }.disabled(library.busy)
                Button { updater.checkForUpdates() } label: {
                    Label("Check for updates…", systemImage: "arrow.down.circle")
                }.disabled(!updater.canCheckForUpdates)
            }.buttonStyle(.plain).foregroundStyle(.white.opacity(0.86)).padding(.horizontal, 11).padding(.bottom, 6)
        }.foregroundStyle(.white).padding(12).background(Color.certifyNavy.ignoresSafeArea())
    }
}

enum InventoryFilter: String, CaseIterable {
    case all = "All certificates", attention = "Needs attention", expiring = "Expires in 30 days", auto = "Auto-renewal"

    func includes(_ cert: Certificate) -> Bool {
        switch self {
        case .all: return true
        case .attention: return cert.status != "Healthy"
        case .expiring: return !cert.data.flag("revoked") && (1...30).contains(cert.days ?? 0)
        case .auto: return cert.data.flag("autoRenew") && !cert.data.flag("revoked")
        }
    }

    var symbol: String {
        switch self {
        case .all: return "checkmark.seal"
        case .attention: return "exclamationmark.triangle"
        case .expiring: return "clock"
        case .auto: return "arrow.triangle.2.circlepath"
        }
    }

    var tint: Color {
        switch self {
        case .all: return .certifyAccent
        case .attention: return .red
        case .expiring: return .orange
        case .auto: return .indigo
        }
    }
}

extension Certificate {
    var originLabel: String {
        switch data.string("env") {
        case "imported": return data.string("ca") == "adcs" ? "Microsoft AD CS" : "Imported"
        case "staging": return "Staging"
        default: return data.string("ca") == "zerossl" ? "ZeroSSL" : "Let’s Encrypt"
        }
    }
    var inventoryLabel: String {
        let provider = data.string("provider")
        return provider.isEmpty || provider == "Manual" ? originLabel : originLabel + " · " + provider
    }
    func matches(_ query: String) -> Bool {
        query.isEmpty || (domains + tags + [inventoryLabel, data.string("env"), data.string("provider"), data.string("ca"), data.string("notes")])
            .contains { $0.localizedCaseInsensitiveContains(query) }
    }
}

private struct Panel: ViewModifier {
    var selected = false
    @Environment(\.colorScheme) var scheme
    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
        content.background(scheme == .dark ? Color(red: 0.105, green: 0.154, blue: 0.216) : .white, in: shape)
            .clipShape(shape)
            .overlay(shape.strokeBorder(selected ? Color.certifyAccent : Color.primary.opacity(0.11),
                                        lineWidth: selected ? 2 : 1).allowsHitTesting(false))
            .shadow(color: .black.opacity(0.035), radius: 2, y: 1)
    }
}

struct Dashboard: View {
    @State private var guide = false
    @State private var exporting: Certificate?
    @EnvironmentObject private var library: Library
    @Environment(\.colorScheme) private var scheme
    @State private var query = ""
    @State private var filter: InventoryFilter = .all
    @FocusState private var searchFocused: Bool
    @AppStorage("compactInventory") private var compact = false
    @State private var column = "Expires"
    @State private var ascending = true

    private func heading(_ key: String) -> some View {
        Button {
            if column == key { ascending.toggle() }
            else { column = key; ascending = true }
        } label: {
            HStack(spacing: 4) {
                Text(key)
                if column == key {
                    Image(systemName: ascending ? "chevron.up" : "chevron.down").font(.caption2)
                }
            }.foregroundStyle(column == key ? Color.certifyAccent : Color.secondary)
        }.buttonStyle(.plain)
            .accessibilityValue(column == key ? (ascending ? "Ascending" : "Descending") : "Not sorted")
    }

    private func sortedRows(_ term: String) -> [Certificate] {
        let matches = library.certificates.filter { filter.includes($0) && $0.matches(term) }
        if column == "Expires" {
            return ascending ? matches : Array(matches.reversed())
        }
        let keyed = matches.map { cert -> (Certificate, String) in
            switch column {
            case "Status": return (cert, cert.status)
            case "Renewal": return (cert, cert.renewalLabel)
            default: return (cert, cert.name)
            }
        }
        return keyed.sorted {
            $0.1.localizedStandardCompare($1.1) == (ascending ? .orderedAscending : .orderedDescending)
        }.map { $0.0 }
    }

    private var metrics: some View {
        HStack(spacing: 12) {
            ForEach(InventoryFilter.allCases, id: \.self) { item in
                Button { filter = item } label: {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text(String(library.inventoryCounts[item, default: 0]))
                                .font(.system(size: 27, weight: .semibold)).monospacedDigit()
                            Spacer()
                            Image(systemName: item.symbol).font(.system(size: 17, weight: .medium))
                                .foregroundStyle(item.tint).frame(width: 32, height: 32)
                                .background(item.tint.opacity(0.12), in: RoundedRectangle(cornerRadius: 9))
                        }
                        Text(item.rawValue).font(.system(size: 12, weight: .medium))
                            .foregroundStyle(.secondary).lineLimit(1).minimumScaleFactor(0.86)
                    }.padding(14).frame(maxWidth: .infinity, alignment: .leading)
                        .modifier(Panel(selected: filter == item)).contentShape(Rectangle())
                }.buttonStyle(.plain).accessibilityAddTraits(filter == item ? .isSelected : [])
                .accessibilityIdentifier("filter-" + item.rawValue)
            }
        }
    }

    private var search: some View {
        HStack(spacing: 7) {
            Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
            TextField("Search domain or provider", text: $query)
                .textFieldStyle(.plain).focused($searchFocused).accessibilityLabel("Search certificates")
            if !query.isEmpty {
                Button { query = ""; searchFocused = true } label: { Image(systemName: "xmark.circle.fill") }
                    .buttonStyle(.plain).foregroundStyle(.secondary).accessibilityLabel("Clear search")
            } else {
                Text("⌘K").font(.caption).foregroundStyle(.secondary)
            }
        }.frame(maxWidth: 290).padding(.horizontal, 10).padding(.vertical, 8)
            .background(Color.primary.opacity(0.025), in: RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(searchFocused ? Color.certifyAccent : .secondary.opacity(0.4)))
            .contentShape(Rectangle()).onTapGesture { searchFocused = true }
    }

    private var inventory: some View {
        let term = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let rows = sortedRows(term)
        return VStack(spacing: 0) {
            HStack {
                Text("Inventory").font(.title3.bold())
                Text(String(rows.count)).font(.caption.bold()).foregroundStyle(.secondary)
                    .padding(.horizontal, 7).padding(.vertical, 3).background(.secondary.opacity(0.1), in: Capsule())
                Spacer()
                search
                Toggle(isOn: $compact) {
                    Label("Compact rows", systemImage: "list.bullet").labelStyle(.iconOnly)
                }.toggleStyle(.button).help("Compact rows")
            }.padding(.horizontal, 18).padding(.vertical, 14)
            Divider()
            HStack(spacing: 10) {
                heading("Domain").frame(maxWidth: .infinity, alignment: .leading)
                heading("Status").frame(width: 112, alignment: .leading)
                heading("Expires").frame(width: 115, alignment: .leading)
                heading("Renewal").frame(width: 76, alignment: .leading)
                Color.clear.frame(width: 12, height: 1)
                Color.clear.frame(width: 28, height: 1)
            }.font(.subheadline.weight(.semibold)).foregroundStyle(.secondary)
                .padding(.horizontal, 18).padding(.vertical, 10).background(.primary.opacity(0.035))
            Divider()
            if rows.isEmpty {
                VStack(spacing: 12) {
                    Text("No matching certificates").font(.headline)
                    Button("Clear filters") { query = ""; filter = .all; searchFocused = true }
                }.frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing: 0) {
                        ForEach(rows) { cert in
                            InventoryRow(cert: cert, compact: compact, export: { exporting = cert }) { tab in
                                library.notice = ""
                                library.initialTab = tab
                                library.selection = cert
                            }
                                .draggable(cert.id)
                            Divider()
                        }
                    }
                }.id(filter)
            }
        }.modifier(Panel())
    }

    private func choice(_ label: String, _ hint: String, _ symbol: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 12) {
                Image(systemName: symbol).font(.title2).foregroundStyle(.tint)
                VStack(alignment: .leading, spacing: 4) {
                    Text(label).font(.headline)
                    Text(hint).foregroundStyle(.secondary).font(.subheadline)
                }
                Spacer()
                Image(systemName: "arrow.right").foregroundStyle(.tint)
            }.frame(width: 214).padding(16).modifier(Panel()).contentShape(Rectangle())
        }.buttonStyle(.plain).disabled(library.busy)
    }

    private var welcome: some View {
        VStack(spacing: 18) {
            ZStack(alignment: .bottomTrailing) {
                Image(systemName: "doc.text").font(.system(size: 54, weight: .light)).foregroundStyle(.tint)
                    .rotationEffect(.degrees(-7)).frame(width: 112, height: 112)
                    .background(Color.certifyAccent.opacity(0.12), in: Circle())
                Image(systemName: "checkmark.shield").font(.title).foregroundStyle(Color.certifyNavy)
                    .padding(8).background(Color.certifyMint, in: Circle())
            }
            Text("Add your first certificate").font(.title.bold())
            Text("Import a file or request a new certificate here.\nTrack expiry dates and manage your servers in one place.")
                .multilineTextAlignment(.center).foregroundStyle(.secondary).lineSpacing(3)
            HStack(spacing: 14) {
                choice("Import a file", "PFX, P12, PEM or DER", "folder") { library.showImport() }
                choice("Request a certificate", "Let’s Encrypt or ZeroSSL", "plus.circle") { library.page = .request }
            }.padding(.top, 6)
        }.frame(maxWidth: .infinity).padding(.vertical, 44).modifier(Panel())
    }

    private func focusIfRequested() {
        guard library.focusSearch else { return }
        library.focusSearch = false
        searchFocused = true
    }

    var body: some View {
        VStack(spacing: 18) {
            if !library.scheduler.isEmpty { Label(library.scheduler, systemImage: "exclamationmark.triangle").foregroundStyle(.orange) }
            if library.lastRefreshed == nil && library.error == nil {
                ProgressView("Loading certificates…")
            } else if library.certificates.isEmpty {
                ScrollView { welcome }
            } else {
                metrics
                inventory
                if library.certificates.contains(where: { $0.canDeploy && !$0.destinations.isEmpty }) {
                    VStack(alignment: .leading) {
                        Text("Drop a certificate on its destination or click to deploy").font(.caption).foregroundStyle(.secondary)
                        ScrollView(.horizontal) {
                            HStack {
                                ForEach(library.certificates.filter(\.canDeploy)) { c in
                                    ForEach(c.destinations.indices, id: \.self) { i in
                                        let d = c.destinations[i]
                                        DeliveryButton(cert: c, rows: [d], title: c.name + " → " + d.string("host") + " · " + d.string("target"))
                                    }
                                }
                            }.padding(3)
                        }.fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
        }
        .padding(22).frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        .background(scheme == .dark ? Color.certifyNavy.opacity(0.55) : Color(red: 0.958, green: 0.97, blue: 0.982))
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                if library.certificates.isEmpty {
                    Button("Setup guide") { guide = true }
                } else {
                    Button("Action center") { library.page = .health }
                    Button { library.exportInventory() } label: { Label("Export CSV", systemImage: "square.and.arrow.up") }
                        .help("Export certificate inventory as CSV")
                }
                Button { library.showImport() } label: { Label("Import", systemImage: "square.and.arrow.down").labelStyle(.titleAndIcon) }
                    .disabled(library.busy)
                Button { library.page = .request } label: { Label("New certificate", systemImage: "plus").labelStyle(.titleAndIcon) }
                    .buttonStyle(.borderedProminent).disabled(library.busy)
            }
        }
        .sheet(isPresented: $guide) { SetupGuide() }
        .sheet(item: $exporting) { ExportSheet(cert: $0).environmentObject(library).tint(Color.certifyAccent) }
        .onAppear { focusIfRequested() }
        .onChange(of: library.focusSearch) { _ in focusIfRequested() }
    }
}

private extension Certificate {
    var renewalLabel: String {
        InventoryFilter.auto.includes(self) ? "Auto" : data.flag("revoked") ? "Off" : "Manual"
    }
}

private struct InventoryRow: View {
    let cert: Certificate
    let compact: Bool
    let export: () -> Void
    let open: (Int) -> Void
    @State private var hovering = false
    @Environment(\.colorScheme) private var scheme

    private var statusInk: Color {
        switch cert.status {
        case "Healthy": return scheme == .dark ? .certifyMint : Color(red: 0.02, green: 0.40, blue: 0.26)
        case "Due soon", "Out of date": return scheme == .dark ? .yellow : Color(red: 0.55, green: 0.28, blue: 0.02)
        default: return scheme == .dark ? Color(red: 1, green: 0.60, blue: 0.65) : Color(red: 0.67, green: 0.12, blue: 0.21)
        }
    }

    var body: some View {
        Button(action: { open(0) }) {
            HStack(spacing: 10) {
                HStack(spacing: 10) {
                    Image(systemName: "checkmark.shield").font(.title3).foregroundStyle(.secondary)
                        .frame(width: 32, height: 32).background(.secondary.opacity(0.09), in: RoundedRectangle(cornerRadius: 9))
                    VStack(alignment: .leading, spacing: 4) {
                        Text(cert.name).font(.headline).truncationMode(.middle)
                        if !compact {
                            Text(cert.tags.isEmpty ? cert.inventoryLabel : cert.inventoryLabel + " · " + cert.tags.joined(separator: ", "))
                                .foregroundStyle(.secondary).font(.subheadline)
                        }
                    }.lineLimit(1)
                }.frame(maxWidth: .infinity, alignment: .leading)
                Text(cert.status).font(.system(size: 12, weight: .semibold)).foregroundStyle(statusInk)
                    .padding(.horizontal, 9).padding(.vertical, 5).background(cert.color.opacity(0.12), in: Capsule())
                    .frame(width: 112, alignment: .leading)
                VStack(alignment: .leading, spacing: 4) {
                    if compact { EmptyView() } else if let expiry = cert.expiry {
                        Text(expiry.formatted(date: .abbreviated, time: .omitted))
                    } else { Text("Unknown") }
                    Text(cert.days.map { $0 <= 0 ? "Expired" : $0 == 1 ? "1 day left" : "\($0) days left" } ?? "Check files")
                        .font(.subheadline).monospacedDigit()
                        .foregroundStyle((cert.days ?? 31) <= 7 ? Color.red : (cert.days ?? 31) <= 30 ? Color.orange : Color.secondary)
                }.frame(width: 115, alignment: .leading)
                HStack(spacing: 5) {
                    if InventoryFilter.auto.includes(cert) {
                        Image(systemName: "arrow.triangle.2.circlepath").foregroundStyle(.tint)
                    }
                    Text(cert.renewalLabel)
                }.frame(width: 76, alignment: .leading)
                Image(systemName: "chevron.right").foregroundStyle(.tertiary).frame(width: 12)
                Color.clear.frame(width: 28, height: 1)
            }.padding(.horizontal, 18).padding(.vertical, compact ? 4 : 14)
                .background(Color.certifyAccent.opacity(hovering ? 0.08 : 0)).contentShape(Rectangle())
        }.buttonStyle(.plain).help(cert.domains.joined(separator: ", "))
            .overlay(alignment: .trailing) {
                Button(action: export) {
                    Image(systemName: "square.and.arrow.up").foregroundStyle(.secondary)
                        .frame(width: 28, height: 28).contentShape(Rectangle())
                }.buttonStyle(.plain).padding(.trailing, 18)
                    .help("Export certificate").accessibilityLabel("Export " + cert.name)
            }
            .onHover { hovering = $0 }
            .contextMenu {
                Button("Export…") { export() }
                if !cert.data.flag("revoked") { Button("Renewal settings…") { open(1) } }
                if cert.canDeploy { Button("Deployment…") { open(2) } }
                Divider()
                Button("Copy domain") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(cert.name, forType: .string)
                }
                Button("Show in Finder") { showFile(cert.directory) }
            }
    }
}
