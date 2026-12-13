import SwiftUI

/// Keep the label visible even when a value or a long file path is entered.
struct FormInput: View {
    let label: String
    @Binding var text: String
    let hint: String
    var secure = false
    var multiline = false
    @FocusState private var focused: Bool
    @State private var hovering = false
    @State private var revealed = false
    @Environment(\.scenePhase) private var phase
    @Environment(\.colorScheme) private var scheme
    @Environment(\.isEnabled) private var enabled

    init(_ label: String, text: Binding<String>, hint: String, secure: Bool = false, multiline: Bool = false) {
        self.label = label
        _text = text
        self.hint = hint
        self.secure = secure
        self.multiline = multiline
    }

    private var prompt: Text { Text(hint).foregroundColor(.primary.opacity(0.62)) }

    var body: some View {
        HStack(alignment: multiline ? .top : .center, spacing: 12) {
            Text(label).fontWeight(.medium)
                .frame(width: 152, alignment: .leading)
                .padding(.top, multiline ? 8 : 0)
            HStack(spacing: 8) {
                if secure {
                    Image(systemName: "lock").foregroundStyle(.secondary).accessibilityHidden(true)
                }
                Group {
                    if secure && !revealed {
                        SecureField(label, text: $text, prompt: prompt)
                    } else if multiline {
                        TextField(label, text: $text, prompt: prompt, axis: .vertical).lineLimit(3...8)
                    } else {
                        TextField(label, text: $text, prompt: prompt)
                    }
                }
                .labelsHidden()
                .accessibilityLabel(label)
                .textFieldStyle(.plain)
                .multilineTextAlignment(.leading)
                .focused($focused)
                .frame(maxWidth: .infinity, alignment: .leading)
                if secure {
                    Button {
                        revealed.toggle()
                        focused = true
                    } label: {
                        Image(systemName: revealed ? "eye.slash" : "eye")
                            .frame(width: 22, height: 18).contentShape(Rectangle())
                    }
                    .buttonStyle(.plain).foregroundStyle(.secondary)
                    .accessibilityLabel(revealed ? "Hide " + label : "Show " + label)
                    .help(revealed ? "Hide value" : "Show value")
                }
            }
            .onChange(of: phase) { if $0 != .active { revealed = false } }
            .onChange(of: text.isEmpty) { if $0 { revealed = false } }
            .onDisappear { revealed = false }
            .padding(.horizontal, 10).padding(.vertical, 8)
            .background(scheme == .dark ? Color.black.opacity(0.28) : Color(red: 0.972, green: 0.981, blue: 0.992), in: RoundedRectangle(cornerRadius: 7))
            .overlay {
                RoundedRectangle(cornerRadius: 7)
                    .strokeBorder(focused ? Color.certifyAccent : Color.primary.opacity(hovering ? 0.55 : 0.32), lineWidth: focused ? 2 : 1)
                    .allowsHitTesting(false)
            }
            .contentShape(Rectangle())
            .onHover { hovering = $0 }
            .simultaneousGesture(TapGesture().onEnded { if enabled { focused = true } })
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
