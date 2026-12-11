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
                    if secure {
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
            }
            .padding(.horizontal, 10).padding(.vertical, 8)
            .background(scheme == .dark ? Color.black.opacity(0.26) : Color.white, in: RoundedRectangle(cornerRadius: 7))
            .overlay {
                RoundedRectangle(cornerRadius: 7)
                    .strokeBorder(focused ? Color.accentColor : Color.primary.opacity(hovering ? 0.55 : 0.32), lineWidth: focused ? 2 : 1)
                    .allowsHitTesting(false)
            }
            .contentShape(Rectangle())
            .onHover { hovering = $0 }
            .simultaneousGesture(TapGesture().onEnded { if enabled { focused = true } })
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
