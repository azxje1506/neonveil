import SwiftUI
import AppKit
import CoreImage.CIFilterBuiltins

/// "Neon terminal" look.
enum Theme {
    static let bg = Color(red: 0.03, green: 0.04, blue: 0.075)
    static let panel = Color(red: 0.06, green: 0.085, blue: 0.11)
    static let line = Color(red: 0.12, green: 0.18, blue: 0.27)
    static let neon = Color(red: 0.0, green: 0.9, blue: 1.0)       // cyberpunk electric cyan #00E5FF
    static let cyan = Color(red: 0.55, green: 0.62, blue: 1.0)     // periwinkle secondary #8C9EFF
    static let magenta = Color(red: 1.0, green: 0.16, blue: 0.75)  // hot pink #FF29BF
    static let warn = Color(red: 1.0, green: 0.78, blue: 0.25)
    static let danger = Color(red: 1.0, green: 0.33, blue: 0.42)
    static let text = Color(red: 0.86, green: 0.93, blue: 0.95)
    static let dim = Color(red: 0.55, green: 0.65, blue: 0.7)

    static func mono(_ size: CGFloat = 13, _ weight: Font.Weight = .regular) -> Font {
        .system(size: size, weight: weight, design: .monospaced)
    }
}

struct Panel<Content: View>: View {
    var title: String
    var trailing: AnyView? = nil
    var content: Content

    init(_ title: String, trailing: AnyView? = nil, @ViewBuilder content: () -> Content) {
        self.title = title
        self.trailing = trailing
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("› " + title.uppercased())
                    .font(Theme.mono(11, .bold))
                    .foregroundStyle(Theme.neon)
                    .tracking(1.5)
                Spacer()
                if let trailing { trailing }
            }
            content
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.panel)
        .overlay(RoundedRectangle(cornerRadius: 8).stroke(Theme.line, lineWidth: 1))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }
}

struct NeonButtonStyle: ButtonStyle {
    var color: Color = Theme.neon
    var filled = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(Theme.mono(12, .semibold))
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            .foregroundStyle(filled ? Theme.bg : color)
            .background(filled ? color.opacity(configuration.isPressed ? 0.7 : 1) : color.opacity(configuration.isPressed ? 0.25 : 0.08))
            .overlay(RoundedRectangle(cornerRadius: 6).stroke(color.opacity(0.8), lineWidth: 1))
            .clipShape(RoundedRectangle(cornerRadius: 6))
            .shadow(color: color.opacity(filled ? 0.5 : 0), radius: 8)
    }
}

struct StatTile: View {
    var label: String
    var value: String
    var color: Color = Theme.cyan

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label.uppercased()).font(Theme.mono(10)).foregroundStyle(Theme.dim)
            Text(value).font(Theme.mono(20, .bold)).foregroundStyle(color)
                .lineLimit(1).minimumScaleFactor(0.5)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.panel)
        .overlay(RoundedRectangle(cornerRadius: 8).stroke(Theme.line, lineWidth: 1))
    }
}

struct Tag: View {
    var text: String
    var color: Color = Theme.cyan
    var body: some View {
        Text(text)
            .font(Theme.mono(10, .semibold))
            .padding(.horizontal, 6).padding(.vertical, 2)
            .foregroundStyle(color)
            .overlay(RoundedRectangle(cornerRadius: 4).stroke(color.opacity(0.7), lineWidth: 1))
    }
}

struct HintText: View {
    var text: String
    init(_ t: String) { text = t }
    var body: some View {
        Text(text).font(Theme.mono(11)).foregroundStyle(Theme.dim).fixedSize(horizontal: false, vertical: true)
    }
}

/// Monospaced code editor-ish text area.
struct CodeEditor: View {
    @Binding var text: String
    var minHeight: CGFloat = 160
    var body: some View {
        TextEditor(text: $text)
            .font(Theme.mono(12))
            .scrollContentBackground(.hidden)
            .background(Theme.bg)
            .foregroundStyle(Theme.text)
            .frame(minHeight: minHeight)
            .overlay(RoundedRectangle(cornerRadius: 6).stroke(Theme.line, lineWidth: 1))
    }
}

enum QRCode {
    static func image(_ text: String, size: CGFloat = 180) -> NSImage? {
        let f = CIFilter.qrCodeGenerator()
        f.message = Data(text.utf8)
        f.correctionLevel = "M"
        guard let out = f.outputImage else { return nil }
        let scale = size / out.extent.width
        let scaled = out.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
        let rep = NSCIImageRep(ciImage: scaled)
        let img = NSImage(size: rep.size)
        img.addRepresentation(rep)
        return img
    }
}

struct QRView: View {
    var text: String
    var body: some View {
        VStack(spacing: 6) {
            if let img = QRCode.image(text) {
                Image(nsImage: img)
                    .interpolation(.none)
                    .resizable()
                    .frame(width: 160, height: 160)
                    .padding(8)
                    .background(Color.white)
                    .clipShape(RoundedRectangle(cornerRadius: 6))
            }
            Text(text).font(Theme.mono(11)).foregroundStyle(Theme.cyan).textSelection(.enabled)
        }
    }
}
