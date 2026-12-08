import SwiftUI

/// Ethernet-plug logo (port of `_EthernetLogoPainter`).
struct MultiScanLogo: View {
    var body: some View {
        Canvas { context, size in
            let w = size.width, h = size.height
            let body = Path(roundedRect: CGRect(x: w * 0.16, y: h * 0.12, width: w * 0.68, height: h * 0.50), cornerRadius: w * 0.08)
            context.fill(body, with: .foreground)
            let strip = Path(roundedRect: CGRect(x: w * 0.22, y: h * 0.19, width: w * 0.56, height: h * 0.10), cornerRadius: w * 0.02)
            context.fill(strip, with: .color(.white.opacity(0.92)))
            var x = w * 0.24
            for _ in 0..<6 {
                let pin = Path(roundedRect: CGRect(x: x, y: h * 0.31, width: w * 0.05, height: h * 0.14), cornerRadius: w * 0.01)
                context.fill(pin, with: .color(.white.opacity(0.35)))
                x += w * 0.09
            }
            var cable = Path()
            cable.move(to: CGPoint(x: w * 0.5, y: h * 0.62))
            cable.addLine(to: CGPoint(x: w * 0.5, y: h * 0.92))
            cable.addLine(to: CGPoint(x: w * 0.32, y: h * 0.92))
            context.stroke(cable, with: .foreground, style: StrokeStyle(lineWidth: min(max(w * 0.08, 1), 3), lineCap: .round, lineJoin: .round))
        }
        .accessibilityHidden(true)
    }
}
