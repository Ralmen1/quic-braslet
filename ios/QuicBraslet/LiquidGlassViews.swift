import Foundation
import SwiftUI

struct SwissPalette {
    let dark: Bool
    let bg: Color
    let surface: Color
    let surfaceAlt: Color
    let inputBg: Color
    let border: Color
    let divider: Color
    let text: Color
    let muted: Color
    let accent: Color
    let primaryBg: Color
    let primaryText: Color
    let danger: Color
    let warn: Color
    let info: Color
    let ai: Color
    let ringInner: Color
    let ringTrack: Color

    static func make(dark: Bool, ring: RingAccentKey) -> SwissPalette {
        if dark {
            return SwissPalette(
                dark: true,
                bg: Color(hex: 0x0E1015),
                surface: Color(hex: 0x161922),
                surfaceAlt: Color(hex: 0x1C202B),
                inputBg: Color(hex: 0x10131A),
                border: Color(hex: 0x292E3B),
                divider: Color(hex: 0x222734),
                text: Color(hex: 0xF7F9FC),
                muted: Color(hex: 0xB6BCCB),
                accent: ring.color(dark: true),
                primaryBg: Color(hex: 0xF7F9FC),
                primaryText: Color(hex: 0x111318),
                danger: Color(hex: 0xF87171),
                warn: Color(hex: 0xFBBF24),
                info: Color(hex: 0x60A5FA),
                ai: Color(hex: 0xA78BFA),
                ringInner: Color(hex: 0x191D26),
                ringTrack: Color(hex: 0x252A36)
            )
        } else {
            return SwissPalette(
                dark: false,
                bg: Color(hex: 0xF7F9FC),
                surface: Color(hex: 0xFFFFFF),
                surfaceAlt: Color(hex: 0xEEF2F7),
                inputBg: Color(hex: 0xF3F5F9),
                border: Color(hex: 0xD9E0EC),
                divider: Color(hex: 0xE6ECF5),
                text: Color(hex: 0x131925),
                muted: Color(hex: 0x5A657A),
                accent: ring.color(dark: false),
                primaryBg: Color(hex: 0x131925),
                primaryText: Color(hex: 0xFFFFFF),
                danger: Color(hex: 0xDC2626),
                warn: Color(hex: 0xD97706),
                info: Color(hex: 0x2563EB),
                ai: Color(hex: 0x7C3AED),
                ringInner: Color(hex: 0xFFFFFF),
                ringTrack: Color(hex: 0xE2E8F0)
            )
        }
    }
}

/// Cross-SDK container that activates Apple's native `GlassEffectContainer` on Xcode 26 / iOS 26
/// so neighboring Liquid Glass controls physically blend and morph together, while compiling cleanly
/// as a transparent passthrough on Xcode 16 and running smoothly on iOS 16..18.
struct LiquidGlassGroup<Content: View>: View {
    let spacing: CGFloat?
    @ViewBuilder let content: () -> Content

    init(spacing: CGFloat? = nil, @ViewBuilder content: @escaping () -> Content) {
        self.spacing = spacing
        self.content = content
    }

    var body: some View {
        #if compiler(>=6.2)
        if #available(iOS 26.0, *) {
            GlassEffectContainer(spacing: spacing) {
                content()
            }
        } else {
            content()
        }
        #else
        content()
        #endif
    }
}

/// Tactile Swiss Minimal 2.0 spring button style for floating Liquid Glass controls and power ring.
struct SwissPressButtonStyle: ButtonStyle {
    var scale: CGFloat = 0.94

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed ? scale : 1.0)
            .animation(.spring(response: 0.24, dampingFraction: 0.68), value: configuration.isPressed)
    }
}

/// Authentic iOS 26 Liquid Glass surface for floating controls and navigation chrome:
/// - On Xcode 26 / iOS 26: applies native `.glassEffect(.regular/.clear.tint(...).interactive(), in: shape)`
///   directly WITHOUT opaque backing fills so Apple's optical refraction and dynamic specular rim stay intact.
/// - On iOS 16..18 or Xcode 16: falls back to a calibrated multi-layer optical material + specular rim.
struct LiquidGlassSurface<S: InsettableShape>: ViewModifier {
    let shape: S
    let pal: SwissPalette
    let tintAccent: Bool
    let tintColor: Color?
    let clearStyle: Bool
    let interactive: Bool

    @ViewBuilder
    func body(content: Content) -> some View {
        #if compiler(>=6.2)
        if #available(iOS 26.0, *) {
            content
                .glassEffect(nativeGlassStyle(), in: shape)
        } else {
            legacyGlass(content)
        }
        #else
        legacyGlass(content)
        #endif
    }

    #if compiler(>=6.2)
    @available(iOS 26.0, *)
    private func nativeGlassStyle() -> Glass {
        var style: Glass = clearStyle ? Glass.clear : Glass.regular
        if let tint = tintColor {
            style = style.tint(tint)
        } else if tintAccent {
            style = style.tint(pal.accent.opacity(pal.dark ? 0.24 : 0.16))
        }
        if interactive {
            style = style.interactive()
        }
        return style
    }
    #endif

    private func legacyGlass(_ content: Content) -> some View {
        let activeTint: Color? = tintColor ?? (tintAccent ? pal.accent.opacity(pal.dark ? 0.14 : 0.10) : nil)
        return content
            .background(
                ZStack {
                    shape.fill(pal.dark ? Material.ultraThinMaterial : Material.regularMaterial)
                    shape.fill(
                        activeTint ?? pal.surface.opacity(pal.dark ? 0.42 : 0.64)
                    )
                    shape.fill(
                        LinearGradient(
                            colors: [
                                Color.white.opacity(pal.dark ? 0.12 : 0.56),
                                Color.white.opacity(0.0),
                            ],
                            startPoint: .topLeading,
                            endPoint: .center
                        )
                    )
                }
            )
            .overlay(specularRim)
            .clipShape(shape)
            .shadow(
                color: Color.black.opacity(pal.dark ? 0.28 : 0.08),
                radius: 14,
                x: 0,
                y: 6
            )
    }

    private var specularRim: some View {
        shape.strokeBorder(
            LinearGradient(
                colors: [
                    Color.white.opacity(pal.dark ? 0.30 : 0.85),
                    (tintColor != nil || tintAccent)
                        ? (tintColor ?? pal.accent).opacity(pal.dark ? 0.42 : 0.34)
                        : Color.white.opacity(pal.dark ? 0.08 : 0.35),
                    pal.border.opacity(pal.dark ? 0.55 : 0.65),
                ],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            ),
            lineWidth: 1
        )
    }
}

/// Cohesive Swiss Minimal 2.0 frosted card for scrolling content inside modal sheets.
/// Keeps content legible and crisp over native iOS 26 Liquid Glass sheets without glass-on-glass stacking.
struct SwissSheetCardSurface: ViewModifier {
    let pal: SwissPalette
    let cornerRadius: CGFloat
    let accentHighlighted: Bool

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        content
            .background(
                ZStack {
                    shape.fill(pal.surface.opacity(pal.dark ? 0.70 : 0.84))
                    if accentHighlighted {
                        shape.fill(pal.accent.opacity(pal.dark ? 0.10 : 0.07))
                    }
                    shape.fill(
                        LinearGradient(
                            colors: [
                                Color.white.opacity(pal.dark ? 0.06 : 0.48),
                                Color.white.opacity(0.0),
                            ],
                            startPoint: .topLeading,
                            endPoint: .center
                        )
                    )
                }
            )
            .overlay(
                shape.strokeBorder(
                    LinearGradient(
                        colors: [
                            accentHighlighted
                                ? pal.accent.opacity(pal.dark ? 0.52 : 0.45)
                                : Color.white.opacity(pal.dark ? 0.14 : 0.72),
                            pal.border.opacity(pal.dark ? 0.62 : 0.78),
                        ],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    ),
                    lineWidth: 1
                )
            )
            .clipShape(shape)
            .shadow(
                color: Color.black.opacity(pal.dark ? 0.16 : 0.05),
                radius: 10,
                x: 0,
                y: 4
            )
    }
}

extension View {
    func liquidGlass<S: InsettableShape>(
        in shape: S,
        pal: SwissPalette,
        tintAccent: Bool = false,
        tintColor: Color? = nil,
        clearStyle: Bool = false,
        interactive: Bool = false
    ) -> some View {
        modifier(
            LiquidGlassSurface(
                shape: shape,
                pal: pal,
                tintAccent: tintAccent,
                tintColor: tintColor,
                clearStyle: clearStyle,
                interactive: interactive
            )
        )
    }

    @ViewBuilder
    func liquidGlassID<ID: Hashable & Sendable>(
        _ id: ID,
        in namespace: Namespace.ID
    ) -> some View {
        #if compiler(>=6.2)
        if #available(iOS 26.0, *) {
            self.glassEffectID(id, in: namespace)
        } else {
            self
        }
        #else
        self
        #endif
    }

    func swissSheetCard(
        pal: SwissPalette,
        cornerRadius: CGFloat = 20,
        accentHighlighted: Bool = false
    ) -> some View {
        modifier(
            SwissSheetCardSurface(
                pal: pal,
                cornerRadius: cornerRadius,
                accentHighlighted: accentHighlighted
            )
        )
    }

    @ViewBuilder
    func numericTextTransitionIfAvailable() -> some View {
        if #available(iOS 17.0, *) {
            self.contentTransition(.numericText())
        } else {
            self
        }
    }

    /// Preserves native Apple iOS 26 Liquid Glass sheet chrome on iOS 26+ while providing
    /// frosted ultra-thin / regular material presentation on iOS 16.4..18.
    @ViewBuilder
    func liquidGlassSheet(pal: SwissPalette, mediumDetent: Bool = false) -> some View {
        #if compiler(>=6.2)
        if #available(iOS 26.0, *) {
            if mediumDetent {
                self
                    .presentationDetents([.medium, .large])
                    .presentationDragIndicator(.visible)
            } else {
                self
                    .presentationDragIndicator(.visible)
            }
        } else if #available(iOS 16.4, *) {
            if mediumDetent {
                self
                    .presentationDetents([.medium, .large])
                    .presentationBackground(pal.dark ? Material.ultraThinMaterial : Material.regularMaterial)
                    .presentationCornerRadius(30)
                    .presentationDragIndicator(.visible)
            } else {
                self
                    .presentationBackground(pal.dark ? Material.ultraThinMaterial : Material.regularMaterial)
                    .presentationCornerRadius(30)
                    .presentationDragIndicator(.visible)
            }
        } else {
            self.presentationDragIndicator(.visible)
        }
        #else
        if #available(iOS 16.4, *) {
            if mediumDetent {
                self
                    .presentationDetents([.medium, .large])
                    .presentationBackground(pal.dark ? Material.ultraThinMaterial : Material.regularMaterial)
                    .presentationCornerRadius(30)
                    .presentationDragIndicator(.visible)
            } else {
                self
                    .presentationBackground(pal.dark ? Material.ultraThinMaterial : Material.regularMaterial)
                    .presentationCornerRadius(30)
                    .presentationDragIndicator(.visible)
            }
        } else {
            self.presentationDragIndicator(.visible)
        }
        #endif
    }
}

/// Subtle ambient light canvas behind Liquid Glass elements so glass capsules and lenses
/// visibly refract soft color matched to the active Swiss ring accent.
struct LiquidAmbientBackdrop: View {
    let pal: SwissPalette
    let active: Bool
    let busy: Bool

    private var primaryOrbColor: Color {
        if active { return pal.accent }
        if busy { return pal.warn }
        return pal.info
    }

    var body: some View {
        ZStack {
            pal.bg.ignoresSafeArea()

            Circle()
                .fill(
                    RadialGradient(
                        colors: [
                            primaryOrbColor.opacity(active ? (pal.dark ? 0.25 : 0.18) : (pal.dark ? 0.11 : 0.08)),
                            primaryOrbColor.opacity(0.0),
                        ],
                        center: .center,
                        startRadius: 12,
                        endRadius: 235
                    )
                )
                .frame(width: 450, height: 450)
                .offset(x: -72, y: -155)
                .blur(radius: 26)

            Circle()
                .fill(
                    RadialGradient(
                        colors: [
                            (active ? pal.ai : pal.accent).opacity(active ? (pal.dark ? 0.18 : 0.12) : (pal.dark ? 0.08 : 0.06)),
                            Color.clear,
                        ],
                        center: .center,
                        startRadius: 10,
                        endRadius: 215
                    )
                )
                .frame(width: 400, height: 400)
                .offset(x: 112, y: 205)
                .blur(radius: 30)

            if active || busy {
                Circle()
                    .fill(
                        RadialGradient(
                            colors: [
                                primaryOrbColor.opacity(pal.dark ? 0.13 : 0.09),
                                Color.clear,
                            ],
                            center: .center,
                            startRadius: 8,
                            endRadius: 165
                        )
                    )
                    .frame(width: 320, height: 320)
                    .offset(y: -26)
                    .blur(radius: 24)
            }
        }
        .animation(.easeInOut(duration: 0.45), value: active)
        .animation(.easeInOut(duration: 0.45), value: busy)
        .allowsHitTesting(false)
    }
}

/// Delicate non-opaque top glow inside sheets so native iOS 26 Liquid Glass sheet depth shines through.
struct SwissSheetAmbientWash: View {
    let pal: SwissPalette

    var body: some View {
        ZStack(alignment: .top) {
            Color.clear
            RadialGradient(
                colors: [
                    pal.accent.opacity(pal.dark ? 0.10 : 0.07),
                    Color.clear,
                ],
                center: .top,
                startRadius: 10,
                endRadius: 260
            )
            .frame(height: 240)
            .ignoresSafeArea(edges: .top)
        }
        .allowsHitTesting(false)
    }
}

/// Monotonic phase integrator matching Android `RingPhaseController`:
/// guarantees zero angle jumps across connecting/connected speed changes, theme switches, or redraws.
private final class RingPhaseTracker: ObservableObject, @unchecked Sendable {
    private let lock = NSLock()
    private var angleDeg: Double = 0
    private var lastDate: Date?

    func angle(at date: Date, periodSec: Double) -> Double {
        lock.lock()
        defer { lock.unlock() }
        if let prev = lastDate {
            let dt = min(max(date.timeIntervalSince(prev), 0), 0.1)
            if periodSec > 0 {
                angleDeg = (angleDeg + (dt / periodSec) * 360.0).truncatingRemainder(dividingBy: 360.0)
            }
        }
        lastDate = date
        return angleDeg
    }
}

/// Android `SwissRingButtonView` ported 1-to-1 with authentic Apple iOS 26 Liquid Glass inner lens:
/// - Soft outer radial glow (gentle breathing while connecting)
/// - Crisp outer ring track (`ringWidth` 2..6pt)
/// - Monotonic 60/120fps orbiting luminous white dot + colored radial halo with zero phase jumps
/// - Frosted Liquid Glass inner disc (`innerR = 0.855 * outerR`) with crisp stroked power glyph
struct SwissLiquidRingButton: View {
    let isConnected: Bool
    let isBusy: Bool
    let hasError: Bool
    let pal: SwissPalette
    let ringWidth: CGFloat
    let ringGlow: Bool
    let interactive: Bool
    let size: CGFloat
    let action: () -> Void

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @StateObject private var phase = RingPhaseTracker()

    private var ringColor: Color {
        if isConnected { return pal.accent }
        if isBusy { return pal.warn }
        if hasError { return pal.danger }
        return pal.ringTrack
    }

    private var glyphColor: Color {
        if isConnected { return pal.accent }
        if isBusy { return pal.warn }
        if hasError { return pal.danger }
        return pal.muted
    }

    private var lensTintColor: Color? {
        if isConnected { return pal.accent.opacity(pal.dark ? 0.16 : 0.12) }
        if isBusy { return pal.warn.opacity(pal.dark ? 0.14 : 0.10) }
        if hasError { return pal.danger.opacity(pal.dark ? 0.14 : 0.10) }
        return nil
    }

    private var showOrbitDot: Bool {
        isConnected || isBusy || !interactive
    }

    private var shouldAnimate: Bool {
        showOrbitDot && !reduceMotion
    }

    private var accessibilityStateText: String {
        if isConnected { return "Подключено" }
        if isBusy { return "Подключение" }
        if hasError { return "Ошибка" }
        return "Отключено"
    }

    var body: some View {
        if interactive {
            Button(action: action) {
                ringCanvas
            }
            .buttonStyle(SwissPressButtonStyle(scale: 0.94))
            .contentShape(Circle())
            .accessibilityLabel("Кнопка подключения QUIC-Браслет")
            .accessibilityValue(accessibilityStateText)
        } else {
            ringCanvas
                .accessibilityHidden(true)
        }
    }

    private var ringCanvas: some View {
        TimelineView(.animation(paused: !shouldAnimate)) { timeline in
            let period: Double = isBusy ? 6.0 : 28.0
            let angleDeg = shouldAnimate ? phase.angle(at: timeline.date, periodSec: period) : 45.0
            let breath = isBusy ? (0.76 + 0.24 * sin(angleDeg * 3.0 * .pi / 180.0)) : 1.0

            let outerR = size * (interactive ? 0.422 : 0.415)
            let innerDiameter = outerR * 2.0 * 0.855
            let rad = (angleDeg - 90.0) * .pi / 180.0
            let dotX = cos(rad) * outerR
            let dotY = sin(rad) * outerR
            let dotR: CGFloat = (interactive ? 4.6 : 3.1) + max(0, (ringWidth - 3.0) * 0.35)
            let dotDiameter = dotR * 2.0
            let effectiveStroke = interactive ? ringWidth : max(1.6, ringWidth * 0.72)

            ZStack {
                if ringGlow && (isConnected || isBusy || hasError || !interactive) {
                    Circle()
                        .fill(
                            RadialGradient(
                                colors: [
                                    ringColor.opacity((pal.dark ? 0.34 : 0.24) * breath),
                                    ringColor.opacity(0.0),
                                ],
                                center: .center,
                                startRadius: outerR * 0.70,
                                endRadius: outerR + (interactive ? 22 : 10)
                            )
                        )
                        .frame(width: size + (interactive ? 40 : 18), height: size + (interactive ? 40 : 18))
                }

                // Outer ring border (exact Android SwissRingButtonView proportions)
                Circle()
                    .stroke(ringColor, style: StrokeStyle(lineWidth: effectiveStroke, lineCap: .round))
                    .frame(width: outerR * 2.0, height: outerR * 2.0)

                // Inner frosted Liquid Glass lens
                ZStack {
                    PowerGlyphShape()
                        .stroke(
                            glyphColor,
                            style: StrokeStyle(
                                lineWidth: interactive ? 3.2 : 2.1,
                                lineCap: .round,
                                lineJoin: .round
                            )
                        )
                        .frame(width: innerDiameter * 0.335, height: innerDiameter * 0.335)
                }
                .frame(width: innerDiameter, height: innerDiameter)
                .liquidGlass(
                    in: Circle(),
                    pal: pal,
                    tintColor: lensTintColor,
                    interactive: interactive
                )

                // Signature Android orbiting luminous white dot with radial colored halo
                if showOrbitDot {
                    ZStack {
                        if ringGlow {
                            Circle()
                                .fill(
                                    RadialGradient(
                                        colors: [ringColor.opacity(0.76), ringColor.opacity(0.0)],
                                        center: .center,
                                        startRadius: 1,
                                        endRadius: dotR * 3.0
                                    )
                                )
                                .frame(width: dotR * 6.0, height: dotR * 6.0)
                        }
                        Circle()
                            .fill(Color.white)
                            .frame(width: dotDiameter, height: dotDiameter)
                            .overlay(
                                Circle().stroke(ringColor, lineWidth: interactive ? 2.0 : 1.4)
                            )
                    }
                    .offset(x: dotX, y: dotY)
                }
            }
            .frame(width: size, height: size)
            .animation(.easeInOut(duration: 0.30), value: isConnected)
            .animation(.easeInOut(duration: 0.30), value: isBusy)
            .animation(.easeInOut(duration: 0.30), value: hasError)
        }
    }
}

/// Crisp stroked power icon matching Android `SwissRingButtonView` (280 deg open arc + vertical stem).
private struct PowerGlyphShape: Shape {
    func path(in rect: CGRect) -> Path {
        var path = Path()
        let cx = rect.midX
        let cy = rect.midY + rect.height * 0.04
        let r = min(rect.width, rect.height) * 0.44
        path.addArc(
            center: CGPoint(x: cx, y: cy),
            radius: r,
            startAngle: .degrees(-50),
            endAngle: .degrees(230),
            clockwise: false
        )
        path.move(to: CGPoint(x: cx, y: cy - r - rect.height * 0.11))
        path.addLine(to: CGPoint(x: cx, y: cy - rect.height * 0.04))
        return path
    }
}

/// Live RX/TX throughput sparkline matching Android's Stats Sheet chart.
struct TrafficSparklineView: View {
    let samples: [TrafficPoint]
    let pal: SwissPalette

    var body: some View {
        let maxVal = max(
            1024.0,
            (samples.map { max($0.rxBps, $0.txBps) }.max() ?? 1024.0) * 1.15
        )

        VStack(spacing: 4) {
            GeometryReader { geo in
                let w = max(geo.size.width, 8)
                let h = max(geo.size.height, 16)
                let count = max(samples.count, 2)

                ZStack {
                    // Subtle horizontal guide lines
                    Path { p in
                        for frac: CGFloat in [0.05, 0.5, 0.95] {
                            let y = h * frac
                            p.move(to: CGPoint(x: 0, y: y))
                            p.addLine(to: CGPoint(x: w, y: y))
                        }
                    }
                    .stroke(pal.divider.opacity(0.75), style: StrokeStyle(lineWidth: 1, dash: [3, 4]))

                    if samples.count >= 2 {
                        let rxVals = samples.map(\.rxBps)
                        let txVals = samples.map(\.txBps)

                        // RX area fill
                        areaPath(values: rxVals, maxVal: maxVal, w: w, h: h, count: count)
                            .fill(
                                LinearGradient(
                                    colors: [pal.accent.opacity(0.32), pal.accent.opacity(0.02)],
                                    startPoint: .top,
                                    endPoint: .bottom
                                )
                            )

                        // TX line (dashed/clean secondary)
                        linePath(values: txVals, maxVal: maxVal, w: w, h: h, count: count)
                            .stroke(
                                pal.info,
                                style: StrokeStyle(lineWidth: 1.7, lineCap: .round, lineJoin: .round)
                            )

                        // RX line (primary)
                        linePath(values: rxVals, maxVal: maxVal, w: w, h: h, count: count)
                            .stroke(
                                pal.accent,
                                style: StrokeStyle(lineWidth: 2.2, lineCap: .round, lineJoin: .round)
                            )

                        // Live trailing indicator dots
                        if let lastTx = txVals.last {
                            Circle()
                                .fill(pal.info)
                                .frame(width: 6, height: 6)
                                .position(x: w - 3, y: yPos(lastTx, maxVal: maxVal, h: h))
                        }
                        if let lastRx = rxVals.last {
                            Circle()
                                .fill(pal.accent)
                                .frame(width: 7, height: 7)
                                .shadow(color: pal.accent.opacity(0.65), radius: 4)
                                .position(x: w - 3, y: yPos(lastRx, maxVal: maxVal, h: h))
                        }
                    } else {
                        Text("График наполнится после начала трафика")
                            .font(.caption2)
                            .foregroundColor(pal.muted)
                    }
                }
            }
            .frame(height: 92)

            HStack {
                Text("Пик: \(formatCompactRate(maxVal))")
                    .font(.system(size: 10, weight: .medium, design: .monospaced))
                    .foregroundColor(pal.muted)
                Spacer()
                Text("Сейчас")
                    .font(.system(size: 10, weight: .medium))
                    .foregroundColor(pal.muted)
            }
        }
    }

    private func yPos(_ value: Double, maxVal: Double, h: CGFloat) -> CGFloat {
        h - CGFloat(min(max(value / maxVal, 0), 1)) * (h - 10) - 5
    }

    private func linePath(values: [Double], maxVal: Double, w: CGFloat, h: CGFloat, count: Int) -> Path {
        var p = Path()
        for (i, v) in values.enumerated() {
            let x = (CGFloat(i) / CGFloat(count - 1)) * (w - 4) + 2
            let y = yPos(v, maxVal: maxVal, h: h)
            if i == 0 { p.move(to: CGPoint(x: x, y: y)) }
            else { p.addLine(to: CGPoint(x: x, y: y)) }
        }
        return p
    }

    private func areaPath(values: [Double], maxVal: Double, w: CGFloat, h: CGFloat, count: Int) -> Path {
        var p = linePath(values: values, maxVal: maxVal, w: w, h: h, count: count)
        p.addLine(to: CGPoint(x: w - 2, y: h))
        p.addLine(to: CGPoint(x: 2, y: h))
        p.closeSubpath()
        return p
    }

    private func formatCompactRate(_ bps: Double) -> String {
        if bps < 1024 { return "\(Int(bps)) Б/с" }
        let kbps = bps / 1024.0
        if kbps < 1024 { return String(format: "%.0f КБ/с", kbps) }
        return String(format: "%.1f МБ/с", kbps / 1024.0)
    }
}
