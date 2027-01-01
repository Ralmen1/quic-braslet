import CoreImage
import CoreImage.CIFilterBuiltins
import Foundation
import SwiftUI
import UIKit

private enum ActiveSheet: Identifiable {
    case settings
    case profiles
    case logs
    case stats
    case diagnostics

    var id: Int {
        switch self {
        case .settings: return 1
        case .profiles: return 2
        case .logs: return 3
        case .stats: return 4
        case .diagnostics: return 5
        }
    }
}

struct ContentView: View {
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var vpn = VpnManager()
    @Namespace private var modeAnimNs
    @Namespace private var topBarGlassNs
    @Namespace private var dockGlassNs

    @State private var activeSheet: ActiveSheet?
    @State private var showImportLinkSheet = false
    @State private var showQrScanner = false
    @State private var showManualEditor = false
    @State private var editingProfile: ServerProfile?
    @State private var shareProfile: ServerProfile?

    @State private var pendingImportProfile: ServerProfile?
    @State private var pendingImportMessage: String = ""
    @State private var showImportConfirmAlert = false
    @State private var alertErrorMessage: String?
    @State private var themeSpinAngle: Double = 0

    private var pal: SwissPalette {
        SwissPalette.make(dark: vpn.isDarkTheme, ring: vpn.ringColorKey)
    }

    private var statusDotColor: Color {
        if vpn.isConnected { return pal.accent }
        if vpn.isBusy { return pal.warn }
        if vpn.lastErrorMessage != nil { return pal.danger }
        return pal.muted.opacity(0.65)
    }

    private var statusPillTint: Color? {
        if vpn.isConnected { return pal.accent.opacity(pal.dark ? 0.22 : 0.14) }
        if vpn.isBusy { return pal.warn.opacity(pal.dark ? 0.18 : 0.12) }
        if vpn.lastErrorMessage != nil { return pal.danger.opacity(pal.dark ? 0.18 : 0.12) }
        return nil
    }

    private var timerDisplayText: String {
        if vpn.isBusy { return "..." }
        if vpn.isConnected { return vpn.formattedElapsed }
        return "00:00:00"
    }

    private var timerColor: Color {
        if vpn.isBusy { return pal.warn }
        if vpn.isConnected { return pal.accent }
        if vpn.lastErrorMessage != nil { return pal.danger }
        return pal.muted.opacity(0.78)
    }

    var body: some View {
        ZStack {
            LiquidAmbientBackdrop(pal: pal, active: vpn.isConnected, busy: vpn.isBusy)

            VStack(spacing: 0) {
                topBar
                    .padding(.horizontal, 18)
                    .padding(.top, 10)

                if let upd = vpn.availableUpdate {
                    updateBanner(upd)
                        .padding(.horizontal, 18)
                        .padding(.top, 12)
                }

                Spacer(minLength: 16)

                statusPill
                    .padding(.bottom, 20)

                SwissLiquidRingButton(
                    isConnected: vpn.isConnected,
                    isBusy: vpn.isBusy,
                    hasError: vpn.lastErrorMessage != nil,
                    pal: pal,
                    ringWidth: CGFloat(vpn.ringWidth),
                    ringGlow: vpn.ringGlow,
                    interactive: true,
                    size: 214
                ) {
                    UIImpactFeedbackGenerator(style: .medium).impactOccurred()
                    vpn.toggleConnection()
                }
                .padding(.bottom, 14)

                Text(timerDisplayText)
                    .font(.system(size: 18, weight: .bold, design: .monospaced))
                    .foregroundColor(timerColor)
                    .numericTextTransitionIfAvailable()
                    .animation(.easeInOut(duration: 0.22), value: timerDisplayText)
                    .padding(.bottom, 24)

                modeSegmentedControl
                    .padding(.horizontal, 30)

                if let err = vpn.lastErrorMessage, !err.isEmpty {
                    errorBanner(err)
                        .padding(.horizontal, 18)
                        .padding(.top, 14)
                }

                Spacer(minLength: 16)

                bottomMetricsBar
                    .padding(.horizontal, 18)
                    .padding(.bottom, 14)
            }
            .frame(maxWidth: 520)
        }
        .preferredColorScheme(vpn.isDarkTheme ? .dark : .light)
        .onChange(of: scenePhase) { phase in
            if phase == .active {
                vpn.pollStatusOnce()
            }
        }
        .onOpenURL { url in
            handleIncomingUri(url.absoluteString)
        }
        .sheet(item: $activeSheet) { sheet in
            switch sheet {
            case .settings:
                SettingsSheetView(
                    vpn: vpn,
                    pal: pal,
                    onOpenProfiles: { activeSheet = .profiles },
                    onOpenLogs: { activeSheet = .logs },
                    onOpenStats: { activeSheet = .stats },
                    onOpenDiagnostics: { activeSheet = .diagnostics }
                )
                .liquidGlassSheet(pal: pal)
            case .profiles:
                ProfilesSheetView(
                    vpn: vpn,
                    pal: pal,
                    onTapImportLink: {
                        activeSheet = nil
                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.25) {
                            showImportLinkSheet = true
                        }
                    },
                    onTapScanQr: {
                        activeSheet = nil
                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.25) {
                            showQrScanner = true
                        }
                    },
                    onTapAddManual: {
                        editingProfile = nil
                        activeSheet = nil
                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.25) {
                            showManualEditor = true
                        }
                    },
                    onTapEdit: { prof in
                        editingProfile = prof
                        activeSheet = nil
                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.25) {
                            showManualEditor = true
                        }
                    },
                    onTapShare: { prof in
                        activeSheet = nil
                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.25) {
                            shareProfile = prof
                        }
                    }
                )
                .liquidGlassSheet(pal: pal)
            case .logs:
                LogsSheetView(vpn: vpn, pal: pal)
                    .liquidGlassSheet(pal: pal)
            case .stats:
                StatsSheetView(vpn: vpn, pal: pal)
                    .liquidGlassSheet(pal: pal)
            case .diagnostics:
                DiagnosticsSheetView(vpn: vpn, pal: pal)
                    .liquidGlassSheet(pal: pal)
            }
        }
        .sheet(isPresented: $showImportLinkSheet) {
            ImportLinkSheet(
                pal: pal,
                onSubmit: { rawUri in
                    showImportLinkSheet = false
                    handleIncomingUri(rawUri)
                },
                onCancel: { showImportLinkSheet = false }
            )
            .liquidGlassSheet(pal: pal, mediumDetent: true)
        }
        .fullScreenCover(isPresented: $showQrScanner) {
            QrScannerView(
                onCodeScanned: { scanned in
                    showQrScanner = false
                    handleIncomingUri(scanned)
                },
                onCancel: { showQrScanner = false }
            )
            .ignoresSafeArea()
        }
        .sheet(isPresented: $showManualEditor) {
            ManualProfileSheet(
                pal: pal,
                initialProfile: editingProfile,
                onSave: { saved in
                    vpn.upsertProfile(saved, selectAfter: true)
                    showManualEditor = false
                },
                onCancel: { showManualEditor = false }
            )
            .liquidGlassSheet(pal: pal)
        }
        .sheet(item: $shareProfile) { prof in
            ShareProfileQrSheet(profile: prof, pal: pal)
                .liquidGlassSheet(pal: pal, mediumDetent: true)
        }
        .alert("Импорт профиля", isPresented: $showImportConfirmAlert) {
            Button("Добавить") {
                if let prof = pendingImportProfile {
                    vpn.upsertProfile(prof, selectAfter: true)
                }
                pendingImportProfile = nil
            }
            Button("Отмена", role: .cancel) {
                pendingImportProfile = nil
            }
        } message: {
            Text(pendingImportMessage)
        }
        .alert(
            "Ошибка",
            isPresented: Binding(
                get: { alertErrorMessage != nil },
                set: { if !$0 { alertErrorMessage = nil } }
            )
        ) {
            Button("ОК", role: .cancel) { alertErrorMessage = nil }
        } message: {
            Text(alertErrorMessage ?? "")
        }
    }

    // MARK: - Top Bar (Android `QUIC-Браслет` + DEV + Sun/Moon, Terminal, Sliders in GlassEffectContainer)

    private var topBar: some View {
        HStack(spacing: 8) {
            HStack(spacing: 7) {
                Text("QUIC-Браслет")
                    .font(.system(size: 19, weight: .bold))
                    .foregroundColor(pal.text)
                    .lineLimit(1)

                if vpn.debugMode {
                    Text("DEV")
                        .font(.system(size: 9.5, weight: .bold))
                        .foregroundColor(pal.warn)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(pal.warn.opacity(0.15))
                        .overlay(
                            Capsule().stroke(pal.warn.opacity(0.55), lineWidth: 1)
                        )
                        .clipShape(Capsule())
                }
            }

            Spacer()

            LiquidGlassGroup(spacing: 12) {
                HStack(spacing: 8) {
                    topGlassIconButton(
                        systemName: vpn.isDarkTheme ? "sun.max" : "moon",
                        glassId: "top_theme",
                        label: "Сменить тему",
                        rotationDeg: themeSpinAngle
                    ) {
                        UIImpactFeedbackGenerator(style: .light).impactOccurred()
                        withAnimation(.easeInOut(duration: 0.28)) {
                            themeSpinAngle += 180
                            vpn.isDarkTheme.toggle()
                        }
                    }

                    topGlassIconButton(
                        systemName: "terminal",
                        glassId: "top_logs",
                        label: "Консоль логов"
                    ) {
                        UIImpactFeedbackGenerator(style: .light).impactOccurred()
                        activeSheet = .logs
                    }

                    topGlassIconButton(
                        systemName: "slider.horizontal.3",
                        glassId: "top_settings",
                        label: "Настройки"
                    ) {
                        UIImpactFeedbackGenerator(style: .light).impactOccurred()
                        activeSheet = .settings
                    }
                }
            }
        }
    }

    private func topGlassIconButton(
        systemName: String,
        glassId: String,
        label: String,
        rotationDeg: Double = 0,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            Image(systemName: systemName)
                .font(.system(size: 15.5, weight: .semibold))
                .foregroundColor(pal.text)
                .rotationEffect(.degrees(rotationDeg))
                .frame(width: 38, height: 38)
                .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .liquidGlass(in: Circle(), pal: pal, interactive: true)
        .liquidGlassID(glassId, in: topBarGlassNs)
        .accessibilityLabel(label)
    }

    // MARK: - Update Banner

    private func updateBanner(_ upd: IosUpdateInfo) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "arrow.down.circle.fill")
                .font(.system(size: 18, weight: .semibold))
                .foregroundColor(pal.accent)
            VStack(alignment: .leading, spacing: 2) {
                Text("Обновление \(upd.tag)")
                    .font(.caption.weight(.bold))
                    .foregroundColor(pal.text)
                Text("Доступно в KSign и по прямой ссылке")
                    .font(.caption2)
                    .foregroundColor(pal.muted)
            }
            Spacer()
            if let url = URL(string: upd.downloadUrl) {
                Link("Скачать", destination: url)
                    .font(.caption.weight(.bold))
                    .foregroundColor(pal.dark ? Color(hex: 0x0E1015) : .white)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .background(pal.accent)
                    .clipShape(Capsule())
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .liquidGlass(in: RoundedRectangle(cornerRadius: 18, style: .continuous), pal: pal, tintAccent: true)
    }

    // MARK: - Dismissible Error Banner

    private func errorBanner(_ err: String) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.system(size: 14, weight: .semibold))
                .foregroundColor(pal.danger)
            Text(err)
                .font(.footnote)
                .foregroundColor(pal.danger)
                .multilineTextAlignment(.leading)
                .frame(maxWidth: .infinity, alignment: .leading)
            Button {
                UIImpactFeedbackGenerator(style: .light).impactOccurred()
                withAnimation(.easeOut(duration: 0.2)) {
                    vpn.lastErrorMessage = nil
                }
            } label: {
                Image(systemName: "xmark")
                    .font(.system(size: 11, weight: .bold))
                    .foregroundColor(pal.muted)
                    .padding(6)
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Скрыть ошибку")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .liquidGlass(
            in: RoundedRectangle(cornerRadius: 16, style: .continuous),
            pal: pal,
            tintColor: pal.danger.opacity(pal.dark ? 0.16 : 0.10)
        )
    }

    // MARK: - Status Pill (Android `Состояние | Цель` in Liquid Glass Capsule)

    private var statusPill: some View {
        Button {
            UIImpactFeedbackGenerator(style: .light).impactOccurred()
            activeSheet = .profiles
        } label: {
            HStack(spacing: 8) {
                Circle()
                    .fill(statusDotColor)
                    .frame(width: 8.5, height: 8.5)
                    .shadow(
                        color: (vpn.isConnected || vpn.isBusy) ? statusDotColor.opacity(0.75) : .clear,
                        radius: 5
                    )

                Text(statusPillTitle)
                    .font(.subheadline.weight(.semibold))
                    .foregroundColor(pal.text)
                    .lineLimit(1)

                if vpn.routeAllApps && !vpn.activeProfile.builtin && vpn.mode == .online {
                    Text("ВСЕ")
                        .font(.system(size: 9.5, weight: .bold))
                        .foregroundColor(pal.accent)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(pal.accent.opacity(0.18))
                        .clipShape(Capsule())
                }

                Image(systemName: "chevron.down")
                    .font(.system(size: 11, weight: .bold))
                    .foregroundColor(pal.muted)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 9.5)
            .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .liquidGlass(
            in: Capsule(),
            pal: pal,
            tintColor: statusPillTint,
            interactive: true
        )
        .accessibilityLabel("Статус подключения и выбор профиля")
        .accessibilityValue(statusPillTitle)
    }

    private var statusPillTitle: String {
        let target = vpn.mode == .local ? "Локально" : vpn.activeProfile.name
        if vpn.isBusy {
            return "\(vpn.statusDisplayRu) | \(target)"
        }
        if vpn.isConnected {
            return "Подключено | \(target)"
        }
        if vpn.lastErrorMessage != nil {
            return "Ошибка | \(target)"
        }
        return "Отключено | \(target)"
    }

    // MARK: - Mode Segmented Control (Android Sliding Pill in Liquid Glass Capsule)

    private var modeSegmentedControl: some View {
        HStack(spacing: 4) {
            ForEach(VpnMode.allCases) { item in
                let selected = vpn.mode == item
                Button {
                    guard !vpn.isConnected && !vpn.isBusy else { return }
                    guard vpn.mode != item else { return }
                    UIImpactFeedbackGenerator(style: .light).impactOccurred()
                    withAnimation(.spring(response: 0.30, dampingFraction: 0.80)) {
                        vpn.mode = item
                    }
                } label: {
                    ZStack {
                        if selected {
                            Capsule()
                                .fill(pal.accent)
                                .overlay(
                                    Capsule()
                                        .fill(
                                            LinearGradient(
                                                colors: [Color.white.opacity(0.24), Color.clear],
                                                startPoint: .top,
                                                endPoint: .bottom
                                            )
                                        )
                                )
                                .shadow(color: pal.accent.opacity(0.36), radius: 8, y: 2)
                                .matchedGeometryEffect(id: "modePill", in: modeAnimNs)
                        }
                        Text(item.titleRu)
                            .font(.subheadline.weight(.semibold))
                            .foregroundColor(
                                selected
                                    ? (pal.dark ? Color(hex: 0x0E1015) : .white)
                                    : pal.muted
                            )
                            .padding(.vertical, 10.5)
                            .frame(maxWidth: .infinity)
                    }
                    .contentShape(Capsule())
                }
                .buttonStyle(.plain)
                .disabled(vpn.isConnected || vpn.isBusy)
            }
        }
        .padding(4.5)
        .liquidGlass(in: Capsule(), pal: pal, interactive: false)
        .opacity((vpn.isConnected || vpn.isBusy) ? 0.68 : 1.0)
    }

    // MARK: - Bottom Metrics Bar (Android RX / TX / Brain + Compact Stats Pill in GlassEffectContainer)

    private var bottomMetricsBar: some View {
        LiquidGlassGroup(spacing: 12) {
            HStack(spacing: 10) {
                Button {
                    UIImpactFeedbackGenerator(style: .light).impactOccurred()
                    activeSheet = .stats
                } label: {
                    HStack(spacing: 10) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("↓ RX")
                                .font(.system(size: 10, weight: .bold))
                                .foregroundColor(pal.accent)
                            Text(vpn.isConnected ? formatBytes(vpn.coreStatus.rx_bytes) : "-")
                                .font(.caption.weight(.semibold).monospacedDigit())
                                .foregroundColor(pal.text)
                                .lineLimit(1)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)

                        Rectangle()
                            .fill(pal.divider.opacity(0.85))
                            .frame(width: 1, height: 24)

                        VStack(alignment: .leading, spacing: 2) {
                            Text("↑ TX")
                                .font(.system(size: 10, weight: .bold))
                                .foregroundColor(pal.info)
                            Text(vpn.isConnected ? formatBytes(vpn.coreStatus.tx_bytes) : "-")
                                .font(.caption.weight(.semibold).monospacedDigit())
                                .foregroundColor(pal.text)
                                .lineLimit(1)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)

                        Rectangle()
                            .fill(pal.divider.opacity(0.85))
                            .frame(width: 1, height: 24)

                        VStack(alignment: .leading, spacing: 2) {
                            Text("ИИ-МОЗГ")
                                .font(.system(size: 10, weight: .bold))
                                .foregroundColor(pal.ai)
                            Text("\(vpn.coreStatus.brain_flows) пот.")
                                .font(.caption.weight(.semibold).monospacedDigit())
                                .foregroundColor(pal.text)
                                .lineLimit(1)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .padding(.horizontal, 15)
                    .frame(height: 56)
                    .frame(maxWidth: .infinity)
                    .contentShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
                }
                .buttonStyle(.plain)
                .liquidGlass(
                    in: RoundedRectangle(cornerRadius: 20, style: .continuous),
                    pal: pal,
                    interactive: true
                )
                .liquidGlassID("dock_metrics", in: dockGlassNs)

                Button {
                    UIImpactFeedbackGenerator(style: .light).impactOccurred()
                    activeSheet = .stats
                } label: {
                    VStack(spacing: 3) {
                        Image(systemName: "chart.xyaxis.line")
                            .font(.system(size: 16, weight: .semibold))
                            .foregroundColor(vpn.isConnected ? pal.accent : pal.text)
                        Text("Стат.")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundColor(pal.text)
                    }
                    .frame(width: 64, height: 56)
                    .contentShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
                }
                .buttonStyle(.plain)
                .liquidGlass(
                    in: RoundedRectangle(cornerRadius: 20, style: .continuous),
                    pal: pal,
                    tintAccent: vpn.isConnected,
                    interactive: true
                )
                .liquidGlassID("dock_stats", in: dockGlassNs)
                .accessibilityLabel("Статистика и ИИ-мозг")
            }
        }
    }

    private func handleIncomingUri(_ raw: String) {
        switch ProfileUriParser.parse(raw) {
        case .success(let prof):
            pendingImportProfile = prof
            pendingImportMessage = ProfileUriParser.confirmationSummary(for: prof, existing: vpn.profiles)
            showImportConfirmAlert = true
        case .failure(let err):
            alertErrorMessage = err.message
        }
    }
}

private func formatBytes(_ bytes: UInt64) -> String {
    if bytes < 1024 { return "\(bytes) Б" }
    let kb = Double(bytes) / 1024.0
    if kb < 1024.0 { return String(format: "%.1f КБ", kb) }
    let mb = kb / 1024.0
    if mb < 1024.0 { return String(format: "%.1f МБ", mb) }
    return String(format: "%.2f ГБ", mb / 1024.0)
}

private func formatRate(_ bps: Double) -> String {
    if bps < 1024 { return "\(Int(bps)) Б/с" }
    let kbps = bps / 1024.0
    if kbps < 1024 { return String(format: "%.1f КБ/с", kbps) }
    return String(format: "%.2f МБ/с", kbps / 1024.0)
}

// MARK: - Reusable Swiss Sheet Card & Input Helpers

private struct GlassSectionCard<Content: View>: View {
    let title: String
    let pal: SwissPalette
    var accentHighlighted: Bool = false
    @ViewBuilder let content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(title.uppercased())
                .font(.system(size: 11, weight: .bold))
                .tracking(0.6)
                .foregroundColor(pal.muted)
            content()
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .swissSheetCard(pal: pal, cornerRadius: 20, accentHighlighted: accentHighlighted)
    }
}

private struct SwissFieldStyle: ViewModifier {
    let pal: SwissPalette
    var isError: Bool = false

    func body(content: Content) -> some View {
        content
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
            .background(pal.inputBg.opacity(pal.dark ? 0.90 : 0.95))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(isError ? pal.danger : pal.border, lineWidth: 1)
            )
            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
    }
}

private extension View {
    func swissField(pal: SwissPalette, isError: Bool = false) -> some View {
        modifier(SwissFieldStyle(pal: pal, isError: isError))
    }
}

// MARK: - Settings Sheet (Android Swiss Menu + Cohesive Glass Cards)

private struct SettingsSheetView: View {
    @ObservedObject var vpn: VpnManager
    let pal: SwissPalette
    var onOpenProfiles: () -> Void
    var onOpenLogs: () -> Void
    var onOpenStats: () -> Void
    var onOpenDiagnostics: () -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var newDomainText: String = ""
    @State private var domainError: String?
    @State private var copiedRepo = false

    var body: some View {
        NavigationStack {
            ZStack {
                SwissSheetAmbientWash(pal: pal)

                ScrollView {
                    VStack(spacing: 14) {
                        GlassSectionCard(title: "Серверы и маршрутизация", pal: pal) {
                            Button(action: onOpenProfiles) {
                                HStack(spacing: 10) {
                                    Image(systemName: "server.rack")
                                        .foregroundColor(pal.accent)
                                        .frame(width: 24)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text("Профили серверов")
                                            .font(.subheadline.weight(.semibold))
                                            .foregroundColor(pal.text)
                                        Text(vpn.activeProfile.name)
                                            .font(.caption)
                                            .foregroundColor(pal.muted)
                                    }
                                    Spacer()
                                    if vpn.activeProfile.builtin {
                                        Text("Публичный")
                                            .font(.system(size: 10, weight: .semibold))
                                            .foregroundColor(pal.muted)
                                            .padding(.horizontal, 7)
                                            .padding(.vertical, 3)
                                            .background(pal.surfaceAlt)
                                            .clipShape(Capsule())
                                    }
                                    Image(systemName: "chevron.right")
                                        .font(.caption.weight(.bold))
                                        .foregroundColor(pal.muted)
                                }
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)

                            Divider().overlay(pal.divider)

                            Toggle(isOn: $vpn.routeAllApps) {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("Все сайты и приложения")
                                        .font(.subheadline.weight(.medium))
                                        .foregroundColor(pal.text)
                                    Text(
                                        vpn.activeProfile.builtin
                                            ? "Доступно только для собственного сервера."
                                            : "Весь внешний трафик (кроме .ru, Apple Push и LAN) через EU-мост."
                                    )
                                    .font(.caption)
                                    .foregroundColor(pal.muted)
                                }
                            }
                            .tint(pal.accent)
                            .disabled(vpn.activeProfile.builtin || vpn.mode == .local || vpn.isConnected || vpn.isBusy)

                            Divider().overlay(pal.divider)

                            Toggle(isOn: $vpn.enableTelegram) {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("Обход Telegram")
                                        .font(.subheadline.weight(.medium))
                                        .foregroundColor(pal.text)
                                    Text("Личный EU-мост или встроенный Zero-VPS WebSocket-мост.")
                                        .font(.caption)
                                        .foregroundColor(pal.muted)
                                }
                            }
                            .tint(pal.accent)
                            .disabled(vpn.isConnected || vpn.isBusy)

                            if vpn.enableTelegram {
                                Divider().overlay(pal.divider)
                                Toggle(isOn: $vpn.enableTgCfRelays) {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text("Cloudflare-релеи Telegram")
                                            .font(.subheadline.weight(.medium))
                                            .foregroundColor(pal.text)
                                        Text("Для общего сервера и локального режима при блокировке IP оператором.")
                                            .font(.caption)
                                            .foregroundColor(pal.muted)
                                    }
                                }
                                .tint(pal.accent)
                                .disabled(vpn.isConnected || vpn.isBusy)
                            }

                            Divider().overlay(pal.divider)

                            HStack(spacing: 10) {
                                Image(systemName: "gamecontroller")
                                    .foregroundColor(vpn.activeProfile.builtin ? pal.muted : pal.accent)
                                    .frame(width: 24)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("Игры Supercell (TCP:9339)")
                                        .font(.subheadline.weight(.medium))
                                        .foregroundColor(pal.text)
                                    Text(
                                        vpn.activeProfile.builtin
                                            ? "Включается автоматически при выборе личного сервера."
                                            : "Активно автоматически через личный EU-мост."
                                    )
                                    .font(.caption)
                                    .foregroundColor(pal.muted)
                                }
                                Spacer()
                                Text(vpn.activeProfile.builtin ? "Личный" : "Авто")
                                    .font(.system(size: 10, weight: .bold))
                                    .foregroundColor(vpn.activeProfile.builtin ? pal.muted : pal.accent)
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 3)
                                    .background((vpn.activeProfile.builtin ? pal.surfaceAlt : pal.accent.opacity(0.16)))
                                    .clipShape(Capsule())
                            }
                        }

                        GlassSectionCard(title: "Свои домены через мост", pal: pal) {
                            if vpn.activeProfile.builtin {
                                Text("Пользовательские домены и игры Supercell (TCP:9339) работают на собственном сервере.")
                                    .font(.caption)
                                    .foregroundColor(pal.muted)
                            } else {
                                HStack(spacing: 8) {
                                    TextField("например, example.com", text: $newDomainText)
                                        .textInputAutocapitalization(.never)
                                        .autocorrectionDisabled(true)
                                        .submitLabel(.done)
                                        .onSubmit { submitDomain() }
                                        .font(.footnote.monospaced())
                                        .swissField(pal: pal, isError: domainError != nil)

                                    Button {
                                        submitDomain()
                                    } label: {
                                        Text("Добавить")
                                            .font(.footnote.weight(.semibold))
                                            .foregroundColor(pal.dark ? Color(hex: 0x0E1015) : .white)
                                            .padding(.horizontal, 13)
                                            .padding(.vertical, 10)
                                            .background(pal.accent)
                                            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                                    }
                                    .buttonStyle(SwissPressButtonStyle(scale: 0.95))
                                    .disabled(newDomainText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                                }

                                if let err = domainError {
                                    Text(err)
                                        .font(.caption)
                                        .foregroundColor(pal.danger)
                                }

                                if !vpn.extraDomains.isEmpty {
                                    VStack(spacing: 6) {
                                        if vpn.extraDomains.count > 1 {
                                            HStack {
                                                Text("Добавлено: \(vpn.extraDomains.count)")
                                                    .font(.caption2)
                                                    .foregroundColor(pal.muted)
                                                Spacer()
                                                Button("Очистить") {
                                                    vpn.clearExtraDomains()
                                                }
                                                .font(.caption.weight(.semibold))
                                                .foregroundColor(pal.danger)
                                                .buttonStyle(.plain)
                                            }
                                        }

                                        ForEach(vpn.extraDomains, id: \.self) { dom in
                                            HStack {
                                                Text(dom)
                                                    .font(.footnote.monospaced())
                                                    .foregroundColor(pal.text)
                                                Spacer()
                                                Button {
                                                    vpn.removeExtraDomain(dom)
                                                } label: {
                                                    Image(systemName: "xmark.circle.fill")
                                                        .foregroundColor(pal.muted)
                                                }
                                                .buttonStyle(.plain)
                                                .accessibilityLabel("Удалить \(dom)")
                                            }
                                            .padding(.horizontal, 11)
                                            .padding(.vertical, 8)
                                            .background(pal.surfaceAlt.opacity(0.75))
                                            .clipShape(RoundedRectangle(cornerRadius: 11, style: .continuous))
                                        }
                                    }
                                }
                            }
                        }

                        GlassSectionCard(title: "Оформление и кольцо", pal: pal) {
                            HStack(spacing: 16) {
                                SwissLiquidRingButton(
                                    isConnected: true,
                                    isBusy: false,
                                    hasError: false,
                                    pal: pal,
                                    ringWidth: CGFloat(vpn.ringWidth),
                                    ringGlow: vpn.ringGlow,
                                    interactive: false,
                                    size: 84,
                                    action: {}
                                )

                                VStack(alignment: .leading, spacing: 10) {
                                    VStack(alignment: .leading, spacing: 1) {
                                        Text(vpn.ringColorKey.labelRu)
                                            .font(.subheadline.weight(.bold))
                                            .foregroundColor(pal.text)
                                        Text("Цвет кольца")
                                            .font(.caption2)
                                            .foregroundColor(pal.muted)
                                    }

                                    Toggle("Темная тема", isOn: $vpn.isDarkTheme)
                                        .font(.subheadline.weight(.medium))
                                        .tint(pal.accent)

                                    Toggle("Свечение кольца", isOn: $vpn.ringGlow)
                                        .font(.subheadline.weight(.medium))
                                        .tint(pal.accent)
                                }
                            }

                            Divider().overlay(pal.divider)

                            VStack(alignment: .leading, spacing: 8) {
                                HStack {
                                    Text("Толщина кольца")
                                        .font(.caption.weight(.semibold))
                                        .foregroundColor(pal.muted)
                                    Spacer()
                                    Text("\(Int(vpn.ringWidth)) pt")
                                        .font(.caption.monospaced().weight(.semibold))
                                        .foregroundColor(pal.text)
                                }
                                Slider(value: $vpn.ringWidth, in: 2...6, step: 1)
                                    .tint(pal.accent)
                            }

                            HStack(spacing: 0) {
                                ForEach(RingAccentKey.allCases) { key in
                                    let col = key.color(dark: vpn.isDarkTheme)
                                    let selected = vpn.ringColorKey == key
                                    Button {
                                        UIImpactFeedbackGenerator(style: .light).impactOccurred()
                                        withAnimation(.spring(response: 0.25, dampingFraction: 0.7)) {
                                            vpn.ringColorKey = key
                                        }
                                    } label: {
                                        ZStack {
                                            Circle()
                                                .fill(col)
                                                .frame(width: 28, height: 28)
                                                .scaleEffect(selected ? 1.08 : 1.0)
                                            if selected {
                                                Circle()
                                                    .stroke(pal.text, lineWidth: 2.4)
                                                    .frame(width: 36, height: 36)
                                            }
                                        }
                                        .frame(maxWidth: .infinity)
                                        .frame(height: 38)
                                    }
                                    .buttonStyle(.plain)
                                    .accessibilityLabel("Цвет \(key.labelRu)")
                                }
                            }
                            .padding(.top, 2)
                        }

                        GlassSectionCard(title: "Инструменты и диагностика", pal: pal) {
                            actionRow(
                                icon: "stethoscope",
                                title: "Диагностика сайтов",
                                subtitle: "Google, YouTube, Instagram, X, Telegram, RuTracker",
                                action: onOpenDiagnostics
                            )
                            Divider().overlay(pal.divider)
                            actionRow(
                                icon: "chart.xyaxis.line",
                                title: "Статистика и ИИ-мозг",
                                subtitle: "График RX/TX, модель \(vpn.coreStatus.brain_model_sha)",
                                action: onOpenStats
                            )
                            Divider().overlay(pal.divider)
                            actionRow(
                                icon: "terminal",
                                title: "Консоль логов",
                                subtitle: "События ядра и приложения",
                                action: onOpenLogs
                            )
                            Divider().overlay(pal.divider)
                            Toggle("Подробные логи (DEV)", isOn: $vpn.debugMode)
                                .font(.subheadline.weight(.medium))
                                .tint(pal.accent)
                                .disabled(vpn.isConnected || vpn.isBusy)
                        }

                        GlassSectionCard(title: "Обновления и KSign", pal: pal) {
                            HStack {
                                Text("Версия")
                                    .font(.subheadline)
                                    .foregroundColor(pal.text)
                                Spacer()
                                Text("\(vpn.appVersion) (\(VpnManager.currentReleaseTag))")
                                    .font(.caption.monospaced().weight(.semibold))
                                    .foregroundColor(pal.muted)
                            }

                            Button {
                                UIImpactFeedbackGenerator(style: .light).impactOccurred()
                                Task { await vpn.checkForUpdates(manual: true) }
                            } label: {
                                HStack {
                                    Image(systemName: "arrow.clockwise")
                                    Text("Проверить обновления")
                                        .font(.subheadline.weight(.semibold))
                                    Spacer()
                                    if vpn.isCheckingUpdate {
                                        ProgressView()
                                    }
                                }
                                .foregroundColor(pal.accent)
                                .padding(.vertical, 4)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .disabled(vpn.isCheckingUpdate)

                            if let status = vpn.updateStatusText {
                                Text(status)
                                    .font(.caption)
                                    .foregroundColor(vpn.availableUpdate != nil ? pal.accent : pal.muted)
                            }

                            if let upd = vpn.availableUpdate, let url = URL(string: upd.downloadUrl) {
                                Link(destination: url) {
                                    Label("Скачать \(upd.tag) (.ipa)", systemImage: "arrow.down.doc")
                                        .font(.subheadline.weight(.semibold))
                                        .foregroundColor(pal.accent)
                                }
                            }

                            Divider().overlay(pal.divider)

                            VStack(alignment: .leading, spacing: 8) {
                                Text("Репозиторий KSign / Feather")
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundColor(pal.text)
                                Text("Добавь ссылку один раз в KSign -> Источники, и новые версии будут приходить туда.")
                                    .font(.caption)
                                    .foregroundColor(pal.muted)
                                Button {
                                    UIImpactFeedbackGenerator(style: .light).impactOccurred()
                                    UIPasteboard.general.string = VpnManager.ksignRepoUrl
                                    copiedRepo = true
                                    DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) {
                                        copiedRepo = false
                                    }
                                } label: {
                                    Text(copiedRepo ? "Ссылка скопирована" : "Скопировать ссылку KSign")
                                        .font(.footnote.weight(.bold))
                                        .foregroundColor(pal.dark ? Color(hex: 0x0E1015) : .white)
                                        .frame(maxWidth: .infinity)
                                        .padding(.vertical, 11)
                                        .background(pal.accent)
                                        .clipShape(RoundedRectangle(cornerRadius: 13, style: .continuous))
                                }
                                .buttonStyle(SwissPressButtonStyle(scale: 0.97))
                            }
                        }
                    }
                    .padding(16)
                }
            }
            .navigationTitle("Настройки")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Готово") { dismiss() }
                        .fontWeight(.semibold)
                }
            }
        }
        .preferredColorScheme(vpn.isDarkTheme ? .dark : .light)
    }

    private func submitDomain() {
        if let err = vpn.addExtraDomain(newDomainText) {
            domainError = err
        } else {
            UIImpactFeedbackGenerator(style: .light).impactOccurred()
            domainError = nil
            newDomainText = ""
        }
    }

    private func actionRow(icon: String, title: String, subtitle: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 10) {
                Image(systemName: icon)
                    .foregroundColor(pal.accent)
                    .frame(width: 24)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.subheadline.weight(.semibold))
                        .foregroundColor(pal.text)
                    Text(subtitle)
                        .font(.caption)
                        .foregroundColor(pal.muted)
                        .lineLimit(1)
                }
                Spacer()
                Image(systemName: "chevron.right")
                    .font(.caption.weight(.bold))
                    .foregroundColor(pal.muted)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

// MARK: - Diagnostics Sheet (Android Parity + Concurrent Probes + Copy Report)

private struct DiagnosticsSheetView: View {
    @ObservedObject var vpn: VpnManager
    let pal: SwissPalette
    @Environment(\.dismiss) private var dismiss
    @State private var copiedReport = false

    private var okCount: Int {
        vpn.diagResults.filter { $0.status == .ok }.count
    }

    var body: some View {
        NavigationStack {
            ZStack {
                SwissSheetAmbientWash(pal: pal)

                ScrollView {
                    VStack(spacing: 14) {
                        GlassSectionCard(title: "Проверка доступности", pal: pal) {
                            Text("Проверяет реальное HTTPS-соединение через текущий активный маршрут (VPN или прямой).")
                                .font(.caption)
                                .foregroundColor(pal.muted)

                            HStack(spacing: 8) {
                                Button {
                                    UIImpactFeedbackGenerator(style: .light).impactOccurred()
                                    Task { await vpn.runDiagnostics() }
                                } label: {
                                    HStack(spacing: 7) {
                                        if vpn.isRunningDiag {
                                            ProgressView()
                                                .tint(pal.dark ? Color(hex: 0x0E1015) : .white)
                                        } else {
                                            Image(systemName: "play.fill")
                                        }
                                        Text(vpn.isRunningDiag ? "Идет проверка..." : "Запустить проверку")
                                            .font(.subheadline.weight(.bold))
                                    }
                                    .foregroundColor(pal.dark ? Color(hex: 0x0E1015) : .white)
                                    .frame(maxWidth: .infinity)
                                    .padding(.vertical, 11)
                                    .background(pal.accent)
                                    .clipShape(RoundedRectangle(cornerRadius: 13, style: .continuous))
                                }
                                .buttonStyle(SwissPressButtonStyle(scale: 0.97))
                                .disabled(vpn.isRunningDiag)

                                if !vpn.diagResults.isEmpty && !vpn.isRunningDiag {
                                    Button {
                                        UIImpactFeedbackGenerator(style: .light).impactOccurred()
                                        UIPasteboard.general.string = vpn.diagnosticsReportText()
                                        copiedReport = true
                                        DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) {
                                            copiedReport = false
                                        }
                                    } label: {
                                        Text(copiedReport ? "Готово" : "Отчет")
                                            .font(.subheadline.weight(.semibold))
                                            .foregroundColor(pal.text)
                                            .padding(.horizontal, 14)
                                            .padding(.vertical, 11)
                                            .background(pal.surfaceAlt)
                                            .overlay(
                                                RoundedRectangle(cornerRadius: 13, style: .continuous)
                                                    .stroke(pal.border, lineWidth: 1)
                                            )
                                            .clipShape(RoundedRectangle(cornerRadius: 13, style: .continuous))
                                    }
                                    .buttonStyle(SwissPressButtonStyle(scale: 0.96))
                                }
                            }
                        }

                        if !vpn.diagResults.isEmpty {
                            GlassSectionCard(
                                title: vpn.isRunningDiag
                                    ? "Результаты"
                                    : "Результаты (\(okCount)/\(vpn.diagResults.count))",
                                pal: pal
                            ) {
                                VStack(spacing: 9) {
                                    ForEach(vpn.diagResults) { item in
                                        HStack(spacing: 10) {
                                            if item.status == .pending {
                                                ProgressView()
                                                    .scaleEffect(0.75)
                                                    .frame(width: 12, height: 12)
                                            } else {
                                                Circle()
                                                    .fill(diagColor(item.status))
                                                    .frame(width: 9, height: 9)
                                                    .shadow(
                                                        color: item.status == .ok ? pal.accent.opacity(0.6) : .clear,
                                                        radius: 4
                                                    )
                                            }
                                            VStack(alignment: .leading, spacing: 2) {
                                                Text(item.title)
                                                    .font(.subheadline.weight(.semibold))
                                                    .foregroundColor(pal.text)
                                                Text(item.host)
                                                    .font(.caption2.monospaced())
                                                    .foregroundColor(pal.muted)
                                            }
                                            Spacer()
                                            VStack(alignment: .trailing, spacing: 2) {
                                                Text(item.detail)
                                                    .font(.caption.weight(.semibold))
                                                    .foregroundColor(diagColor(item.status))
                                                if let ms = item.latencyMs {
                                                    Text("\(ms) мс")
                                                        .font(.caption2.monospacedDigit())
                                                        .foregroundColor(pal.muted)
                                                }
                                            }
                                        }
                                        .padding(.horizontal, 12)
                                        .padding(.vertical, 9)
                                        .background(pal.surfaceAlt.opacity(0.72))
                                        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                                    }
                                }
                            }
                        }
                    }
                    .padding(16)
                }
            }
            .navigationTitle("Диагностика")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Готово") { dismiss() }
                        .fontWeight(.semibold)
                }
            }
        }
        .preferredColorScheme(vpn.isDarkTheme ? .dark : .light)
        .onAppear {
            if vpn.diagResults.isEmpty {
                Task { await vpn.runDiagnostics() }
            }
        }
    }

    private func diagColor(_ s: DiagStatus) -> Color {
        switch s {
        case .pending: return pal.muted
        case .ok: return pal.accent
        case .warn: return pal.warn
        case .fail: return pal.danger
        }
    }
}

// MARK: - Profiles Sheet (Swiss Cards + GlassEffectContainer Quick Actions + Delete Confirm)

private struct ProfilesSheetView: View {
    @ObservedObject var vpn: VpnManager
    let pal: SwissPalette
    var onTapImportLink: () -> Void
    var onTapScanQr: () -> Void
    var onTapAddManual: () -> Void
    var onTapEdit: (ServerProfile) -> Void
    var onTapShare: (ServerProfile) -> Void

    @Environment(\.dismiss) private var dismiss
    @Namespace private var addActionsNs
    @State private var profilePendingDelete: ServerProfile?

    var body: some View {
        NavigationStack {
            ZStack {
                SwissSheetAmbientWash(pal: pal)

                ScrollView {
                    VStack(spacing: 14) {
                        GlassSectionCard(title: "Добавить сервер", pal: pal) {
                            LiquidGlassGroup(spacing: 10) {
                                HStack(spacing: 8) {
                                    quickAddBtn(icon: "link", title: "Ссылка", id: "add_link", action: onTapImportLink)
                                    quickAddBtn(icon: "qrcode.viewfinder", title: "QR-код", id: "add_qr", action: onTapScanQr)
                                    quickAddBtn(icon: "plus.circle", title: "Вручную", id: "add_manual", action: onTapAddManual)
                                }
                            }
                        }

                        GlassSectionCard(title: "Профили", pal: pal) {
                            VStack(spacing: 10) {
                                ForEach(vpn.profiles) { prof in
                                    let active = vpn.activeProfileId == prof.id
                                    HStack(spacing: 12) {
                                        Image(systemName: active ? "checkmark.circle.fill" : "circle")
                                            .font(.system(size: 19))
                                            .foregroundColor(active ? pal.accent : pal.muted)

                                        VStack(alignment: .leading, spacing: 3) {
                                            HStack(spacing: 5) {
                                                Text(prof.name)
                                                    .font(.subheadline.weight(.semibold))
                                                    .foregroundColor(pal.text)
                                                    .lineLimit(1)
                                                if prof.builtin {
                                                    profileBadge("Публичный", fg: pal.muted, bg: pal.surfaceAlt)
                                                } else {
                                                    if prof.routeAllApps {
                                                        profileBadge("Все", fg: pal.accent, bg: pal.accent.opacity(0.16))
                                                    }
                                                    if !prof.spkiPin.isEmpty {
                                                        profileBadge("SPKI", fg: pal.info, bg: pal.info.opacity(0.15))
                                                    }
                                                    if !prof.mskEndpoint.isEmpty {
                                                        profileBadge("MSK", fg: pal.ai, bg: pal.ai.opacity(0.15))
                                                    }
                                                }
                                            }
                                            Text(prof.euEndpoint)
                                                .font(.caption.monospaced())
                                                .foregroundColor(pal.muted)
                                                .lineLimit(1)
                                        }

                                        Spacer()

                                        if !prof.builtin {
                                            HStack(spacing: 2) {
                                                Button(action: { onTapShare(prof) }) {
                                                    Image(systemName: "qrcode")
                                                        .font(.system(size: 15, weight: .medium))
                                                        .foregroundColor(pal.muted)
                                                        .padding(7)
                                                }
                                                .buttonStyle(.plain)
                                                .accessibilityLabel("Поделиться QR-кодом")

                                                Button(action: { onTapEdit(prof) }) {
                                                    Image(systemName: "pencil")
                                                        .font(.system(size: 15, weight: .medium))
                                                        .foregroundColor(pal.muted)
                                                        .padding(7)
                                                }
                                                .buttonStyle(.plain)
                                                .accessibilityLabel("Редактировать профиль")

                                                Button {
                                                    UIImpactFeedbackGenerator(style: .light).impactOccurred()
                                                    profilePendingDelete = prof
                                                } label: {
                                                    Image(systemName: "trash")
                                                        .font(.system(size: 15, weight: .medium))
                                                        .foregroundColor(pal.danger.opacity(0.88))
                                                        .padding(7)
                                                }
                                                .buttonStyle(.plain)
                                                .accessibilityLabel("Удалить профиль")
                                            }
                                        }
                                    }
                                    .padding(12)
                                    .background(
                                        active
                                            ? pal.accent.opacity(pal.dark ? 0.14 : 0.10)
                                            : pal.surfaceAlt.opacity(0.70)
                                    )
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 14, style: .continuous)
                                            .stroke(active ? pal.accent.opacity(0.58) : pal.border.opacity(0.55), lineWidth: 1)
                                    )
                                    .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                                    .contentShape(Rectangle())
                                    .onTapGesture {
                                        UIImpactFeedbackGenerator(style: .light).impactOccurred()
                                        vpn.selectProfile(prof.id)
                                        dismiss()
                                    }
                                }
                            }
                        }
                    }
                    .padding(16)
                }
            }
            .navigationTitle("Профили серверов")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Готово") { dismiss() }
                        .fontWeight(.semibold)
                }
            }
            .confirmationDialog(
                "Удалить профиль?",
                isPresented: Binding(
                    get: { profilePendingDelete != nil },
                    set: { if !$0 { profilePendingDelete = nil } }
                ),
                titleVisibility: .visible
            ) {
                if let target = profilePendingDelete {
                    Button("Удалить «\(target.name)»", role: .destructive) {
                        vpn.deleteProfile(target.id)
                        profilePendingDelete = nil
                    }
                }
                Button("Отмена", role: .cancel) {
                    profilePendingDelete = nil
                }
            } message: {
                if let target = profilePendingDelete, vpn.activeProfileId == target.id {
                    Text("Активный профиль переключится на «Встроенный EU».")
                }
            }
        }
        .preferredColorScheme(vpn.isDarkTheme ? .dark : .light)
    }

    private func profileBadge(_ text: String, fg: Color, bg: Color) -> some View {
        Text(text)
            .font(.system(size: 9.5, weight: .bold))
            .foregroundColor(fg)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(bg)
            .clipShape(Capsule())
    }

    private func quickAddBtn(icon: String, title: String, id: String, action: @escaping () -> Void) -> some View {
        Button {
            UIImpactFeedbackGenerator(style: .light).impactOccurred()
            action()
        } label: {
            VStack(spacing: 6) {
                Image(systemName: icon)
                    .font(.system(size: 18, weight: .semibold))
                    .foregroundColor(pal.accent)
                Text(title)
                    .font(.caption.weight(.semibold))
                    .foregroundColor(pal.text)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 12)
            .contentShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        }
        .buttonStyle(.plain)
        .liquidGlass(in: RoundedRectangle(cornerRadius: 14, style: .continuous), pal: pal, interactive: true)
        .liquidGlassID(id, in: addActionsNs)
    }
}

// MARK: - Logs Sheet (Android Parity Category Filter + Search + Live Color Console)

private enum LogFilterCategory: String, CaseIterable, Identifiable, Sendable {
    case all
    case info
    case bridge
    case bypass
    case error
    case ai

    var id: String { rawValue }

    var titleRu: String {
        switch self {
        case .all: return "Все"
        case .info: return "Инфо"
        case .bridge: return "Мост"
        case .bypass: return "Обход"
        case .error: return "Ошибки"
        case .ai: return "ИИ"
        }
    }

    func matches(_ line: String) -> Bool {
        switch self {
        case .all:
            return true
        case .error:
            return line.contains("[ERR]") || line.contains("Ошибка")
        case .ai:
            return line.contains("[BRAIN") || line.contains("[AI]")
        case .bridge:
            return line.contains("[EU]") || line.contains("[TG") || line.contains("[SUPERCELL]")
        case .bypass:
            return line.contains("[SPLIT") || line.contains("[LOCAL")
        case .info:
            return line.contains("[APP]")
                || (!LogFilterCategory.error.matches(line)
                    && !LogFilterCategory.ai.matches(line)
                    && !LogFilterCategory.bridge.matches(line)
                    && !LogFilterCategory.bypass.matches(line))
        }
    }
}

private struct LogsSheetView: View {
    @ObservedObject var vpn: VpnManager
    let pal: SwissPalette
    @Environment(\.dismiss) private var dismiss
    @Namespace private var filterGlassNs
    @State private var filterText: String = ""
    @State private var selectedCategory: LogFilterCategory = .all
    @State private var copiedBanner = false

    private var allLines: [String] {
        vpn.combinedLogs
    }

    private var filteredLines: [String] {
        let q = filterText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return allLines.filter { line in
            guard selectedCategory.matches(line) else { return false }
            if q.isEmpty { return true }
            return line.lowercased().contains(q)
        }
    }

    var body: some View {
        NavigationStack {
            ZStack {
                SwissSheetAmbientWash(pal: pal)

                VStack(spacing: 0) {
                    VStack(spacing: 10) {
                        HStack(spacing: 8) {
                            Image(systemName: "magnifyingglass")
                                .foregroundColor(pal.muted)
                            TextField("Поиск по журналу (TG, EU, SPLIT, ERR...)", text: $filterText)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled(true)
                                .font(.footnote)
                            if !filterText.isEmpty {
                                Button {
                                    filterText = ""
                                } label: {
                                    Image(systemName: "xmark.circle.fill")
                                        .foregroundColor(pal.muted)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .swissField(pal: pal)

                        ScrollView(.horizontal, showsIndicators: false) {
                            LiquidGlassGroup(spacing: 8) {
                                HStack(spacing: 6) {
                                    ForEach(LogFilterCategory.allCases) { cat in
                                        let active = selectedCategory == cat
                                        let accentCol = categoryAccent(cat)
                                        let chipTint: Color? = active
                                            ? (cat == .all ? pal.accent.opacity(pal.dark ? 0.34 : 0.24) : accentCol.opacity(pal.dark ? 0.36 : 0.24))
                                            : nil
                                        Button {
                                            UIImpactFeedbackGenerator(style: .light).impactOccurred()
                                            withAnimation(.easeInOut(duration: 0.18)) {
                                                selectedCategory = cat
                                            }
                                        } label: {
                                            Text(cat.titleRu)
                                                .font(.caption.weight(.bold))
                                                .foregroundColor(
                                                    active
                                                        ? (cat == .all ? pal.text : accentCol)
                                                        : pal.muted
                                                )
                                                .padding(.horizontal, 12)
                                                .padding(.vertical, 7)
                                                .contentShape(Capsule())
                                        }
                                        .buttonStyle(.plain)
                                        .liquidGlass(
                                            in: Capsule(),
                                            pal: pal,
                                            tintColor: chipTint,
                                            interactive: true
                                        )
                                        .liquidGlassID("log_cat_\(cat.rawValue)", in: filterGlassNs)
                                    }
                                }
                                .padding(.vertical, 2)
                            }
                        }
                    }
                    .padding(.horizontal, 14)
                    .padding(.top, 10)
                    .padding(.bottom, 8)

                    Divider().overlay(pal.divider)

                    if filteredLines.isEmpty {
                        VStack(spacing: 8) {
                            Image(systemName: "terminal")
                                .font(.system(size: 24))
                                .foregroundColor(pal.muted.opacity(0.6))
                            Text("Записей пока нет.")
                                .font(.subheadline)
                                .foregroundColor(pal.muted)
                        }
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                    } else {
                        ScrollViewReader { proxy in
                            ScrollView {
                                LazyVStack(alignment: .leading, spacing: 6) {
                                    ForEach(Array(filteredLines.enumerated()), id: \.offset) { idx, line in
                                        Text(line)
                                            .font(.caption.monospaced())
                                            .foregroundColor(logColor(for: line))
                                            .textSelection(.enabled)
                                            .frame(maxWidth: .infinity, alignment: .leading)
                                            .id(idx)
                                    }
                                }
                                .padding(.horizontal, 14)
                                .padding(.vertical, 10)
                            }
                            .onChange(of: filteredLines.count) { count in
                                if count > 0 {
                                    proxy.scrollTo(count - 1, anchor: .bottom)
                                }
                            }
                        }
                    }

                    Divider().overlay(pal.divider)

                    HStack {
                        Text("Показано \(filteredLines.count) из \(allLines.count)")
                            .font(.caption2.monospaced())
                            .foregroundColor(pal.muted)
                        Spacer()
                        Button(copiedBanner ? "Скопировано" : "Копировать") {
                            UIImpactFeedbackGenerator(style: .light).impactOccurred()
                            UIPasteboard.general.string = filteredLines.joined(separator: "\n")
                            copiedBanner = true
                            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                                copiedBanner = false
                            }
                        }
                        .font(.caption.weight(.semibold))
                        .foregroundColor(pal.accent)
                        .disabled(filteredLines.isEmpty)
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 10)
                }
            }
            .navigationTitle("Консоль логов")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button("Очистить") {
                        UIImpactFeedbackGenerator(style: .light).impactOccurred()
                        vpn.clearLogs()
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Готово") { dismiss() }
                        .fontWeight(.semibold)
                }
            }
        }
        .preferredColorScheme(vpn.isDarkTheme ? .dark : .light)
        .onAppear {
            vpn.pollStatusOnce()
        }
    }

    private func categoryAccent(_ cat: LogFilterCategory) -> Color {
        switch cat {
        case .all: return pal.muted
        case .info: return pal.info
        case .bridge: return pal.accent
        case .bypass: return pal.warn
        case .error: return pal.danger
        case .ai: return pal.ai
        }
    }

    private func logColor(for line: String) -> Color {
        if line.contains("[ERR]") || line.contains("Ошибка") { return pal.danger }
        if line.contains("[BRAIN") || line.contains("[AI]") { return pal.ai }
        if line.contains("[TG") || line.contains("[EU]") || line.contains("[SUPERCELL]") {
            return pal.accent
        }
        if line.contains("[SPLIT") || line.contains("[LOCAL") { return pal.warn }
        if line.contains("[APP]") { return pal.info }
        return pal.text.opacity(0.90)
    }
}

// MARK: - Stats & Brain Sheet (Android Live Chart + Session + Brain Metrics)

private struct StatsSheetView: View {
    @ObservedObject var vpn: VpnManager
    let pal: SwissPalette
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ZStack {
                SwissSheetAmbientWash(pal: pal)

                ScrollView {
                    VStack(spacing: 14) {
                        GlassSectionCard(title: "Сеанс", pal: pal) {
                            kvRow(
                                "Состояние",
                                vpn.isConnected ? "Подключено" : vpn.statusDisplayRu,
                                valueColor: vpn.isConnected ? pal.accent : (vpn.isBusy ? pal.warn : pal.muted)
                            )
                            Divider().overlay(pal.divider)
                            kvRow("Режим", vpn.mode.titleRu)
                            Divider().overlay(pal.divider)
                            kvRow("Профиль", vpn.mode == .local ? "Локальный обход" : vpn.activeProfile.name)
                            Divider().overlay(pal.divider)
                            kvRow("Длительность", vpn.isConnected ? vpn.formattedElapsed : "00:00:00")
                        }

                        GlassSectionCard(title: "Скорость трафика (живой график)", pal: pal) {
                            HStack(spacing: 16) {
                                HStack(spacing: 6) {
                                    Circle().fill(pal.accent).frame(width: 7.5, height: 7.5)
                                    Text("RX \(formatRate(vpn.rxSpeedBps))")
                                        .font(.caption.monospacedDigit().weight(.semibold))
                                        .foregroundColor(pal.text)
                                }
                                HStack(spacing: 6) {
                                    Circle().fill(pal.info).frame(width: 7.5, height: 7.5)
                                    Text("TX \(formatRate(vpn.txSpeedBps))")
                                        .font(.caption.monospacedDigit().weight(.semibold))
                                        .foregroundColor(pal.text)
                                }
                                Spacer()
                            }
                            TrafficSparklineView(samples: vpn.trafficHistory, pal: pal)
                        }

                        GlassSectionCard(title: "AutonomousFlowBrain", pal: pal) {
                            HStack {
                                Text("Модель")
                                    .font(.caption)
                                    .foregroundColor(pal.muted)
                                Spacer()
                                Text(
                                    vpn.coreStatus.brain_model_loaded
                                        ? "OK | \(vpn.coreStatus.brain_model_sha)"
                                        : "Не загружена"
                                )
                                .font(.caption.monospaced().weight(.bold))
                                .foregroundColor(vpn.coreStatus.brain_model_loaded ? pal.accent : pal.warn)
                            }
                            LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: 10) {
                                metricBox("Оценено потоков", "\(vpn.coreStatus.brain_flows)", accent: pal.ai)
                                metricBox("Авто-мост хостов", "\(vpn.coreStatus.brain_auto_bridge_hosts)", accent: pal.accent)
                                metricBox(
                                    "Канал EU",
                                    vpn.coreStatus.helper_connected ? "Активен" : "Ожидание",
                                    accent: vpn.coreStatus.helper_connected ? pal.accent : pal.muted
                                )
                                metricBox("Интерфейс", "ifindex \(vpn.coreStatus.outbound_ifindex)")
                            }
                        }

                        GlassSectionCard(title: "Трафик и маршруты", pal: pal) {
                            LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: 10) {
                                metricBox("Принято (RX)", formatBytes(vpn.coreStatus.rx_bytes), accent: pal.accent)
                                metricBox("Отправлено (TX)", formatBytes(vpn.coreStatus.tx_bytes), accent: pal.info)
                                metricBox("Активные соед.", "\(vpn.coreStatus.active_conns)")
                                metricBox("Всего соед.", "\(vpn.coreStatus.total_conns)")
                                metricBox("Через EU-мост", "\(vpn.coreStatus.bridge_conns)")
                                metricBox("Локальный обход", "\(vpn.coreStatus.local_bypass_conns)")
                                metricBox("Прямые (RU/Google)", "\(vpn.coreStatus.direct_conns)")
                                metricBox("DNS / QUIC сброс", "\(vpn.coreStatus.dns_queries) / \(vpn.coreStatus.quic_dropped)")
                            }
                        }
                    }
                    .padding(16)
                }
            }
            .navigationTitle("Статистика и ИИ")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Готово") { dismiss() }
                        .fontWeight(.semibold)
                }
            }
        }
        .preferredColorScheme(vpn.isDarkTheme ? .dark : .light)
        .onAppear {
            vpn.pollStatusOnce()
        }
    }

    private func kvRow(_ key: String, _ value: String, valueColor: Color? = nil) -> some View {
        HStack {
            Text(key)
                .font(.caption)
                .foregroundColor(pal.muted)
            Spacer()
            Text(value)
                .font(.caption.monospaced().weight(.bold))
                .foregroundColor(valueColor ?? pal.text)
                .lineLimit(1)
        }
    }

    private func metricBox(_ title: String, _ value: String, accent: Color? = nil) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.caption2)
                .foregroundColor(pal.muted)
            Text(value)
                .font(.subheadline.weight(.semibold).monospacedDigit())
                .foregroundColor(accent ?? pal.text)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(11)
        .background(pal.surfaceAlt.opacity(0.76))
        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
    }
}

// MARK: - Share Profile QR Sheet

private struct ShareProfileQrSheet: View {
    let profile: ServerProfile
    let pal: SwissPalette
    @Environment(\.dismiss) private var dismiss
    @State private var copied = false

    private var uri: String {
        ProfileUriParser.buildShareUri(for: profile)
    }

    var body: some View {
        NavigationStack {
            ZStack {
                SwissSheetAmbientWash(pal: pal)

                ScrollView {
                    VStack(spacing: 16) {
                        GlassSectionCard(title: "QR-код профиля", pal: pal) {
                            VStack(spacing: 14) {
                                VStack(spacing: 3) {
                                    Text(profile.name)
                                        .font(.headline)
                                        .foregroundColor(pal.text)
                                    Text(profile.euEndpoint)
                                        .font(.caption.monospaced())
                                        .foregroundColor(pal.muted)
                                }

                                if let qrImg = generateQrImage(from: uri) {
                                    Image(uiImage: qrImg)
                                        .interpolation(.none)
                                        .resizable()
                                        .scaledToFit()
                                        .frame(width: 224, height: 224)
                                        .padding(14)
                                        .background(Color.white)
                                        .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
                                        .shadow(color: Color.black.opacity(0.10), radius: 10, y: 4)
                                }

                                Text("Отсканируйте QR-код на другом устройстве с QuicBraslet.")
                                    .font(.caption)
                                    .foregroundColor(pal.muted)
                                    .multilineTextAlignment(.center)

                                Button {
                                    UIImpactFeedbackGenerator(style: .light).impactOccurred()
                                    UIPasteboard.general.string = uri
                                    copied = true
                                    DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) {
                                        copied = false
                                    }
                                } label: {
                                    Text(copied ? "Ссылка скопирована" : "Скопировать ссылку")
                                        .font(.subheadline.weight(.bold))
                                        .foregroundColor(pal.dark ? Color(hex: 0x0E1015) : .white)
                                        .frame(maxWidth: .infinity)
                                        .padding(.vertical, 12)
                                        .background(pal.accent)
                                        .clipShape(RoundedRectangle(cornerRadius: 13, style: .continuous))
                                }
                                .buttonStyle(SwissPressButtonStyle(scale: 0.97))
                            }
                            .frame(maxWidth: .infinity)
                        }
                    }
                    .padding(16)
                }
            }
            .navigationTitle("Поделиться профилем")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Готово") { dismiss() }
                        .fontWeight(.semibold)
                }
            }
        }
        .preferredColorScheme(pal.dark ? .dark : .light)
    }

    private func generateQrImage(from string: String) -> UIImage? {
        let context = CIContext()
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(string.utf8)
        filter.correctionLevel = "M"
        guard let outputImage = filter.outputImage else { return nil }
        let scaled = outputImage.transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        guard let cgImg = context.createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cgImg)
    }
}

// MARK: - Import & Manual Profile Sheets (Cohesive Swiss Glass Card Sheets)

private struct ImportLinkSheet: View {
    let pal: SwissPalette
    @State private var uriText: String = ""
    var onSubmit: (String) -> Void
    var onCancel: () -> Void

    private var canImport: Bool {
        !uriText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    var body: some View {
        NavigationStack {
            ZStack {
                SwissSheetAmbientWash(pal: pal)

                ScrollView {
                    VStack(spacing: 14) {
                        GlassSectionCard(title: "Ссылка профиля", pal: pal) {
                            TextField("quicbraslet://v1?eu=...&token=...", text: $uriText, axis: .vertical)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled(true)
                                .font(.footnote.monospaced())
                                .lineLimit(3...6)
                                .swissField(pal: pal)

                            Text("Ссылку выдает сервер (helper_server.py --print-uri) или экран QR-кода в QuicBraslet.")
                                .font(.caption)
                                .foregroundColor(pal.muted)

                            HStack(spacing: 8) {
                                Button {
                                    UIImpactFeedbackGenerator(style: .light).impactOccurred()
                                    if let clip = UIPasteboard.general.string {
                                        uriText = clip.trimmingCharacters(in: .whitespacesAndNewlines)
                                    }
                                } label: {
                                    Label("Вставить", systemImage: "doc.on.clipboard")
                                        .font(.subheadline.weight(.semibold))
                                        .foregroundColor(pal.text)
                                        .frame(maxWidth: .infinity)
                                        .padding(.vertical, 11)
                                        .background(pal.surfaceAlt)
                                        .overlay(
                                            RoundedRectangle(cornerRadius: 13, style: .continuous)
                                                .stroke(pal.border, lineWidth: 1)
                                        )
                                        .clipShape(RoundedRectangle(cornerRadius: 13, style: .continuous))
                                }
                                .buttonStyle(SwissPressButtonStyle(scale: 0.96))

                                Button {
                                    UIImpactFeedbackGenerator(style: .light).impactOccurred()
                                    onSubmit(uriText)
                                } label: {
                                    Text("Импортировать")
                                        .font(.subheadline.weight(.bold))
                                        .foregroundColor(pal.dark ? Color(hex: 0x0E1015) : .white)
                                        .frame(maxWidth: .infinity)
                                        .padding(.vertical, 11)
                                        .background(canImport ? pal.accent : pal.accent.opacity(0.4))
                                        .clipShape(RoundedRectangle(cornerRadius: 13, style: .continuous))
                                }
                                .buttonStyle(SwissPressButtonStyle(scale: 0.96))
                                .disabled(!canImport)
                            }
                        }
                    }
                    .padding(16)
                }
            }
            .navigationTitle("Импорт по ссылке")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Отмена", action: onCancel)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Импорт") { onSubmit(uriText) }
                        .fontWeight(.semibold)
                        .disabled(!canImport)
                }
            }
            .onAppear {
                if let clip = UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines),
                   clip.lowercased().hasPrefix("quicbraslet://") {
                    uriText = clip
                }
            }
        }
        .preferredColorScheme(pal.dark ? .dark : .light)
    }
}

private struct ManualProfileSheet: View {
    let pal: SwissPalette
    let initialProfile: ServerProfile?
    var onSave: (ServerProfile) -> Void
    var onCancel: () -> Void

    @State private var name: String = ""
    @State private var euEndpoint: String = ""
    @State private var mskEndpoint: String = ""
    @State private var token: String = ""
    @State private var spkiPin: String = ""
    @State private var useTls: Bool = true
    @State private var routeAllApps: Bool = false
    @State private var showToken: Bool = false
    @State private var validationError: String?

    var body: some View {
        NavigationStack {
            ZStack {
                SwissSheetAmbientWash(pal: pal)

                ScrollView {
                    VStack(spacing: 14) {
                        if let err = validationError {
                            HStack(spacing: 9) {
                                Image(systemName: "exclamationmark.triangle.fill")
                                    .foregroundColor(pal.danger)
                                Text(err)
                                    .font(.footnote)
                                    .foregroundColor(pal.danger)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                            }
                            .padding(13)
                            .background(pal.danger.opacity(pal.dark ? 0.14 : 0.10))
                            .overlay(
                                RoundedRectangle(cornerRadius: 14, style: .continuous)
                                    .stroke(pal.danger.opacity(0.45), lineWidth: 1)
                            )
                            .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                        }

                        GlassSectionCard(title: "Основные параметры", pal: pal) {
                            VStack(alignment: .leading, spacing: 6) {
                                fieldLabel("Название профиля")
                                TextField("Например, Мой EU-сервер", text: $name)
                                    .font(.subheadline)
                                    .swissField(pal: pal)
                            }

                            VStack(alignment: .leading, spacing: 6) {
                                fieldLabel("Адрес EU (host:port)")
                                TextField("server.example.com:8443", text: $euEndpoint)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled(true)
                                    .font(.footnote.monospaced())
                                    .swissField(pal: pal)
                            }

                            VStack(alignment: .leading, spacing: 6) {
                                fieldLabel("Токен сервера")
                                HStack(spacing: 8) {
                                    Group {
                                        if showToken {
                                            TextField("Минимум 8 символов", text: $token)
                                        } else {
                                            SecureField("Минимум 8 символов", text: $token)
                                        }
                                    }
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled(true)
                                    .font(.footnote.monospaced())

                                    Button {
                                        showToken.toggle()
                                    } label: {
                                        Image(systemName: showToken ? "eye.slash" : "eye")
                                            .font(.system(size: 14, weight: .semibold))
                                            .foregroundColor(pal.muted)
                                    }
                                    .buttonStyle(.plain)
                                    .accessibilityLabel(showToken ? "Скрыть токен" : "Показать токен")
                                }
                                .swissField(pal: pal)
                            }
                        }

                        GlassSectionCard(title: "Безопасность и маршрутизация", pal: pal) {
                            Toggle(isOn: $useTls) {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("Шифрование TLS")
                                        .font(.subheadline.weight(.medium))
                                        .foregroundColor(pal.text)
                                    Text("Рекомендуется оставлять включенным.")
                                        .font(.caption)
                                        .foregroundColor(pal.muted)
                                }
                            }
                            .tint(pal.accent)

                            Divider().overlay(pal.divider)

                            VStack(alignment: .leading, spacing: 6) {
                                fieldLabel("SPKI-пин (64 hex, опционально)")
                                TextField("64 символа SHA-256 SPKI", text: $spkiPin)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled(true)
                                    .font(.footnote.monospaced())
                                    .swissField(pal: pal)
                            }

                            VStack(alignment: .leading, spacing: 6) {
                                fieldLabel("Резервный MSK (опционально)")
                                TextField("msk.example.com:8443", text: $mskEndpoint)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled(true)
                                    .font(.footnote.monospaced())
                                    .swissField(pal: pal)
                            }

                            Divider().overlay(pal.divider)

                            Toggle(isOn: $routeAllApps) {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("Все сайты и приложения")
                                        .font(.subheadline.weight(.medium))
                                        .foregroundColor(pal.text)
                                    Text("Направлять весь внешний трафик через личный EU-мост.")
                                        .font(.caption)
                                        .foregroundColor(pal.muted)
                                }
                            }
                            .tint(pal.accent)
                        }

                        Button {
                            UIImpactFeedbackGenerator(style: .light).impactOccurred()
                            save()
                        } label: {
                            Text("Сохранить профиль")
                                .font(.subheadline.weight(.bold))
                                .foregroundColor(pal.dark ? Color(hex: 0x0E1015) : .white)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 13)
                                .background(pal.accent)
                                .clipShape(RoundedRectangle(cornerRadius: 15, style: .continuous))
                        }
                        .buttonStyle(SwissPressButtonStyle(scale: 0.97))
                    }
                    .padding(16)
                }
            }
            .navigationTitle(initialProfile == nil ? "Новый сервер" : "Редактировать")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Отмена", action: onCancel)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Сохранить") { save() }
                        .fontWeight(.semibold)
                }
            }
            .onAppear {
                if let p = initialProfile {
                    name = p.name
                    euEndpoint = p.euEndpoint
                    mskEndpoint = p.mskEndpoint
                    token = p.token
                    spkiPin = p.spkiPin
                    useTls = p.useTls
                    routeAllApps = p.routeAllApps
                }
            }
        }
        .preferredColorScheme(pal.dark ? .dark : .light)
    }

    private func fieldLabel(_ text: String) -> some View {
        Text(text)
            .font(.caption.weight(.semibold))
            .foregroundColor(pal.muted)
    }

    private func save() {
        let cleanName = String(name.trimmingCharacters(in: .whitespacesAndNewlines).prefix(40))
        guard let eu = ProfileUriParser.parseEndpoint(euEndpoint) else {
            validationError = "Укажите корректный адрес EU-сервера (host:port)."
            return
        }
        let tok = token.trimmingCharacters(in: .whitespacesAndNewlines)
        guard ProfileUriParser.isValidToken(tok) else {
            validationError = "Токен должен быть не короче 8 символов без пробелов."
            return
        }
        let pin = ProfileUriParser.normalizeSpkiPin(spkiPin)
        if !pin.isEmpty && !ProfileUriParser.isValidSpkiPin(pin) {
            validationError = "SPKI-пин должен содержать ровно 64 hex-символа."
            return
        }
        var mskFormatted = ""
        let mskTrim = mskEndpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        if !mskTrim.isEmpty {
            guard let msk = ProfileUriParser.parseEndpoint(mskTrim),
                  !(msk.host == eu.host && msk.port == eu.port) else {
                validationError = "Некорректный адрес резервного MSK-сервера."
                return
            }
            mskFormatted = ProfileUriParser.formatEndpoint(host: msk.host, port: msk.port)
        }

        let preservedMskPin: String = {
            guard !mskFormatted.isEmpty,
                  let existing = initialProfile,
                  existing.mskEndpoint.lowercased() == mskFormatted.lowercased() else {
                return ""
            }
            return existing.mskSpkiPin
        }()

        let profId = initialProfile?.id ?? "srv_\(UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(8).lowercased())"
        let profile = ServerProfile(
            id: profId,
            name: cleanName.isEmpty ? eu.host : cleanName,
            euEndpoint: ProfileUriParser.formatEndpoint(host: eu.host, port: eu.port),
            mskEndpoint: mskFormatted,
            token: tok,
            useTls: (pin.isEmpty && preservedMskPin.isEmpty) ? useTls : true,
            spkiPin: pin,
            mskSpkiPin: preservedMskPin,
            routeAllApps: routeAllApps,
            builtin: false
        )
        onSave(profile)
    }
}
