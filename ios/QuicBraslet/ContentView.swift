import CoreImage.CIFilterBuiltins
import SwiftUI
import UIKit

private struct SwissPalette {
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

private enum ActiveSheet: Identifiable {
    case settings
    case profiles
    case logs
    case stats

    var id: Int {
        switch self {
        case .settings: return 1
        case .profiles: return 2
        case .logs: return 3
        case .stats: return 4
        }
    }
}

struct ContentView: View {
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var vpn = VpnManager()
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

    @State private var ringRotation: Double = 0

    private var pal: SwissPalette {
        SwissPalette.make(dark: vpn.isDarkTheme, ring: vpn.ringColorKey)
    }

    private var ringStateColor: Color {
        if vpn.isConnected {
            return pal.accent
        } else if vpn.isBusy {
            return pal.warn
        } else {
            return pal.muted.opacity(0.6)
        }
    }

    var body: some View {
        ZStack {
            pal.bg.ignoresSafeArea()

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
                    .padding(.bottom, 26)

                swissPowerRing
                    .padding(.bottom, 18)

                Text(vpn.isConnected ? vpn.formattedElapsed : "00:00:00")
                    .font(.system(size: 16, weight: .medium, design: .monospaced))
                    .foregroundColor(vpn.isConnected ? pal.text : pal.muted.opacity(0.75))
                    .padding(.bottom, 24)

                modeSegmentedControl
                    .padding(.horizontal, 36)

                if let err = vpn.lastErrorMessage, !err.isEmpty {
                    Text(err)
                        .font(.footnote)
                        .foregroundColor(pal.danger)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 10)
                        .frame(maxWidth: .infinity)
                        .background(pal.danger.opacity(0.12))
                        .overlay(
                            RoundedRectangle(cornerRadius: 12)
                                .stroke(pal.danger.opacity(0.35), lineWidth: 1)
                        )
                        .clipShape(RoundedRectangle(cornerRadius: 12))
                        .padding(.horizontal, 18)
                        .padding(.top, 14)
                }

                Spacer(minLength: 18)

                bottomMetricsBar
                    .padding(.horizontal, 18)
                    .padding(.bottom, 14)
            }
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
                    onOpenStats: { activeSheet = .stats }
                )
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
                        shareProfile = prof
                        activeSheet = nil
                    }
                )
            case .logs:
                LogsSheetView(vpn: vpn, pal: pal)
            case .stats:
                StatsSheetView(vpn: vpn, pal: pal)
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
        }
        .sheet(item: $shareProfile) { prof in
            ShareProfileQrSheet(profile: prof, pal: pal)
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

    private var topBar: some View {
        HStack(spacing: 10) {
            HStack(spacing: 8) {
                Text("QuicBraslet")
                    .font(.system(size: 21, weight: .bold))
                    .foregroundColor(pal.text)

                Text("v\(vpn.appVersion)")
                    .font(.caption2.weight(.semibold).monospacedDigit())
                    .foregroundColor(pal.muted)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 3)
                    .background(pal.surface)
                    .overlay(Capsule().stroke(pal.border, lineWidth: 1))
                    .clipShape(Capsule())
            }

            Spacer()

            topIconButton(systemName: vpn.isDarkTheme ? "sun.max" : "moon") {
                UIImpactFeedbackGenerator(style: .light).impactOccurred()
                vpn.isDarkTheme.toggle()
            }

            topIconButton(systemName: "terminal") {
                UIImpactFeedbackGenerator(style: .light).impactOccurred()
                activeSheet = .logs
            }

            topIconButton(systemName: "gearshape") {
                UIImpactFeedbackGenerator(style: .light).impactOccurred()
                activeSheet = .settings
            }
        }
    }

    private func topIconButton(systemName: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: systemName)
                .font(.system(size: 16, weight: .medium))
                .foregroundColor(pal.text)
                .frame(width: 38, height: 38)
                .background(pal.surface)
                .overlay(
                    RoundedRectangle(cornerRadius: 11)
                        .stroke(pal.border, lineWidth: 1)
                )
                .clipShape(RoundedRectangle(cornerRadius: 11))
        }
        .buttonStyle(.plain)
    }

    private func updateBanner(_ upd: IosUpdateInfo) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "arrow.down.circle.fill")
                .foregroundColor(pal.accent)
            VStack(alignment: .leading, spacing: 2) {
                Text("Доступно обновление \(upd.tag)")
                    .font(.caption.weight(.semibold))
                    .foregroundColor(pal.text)
                Text("Скачай IPA и переподпиши в KSign")
                    .font(.caption2)
                    .foregroundColor(pal.muted)
            }
            Spacer()
            if let url = URL(string: upd.downloadUrl) {
                Link("Скачать", destination: url)
                    .font(.caption.weight(.semibold))
                    .foregroundColor(pal.dark ? Color(hex: 0x0E1015) : .white)
                    .padding(.horizontal, 11)
                    .padding(.vertical, 6)
                    .background(pal.accent)
                    .clipShape(Capsule())
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(pal.surface)
        .overlay(
            RoundedRectangle(cornerRadius: 14)
                .stroke(pal.accent.opacity(0.45), lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 14))
    }

    private var statusPill: some View {
        Button {
            UIImpactFeedbackGenerator(style: .light).impactOccurred()
            activeSheet = .profiles
        } label: {
            HStack(spacing: 8) {
                Circle()
                    .fill(ringStateColor)
                    .frame(width: 8, height: 8)

                Text(
                    vpn.mode == .local
                        ? "Локальный обход"
                        : vpn.activeProfile.name
                )
                .font(.subheadline.weight(.semibold))
                .foregroundColor(pal.text)
                .lineLimit(1)

                if vpn.routeAllApps && !vpn.activeProfile.builtin && vpn.mode == .online {
                    Text("ALL")
                        .font(.system(size: 10, weight: .bold))
                        .foregroundColor(pal.accent)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(pal.accent.opacity(0.15))
                        .clipShape(Capsule())
                }

                Image(systemName: "chevron.down")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(pal.muted)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 9)
            .background(pal.surface)
            .overlay(Capsule().stroke(pal.border, lineWidth: 1))
            .clipShape(Capsule())
        }
        .buttonStyle(.plain)
    }

    private var swissPowerRing: some View {
        ZStack {
            Circle()
                .stroke(pal.ringTrack, lineWidth: 11)
                .frame(width: 212, height: 212)

            Circle()
                .trim(from: 0.0, to: vpn.isConnected ? 1.0 : (vpn.isBusy ? 0.65 : 0.22))
                .stroke(
                    AngularGradient(
                        gradient: Gradient(colors: [
                            ringStateColor.opacity(0.15),
                            ringStateColor.opacity(0.75),
                            ringStateColor,
                        ]),
                        center: .center
                    ),
                    style: StrokeStyle(lineWidth: 6, lineCap: .round)
                )
                .frame(width: 212, height: 212)
                .rotationEffect(.degrees(ringRotation))
                .animation(
                    vpn.isConnected || vpn.isBusy
                        ? .linear(duration: 7.5).repeatForever(autoreverses: false)
                        : .easeOut(duration: 0.35),
                    value: ringRotation
                )

            Button {
                UIImpactFeedbackGenerator(style: .medium).impactOccurred()
                vpn.toggleConnection()
            } label: {
                VStack(spacing: 8) {
                    Image(systemName: "power")
                        .font(.system(size: 46, weight: .semibold))
                        .foregroundColor(vpn.isConnected ? pal.accent : pal.text)

                    Text(vpn.statusDisplayRu)
                        .font(.subheadline.weight(.semibold))
                        .foregroundColor(vpn.isConnected ? pal.accent : pal.muted)
                }
                .frame(width: 170, height: 170)
                .background(pal.ringInner)
                .overlay(
                    Circle().stroke(
                        vpn.isConnected ? pal.accent.opacity(0.45) : pal.border,
                        lineWidth: 1.5
                    )
                )
                .clipShape(Circle())
                .shadow(
                    color: vpn.isConnected ? pal.accent.opacity(0.28) : Color.black.opacity(0.15),
                    radius: vpn.isConnected ? 22 : 10,
                    y: 4
                )
            }
            .buttonStyle(.plain)
        }
        .onAppear {
            if vpn.isConnected || vpn.isBusy {
                ringRotation = 360
            }
        }
        .onChange(of: vpn.connectionStatus) { newStatus in
            if newStatus == .connected || newStatus == .connecting || newStatus == .reasserting {
                ringRotation = 360
            } else {
                ringRotation = 0
            }
        }
    }

    private var modeSegmentedControl: some View {
        HStack(spacing: 4) {
            ForEach(VpnMode.allCases) { item in
                let selected = vpn.mode == item
                Button {
                    guard !vpn.isConnected && !vpn.isBusy else { return }
                    UIImpactFeedbackGenerator(style: .light).impactOccurred()
                    withAnimation(.easeInOut(duration: 0.18)) {
                        vpn.mode = item
                    }
                } label: {
                    Text(item.titleRu)
                        .font(.subheadline.weight(.semibold))
                        .foregroundColor(selected ? (pal.dark ? Color(hex: 0x0E1015) : .white) : pal.muted)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 10)
                        .background(selected ? pal.accent : Color.clear)
                        .clipShape(RoundedRectangle(cornerRadius: 11))
                }
                .buttonStyle(.plain)
                .disabled(vpn.isConnected || vpn.isBusy)
            }
        }
        .padding(4)
        .background(pal.surface)
        .overlay(
            RoundedRectangle(cornerRadius: 15)
                .stroke(pal.border, lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 15))
        .opacity((vpn.isConnected || vpn.isBusy) ? 0.72 : 1.0)
    }

    private var bottomMetricsBar: some View {
        HStack(spacing: 10) {
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("RX")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundColor(pal.muted)
                    Text(formatBytes(vpn.coreStatus.rx_bytes))
                        .font(.caption.weight(.semibold).monospacedDigit())
                        .foregroundColor(pal.text)
                }

                Rectangle()
                    .fill(pal.divider)
                    .frame(width: 1, height: 24)

                VStack(alignment: .leading, spacing: 2) {
                    Text("TX")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundColor(pal.muted)
                    Text(formatBytes(vpn.coreStatus.tx_bytes))
                        .font(.caption.weight(.semibold).monospacedDigit())
                        .foregroundColor(pal.text)
                }

                Rectangle()
                    .fill(pal.divider)
                    .frame(width: 1, height: 24)

                VStack(alignment: .leading, spacing: 2) {
                    Text("ИИ-МОЗГ")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundColor(pal.ai)
                    Text("\(vpn.coreStatus.brain_flows) пот.")
                        .font(.caption.weight(.semibold).monospacedDigit())
                        .foregroundColor(pal.text)
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(pal.surface)
            .overlay(
                RoundedRectangle(cornerRadius: 14)
                    .stroke(pal.border, lineWidth: 1)
            )
            .clipShape(RoundedRectangle(cornerRadius: 14))

            Button {
                UIImpactFeedbackGenerator(style: .light).impactOccurred()
                activeSheet = .stats
            } label: {
                VStack(spacing: 3) {
                    Image(systemName: "chart.bar.xaxis")
                        .font(.system(size: 15, weight: .semibold))
                    Text("Стат.")
                        .font(.system(size: 10, weight: .semibold))
                }
                .foregroundColor(pal.text)
                .frame(width: 60, height: 50)
                .background(pal.surface)
                .overlay(
                    RoundedRectangle(cornerRadius: 14)
                        .stroke(pal.border, lineWidth: 1)
                )
                .clipShape(RoundedRectangle(cornerRadius: 14))
            }
            .buttonStyle(.plain)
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
    if bytes < 1024 {
        return "\(bytes) Б"
    }
    let kb = Double(bytes) / 1024.0
    if kb < 1024.0 {
        return String(format: "%.1f КБ", kb)
    }
    let mb = kb / 1024.0
    if mb < 1024.0 {
        return String(format: "%.1f МБ", mb)
    }
    return String(format: "%.2f ГБ", mb / 1024.0)
}

// MARK: - Settings Sheet (Android Parity)

private struct SettingsSheetView: View {
    @ObservedObject var vpn: VpnManager
    let pal: SwissPalette
    var onOpenProfiles: () -> Void
    var onOpenLogs: () -> Void
    var onOpenStats: () -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var newDomainText: String = ""
    @State private var domainError: String?
    @State private var copiedRepo = false

    var body: some View {
        NavigationStack {
            List {
                Section("Серверы и маршрутизация") {
                    Button(action: onOpenProfiles) {
                        HStack {
                            Label("Профили серверов", systemImage: "server.rack")
                                .foregroundColor(pal.text)
                            Spacer()
                            Text(vpn.activeProfile.name)
                                .font(.caption)
                                .foregroundColor(pal.muted)
                            Image(systemName: "chevron.right")
                                .font(.caption)
                                .foregroundColor(pal.muted)
                        }
                    }

                    Toggle(isOn: $vpn.routeAllApps) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Все сайты и приложения")
                            Text(
                                vpn.activeProfile.builtin
                                    ? "Доступно только для собственного сервера."
                                    : "Весь внешний трафик (кроме .ru и локальной сети) через EU-мост."
                            )
                            .font(.caption)
                            .foregroundColor(pal.muted)
                        }
                    }
                    .disabled(vpn.activeProfile.builtin || vpn.mode == .local || vpn.isConnected || vpn.isBusy)

                    Toggle(isOn: $vpn.enableTelegram) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Обход Telegram")
                            Text("Направляет DC Telegram через личный EU-мост или встроенный WebSocket-мост.")
                                .font(.caption)
                                .foregroundColor(pal.muted)
                        }
                    }
                    .disabled(vpn.isConnected || vpn.isBusy)

                    if vpn.enableTelegram {
                        Toggle(isOn: $vpn.enableTgCfRelays) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Cloudflare-релеи Telegram")
                                Text("Работает на общем сервере и в локальном режиме при блокировке IP Telegram оператором.")
                                    .font(.caption)
                                    .foregroundColor(pal.muted)
                            }
                        }
                        .disabled(vpn.isConnected || vpn.isBusy)
                    }
                }

                Section("Свои домены через мост") {
                    if vpn.activeProfile.builtin {
                        Text("Пользовательские домены доступны при выборе собственного сервера.")
                            .font(.caption)
                            .foregroundColor(pal.muted)
                    } else {
                        HStack {
                            TextField("например, example.com", text: $newDomainText)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled(true)
                                .font(.footnote.monospaced())
                            Button("Добавить") {
                                if let err = vpn.addExtraDomain(newDomainText) {
                                    domainError = err
                                } else {
                                    domainError = nil
                                    newDomainText = ""
                                }
                            }
                            .disabled(newDomainText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        }

                        if let err = domainError {
                            Text(err)
                                .font(.caption)
                                .foregroundColor(pal.danger)
                        }

                        ForEach(vpn.extraDomains, id: \.self) { dom in
                            Text(dom)
                                .font(.footnote.monospaced())
                                .swipeActions(edge: .trailing) {
                                    Button(role: .destructive) {
                                        vpn.removeExtraDomain(dom)
                                    } label: {
                                        Label("Удалить", systemImage: "trash")
                                    }
                                }
                        }
                    }
                }

                Section("Оформление") {
                    Toggle("Темная тема", isOn: $vpn.isDarkTheme)

                    VStack(alignment: .leading, spacing: 10) {
                        Text("Цвет кольца")
                            .font(.subheadline)
                        HStack(spacing: 12) {
                            ForEach(RingAccentKey.allCases) { key in
                                let col = key.color(dark: vpn.isDarkTheme)
                                Button {
                                    vpn.ringColorKey = key
                                } label: {
                                    ZStack {
                                        Circle()
                                            .fill(col)
                                            .frame(width: 28, height: 28)
                                        if vpn.ringColorKey == key {
                                            Circle()
                                                .stroke(pal.text, lineWidth: 2.5)
                                                .frame(width: 34, height: 34)
                                        }
                                    }
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }

                Section("Диагностика и логи") {
                    Toggle("Подробные логи (Debug)", isOn: $vpn.debugMode)
                        .disabled(vpn.isConnected || vpn.isBusy)

                    Button(action: onOpenLogs) {
                        Label("Открыть консоль логов", systemImage: "terminal")
                    }

                    Button(action: onOpenStats) {
                        Label("Статистика и ИИ-мозг", systemImage: "cpu")
                    }
                }

                Section("Обновления и KSign") {
                    HStack {
                        Text("Версия приложения")
                        Spacer()
                        Text("\(vpn.appVersion) (\(VpnManager.currentReleaseTag))")
                            .font(.caption.monospaced())
                            .foregroundColor(pal.muted)
                    }

                    Button {
                        Task { await vpn.checkForUpdates(manual: true) }
                    } label: {
                        HStack {
                            Label("Проверить обновления", systemImage: "arrow.clockwise")
                            Spacer()
                            if vpn.isCheckingUpdate {
                                ProgressView()
                            }
                        }
                    }
                    .disabled(vpn.isCheckingUpdate)

                    if let status = vpn.updateStatusText {
                        Text(status)
                            .font(.caption)
                            .foregroundColor(vpn.availableUpdate != nil ? pal.accent : pal.muted)
                    }

                    if let upd = vpn.availableUpdate, let url = URL(string: upd.downloadUrl) {
                        Link(destination: url) {
                            Label("Скачать \(upd.tag) (.ipa)", systemImage: "arrow.down.doc")
                        }
                    }

                    VStack(alignment: .leading, spacing: 6) {
                        Text("Источник для KSign / Feather")
                            .font(.subheadline.weight(.medium))
                        Text("Добавь эту ссылку один раз в KSign -> Источники, чтобы обновления появлялись автоматически.")
                            .font(.caption)
                            .foregroundColor(pal.muted)
                        Button(copiedRepo ? "Ссылка источника скопирована" : "Скопировать ссылку репозитория KSign") {
                            UIPasteboard.general.string = VpnManager.ksignRepoUrl
                            copiedRepo = true
                            DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) {
                                copiedRepo = false
                            }
                        }
                        .font(.subheadline.weight(.semibold))
                    }
                    .padding(.vertical, 4)
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("Настройки")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Готово") { dismiss() }
                }
            }
        }
        .preferredColorScheme(vpn.isDarkTheme ? .dark : .light)
    }
}

// MARK: - Profiles Sheet

private struct ProfilesSheetView: View {
    @ObservedObject var vpn: VpnManager
    let pal: SwissPalette
    var onTapImportLink: () -> Void
    var onTapScanQr: () -> Void
    var onTapAddManual: () -> Void
    var onTapEdit: (ServerProfile) -> Void
    var onTapShare: (ServerProfile) -> Void

    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                Section("Добавить сервер") {
                    Button(action: onTapImportLink) {
                        Label("Импорт по ссылке", systemImage: "link")
                    }
                    Button(action: onTapScanQr) {
                        Label("Сканировать QR", systemImage: "qrcode.viewfinder")
                    }
                    Button(action: onTapAddManual) {
                        Label("Добавить вручную", systemImage: "plus.circle")
                    }
                }

                Section("Профили") {
                    ForEach(vpn.profiles) { prof in
                        HStack(spacing: 12) {
                            Image(
                                systemName: vpn.activeProfileId == prof.id
                                    ? "checkmark.circle.fill"
                                    : "circle"
                            )
                            .foregroundColor(vpn.activeProfileId == prof.id ? pal.accent : pal.muted)

                            VStack(alignment: .leading, spacing: 3) {
                                HStack(spacing: 6) {
                                    Text(prof.name)
                                        .font(.body.weight(.medium))
                                        .foregroundColor(pal.text)
                                    if prof.builtin {
                                        Text("Публичный")
                                            .font(.caption2)
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(pal.surfaceAlt)
                                            .clipShape(Capsule())
                                    } else if prof.routeAllApps {
                                        Text("Весь трафик")
                                            .font(.caption2)
                                            .foregroundColor(pal.accent)
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(pal.accent.opacity(0.16))
                                            .clipShape(Capsule())
                                    }
                                }
                                Text(prof.euEndpoint)
                                    .font(.caption.monospaced())
                                    .foregroundColor(pal.muted)
                            }

                            Spacer()

                            if !prof.builtin {
                                Button(action: { onTapShare(prof) }) {
                                    Image(systemName: "qrcode")
                                        .foregroundColor(pal.muted)
                                }
                                .buttonStyle(.borderless)

                                Button(action: { onTapEdit(prof) }) {
                                    Image(systemName: "pencil")
                                        .foregroundColor(pal.muted)
                                }
                                .buttonStyle(.borderless)
                            }
                        }
                        .contentShape(Rectangle())
                        .onTapGesture {
                            vpn.selectProfile(prof.id)
                            dismiss()
                        }
                        .swipeActions(edge: .trailing, allowsFullSwipe: true) {
                            if !prof.builtin {
                                Button(role: .destructive) {
                                    vpn.deleteProfile(prof.id)
                                } label: {
                                    Label("Удалить", systemImage: "trash")
                                }
                            }
                        }
                    }
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("Профили серверов")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Готово") { dismiss() }
                }
            }
        }
        .preferredColorScheme(vpn.isDarkTheme ? .dark : .light)
    }
}

// MARK: - Logs Sheet

private struct LogsSheetView: View {
    @ObservedObject var vpn: VpnManager
    let pal: SwissPalette
    @Environment(\.dismiss) private var dismiss
    @State private var filterText: String = ""
    @State private var copiedBanner = false

    private var filteredLines: [String] {
        let all = vpn.combinedLogs
        let q = filterText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if q.isEmpty { return all }
        return all.filter { $0.lowercased().contains(q) }
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                HStack(spacing: 8) {
                    Image(systemName: "magnifyingglass")
                        .foregroundColor(pal.muted)
                    TextField("Фильтр логов (TG, EU, SPLIT, ERR...)", text: $filterText)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled(true)
                        .font(.footnote)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .background(pal.surface)
                .overlay(
                    RoundedRectangle(cornerRadius: 10)
                        .stroke(pal.border, lineWidth: 1)
                )
                .clipShape(RoundedRectangle(cornerRadius: 10))
                .padding(.horizontal, 14)
                .padding(.vertical, 10)

                if filteredLines.isEmpty {
                    VStack(spacing: 8) {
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
                            .padding(.vertical, 8)
                        }
                        .onChange(of: filteredLines.count) { count in
                            if count > 0 {
                                proxy.scrollTo(count - 1, anchor: .bottom)
                            }
                        }
                    }
                }
            }
            .background(pal.bg.ignoresSafeArea())
            .navigationTitle("Консоль логов")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button("Очистить") {
                        vpn.clearLogs()
                    }
                }
                ToolbarItemGroup(placement: .navigationBarTrailing) {
                    Button(copiedBanner ? "Скопировано" : "Копировать") {
                        UIPasteboard.general.string = filteredLines.joined(separator: "\n")
                        copiedBanner = true
                        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                            copiedBanner = false
                        }
                    }
                    .disabled(filteredLines.isEmpty)

                    Button("Готово") { dismiss() }
                }
            }
        }
        .preferredColorScheme(vpn.isDarkTheme ? .dark : .light)
        .onAppear {
            vpn.pollStatusOnce()
        }
    }

    private func logColor(for line: String) -> Color {
        if line.contains("[ERR]") || line.contains("Ошибка") {
            return pal.danger
        }
        if line.contains("[TG]") || line.contains("[EU]") || line.contains("[BRAIN") {
            return pal.accent
        }
        if line.contains("[SPLIT") {
            return pal.warn
        }
        if line.contains("[APP]") {
            return pal.info
        }
        return pal.text.opacity(0.88)
    }
}

// MARK: - Stats & Brain Sheet

private struct StatsSheetView: View {
    @ObservedObject var vpn: VpnManager
    let pal: SwissPalette
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 14) {
                    statsCard(title: "AutonomousFlowBrain") {
                        HStack {
                            Text("Модель")
                                .font(.caption)
                                .foregroundColor(pal.muted)
                            Spacer()
                            Text(vpn.coreStatus.brain_model_sha)
                                .font(.caption.monospaced().weight(.semibold))
                                .foregroundColor(pal.accent)
                        }
                        LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: 10) {
                            metricBox("Оценено потоков", "\(vpn.coreStatus.brain_flows)")
                            metricBox("Авто-мост хостов", "\(vpn.coreStatus.brain_auto_bridge_hosts)")
                            metricBox("Канал EU", vpn.coreStatus.helper_connected ? "Активен" : "Ожидание")
                            metricBox("Интерфейс", "ifindex \(vpn.coreStatus.outbound_ifindex)")
                        }
                    }

                    statsCard(title: "Трафик и маршруты") {
                        LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: 10) {
                            metricBox("Принято (RX)", formatBytes(vpn.coreStatus.rx_bytes))
                            metricBox("Отправлено (TX)", formatBytes(vpn.coreStatus.tx_bytes))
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
            .background(pal.bg.ignoresSafeArea())
            .navigationTitle("Статистика и ИИ")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Готово") { dismiss() }
                }
            }
        }
        .preferredColorScheme(vpn.isDarkTheme ? .dark : .light)
        .onAppear {
            vpn.pollStatusOnce()
        }
    }

    private func statsCard<Content: View>(title: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(title)
                .font(.caption.weight(.semibold))
                .foregroundColor(pal.muted)
            content()
        }
        .padding(16)
        .background(pal.surface)
        .overlay(
            RoundedRectangle(cornerRadius: 16)
                .stroke(pal.border, lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 16))
    }

    private func metricBox(_ title: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.caption2)
                .foregroundColor(pal.muted)
            Text(value)
                .font(.subheadline.weight(.semibold).monospacedDigit())
                .foregroundColor(pal.text)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(10)
        .background(pal.surfaceAlt)
        .clipShape(RoundedRectangle(cornerRadius: 10))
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
            VStack(spacing: 18) {
                Text(profile.name)
                    .font(.headline)
                    .foregroundColor(pal.text)

                if let qrImg = generateQrImage(from: uri) {
                    Image(uiImage: qrImg)
                        .interpolation(.none)
                        .resizable()
                        .scaledToFit()
                        .frame(width: 230, height: 230)
                        .padding(14)
                        .background(Color.white)
                        .clipShape(RoundedRectangle(cornerRadius: 16))
                }

                Text("Отсканируйте QR-код на другом устройстве с QuicBraslet.")
                    .font(.caption)
                    .foregroundColor(pal.muted)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 24)

                Button(copied ? "Ссылка скопирована" : "Скопировать ссылку") {
                    UIPasteboard.general.string = uri
                    copied = true
                    DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) {
                        copied = false
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(pal.accent)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(pal.bg.ignoresSafeArea())
            .navigationTitle("Поделиться профилем")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Готово") { dismiss() }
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

// MARK: - Import & Manual Profile Sheets

private struct ImportLinkSheet: View {
    let pal: SwissPalette
    @State private var uriText: String = ""
    var onSubmit: (String) -> Void
    var onCancel: () -> Void

    var body: some View {
        NavigationStack {
            Form {
                Section("Ссылка профиля") {
                    TextField("quicbraslet://v1?eu=...&token=...", text: $uriText, axis: .vertical)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled(true)
                        .font(.footnote.monospaced())
                        .lineLimit(3...6)

                    Button("Вставить из буфера обмена") {
                        if let clip = UIPasteboard.general.string {
                            uriText = clip.trimmingCharacters(in: .whitespacesAndNewlines)
                        }
                    }
                }
            }
            .navigationTitle("Импорт по ссылке")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Отмена", action: onCancel)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Импорт") {
                        onSubmit(uriText)
                    }
                    .disabled(uriText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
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
    @State private var validationError: String?

    var body: some View {
        NavigationStack {
            Form {
                Section("Основные параметры") {
                    TextField("Название профиля", text: $name)
                    TextField("Адрес EU (host:port)", text: $euEndpoint)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled(true)
                    SecureField("Токен сервера (мин. 8 символов)", text: $token)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled(true)
                }

                Section("Безопасность и маршрутизация") {
                    Toggle("Шифрование TLS", isOn: $useTls)
                    TextField("SPKI-пин (64 hex, опционально)", text: $spkiPin)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled(true)
                        .font(.footnote.monospaced())
                    TextField("Резервный MSK (опционально)", text: $mskEndpoint)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled(true)
                    Toggle("Все сайты и приложения", isOn: $routeAllApps)
                }

                if let err = validationError {
                    Section {
                        Text(err)
                            .foregroundColor(pal.danger)
                            .font(.footnote)
                    }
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

        let profId = initialProfile?.id ?? "srv_\(UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(8).lowercased())"
        let profile = ServerProfile(
            id: profId,
            name: cleanName.isEmpty ? eu.host : cleanName,
            euEndpoint: ProfileUriParser.formatEndpoint(host: eu.host, port: eu.port),
            mskEndpoint: mskFormatted,
            token: tok,
            useTls: pin.isEmpty ? useTls : true,
            spkiPin: pin,
            mskSpkiPin: "",
            routeAllApps: routeAllApps,
            builtin: false
        )
        onSave(profile)
    }
}
