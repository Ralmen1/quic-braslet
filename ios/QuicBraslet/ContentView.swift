import SwiftUI
import UIKit

struct ContentView: View {
    @StateObject private var vpn = VpnManager()
    @State private var selectedTab: Int = 0

    @State private var showImportLinkSheet = false
    @State private var showQrScanner = false
    @State private var showManualEditor = false
    @State private var editingProfile: ServerProfile?

    @State private var pendingImportProfile: ServerProfile?
    @State private var pendingImportMessage: String = ""
    @State private var showImportConfirmAlert = false
    @State private var alertErrorMessage: String?

    var body: some View {
        TabView(selection: $selectedTab) {
            HomeTabView(vpn: vpn, onOpenProfiles: { selectedTab = 1 })
                .tabItem {
                    Label("Главная", systemImage: "power")
                }
                .tag(0)

            ProfilesTabView(
                vpn: vpn,
                onTapImportLink: { showImportLinkSheet = true },
                onTapScanQr: { showQrScanner = true },
                onTapAddManual: {
                    editingProfile = nil
                    showManualEditor = true
                },
                onTapEdit: { prof in
                    editingProfile = prof
                    showManualEditor = true
                }
            )
            .tabItem {
                Label("Профили", systemImage: "server.rack")
            }
            .tag(1)

            LogsTabView(vpn: vpn)
                .tabItem {
                    Label("Логи", systemImage: "text.alignleft")
                }
                .tag(2)
        }
        .tint(Color(red: 0.0, green: 0.87, blue: 0.60))
        .preferredColorScheme(.dark)
        .onOpenURL { url in
            handleIncomingUri(url.absoluteString)
        }
        .sheet(isPresented: $showImportLinkSheet) {
            ImportLinkSheet(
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
                initialProfile: editingProfile,
                onSave: { saved in
                    vpn.upsertProfile(saved, selectAfter: true)
                    showManualEditor = false
                },
                onCancel: { showManualEditor = false }
            )
        }
        .alert("Импорт профиля", isPresented: $showImportConfirmAlert) {
            Button("Добавить") {
                if let prof = pendingImportProfile {
                    vpn.upsertProfile(prof, selectAfter: true)
                    selectedTab = 0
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

private struct HomeTabView: View {
    @ObservedObject var vpn: VpnManager
    var onOpenProfiles: () -> Void
    @State private var ringRotation: Double = 0

    private var accentColor: Color {
        if vpn.isConnected {
            return Color(red: 0.0, green: 0.87, blue: 0.60)
        } else if vpn.isBusy {
            return Color(red: 0.98, green: 0.75, blue: 0.14)
        } else {
            return Color(red: 0.38, green: 0.43, blue: 0.50)
        }
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 20) {
                    powerSection
                    modeAndRoutingCard
                    activeProfileCard
                    brainMetricsCard

                    if let err = vpn.lastErrorMessage, !err.isEmpty {
                        Text(err)
                            .font(.footnote)
                            .foregroundColor(Color(red: 0.98, green: 0.44, blue: 0.52))
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(12)
                            .background(Color(red: 0.20, green: 0.08, blue: 0.10))
                            .clipShape(RoundedRectangle(cornerRadius: 12))
                    }
                }
                .padding(.horizontal, 18)
                .padding(.vertical, 16)
            }
            .background(Color(red: 0.05, green: 0.06, blue: 0.08).ignoresSafeArea())
            .navigationTitle("QuicBraslet")
            .navigationBarTitleDisplayMode(.inline)
        }
    }

    private var powerSection: some View {
        VStack(spacing: 14) {
            ZStack {
                Circle()
                    .stroke(accentColor.opacity(0.18), lineWidth: 10)
                    .frame(width: 176, height: 176)

                Circle()
                    .trim(from: 0.0, to: vpn.isConnected ? 1.0 : (vpn.isBusy ? 0.65 : 0.25))
                    .stroke(
                        AngularGradient(
                            gradient: Gradient(colors: [accentColor.opacity(0.25), accentColor]),
                            center: .center
                        ),
                        style: StrokeStyle(lineWidth: 5, lineCap: .round)
                    )
                    .frame(width: 176, height: 176)
                    .rotationEffect(.degrees(ringRotation))
                    .animation(
                        vpn.isConnected || vpn.isBusy
                            ? .linear(duration: 8).repeatForever(autoreverses: false)
                            : .easeOut(duration: 0.4),
                        value: ringRotation
                    )

                Button(action: { vpn.toggleConnection() }) {
                    VStack(spacing: 6) {
                        Image(systemName: "power")
                            .font(.system(size: 40, weight: .semibold))
                            .foregroundColor(vpn.isConnected ? accentColor : .white)
                        Text(vpn.isConnected ? "Выключить" : (vpn.isBusy ? "Ожидание" : "Включить"))
                            .font(.subheadline.weight(.medium))
                            .foregroundColor(.white.opacity(0.88))
                    }
                    .frame(width: 142, height: 142)
                    .background(Color(red: 0.10, green: 0.12, blue: 0.15))
                    .clipShape(Circle())
                    .shadow(color: accentColor.opacity(vpn.isConnected ? 0.35 : 0.0), radius: 18)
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

            HStack(spacing: 8) {
                Circle()
                    .fill(accentColor)
                    .frame(width: 9, height: 9)
                Text(vpn.statusDisplayRu)
                    .font(.title3.weight(.semibold))
                    .foregroundColor(.white)
            }
        }
        .padding(.top, 8)
    }

    private var modeAndRoutingCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Режим работы")
                .font(.caption.weight(.semibold))
                .foregroundColor(.secondary)

            Picker("Режим", selection: $vpn.mode) {
                ForEach(VpnMode.allCases) { item in
                    Text(item.titleRu).tag(item)
                }
            }
            .pickerStyle(.segmented)
            .disabled(vpn.isConnected || vpn.isBusy)

            Divider().background(Color.white.opacity(0.08))

            Toggle(isOn: $vpn.routeAllApps) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("Все сайты и приложения")
                        .font(.subheadline.weight(.medium))
                        .foregroundColor(.white)
                    Text(
                        vpn.activeProfile.builtin
                            ? "Доступно только для собственного сервера."
                            : "Направляет весь внешний трафик (кроме .ru и локальной сети) через EU-мост."
                    )
                    .font(.caption)
                    .foregroundColor(.secondary)
                }
            }
            .disabled(vpn.activeProfile.builtin || vpn.mode == .local || vpn.isConnected || vpn.isBusy)
        }
        .padding(16)
        .background(Color(red: 0.10, green: 0.12, blue: 0.15))
        .clipShape(RoundedRectangle(cornerRadius: 16))
    }

    private var activeProfileCard: some View {
        Button(action: onOpenProfiles) {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Активный профиль")
                        .font(.caption.weight(.semibold))
                        .foregroundColor(.secondary)
                    Text(vpn.activeProfile.name)
                        .font(.headline)
                        .foregroundColor(.white)
                    Text(vpn.activeProfile.euEndpoint)
                        .font(.caption.monospaced())
                        .foregroundColor(.secondary)
                }
                Spacer()
                Image(systemName: "chevron.right")
                    .foregroundColor(.secondary)
            }
            .padding(16)
            .background(Color(red: 0.10, green: 0.12, blue: 0.15))
            .clipShape(RoundedRectangle(cornerRadius: 16))
        }
        .buttonStyle(.plain)
    }

    private var brainMetricsCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("AutonomousFlowBrain")
                    .font(.caption.weight(.semibold))
                    .foregroundColor(.secondary)
                Spacer()
                Text("Модель \(vpn.coreStatus.brain_model_sha)")
                    .font(.caption2.monospaced())
                    .foregroundColor(Color(red: 0.0, green: 0.87, blue: 0.60))
            }

            HStack(spacing: 12) {
                MetricTile(title: "Потоки", value: "\(vpn.coreStatus.brain_flows)")
                MetricTile(title: "Авто-мост", value: "\(vpn.coreStatus.brain_auto_bridge_hosts)")
                MetricTile(title: "Соединения", value: "\(vpn.coreStatus.active_conns)")
            }

            HStack(spacing: 12) {
                MetricTile(title: "Мост TCP", value: "\(vpn.coreStatus.bridge_conns)")
                MetricTile(title: "Локал. обход", value: "\(vpn.coreStatus.local_bypass_conns)")
                MetricTile(title: "DNS", value: "\(vpn.coreStatus.dns_queries)")
            }
        }
        .padding(16)
        .background(Color(red: 0.10, green: 0.12, blue: 0.15))
        .clipShape(RoundedRectangle(cornerRadius: 16))
    }
}

private struct MetricTile: View {
    let title: String
    let value: String

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.caption2)
                .foregroundColor(.secondary)
            Text(value)
                .font(.subheadline.weight(.semibold).monospacedDigit())
                .foregroundColor(.white)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(10)
        .background(Color(red: 0.07, green: 0.09, blue: 0.11))
        .clipShape(RoundedRectangle(cornerRadius: 10))
    }
}

private struct ProfilesTabView: View {
    @ObservedObject var vpn: VpnManager
    var onTapImportLink: () -> Void
    var onTapScanQr: () -> Void
    var onTapAddManual: () -> Void
    var onTapEdit: (ServerProfile) -> Void

    var body: some View {
        NavigationStack {
            List {
                Section("Импорт и добавление") {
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

                Section("Профили серверов") {
                    ForEach(vpn.profiles) { prof in
                        HStack(spacing: 12) {
                            Image(
                                systemName: vpn.activeProfileId == prof.id
                                    ? "checkmark.circle.fill"
                                    : "circle"
                            )
                            .foregroundColor(
                                vpn.activeProfileId == prof.id
                                    ? Color(red: 0.0, green: 0.87, blue: 0.60)
                                    : .secondary
                            )

                            VStack(alignment: .leading, spacing: 3) {
                                HStack(spacing: 6) {
                                    Text(prof.name)
                                        .font(.body.weight(.medium))
                                        .foregroundColor(.white)
                                    if prof.builtin {
                                        Text("Публичный")
                                            .font(.caption2)
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(Color.white.opacity(0.10))
                                            .clipShape(Capsule())
                                    } else if prof.routeAllApps {
                                        Text("Весь трафик")
                                            .font(.caption2)
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(Color(red: 0.0, green: 0.87, blue: 0.60).opacity(0.20))
                                            .clipShape(Capsule())
                                    }
                                }
                                Text(prof.euEndpoint)
                                    .font(.caption.monospaced())
                                    .foregroundColor(.secondary)
                            }
                            Spacer()
                            if !prof.builtin {
                                Button(action: { onTapEdit(prof) }) {
                                    Image(systemName: "pencil")
                                        .foregroundColor(.secondary)
                                }
                                .buttonStyle(.borderless)
                            }
                        }
                        .contentShape(Rectangle())
                        .onTapGesture {
                            vpn.selectProfile(prof.id)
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
            .navigationTitle("Профили")
            .navigationBarTitleDisplayMode(.inline)
        }
    }
}

private struct LogsTabView: View {
    @ObservedObject var vpn: VpnManager
    @State private var copiedBanner = false

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                if vpn.coreStatus.logs.isEmpty {
                    VStack(spacing: 10) {
                        Text("Логи появятся после запуска туннеля.")
                            .font(.subheadline)
                            .foregroundColor(.secondary)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 6) {
                            ForEach(Array(vpn.coreStatus.logs.enumerated()), id: \.offset) { _, line in
                                Text(line)
                                    .font(.caption.monospaced())
                                    .foregroundColor(.white.opacity(0.88))
                                    .textSelection(.enabled)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                            }
                        }
                        .padding(14)
                    }
                }
            }
            .background(Color(red: 0.05, green: 0.06, blue: 0.08).ignoresSafeArea())
            .navigationTitle("Логи")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button(copiedBanner ? "Скопировано" : "Копировать") {
                        let text = vpn.coreStatus.logs.joined(separator: "\n")
                        UIPasteboard.general.string = text
                        copiedBanner = true
                        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                            copiedBanner = false
                        }
                    }
                    .disabled(vpn.coreStatus.logs.isEmpty)
                }
            }
        }
    }
}

private struct ImportLinkSheet: View {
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
    }
}

private struct ManualProfileSheet: View {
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
                            .foregroundColor(Color(red: 0.98, green: 0.44, blue: 0.52))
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
