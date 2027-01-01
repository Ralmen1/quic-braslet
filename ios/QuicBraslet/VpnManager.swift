import Foundation
import NetworkExtension
import Security
import SwiftUI

enum VpnMode: String, CaseIterable, Identifiable, Sendable {
    case local
    case online

    var id: String { rawValue }

    var titleRu: String {
        switch self {
        case .local: return "Локально"
        case .online: return "Онлайн"
        }
    }
}

enum RingAccentKey: String, CaseIterable, Identifiable, Sendable {
    case emerald
    case ocean
    case violet
    case amber
    case rose
    case cyan

    var id: String { rawValue }

    var labelRu: String {
        switch self {
        case .emerald: return "Изумруд"
        case .ocean: return "Океан"
        case .violet: return "Фиолет"
        case .amber: return "Янтарь"
        case .rose: return "Коралл"
        case .cyan: return "Бирюза"
        }
    }

    func color(dark: Bool) -> Color {
        switch self {
        case .emerald:
            return dark ? Color(hex: 0x10B981) : Color(hex: 0x059669)
        case .ocean:
            return dark ? Color(hex: 0x3B82F6) : Color(hex: 0x2563EB)
        case .violet:
            return dark ? Color(hex: 0x8B5CF6) : Color(hex: 0x7C3AED)
        case .amber:
            return dark ? Color(hex: 0xF59E0B) : Color(hex: 0xD97706)
        case .rose:
            return dark ? Color(hex: 0xF43F5E) : Color(hex: 0xE11D48)
        case .cyan:
            return dark ? Color(hex: 0x06B6D4) : Color(hex: 0x0891B2)
        }
    }
}

extension Color {
    init(hex: UInt32, alpha: Double = 1.0) {
        let r = Double((hex >> 16) & 0xFF) / 255.0
        let g = Double((hex >> 8) & 0xFF) / 255.0
        let b = Double(hex & 0xFF) / 255.0
        self.init(.sRGB, red: r, green: g, blue: b, opacity: alpha)
    }
}

struct CoreStatusDTO: Codable, Sendable {
    var running: Bool = false
    var mode: String = "local"
    var socks_port: UInt16 = 0
    var outbound_ifindex: UInt32 = 0
    var active_conns: UInt64 = 0
    var total_conns: UInt64 = 0
    var bridge_conns: UInt64 = 0
    var local_bypass_conns: UInt64 = 0
    var direct_conns: UInt64 = 0
    var dns_queries: UInt64 = 0
    var quic_dropped: UInt64 = 0
    var brain_model_sha: String = "f10f163bba83"
    var brain_model_loaded: Bool = true
    var brain_flows: UInt64 = 0
    var brain_auto_bridge_hosts: Int = 0
    var helper_connected: Bool = false
    var tx_bytes: UInt64 = 0
    var rx_bytes: UInt64 = 0
    var logs: [String] = []
}

struct IosUpdateInfo: Equatable, Sendable {
    let tag: String
    let title: String
    let downloadUrl: String
    let notes: String
}

struct TrafficPoint: Identifiable, Sendable {
    let id = UUID()
    let rxBps: Double
    let txBps: Double
}

struct DiagCheckResult: Identifiable, Equatable, Sendable {
    let id: String
    let title: String
    let host: String
    let status: DiagStatus
    let latencyMs: Int?
    let detail: String
}

enum DiagStatus: Equatable, Sendable {
    case pending
    case ok
    case warn
    case fail
}

private struct GitHubReleaseDTO: Decodable {
    let tag_name: String
    let name: String?
    let body: String?
    let draft: Bool
    let assets: [GitHubAssetDTO]
}

private struct GitHubAssetDTO: Decodable {
    let name: String
    let browser_download_url: String
}

private struct StoredProfileMeta: Codable {
    var id: String
    var name: String
    var euEndpoint: String
    var mskEndpoint: String
    var useTls: Bool
    var spkiPin: String
    var mskSpkiPin: String
    var routeAllApps: Bool
}

private enum KeychainVault {
    private static let service = "com.quicbraslet.ios.tokens"

    static func saveToken(_ token: String, profileId: String) {
        let data = Data(token.utf8)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: profileId,
        ]
        SecItemDelete(query as CFDictionary)
        var attrs = query
        attrs[kSecValueData as String] = data
        attrs[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        SecItemAdd(attrs as CFDictionary, nil)
    }

    static func loadToken(profileId: String) -> String {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: profileId,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else {
            return ""
        }
        return String(data: data, encoding: .utf8) ?? ""
    }

    static func deleteToken(profileId: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: profileId,
        ]
        SecItemDelete(query as CFDictionary)
    }
}

@MainActor
final class VpnManager: ObservableObject {
    static let ksignRepoUrl =
        "https://raw.githubusercontent.com/Ralmen1/quic-braslet/ios-beta/ios/ksign-repo.json"
    static let currentReleaseTag = "ios-beta-6"
    static let statusHttpPort: UInt16 = 19818

    @Published var connectionStatus: NEVPNStatus = .disconnected
    @Published var mode: VpnMode = .online {
        didSet { UserDefaults.standard.set(mode.rawValue, forKey: Keys.mode) }
    }
    @Published var profiles: [ServerProfile] = [ServerProfile.makeBuiltinEu()]
    @Published var activeProfileId: String = BuiltinDefaults.profileId {
        didSet { UserDefaults.standard.set(activeProfileId, forKey: Keys.activeProfileId) }
    }
    @Published var routeAllApps: Bool = false {
        didSet {
            UserDefaults.standard.set(routeAllApps, forKey: Keys.routeAllApps)
            updateActiveProfileRouteAll(routeAllApps)
        }
    }
    @Published var enableTelegram: Bool = true {
        didSet { UserDefaults.standard.set(enableTelegram, forKey: Keys.enableTelegram) }
    }
    @Published var enableTgCfRelays: Bool = true {
        didSet { UserDefaults.standard.set(enableTgCfRelays, forKey: Keys.enableTgCfRelays) }
    }
    @Published var debugMode: Bool = false {
        didSet { UserDefaults.standard.set(debugMode, forKey: Keys.debugMode) }
    }
    @Published var extraDomains: [String] = [] {
        didSet { UserDefaults.standard.set(extraDomains, forKey: Keys.extraDomains) }
    }
    @Published var isDarkTheme: Bool = true {
        didSet { UserDefaults.standard.set(isDarkTheme, forKey: Keys.isDarkTheme) }
    }
    @Published var ringColorKey: RingAccentKey = .emerald {
        didSet { UserDefaults.standard.set(ringColorKey.rawValue, forKey: Keys.ringColorKey) }
    }
    @Published var ringWidth: Double = 3.0 {
        didSet { UserDefaults.standard.set(ringWidth, forKey: Keys.ringWidth) }
    }
    @Published var ringGlow: Bool = true {
        didSet { UserDefaults.standard.set(ringGlow, forKey: Keys.ringGlow) }
    }

    @Published var coreStatus = CoreStatusDTO()
    @Published var trafficHistory: [TrafficPoint] = []
    @Published var rxSpeedBps: Double = 0
    @Published var txSpeedBps: Double = 0
    @Published var diagResults: [DiagCheckResult] = []
    @Published var isRunningDiag: Bool = false
    @Published var appLogs: [String] = []
    @Published var lastErrorMessage: String?
    @Published var elapsedSeconds: Int = 0

    @Published var availableUpdate: IosUpdateInfo?
    @Published var updateStatusText: String?
    @Published var isCheckingUpdate: Bool = false

    private var tunnelManager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?
    private var pollTimer: Timer?
    private var clockTimer: Timer?
    private var connectedDate: Date?
    private var lastSampleRx: UInt64 = 0
    private var lastSampleTx: UInt64 = 0
    private var lastSampleAt: Date?
    private var statusToken: String = ""
    private var loopbackSession: URLSession = {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 1.5
        cfg.timeoutIntervalForResource = 2.0
        cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        return URLSession(configuration: cfg)
    }()

    private enum Keys {
        static let mode = "qb_ios_mode"
        static let profiles = "qb_ios_profiles_meta_v1"
        static let activeProfileId = "qb_ios_active_profile_id"
        static let routeAllApps = "qb_ios_route_all_apps"
        static let enableTelegram = "qb_ios_enable_telegram"
        static let enableTgCfRelays = "qb_ios_enable_tg_cf_relays"
        static let debugMode = "qb_ios_debug_mode"
        static let extraDomains = "qb_ios_extra_domains"
        static let isDarkTheme = "qb_ios_dark_theme"
        static let ringColorKey = "qb_ios_ring_color"
        static let ringWidth = "qb_ios_ring_width"
        static let ringGlow = "qb_ios_ring_glow"
    }

    var appVersion: String {
        Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "2.0.5"
    }

    var appBuild: String {
        Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "6"
    }

    var tunnelBundleIdentifier: String {
        let mainId = Bundle.main.bundleIdentifier ?? "com.quicbraslet.ios"
        return "\(mainId).tunnel"
    }

    var activeProfile: ServerProfile {
        profiles.first(where: { $0.id == activeProfileId }) ?? profiles.first ?? ServerProfile.makeBuiltinEu()
    }

    var isConnected: Bool {
        connectionStatus == .connected
    }

    var isBusy: Bool {
        connectionStatus == .connecting || connectionStatus == .reasserting || connectionStatus == .disconnecting
    }

    var statusDisplayRu: String {
        switch connectionStatus {
        case .connected:
            return mode == .online ? "Онлайн" : "Локально"
        case .connecting, .reasserting:
            return "Подключение"
        case .disconnecting:
            return "Отключение"
        case .disconnected, .invalid:
            return "Отключен"
        @unknown default:
            return "Отключен"
        }
    }

    var combinedLogs: [String] {
        var result: [String] = []
        result.append(contentsOf: appLogs)
        if !coreStatus.logs.isEmpty {
            result.append(contentsOf: coreStatus.logs)
        }
        return result
    }

    var formattedElapsed: String {
        let h = elapsedSeconds / 3600
        let m = (elapsedSeconds % 3600) / 60
        let s = elapsedSeconds % 60
        return String(format: "%02d:%02d:%02d", h, m, s)
    }

    init() {
        loadPersistedState()
        appendAppLog("QuicBraslet iOS v\(appVersion) (\(appBuild)) готов.")
        observeVpnStatus()
        Task {
            await loadOrRefreshManager()
            await checkForUpdates(manual: false)
        }
    }

    deinit {
        pollTimer?.invalidate()
        clockTimer?.invalidate()
        if let obs = statusObserver {
            NotificationCenter.default.removeObserver(obs)
        }
    }

    func appendAppLog(_ message: String) {
        let df = DateFormatter()
        df.dateFormat = "HH:mm:ss"
        let line = "[\(df.string(from: Date()))] [APP] \(message)"
        appLogs.append(line)
        if appLogs.count > 100 {
            appLogs.removeFirst(appLogs.count - 100)
        }
    }

    func clearLogs() {
        appLogs.removeAll()
        coreStatus.logs.removeAll()
        let tok = statusToken
        if !tok.isEmpty,
           let url = URL(string: "http://127.0.0.1:\(Self.statusHttpPort)/clear_logs") {
            var req = URLRequest(url: url, timeoutInterval: 1.5)
            req.httpMethod = "POST"
            req.setValue(tok, forHTTPHeaderField: "X-QB-Token")
            loopbackSession.dataTask(with: req) { _, _, _ in }.resume()
        }
        if let session = tunnelManager?.connection as? NETunnelProviderSession,
           session.status == .connected,
           let payload = "CLEAR_LOGS".data(using: .utf8) {
            try? session.sendProviderMessage(payload) { _ in }
        }
        appendAppLog("Логи очищены.")
    }

    func addExtraDomain(_ raw: String) -> String? {
        let clean = raw
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .replacingOccurrences(of: "https://", with: "")
            .replacingOccurrences(of: "http://", with: "")
            .components(separatedBy: "/").first?
            .trimmingCharacters(in: CharacterSet(charactersIn: ".")) ?? ""
        guard !clean.isEmpty, clean.contains("."), clean.count <= 253 else {
            return "Укажите корректный домен, например example.com."
        }
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: ".-"))
        guard clean.unicodeScalars.allSatisfy({ allowed.contains($0) }) else {
            return "Домен содержит недопустимые символы."
        }
        if !extraDomains.contains(clean) {
            extraDomains.append(clean)
            appendAppLog("Добавлен домен через мост: \(clean)")
        }
        return nil
    }

    func removeExtraDomain(_ domain: String) {
        extraDomains.removeAll { $0 == domain }
    }

    func clearExtraDomains() {
        extraDomains.removeAll()
        appendAppLog("Список своих доменов очищен.")
    }

    func selectProfile(_ id: String) {
        guard let prof = profiles.first(where: { $0.id == id }) else { return }
        activeProfileId = prof.id
        if prof.builtin {
            routeAllApps = false
        } else {
            routeAllApps = prof.routeAllApps
        }
        appendAppLog("Выбран профиль: \(prof.name)")
    }

    func upsertProfile(_ profile: ServerProfile, selectAfter: Bool = true) {
        guard !profile.builtin, profile.id != BuiltinDefaults.profileId else { return }
        var updated = profiles.filter { $0.id != BuiltinDefaults.profileId }
        if let existingIdx = updated.firstIndex(where: { $0.id == profile.id || $0.euEndpoint.lowercased() == profile.euEndpoint.lowercased() }) {
            let keepId = updated[existingIdx].id
            var merged = profile
            merged.id = keepId
            updated[existingIdx] = merged
            KeychainVault.saveToken(merged.token, profileId: merged.id)
            profiles = [ServerProfile.makeBuiltinEu()] + updated
            persistProfiles()
            appendAppLog("Обновлен профиль: \(merged.name)")
            if selectAfter {
                selectProfile(merged.id)
            }
        } else {
            updated.append(profile)
            KeychainVault.saveToken(profile.token, profileId: profile.id)
            profiles = [ServerProfile.makeBuiltinEu()] + updated
            persistProfiles()
            appendAppLog("Добавлен профиль: \(profile.name)")
            if selectAfter {
                selectProfile(profile.id)
            }
        }
    }

    func deleteProfile(_ id: String) {
        guard id != BuiltinDefaults.profileId else { return }
        let name = profiles.first(where: { $0.id == id })?.name ?? id
        KeychainVault.deleteToken(profileId: id)
        profiles.removeAll { $0.id == id }
        if activeProfileId == id {
            selectProfile(BuiltinDefaults.profileId)
        }
        persistProfiles()
        appendAppLog("Удален профиль: \(name)")
    }

    func toggleConnection() {
        lastErrorMessage = nil
        if isConnected || isBusy {
            disconnect()
        } else {
            Task {
                await connect()
            }
        }
    }

    func connect() async {
        lastErrorMessage = nil
        let prof = activeProfile
        if mode == .online && !prof.builtin {
            guard ProfileUriParser.parseEndpoint(prof.euEndpoint) != nil,
                  ProfileUriParser.isValidToken(prof.token) else {
                lastErrorMessage = "Проверьте адрес сервера и токен в выбранном профиле."
                appendAppLog("Ошибка запуска: некорректный профиль.")
                return
            }
        }

        appendAppLog("Запуск туннеля: режим=\(mode.rawValue), профиль=\(prof.name), tg=\(enableTelegram ? "on" : "off")")
        do {
            let manager = try await ensureConfiguredManager(for: prof)
            try manager.connection.startVPNTunnel()
            startPolling()
        } catch {
            lastErrorMessage = "Не удалось запустить туннель: \(error.localizedDescription)"
            appendAppLog("Ошибка запуска VPN: \(error.localizedDescription)")
        }
    }

    func disconnect() {
        appendAppLog("Остановка туннеля...")
        tunnelManager?.connection.stopVPNTunnel()
        stopPolling()
    }

    func pollStatusOnce() {
        guard let session = tunnelManager?.connection as? NETunnelProviderSession,
              session.status == .connected else {
            return
        }
        // Primary channel: authenticated localhost HTTP inside NEPacketTunnelProvider.
        // Immune to KSign wildcard provisioning IPC restrictions on sendProviderMessage.
        let tok = statusToken
        if !tok.isEmpty,
           let url = URL(string: "http://127.0.0.1:\(Self.statusHttpPort)/status") {
            var req = URLRequest(url: url, timeoutInterval: 1.5)
            req.httpMethod = "GET"
            req.setValue(tok, forHTTPHeaderField: "X-QB-Token")
            loopbackSession.dataTask(with: req) { [weak self] data, resp, _ in
                if let http = resp as? HTTPURLResponse,
                   http.statusCode == 200,
                   let data = data,
                   let decoded = try? JSONDecoder().decode(CoreStatusDTO.self, from: data) {
                    Task { @MainActor [weak self] in
                        self?.applyCoreStatus(decoded)
                    }
                    return
                }
                Task { @MainActor [weak self] in
                    self?.pollViaProviderMessage()
                }
            }.resume()
            return
        }
        pollViaProviderMessage()
    }

    private func pollViaProviderMessage() {
        guard let session = tunnelManager?.connection as? NETunnelProviderSession,
              session.status == .connected,
              let payload = "STATUS".data(using: .utf8) else {
            return
        }
        do {
            try session.sendProviderMessage(payload) { [weak self] response in
                guard let data = response,
                      let decoded = try? JSONDecoder().decode(CoreStatusDTO.self, from: data) else {
                    return
                }
                Task { @MainActor [weak self] in
                    self?.applyCoreStatus(decoded)
                }
            }
        } catch {
            // Fallback IPC ignored when loopback channel is active
        }
    }

    private func applyCoreStatus(_ decoded: CoreStatusDTO) {
        let now = Date()
        if let prevAt = lastSampleAt {
            let dt = max(now.timeIntervalSince(prevAt), 0.25)
            let dRx = decoded.rx_bytes >= lastSampleRx ? Double(decoded.rx_bytes - lastSampleRx) : 0
            let dTx = decoded.tx_bytes >= lastSampleTx ? Double(decoded.tx_bytes - lastSampleTx) : 0
            rxSpeedBps = dRx / dt
            txSpeedBps = dTx / dt
            trafficHistory.append(TrafficPoint(rxBps: rxSpeedBps, txBps: txSpeedBps))
            if trafficHistory.count > 36 {
                trafficHistory.removeFirst(trafficHistory.count - 36)
            }
        }
        lastSampleRx = decoded.rx_bytes
        lastSampleTx = decoded.tx_bytes
        lastSampleAt = now
        coreStatus = decoded
    }

    func runDiagnostics() async {
        if isRunningDiag { return }
        isRunningDiag = true
        defer { isRunningDiag = false }

        let targets: [(idx: Int, id: String, title: String, host: String, url: String)] = [
            (0, "google", "Google", "www.google.com", "https://www.google.com/generate_204"),
            (1, "youtube", "YouTube", "www.youtube.com", "https://www.youtube.com/generate_204"),
            (2, "instagram", "Instagram", "www.instagram.com", "https://www.instagram.com/"),
            (3, "x", "X (Twitter)", "x.com", "https://x.com/"),
            (4, "telegram", "Telegram Web", "web.telegram.org", "https://web.telegram.org/"),
            (5, "rutracker", "RuTracker", "rutracker.org", "https://rutracker.org/"),
        ]

        diagResults = targets.map {
            DiagCheckResult(id: $0.id, title: $0.title, host: $0.host, status: .pending, latencyMs: nil, detail: "Проверка...")
        }

        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 6.0
        cfg.timeoutIntervalForResource = 7.0
        cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        let session = URLSession(configuration: cfg)
        defer { session.finishTasksAndInvalidate() }

        await withTaskGroup(of: (Int, DiagCheckResult).self) { group in
            for item in targets {
                group.addTask {
                    guard let url = URL(string: item.url) else {
                        return (
                            item.idx,
                            DiagCheckResult(
                                id: item.id,
                                title: item.title,
                                host: item.host,
                                status: .fail,
                                latencyMs: nil,
                                detail: "Неверный URL"
                            )
                        )
                    }
                    var req = URLRequest(url: url)
                    req.httpMethod = "HEAD"
                    let t0 = Date()
                    do {
                        let (_, resp) = try await session.data(for: req)
                        let ms = Int(Date().timeIntervalSince(t0) * 1000)
                        let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
                        let ok = (200...499).contains(code)
                        return (
                            item.idx,
                            DiagCheckResult(
                                id: item.id,
                                title: item.title,
                                host: item.host,
                                status: ok ? .ok : .warn,
                                latencyMs: ms,
                                detail: "HTTP \(code)"
                            )
                        )
                    } catch {
                        let ms = Int(Date().timeIntervalSince(t0) * 1000)
                        return (
                            item.idx,
                            DiagCheckResult(
                                id: item.id,
                                title: item.title,
                                host: item.host,
                                status: .fail,
                                latencyMs: ms,
                                detail: "Недоступен"
                            )
                        )
                    }
                }
            }

            for await (idx, result) in group {
                if idx < diagResults.count {
                    diagResults[idx] = result
                }
            }
        }
        appendAppLog("Диагностика завершена: \(diagResults.filter { $0.status == .ok }.count)/\(diagResults.count) доступно.")
    }

    func diagnosticsReportText() -> String {
        var lines: [String] = [
            "QuicBraslet iOS v\(appVersion) (\(Self.currentReleaseTag))",
            "Состояние: \(statusDisplayRu) | Режим: \(mode.titleRu)",
            "Профиль: \(activeProfile.builtin ? "Встроенный EU" : "Личный сервер")",
        ]
        for item in diagResults {
            let msPart = item.latencyMs.map { "\($0) мс" } ?? "-"
            lines.append("\(item.title) (\(item.host)): \(item.detail) | \(msPart)")
        }
        return lines.joined(separator: "\n")
    }

    private static func generateRandomHex(bytesCount: Int) -> String {
        var bytes = [UInt8](repeating: 0, count: bytesCount)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytesCount, &bytes)
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    private func restoreStatusToken(from manager: NETunnelProviderManager) {
        guard let proto = manager.protocolConfiguration as? NETunnelProviderProtocol,
              let rawJson = proto.providerConfiguration?["config_json"] as? String,
              let data = rawJson.data(using: .utf8),
              let parsed = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let tok = parsed["status_token"] as? String,
              tok.count >= 16 else {
            return
        }
        statusToken = tok
    }

    func checkForUpdates(manual: Bool) async {
        if isCheckingUpdate { return }
        isCheckingUpdate = true
        if manual {
            updateStatusText = "Проверка обновлений..."
        }
        defer { isCheckingUpdate = false }

        guard let url = URL(string: "https://api.github.com/repos/Ralmen1/quic-braslet/releases?per_page=10") else {
            return
        }
        var req = URLRequest(url: url, timeoutInterval: 10)
        req.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        req.setValue("QuicBraslet-iOS/\(appVersion)", forHTTPHeaderField: "User-Agent")

        do {
            let (data, resp) = try await URLSession.shared.data(for: req)
            guard let http = resp as? HTTPURLResponse, http.statusCode == 200 else {
                if manual {
                    updateStatusText = "Не удалось получить список релизов."
                }
                return
            }
            let releases = try JSONDecoder().decode([GitHubReleaseDTO].self, from: data)
            let iosRelease = releases.first(where: { rel in
                !rel.draft && rel.assets.contains(where: { $0.name.lowercased().hasSuffix(".ipa") })
            })
            guard let latest = iosRelease,
                  let ipaAsset = latest.assets.first(where: { $0.name.lowercased().hasSuffix(".ipa") }) else {
                if manual {
                    updateStatusText = "Установлена актуальная версия (\(appVersion))."
                }
                return
            }

            if isNewerReleaseTag(latest.tag_name, than: Self.currentReleaseTag) {
                let info = IosUpdateInfo(
                    tag: latest.tag_name,
                    title: latest.name ?? latest.tag_name,
                    downloadUrl: ipaAsset.browser_download_url,
                    notes: latest.body ?? ""
                )
                availableUpdate = info
                updateStatusText = "Доступно обновление: \(latest.tag_name)"
                appendAppLog("Найдено обновление iOS: \(latest.tag_name)")
            } else {
                availableUpdate = nil
                if manual {
                    updateStatusText = "Установлена последняя версия \(appVersion) (\(Self.currentReleaseTag))."
                }
            }
        } catch {
            if manual {
                updateStatusText = "Ошибка проверки: \(error.localizedDescription)"
            }
        }
    }

    private func isNewerReleaseTag(_ candidate: String, than current: String) -> Bool {
        if candidate == current { return false }
        let cNum = extractTrailingNumber(candidate)
        let curNum = extractTrailingNumber(current)
        if candidate.hasPrefix("ios-beta-") && current.hasPrefix("ios-beta-"),
           let a = cNum, let b = curNum {
            return a > b
        }
        return candidate.compare(current, options: .numeric) == .orderedDescending
    }

    private func extractTrailingNumber(_ tag: String) -> Int? {
        guard let last = tag.split(separator: "-").last else { return nil }
        return Int(last)
    }

    private func loadOrRefreshManager() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let existing = managers.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == tunnelBundleIdentifier
            }) ?? managers.first {
                tunnelManager = existing
                restoreStatusToken(from: existing)
                connectionStatus = existing.connection.status
                syncConnectedClock(for: existing.connection)
                if connectionStatus == .connected {
                    startPolling()
                }
            }
        } catch {
            lastErrorMessage = "Не удалось загрузить настройки VPN: \(error.localizedDescription)"
            appendAppLog("Ошибка загрузки VPN-профиля: \(error.localizedDescription)")
        }
    }

    private func ensureConfiguredManager(for profile: ServerProfile) async throws -> NETunnelProviderManager {
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        let manager = managers.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == tunnelBundleIdentifier
        }) ?? managers.first ?? NETunnelProviderManager()

        let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = tunnelBundleIdentifier
        proto.serverAddress = mode == .online ? profile.euEndpoint : "127.0.0.1"

        let effectiveRouteAll = (mode == .online && !profile.builtin && routeAllApps)
        let sessionStatusToken = Self.generateRandomHex(bytesCount: 16)
        statusToken = sessionStatusToken
        let configPayload: [String: Any] = [
            "mode": mode.rawValue,
            "helper_endpoint": mode == .online ? profile.euEndpoint : "",
            "helper_token": mode == .online ? profile.token : "",
            "helper_spki_pin": mode == .online ? profile.spkiPin : "",
            "helper_use_tls": profile.effectiveUseTls,
            "msk_endpoint": (mode == .online && !profile.builtin) ? profile.mskEndpoint : "",
            "msk_spki_pin": (mode == .online && !profile.builtin) ? profile.mskSpkiPin : "",
            "route_all_apps": effectiveRouteAll,
            "extra_domains": profile.builtin ? [] : extraDomains,
            "enable_telegram": enableTelegram,
            "enable_tg_cf_relays": enableTgCfRelays,
            "status_port": Int(Self.statusHttpPort),
            "status_token": sessionStatusToken,
            "debug_mode": debugMode,
        ]
        let configData = try JSONSerialization.data(withJSONObject: configPayload)
        let configJson = String(data: configData, encoding: .utf8) ?? "{\"mode\":\"local\"}"
        proto.providerConfiguration = ["config_json": configJson]

        manager.protocolConfiguration = proto
        manager.localizedDescription = "QuicBraslet"
        manager.isEnabled = true

        try await manager.saveToPreferences()
        try await manager.loadFromPreferences()
        tunnelManager = manager
        return manager
    }

    private func observeVpnStatus() {
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            guard let self = self,
                  let conn = notification.object as? NEVPNConnection else { return }
            Task { @MainActor [weak self] in
                guard let self = self else { return }
                let prev = self.connectionStatus
                self.connectionStatus = conn.status
                self.syncConnectedClock(for: conn)
                if conn.status == .connected {
                    if prev != .connected {
                        self.appendAppLog("Туннель подключен (\(self.mode.titleRu)).")
                    }
                    self.startPolling()
                } else if conn.status == .disconnected || conn.status == .invalid {
                    if prev == .connected || prev == .connecting {
                        self.appendAppLog("Туннель отключен.")
                    }
                    self.stopPolling()
                    self.coreStatus.running = false
                    self.coreStatus.active_conns = 0
                    self.rxSpeedBps = 0
                    self.txSpeedBps = 0
                    self.lastSampleAt = nil
                    self.lastSampleRx = 0
                    self.lastSampleTx = 0
                }
            }
        }
    }

    private func syncConnectedClock(for conn: NEVPNConnection) {
        if conn.status == .connected {
            connectedDate = conn.connectedDate ?? Date()
            updateElapsedNow()
            if clockTimer == nil {
                clockTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
                    Task { @MainActor [weak self] in
                        self?.updateElapsedNow()
                    }
                }
            }
        } else {
            clockTimer?.invalidate()
            clockTimer = nil
            connectedDate = nil
            elapsedSeconds = 0
        }
    }

    private func updateElapsedNow() {
        guard let start = connectedDate else {
            elapsedSeconds = 0
            return
        }
        elapsedSeconds = max(0, Int(Date().timeIntervalSince(start)))
    }

    private func startPolling() {
        pollTimer?.invalidate()
        pollStatusOnce()
        pollTimer = Timer.scheduledTimer(withTimeInterval: 1.5, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.pollStatusOnce()
            }
        }
    }

    private func stopPolling() {
        pollTimer?.invalidate()
        pollTimer = nil
    }

    private func loadPersistedState() {
        let ud = UserDefaults.standard
        if let rawMode = ud.string(forKey: Keys.mode),
           let parsed = VpnMode(rawValue: rawMode) {
            mode = parsed
        }
        if ud.object(forKey: Keys.enableTelegram) != nil {
            enableTelegram = ud.bool(forKey: Keys.enableTelegram)
        }
        if ud.object(forKey: Keys.enableTgCfRelays) != nil {
            enableTgCfRelays = ud.bool(forKey: Keys.enableTgCfRelays)
        }
        if ud.object(forKey: Keys.debugMode) != nil {
            debugMode = ud.bool(forKey: Keys.debugMode)
        }
        if let domains = ud.stringArray(forKey: Keys.extraDomains) {
            extraDomains = domains
        }
        if ud.object(forKey: Keys.isDarkTheme) != nil {
            isDarkTheme = ud.bool(forKey: Keys.isDarkTheme)
        }
        if let rawRing = ud.string(forKey: Keys.ringColorKey),
           let parsedRing = RingAccentKey(rawValue: rawRing) {
            ringColorKey = parsedRing
        }
        if ud.object(forKey: Keys.ringWidth) != nil {
            let w = ud.double(forKey: Keys.ringWidth)
            ringWidth = min(max(w, 2.0), 6.0)
        }
        if ud.object(forKey: Keys.ringGlow) != nil {
            ringGlow = ud.bool(forKey: Keys.ringGlow)
        }

        var loaded: [ServerProfile] = [ServerProfile.makeBuiltinEu()]
        if let data = ud.data(forKey: Keys.profiles),
           let metas = try? JSONDecoder().decode([StoredProfileMeta].self, from: data) {
            for m in metas where m.id != BuiltinDefaults.profileId {
                let token = KeychainVault.loadToken(profileId: m.id)
                loaded.append(
                    ServerProfile(
                        id: m.id,
                        name: m.name,
                        euEndpoint: m.euEndpoint,
                        mskEndpoint: m.mskEndpoint,
                        token: token,
                        useTls: m.useTls,
                        spkiPin: m.spkiPin,
                        mskSpkiPin: m.mskSpkiPin,
                        routeAllApps: m.routeAllApps,
                        builtin: false
                    )
                )
            }
        }
        profiles = loaded
        if let savedId = ud.string(forKey: Keys.activeProfileId),
           loaded.contains(where: { $0.id == savedId }) {
            activeProfileId = savedId
        } else {
            activeProfileId = BuiltinDefaults.profileId
        }
        let active = activeProfile
        routeAllApps = active.builtin ? false : ud.bool(forKey: Keys.routeAllApps)
    }

    private func updateActiveProfileRouteAll(_ newValue: Bool) {
        guard let idx = profiles.firstIndex(where: { $0.id == activeProfileId }),
              !profiles[idx].builtin else { return }
        if profiles[idx].routeAllApps != newValue {
            profiles[idx].routeAllApps = newValue
            persistProfiles()
        }
    }

    private func persistProfiles() {
        let metas: [StoredProfileMeta] = profiles
            .filter { !$0.builtin && $0.id != BuiltinDefaults.profileId }
            .map {
                StoredProfileMeta(
                    id: $0.id,
                    name: $0.name,
                    euEndpoint: $0.euEndpoint,
                    mskEndpoint: $0.mskEndpoint,
                    useTls: $0.useTls,
                    spkiPin: $0.spkiPin,
                    mskSpkiPin: $0.mskSpkiPin,
                    routeAllApps: $0.routeAllApps
                )
            }
        if let data = try? JSONEncoder().encode(metas) {
            UserDefaults.standard.set(data, forKey: Keys.profiles)
        }
    }
}
