import Foundation
import NetworkExtension
import Security
import SwiftUI

enum VpnMode: String, CaseIterable, Identifiable {
    case online
    case local

    var id: String { rawValue }

    var titleRu: String {
        switch self {
        case .online: return "Онлайн"
        case .local: return "Локально"
        }
    }
}

struct CoreStatusDTO: Codable {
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
    @Published var coreStatus = CoreStatusDTO()
    @Published var lastErrorMessage: String?

    private var tunnelManager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?
    private var pollTimer: Timer?

    private enum Keys {
        static let mode = "qb_ios_mode"
        static let profiles = "qb_ios_profiles_meta_v1"
        static let activeProfileId = "qb_ios_active_profile_id"
        static let routeAllApps = "qb_ios_route_all_apps"
    }

    /// Dynamically resolved from main Bundle ID so KSign Bundle-ID re-signing works automatically.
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

    init() {
        loadPersistedState()
        observeVpnStatus()
        Task {
            await loadOrRefreshManager()
        }
    }

    deinit {
        pollTimer?.invalidate()
        if let obs = statusObserver {
            NotificationCenter.default.removeObserver(obs)
        }
    }

    func selectProfile(_ id: String) {
        guard let prof = profiles.first(where: { $0.id == id }) else { return }
        activeProfileId = prof.id
        if prof.builtin {
            routeAllApps = false
        } else {
            routeAllApps = prof.routeAllApps
        }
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
            if selectAfter {
                selectProfile(merged.id)
            }
        } else {
            updated.append(profile)
            KeychainVault.saveToken(profile.token, profileId: profile.id)
            profiles = [ServerProfile.makeBuiltinEu()] + updated
            persistProfiles()
            if selectAfter {
                selectProfile(profile.id)
            }
        }
    }

    func deleteProfile(_ id: String) {
        guard id != BuiltinDefaults.profileId else { return }
        KeychainVault.deleteToken(profileId: id)
        profiles.removeAll { $0.id == id }
        if activeProfileId == id {
            selectProfile(BuiltinDefaults.profileId)
        }
        persistProfiles()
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
                return
            }
        }

        do {
            let manager = try await ensureConfiguredManager(for: prof)
            try manager.connection.startVPNTunnel()
            startPolling()
        } catch {
            lastErrorMessage = "Не удалось запустить туннель: \(error.localizedDescription)"
        }
    }

    func disconnect() {
        tunnelManager?.connection.stopVPNTunnel()
        stopPolling()
    }

    func pollStatusOnce() {
        guard let session = tunnelManager?.connection as? NETunnelProviderSession,
              session.status == .connected else {
            return
        }
        guard let payload = "STATUS".data(using: .utf8) else { return }
        do {
            try session.sendProviderMessage(payload) { [weak self] response in
                guard let data = response,
                      let decoded = try? JSONDecoder().decode(CoreStatusDTO.self, from: data) else {
                    return
                }
                Task { @MainActor [weak self] in
                    self?.coreStatus = decoded
                }
            }
        } catch {
            // Transient IPC error while extension is transitioning
        }
    }

    private func loadOrRefreshManager() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let existing = managers.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == tunnelBundleIdentifier
            }) ?? managers.first {
                tunnelManager = existing
                connectionStatus = existing.connection.status
                if connectionStatus == .connected {
                    startPolling()
                }
            }
        } catch {
            lastErrorMessage = "Не удалось загрузить настройки VPN: \(error.localizedDescription)"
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
        let configPayload: [String: Any] = [
            "mode": mode.rawValue,
            "helper_endpoint": mode == .online ? profile.euEndpoint : "",
            "helper_token": mode == .online ? profile.token : "",
            "helper_spki_pin": mode == .online ? profile.spkiPin : "",
            "helper_use_tls": profile.effectiveUseTls,
            "msk_endpoint": (mode == .online && !profile.builtin) ? profile.mskEndpoint : "",
            "msk_spki_pin": (mode == .online && !profile.builtin) ? profile.mskSpkiPin : "",
            "route_all_apps": effectiveRouteAll,
            "enable_telegram": true,
            "debug_mode": false,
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
                self.connectionStatus = conn.status
                if conn.status == .connected {
                    self.startPolling()
                } else if conn.status == .disconnected || conn.status == .invalid {
                    self.stopPolling()
                    self.coreStatus.running = false
                    self.coreStatus.active_conns = 0
                }
            }
        }
    }

    private func startPolling() {
        pollTimer?.invalidate()
        pollStatusOnce()
        pollTimer = Timer.scheduledTimer(withTimeInterval: 2.0, repeats: true) { [weak self] _ in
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
        if let rawMode = UserDefaults.standard.string(forKey: Keys.mode),
           let parsed = VpnMode(rawValue: rawMode) {
            mode = parsed
        }
        var loaded: [ServerProfile] = [ServerProfile.makeBuiltinEu()]
        if let data = UserDefaults.standard.data(forKey: Keys.profiles),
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
        if let savedId = UserDefaults.standard.string(forKey: Keys.activeProfileId),
           loaded.contains(where: { $0.id == savedId }) {
            activeProfileId = savedId
        } else {
            activeProfileId = BuiltinDefaults.profileId
        }
        let active = activeProfile
        routeAllApps = active.builtin ? false : UserDefaults.standard.bool(forKey: Keys.routeAllApps)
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
