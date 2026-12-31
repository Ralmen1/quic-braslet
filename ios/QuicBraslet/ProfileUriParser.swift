import Foundation

enum BuiltinDefaults {
    static let profileId = "builtin_eu"
    static let profileName = "Встроенный EU"
    static let publicEuEndpoint = "95.182.96.140:8443"
    static let publicToken = "public-quic-braslet-2026"
    static let publicSpkiPin = "dcecdc44f7d1ad52b6efa16f44519d73f88e14bb08620e899e2ac3b983d08953"
}

struct ServerProfile: Identifiable, Codable, Equatable {
    var id: String
    var name: String
    var euEndpoint: String
    var mskEndpoint: String
    var token: String
    var useTls: Bool
    var spkiPin: String
    var mskSpkiPin: String
    var routeAllApps: Bool
    var builtin: Bool

    static func makeBuiltinEu() -> ServerProfile {
        ServerProfile(
            id: BuiltinDefaults.profileId,
            name: BuiltinDefaults.profileName,
            euEndpoint: BuiltinDefaults.publicEuEndpoint,
            mskEndpoint: "",
            token: BuiltinDefaults.publicToken,
            useTls: true,
            spkiPin: BuiltinDefaults.publicSpkiPin,
            mskSpkiPin: "",
            routeAllApps: false,
            builtin: true
        )
    }

    var effectiveUseTls: Bool {
        if builtin || !spkiPin.isEmpty || !mskSpkiPin.isEmpty {
            return true
        }
        return useTls
    }
}

enum ProfileUriParser {
    static func hasControlChars(_ text: String) -> Bool {
        text.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x7F }
    }

    static func isValidToken(_ token: String) -> Bool {
        let t = token.trimmingCharacters(in: .whitespacesAndNewlines)
        guard t.count >= 8 else { return false }
        return !t.unicodeScalars.contains { CharacterSet.whitespacesAndNewlines.contains($0) || $0.value < 0x20 || $0.value == 0x7F }
    }

    static func normalizeSpkiPin(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        let stripped = trimmed.lowercased().replacingOccurrences(of: ":", with: "")
        return stripped.isEmpty ? "INVALID_SPKI_PIN" : stripped
    }

    static func isValidSpkiPin(_ raw: String) -> Bool {
        let clean = normalizeSpkiPin(raw)
        guard clean.count == 64 else { return false }
        return clean.unicodeScalars.allSatisfy { scalar in
            (scalar.value >= 48 && scalar.value <= 57) || (scalar.value >= 97 && scalar.value <= 102)
        }
    }

    static func parseEndpoint(_ raw: String, defaultPort: UInt16 = 8443) -> (host: String, port: UInt16)? {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty, text.count <= 265, !hasControlChars(text) else { return nil }

        let host: String
        let port: UInt16

        if text.hasPrefix("[") {
            guard let closeIdx = text.firstIndex(of: "]") else { return nil }
            let start = text.index(after: text.startIndex)
            host = String(text[start..<closeIdx]).trimmingCharacters(in: .whitespaces)
            let rest = String(text[text.index(after: closeIdx)...])
            if rest.isEmpty {
                port = defaultPort
            } else if rest.hasPrefix(":") {
                guard let p = UInt16(rest.dropFirst()), p > 0 else { return nil }
                port = p
            } else {
                return nil
            }
        } else {
            let colonCount = text.filter { $0 == ":" }.count
            if colonCount == 1, let idx = text.firstIndex(of: ":") {
                host = String(text[..<idx]).trimmingCharacters(in: .whitespaces)
                let portStr = String(text[text.index(after: idx)...])
                guard let p = UInt16(portStr), p > 0 else { return nil }
                port = p
            } else if colonCount == 0 {
                host = text
                port = defaultPort
            } else {
                return nil
            }
        }

        let cleanHost = host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !cleanHost.isEmpty, cleanHost.count <= 253 else { return nil }
        guard !cleanHost.unicodeScalars.contains(where: { CharacterSet.whitespacesAndNewlines.contains($0) }) else {
            return nil
        }
        return (cleanHost, port)
    }

    static func formatEndpoint(host: String, port: UInt16) -> String {
        if host.contains(":") && !host.hasPrefix("[") {
            return "[\(host)]:\(port)"
        }
        return "\(host):\(port)"
    }

    static func isPublicEndpointAndToken(eu: String, token: String) -> Bool {
        guard let parsed = parseEndpoint(eu),
              let pub = parseEndpoint(BuiltinDefaults.publicEuEndpoint) else {
            return false
        }
        return parsed.host == pub.host
            && parsed.port == pub.port
            && token.trimmingCharacters(in: .whitespacesAndNewlines) == BuiltinDefaults.publicToken
    }

    static func parse(_ raw: String) -> Result<ServerProfile, ProfileParseError> {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else {
            return .failure(.invalid("Вставьте ссылку вида quicbraslet://v1?eu=...&token=..."))
        }
        guard text.count <= 2048 else {
            return .failure(.invalid("Ссылка слишком длинная."))
        }
        guard !hasControlChars(text) else {
            return .failure(.invalid("Ссылка содержит недопустимые управляющие символы."))
        }
        guard let sepRange = text.range(of: "://") else {
            return .failure(.invalid("Неверный формат ссылки (должна начинаться с quicbraslet://)."))
        }
        let scheme = String(text[..<sepRange.lowerBound]).lowercased()
        guard scheme == "quicbraslet" else {
            return .failure(.invalid("Неверный формат ссылки (должна начинаться с quicbraslet://)."))
        }

        let afterScheme = String(text[sepRange.upperBound...])
        guard let qIdx = afterScheme.firstIndex(of: "?") else {
            return .failure(.invalid("В ссылке отсутствуют параметры подключения."))
        }
        let hostPart = String(afterScheme[..<qIdx])
            .components(separatedBy: "/").first?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased() ?? ""
        guard ["v1", "import", "profile", ""].contains(hostPart) else {
            return .failure(.invalid("Неподдерживаемая версия ссылки: \(hostPart)"))
        }

        let rawQuery = String(afterScheme[afterScheme.index(after: qIdx)...])
            .components(separatedBy: "#").first ?? ""
        var params: [String: String] = [:]
        for pair in rawQuery.split(separator: "&") {
            guard let eqIdx = pair.firstIndex(of: "=") else { continue }
            let key = String(pair[..<eqIdx]).trimmingCharacters(in: .whitespaces).lowercased()
            let rawVal = String(pair[pair.index(after: eqIdx)...])
            let plusDecoded = rawVal.replacingOccurrences(of: "+", with: " ")
            guard let decoded = plusDecoded.removingPercentEncoding else {
                return .failure(.invalid("Некорректная кодировка параметров ссылки."))
            }
            if params[key] == nil || !decoded.trimmingCharacters(in: .whitespaces).isEmpty {
                params[key] = decoded
            }
        }

        let eu = (params["eu"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let token = (params["token"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let rawName = (params["name"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if hasControlChars(rawName) {
            return .failure(.invalid("Название профиля в ссылке содержит недопустимые символы."))
        }
        let name = String(rawName.prefix(40))
        let tlsRaw = (params["tls"] ?? "1").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let pin = normalizeSpkiPin(params["pin"] ?? "")
        let mskPin = normalizeSpkiPin(params["msk_pin"] ?? params["mskpin"] ?? "")
        let msk = (params["msk"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let allRaw = (params["all"] ?? "0").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        guard let euEp = parseEndpoint(eu) else {
            return .failure(.invalid("В ссылке некорректный адрес сервера (eu)."))
        }
        guard isValidToken(token) else {
            return .failure(.invalid("В ссылке некорректный токен (минимум 8 символов без пробелов)."))
        }
        if !pin.isEmpty && !isValidSpkiPin(pin) {
            return .failure(.invalid("В ссылке некорректный SPKI-пин (должно быть 64 hex-символа)."))
        }
        if !mskPin.isEmpty && !isValidSpkiPin(mskPin) {
            return .failure(.invalid("В ссылке некорректный MSK SPKI-пин (должно быть 64 hex-символа)."))
        }

        var formattedMsk = ""
        if !msk.isEmpty {
            guard let mskEp = parseEndpoint(msk),
                  !(mskEp.host == euEp.host && mskEp.port == euEp.port) else {
                return .failure(.invalid("В ссылке некорректный резервный адрес (msk)."))
            }
            formattedMsk = formatEndpoint(host: mskEp.host, port: mskEp.port)
        }

        if isPublicEndpointAndToken(eu: eu, token: token) {
            return .failure(.invalid("Это встроенный публичный EU-сервер, он уже есть в списке."))
        }

        let useTls: Bool = (!pin.isEmpty || !mskPin.isEmpty)
            ? true
            : !["0", "false", "no", "off"].contains(tlsRaw)
        let routeAll = ["1", "true", "yes", "on"].contains(allRaw)
        let shortId = UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(8).lowercased()

        let profile = ServerProfile(
            id: "srv_\(shortId)",
            name: name.isEmpty ? euEp.host : name,
            euEndpoint: formatEndpoint(host: euEp.host, port: euEp.port),
            mskEndpoint: formattedMsk,
            token: token,
            useTls: useTls,
            spkiPin: pin,
            mskSpkiPin: formattedMsk.isEmpty ? "" : mskPin,
            routeAllApps: routeAll,
            builtin: false
        )
        return .success(profile)
    }

    static func confirmationSummary(for profile: ServerProfile, existing: [ServerProfile]) -> String {
        var lines: [String] = [
            "Добавить сервер «\(profile.name)»?",
            "Адрес: \(profile.euEndpoint)",
        ]
        if !profile.mskEndpoint.isEmpty {
            lines.append("Резервный сервер (MSK): \(profile.mskEndpoint)")
        }
        if profile.effectiveUseTls {
            let pinNote = profile.spkiPin.isEmpty ? "системный CA" : "SPKI-пин"
            lines.append("Защита: TLS (\(pinNote))")
        } else {
            lines.append("ВНИМАНИЕ: шифрование TLS отключено.")
        }
        if profile.routeAllApps {
            lines.append("ВНИМАНИЕ: включен режим «Все сайты и приложения».")
        }
        if let prev = existing.first(where: { !$0.builtin && $0.euEndpoint.lowercased() == profile.euEndpoint.lowercased() }) {
            lines.append("Существующий профиль «\(prev.name)» будет обновлен.")
        }
        return lines.joined(separator: "\n")
    }

    static func buildShareUri(for profile: ServerProfile) -> String {
        var comps = URLComponents()
        comps.scheme = "quicbraslet"
        comps.host = "v1"
        var items: [URLQueryItem] = [
            URLQueryItem(name: "eu", value: profile.euEndpoint),
            URLQueryItem(name: "token", value: profile.token),
            URLQueryItem(name: "name", value: profile.name),
            URLQueryItem(name: "tls", value: profile.effectiveUseTls ? "1" : "0"),
        ]
        if !profile.spkiPin.isEmpty {
            items.append(URLQueryItem(name: "pin", value: profile.spkiPin))
        }
        if !profile.mskEndpoint.isEmpty {
            items.append(URLQueryItem(name: "msk", value: profile.mskEndpoint))
            if !profile.mskSpkiPin.isEmpty {
                items.append(URLQueryItem(name: "msk_pin", value: profile.mskSpkiPin))
            }
        }
        if profile.routeAllApps {
            items.append(URLQueryItem(name: "all", value: "1"))
        }
        comps.queryItems = items
        return comps.string ?? ""
    }
}

struct ProfileParseError: LocalizedError {
    let message: String
    var errorDescription: String? { message }

    static func invalid(_ msg: String) -> ProfileParseError {
        ProfileParseError(message: msg)
    }
}
