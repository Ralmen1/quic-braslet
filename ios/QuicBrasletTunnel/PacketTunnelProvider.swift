import Darwin
import Foundation
import Network
import NetworkExtension
import Security

private let kSysProtoControl: Int32 = 2
private let kUtunOptIfname: Int32 = 2

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var pathMonitor: NWPathMonitor?
    private let pathQueue = DispatchQueue(label: "com.quicbraslet.ios.tunnel.path", qos: .utility)
    private var hevThread: Thread?
    private let stateLock = NSLock()
    private var isStopping = false

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        stateLock.lock()
        isStopping = false
        stateLock.unlock()

        let proto = protocolConfiguration as? NETunnelProviderProtocol
        let rawConfigJson = (proto?.providerConfiguration?["config_json"] as? String)
            ?? "{\"mode\":\"local\"}"

        var configDict: [String: Any] = [:]
        if let data = rawConfigJson.data(using: .utf8),
           let parsed = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            configDict = parsed
        }

        // Bind physical outbound interface BEFORE starting Rust core sockets
        let initialIfIndex = resolvePhysicalInterfaceIndex()
        qb_ios_set_outbound_iface(initialIfIndex)
        startPathMonitor()

        // Generate per-session loopback SOCKS5 credentials shared only in RAM with hev-socks5-tunnel
        let socksUser = "qb"
        let socksPass = randomHex(bytesCount: 16)
        configDict["socks_username"] = socksUser
        configDict["socks_password"] = socksPass

        // Resolve EU and optional MSK helper IPv4 addresses BEFORE applying VPN routes so we can
        // add /32 route exclusions in addition to IP_BOUND_IF.
        var helperExcludedIpv4s: [String] = []
        if let euEp = configDict["helper_endpoint"] as? String,
           let euHost = extractEndpointHost(euEp),
           let euIp = resolveIPv4(host: euHost) {
            helperExcludedIpv4s.append(euIp)
        }
        if let mskEp = configDict["msk_endpoint"] as? String,
           let mskHost = extractEndpointHost(mskEp),
           let mskIp = resolveIPv4(host: mskHost),
           !helperExcludedIpv4s.contains(mskIp) {
            helperExcludedIpv4s.append(mskIp)
        }

        guard let finalJsonData = try? JSONSerialization.data(withJSONObject: configDict),
              let finalJsonString = String(data: finalJsonData, encoding: .utf8) else {
            completionHandler(makeTunnelError("Не удалось подготовить JSON-конфигурацию ядра."))
            return
        }

        var socksPort: UInt16 = 0
        var errBuf = [CChar](repeating: 0, count: 512)
        let startRc: Int32 = finalJsonString.withCString { cJson in
            errBuf.withUnsafeMutableBufferPointer { errPtr in
                qb_ios_start(cJson, &socksPort, errPtr.baseAddress, errPtr.count)
            }
        }
        guard startRc == 0, socksPort > 0 else {
            let errText = String(cString: errBuf)
            stopPathMonitor()
            completionHandler(
                makeTunnelError(errText.isEmpty ? "Ошибка запуска ядра QuicBraslet (\(startRc))" : errText)
            )
            return
        }

        let remoteAddr = helperExcludedIpv4s.first ?? "198.18.0.1"
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: remoteAddr)
        settings.mtu = 1500

        let ipv4 = NEIPv4Settings(addresses: ["198.18.0.1"], subnetMasks: ["255.255.255.252"])
        ipv4.includedRoutes = [NEIPv4Route.default()]

        var excluded: [NEIPv4Route] = [
            NEIPv4Route(destinationAddress: "10.0.0.0", subnetMask: "255.0.0.0"),
            NEIPv4Route(destinationAddress: "172.16.0.0", subnetMask: "255.240.0.0"),
            NEIPv4Route(destinationAddress: "192.168.0.0", subnetMask: "255.255.0.0"),
            NEIPv4Route(destinationAddress: "127.0.0.0", subnetMask: "255.0.0.0"),
            NEIPv4Route(destinationAddress: "169.254.0.0", subnetMask: "255.255.0.0"),
        ]
        for helperIp in helperExcludedIpv4s {
            excluded.append(NEIPv4Route(destinationAddress: helperIp, subnetMask: "255.255.255.255"))
        }
        ipv4.excludedRoutes = excluded
        settings.ipv4Settings = ipv4

        // Capture global IPv6 inside utun as well so Telegram iOS hardcoded IPv6 DCs
        // (2001:67c:4e8::/48, 2001:b28:f23c::/46) cannot bypass the tunnel on 4G/5G.
        let ipv6 = NEIPv6Settings(addresses: ["fd00:198:18::1"], networkPrefixLengths: [64])
        ipv6.includedRoutes = [NEIPv6Route.default()]
        ipv6.excludedRoutes = [
            NEIPv6Route(destinationAddress: "::1", networkPrefixLength: 128),
            NEIPv6Route(destinationAddress: "fe80::", networkPrefixLength: 10),
            NEIPv6Route(destinationAddress: "fc00::", networkPrefixLength: 7),
        ]
        settings.ipv6Settings = ipv6

        let dns = NEDNSSettings(servers: ["198.18.0.2"])
        dns.matchDomains = [""]
        settings.dnsSettings = dns

        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self = self else {
                completionHandler(nil)
                return
            }
            if let error = error {
                self.cleanupAll()
                completionHandler(error)
                return
            }

            guard let tunFd = self.locateTunnelFileDescriptor(), tunFd >= 0 else {
                self.cleanupAll()
                completionHandler(self.makeTunnelError("Не удалось определить дескриптор utun."))
                return
            }

            let yaml = """
            tunnel:
              mtu: 1500
              ipv4: 198.18.0.1
              ipv6: 'fd00:198:18::1'
            socks5:
              port: \(socksPort)
              address: 127.0.0.1
              udp: 'udp'
              username: '\(socksUser)'
              password: '\(socksPass)'
            misc:
              task-stack-size: 20480
              tcp-buffer-size: 16384
              udp-recv-buffer-size: 65536
              udp-copy-buffer-nums: 6
              max-session-count: 160
              connect-timeout: 8000
              tcp-read-write-timeout: 300000
              udp-read-write-timeout: 30000
              log-level: warn
            """

            self.startHevTunnelThread(yaml: yaml, tunFd: tunFd)
            completionHandler(nil)
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        cleanupAll()
        completionHandler()
    }

    override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        guard let handler = completionHandler else { return }
        let cmd = String(data: messageData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if cmd == "STATUS" {
            let needed = qb_ios_status_json(nil, 0)
            let cap = min(max(needed + 64, 4096), 65536)
            var buf = [CChar](repeating: 0, count: cap)
            _ = buf.withUnsafeMutableBufferPointer { ptr in
                qb_ios_status_json(ptr.baseAddress, ptr.count)
            }
            let jsonStr = String(cString: buf)
            handler(jsonStr.data(using: .utf8))
        } else if cmd == "CLEAR_LOGS" {
            qb_ios_clear_logs()
            handler("OK".data(using: .utf8))
        } else {
            handler(nil)
        }
    }

    private func startHevTunnelThread(yaml: String, tunFd: Int32) {
        let yamlBytes = Array(yaml.utf8)
        let thread = Thread {
            yamlBytes.withUnsafeBufferPointer { buf in
                guard let base = buf.baseAddress else { return }
                _ = hev_socks5_tunnel_main_from_str(base, UInt32(buf.count), tunFd)
            }
        }
        thread.name = "qb-hev-tun2socks"
        thread.stackSize = 256 * 1024
        stateLock.lock()
        hevThread = thread
        stateLock.unlock()
        thread.start()
    }

    private func cleanupAll() {
        stateLock.lock()
        if isStopping {
            stateLock.unlock()
            return
        }
        isStopping = true
        stateLock.unlock()

        stopPathMonitor()
        hev_socks5_tunnel_quit()
        qb_ios_stop()
    }

    private func startPathMonitor() {
        stopPathMonitor()
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self = self else { return }
            let idx = self.selectInterfaceIndex(from: path)
            if idx > 0 {
                qb_ios_set_outbound_iface(idx)
            }
        }
        monitor.start(queue: pathQueue)
        pathMonitor = monitor
    }

    private func stopPathMonitor() {
        pathMonitor?.cancel()
        pathMonitor = nil
    }

    private func selectInterfaceIndex(from path: Network.NWPath) -> UInt32 {
        let candidates = path.availableInterfaces.filter { iface in
            let n = iface.name
            if n.hasPrefix("lo") || n.hasPrefix("utun") || n.hasPrefix("ipsec")
                || n.hasPrefix("awdl") || n.hasPrefix("llw") {
                return false
            }
            return iface.type == .wifi || iface.type == .cellular || iface.type == .wiredEthernet
        }
        if let wifi = candidates.first(where: { $0.type == .wifi }) {
            let idx = if_nametoindex(wifi.name)
            if idx > 0 { return idx }
        }
        if let cell = candidates.first(where: { $0.type == .cellular }) {
            let idx = if_nametoindex(cell.name)
            if idx > 0 { return idx }
        }
        if let anyIface = candidates.first {
            let idx = if_nametoindex(anyIface.name)
            if idx > 0 { return idx }
        }
        return resolvePhysicalInterfaceIndex()
    }

    private func resolvePhysicalInterfaceIndex() -> UInt32 {
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else {
            return 0
        }
        defer { freeifaddrs(ifaddrPtr) }

        var wifiV4Idx: UInt32 = 0
        var cellV4Idx: UInt32 = 0
        var otherV4Idx: UInt32 = 0
        var wifiV6Idx: UInt32 = 0
        var cellV6Idx: UInt32 = 0
        var otherV6Idx: UInt32 = 0

        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let current = cursor {
            defer { cursor = current.pointee.ifa_next }
            let flags = Int32(current.pointee.ifa_flags)
            guard (flags & IFF_UP) != 0,
                  (flags & IFF_RUNNING) != 0,
                  (flags & IFF_LOOPBACK) == 0,
                  let addr = current.pointee.ifa_addr else {
                continue
            }
            let family = Int32(addr.pointee.sa_family)
            guard family == AF_INET || family == AF_INET6 else { continue }
            // Skip link-local addresses (169.254.0.0/16 and fe80::/10) so an idle/disconnected
            // en0 Wi-Fi interface never beats an active pdp_ip0 cellular interface.
            if family == AF_INET {
                let sin = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                let ip = UInt32(bigEndian: sin.sin_addr.s_addr)
                let a = (ip >> 24) & 0xFF
                let b = (ip >> 16) & 0xFF
                if a == 0 || a == 127 || (a == 169 && b == 254) {
                    continue
                }
            } else {
                let sin6 = addr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
                var in6 = sin6.sin6_addr
                let (b0, b1) = withUnsafeBytes(of: &in6) { raw -> (UInt8, UInt8) in
                    guard raw.count >= 2 else { return (0, 0) }
                    return (raw[0], raw[1])
                }
                // Skip fe80::/10 link-local and ::1/::
                if (b0 == 0xfe && (b1 & 0xc0) == 0x80) || b0 == 0x00 {
                    continue
                }
            }
            let name = String(cString: current.pointee.ifa_name)
            if name.hasPrefix("lo") || name.hasPrefix("utun") || name.hasPrefix("ipsec")
                || name.hasPrefix("awdl") || name.hasPrefix("llw") || name.hasPrefix("bridge")
                || name.hasPrefix("ap") {
                continue
            }
            let idx = if_nametoindex(name)
            guard idx > 0 else { continue }
            if family == AF_INET {
                if name == "en0" {
                    wifiV4Idx = idx
                } else if name == "pdp_ip0" {
                    cellV4Idx = idx
                } else if name.hasPrefix("en") && wifiV4Idx == 0 {
                    wifiV4Idx = idx
                } else if name.hasPrefix("pdp_ip") && cellV4Idx == 0 {
                    cellV4Idx = idx
                } else if otherV4Idx == 0 {
                    otherV4Idx = idx
                }
            } else {
                if name == "en0" {
                    wifiV6Idx = idx
                } else if name == "pdp_ip0" {
                    cellV6Idx = idx
                } else if name.hasPrefix("en") && wifiV6Idx == 0 {
                    wifiV6Idx = idx
                } else if name.hasPrefix("pdp_ip") && cellV6Idx == 0 {
                    cellV6Idx = idx
                } else if otherV6Idx == 0 {
                    otherV6Idx = idx
                }
            }
        }

        if wifiV4Idx > 0 { return wifiV4Idx }
        if cellV4Idx > 0 { return cellV4Idx }
        if otherV4Idx > 0 { return otherV4Idx }
        if wifiV6Idx > 0 { return wifiV6Idx }
        if cellV6Idx > 0 { return cellV6Idx }
        return otherV6Idx
    }

    private func locateTunnelFileDescriptor() -> Int32? {
        if let kvcFd = packetFlow.value(forKeyPath: "socket.fileDescriptor") as? Int32, kvcFd >= 0 {
            return kvcFd
        }
        // Fallback scan for iOS 17/18/26 via public getsockopt(SYSPROTO_CONTROL, UTUN_OPT_IFNAME)
        var foundFd: Int32?
        for fd: Int32 in 0..<1024 {
            var ifnameBuf = [CChar](repeating: 0, count: Int(IFNAMSIZ))
            var optLen = socklen_t(IFNAMSIZ)
            let rc = ifnameBuf.withUnsafeMutableBufferPointer { ptr -> Int32 in
                guard let base = ptr.baseAddress else { return -1 }
                return getsockopt(fd, kSysProtoControl, kUtunOptIfname, base, &optLen)
            }
            if rc == 0 {
                let ifname = String(cString: ifnameBuf)
                if ifname.hasPrefix("utun") {
                    foundFd = fd
                }
            }
        }
        return foundFd
    }

    private func extractEndpointHost(_ endpoint: String) -> String? {
        let trimmed = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if trimmed.hasPrefix("["), let closeIdx = trimmed.firstIndex(of: "]") {
            let start = trimmed.index(after: trimmed.startIndex)
            return String(trimmed[start..<closeIdx])
        }
        if let colon = trimmed.lastIndex(of: ":") {
            return String(trimmed[..<colon])
        }
        return trimmed
    }

    private func resolveIPv4(host: String) -> String? {
        var inAddr = in_addr()
        if inet_pton(AF_INET, host, &inAddr) == 1 {
            return host
        }
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        var resPtr: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &resPtr) == 0, let first = resPtr else {
            return nil
        }
        defer { freeaddrinfo(resPtr) }
        var cur: UnsafeMutablePointer<addrinfo>? = first
        while let node = cur {
            if let sa = node.pointee.ai_addr {
                let sin = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                var addrCopy = sin.sin_addr
                var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                if inet_ntop(AF_INET, &addrCopy, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                    return String(cString: buf)
                }
            }
            cur = node.pointee.ai_next
        }
        return nil
    }

    private func randomHex(bytesCount: Int) -> String {
        var bytes = [UInt8](repeating: 0, count: bytesCount)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytesCount, &bytes)
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    private func makeTunnelError(_ message: String) -> NSError {
        NSError(
            domain: "com.quicbraslet.ios.tunnel",
            code: 1,
            userInfo: [NSLocalizedDescriptionKey: message]
        )
    }
}
