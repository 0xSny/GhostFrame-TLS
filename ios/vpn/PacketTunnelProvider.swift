import Foundation
import GhostMobile
import Network
import NetworkExtension
import WidgetKit

private final class PacketFlowTunWriter: NSObject, MobileTunPacketWriterProtocol {
    private weak var flow: NEPacketTunnelFlow?

    init(flow: NEPacketTunnelFlow) {
        self.flow = flow
        super.init()
    }

    func writePacket(_ pkt: Data?, family: Int) {
        autoreleasepool {
            guard let data = pkt, !data.isEmpty, let flow = self.flow else { return }
            let pktVersion = data[data.startIndex] >> 4
            let proto: Int32 = (pktVersion == 6) ? AF_INET6 : AF_INET
            flow.writePackets([data], withProtocols: [NSNumber(value: proto)])
        }
    }

    func writePacketBatch(_ concat: Data?, lens: Data?, count: Int, family: Int) {
        autoreleasepool {
            guard let data = concat, let lenBytes = lens, count > 0, lenBytes.count >= count * 2, let flow = self.flow else {
                return
            }
            var packets: [Data] = []
            var protos: [NSNumber] = []
            packets.reserveCapacity(count)
            protos.reserveCapacity(count)

            let v4Num = NSNumber(value: AF_INET)
            let v6Num = NSNumber(value: AF_INET6)
            var offset = 0
            for i in 0..<count {
                let hi = Int(lenBytes[i * 2])
                let lo = Int(lenBytes[i * 2 + 1])
                let pktLen = (hi << 8) | lo
                guard pktLen > 0, offset + pktLen <= data.count else { break }
                let pkt = data.subdata(in: offset..<(offset + pktLen))
                let pktVersion = pkt[pkt.startIndex] >> 4
                packets.append(pkt)
                protos.append(pktVersion == 6 ? v6Num : v4Num)
                offset += pktLen
            }
            if !packets.isEmpty {
                flow.writePackets(packets, withProtocols: protos)
            }
        }
    }
}

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var pathMonitor: NWPathMonitor?
    private let monitorQueue = DispatchQueue(label: "com.kestrel.duo.tunnel.pathmonitor")
    private let reloadQueue = DispatchQueue(label: "com.kestrel.duo.tunnel.reload")
    private var lastPhysicalIface: String = ""
    private var lastPathSignature: String = ""
    private var pathDebounceWorkItem: DispatchWorkItem?
    private var currentConfigJSON: String = ""
    private var currentHTTPPort: Int = 10809
    private var currentServerHost: String = ""
    private var currentServerHosts: [String] = []
    private var currentExcludedHosts: Set<String> = []
    private var currentRouteMode: String = "rule"
    private var currentEnableIPv6: Bool = false
    private var tunWriter: PacketFlowTunWriter?
    private let tunLock = NSLock()
    private var tunReading: Bool = false
    private var tunGeneration: UInt64 = 0
    private var reloadGeneration: UInt64 = 0

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let providerCfg = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        let configJSON = (providerCfg?["configJSON"] as? String)
            ?? (options?["configJSON"] as? String)
            ?? ""

        guard !configJSON.isEmpty else {
            let err = NSError(
                domain: "com.kestrel.duo.tunnel",
                code: 1001,
                userInfo: [NSLocalizedDescriptionKey: "Missing NETunnelProviderProtocol.providerConfiguration[\"configJSON\"]"]
            )
            completionHandler(err)
            return
        }

        let decodedCfg = GhostEngineConfig.decode(from: configJSON)
        var serverHost = (providerCfg?["serverHost"] as? String) ?? ""
        if serverHost.isEmpty, let linkURI = decodedCfg?.linkURI {
            if case .success(let node) = GhostMobileBridge.parseLink(uri: linkURI) {
                serverHost = node.host
            }
        }
        let allHosts = collectServerHosts(primaryHost: serverHost, cfg: decodedCfg)
        let httpPort = (providerCfg?["httpPort"] as? Int) ?? decodedCfg?.httpPort ?? 10809
        let routeMode = (decodedCfg?.routeMode ?? "rule").lowercased()
        let enableIPv6 = decodedCfg?.enableIPv6 ?? false

        let startConfigJSON: String
        if var cfg = decodedCfg {
            cfg.asyncConnect = true
            startConfigJSON = cfg.toJSONString()
        } else {
            startConfigJSON = configJSON
        }

        let supportDir = GhostNetworkHelper.appSupportDirectory(subdir: "KestrelTunnel")
        GhostMobileBridge.initCore(dataDir: supportDir, isTunnelExt: true)
        let initialIface = startNetworkMonitorAndDetectInitialInterface(timeout: 0.35)
        if !initialIface.isEmpty {
            GhostMobileBridge.onNetworkChanged(ifaceName: initialIface)
        }

        switch GhostMobileBridge.startEngine(configJSON: startConfigJSON) {
        case .failure(let err):
            stopNetworkMonitor()
            completionHandler(err)
            return
        case .success:
            break
        }

        currentConfigJSON = startConfigJSON
        currentHTTPPort = httpPort
        currentServerHost = serverHost
        currentServerHosts = allHosts
        currentExcludedHosts = Set(allHosts.map { $0.lowercased() })
        currentRouteMode = routeMode
        currentEnableIPv6 = enableIPv6

        let settings = buildNetworkSettings(httpPort: httpPort, serverHosts: allHosts, routeMode: routeMode, enableIPv6: enableIPv6)
        setTunnelNetworkSettings(settings) { [weak self] error in
            if let error = error {
                _ = GhostMobileBridge.stopEngine()
                self?.stopNetworkMonitor()
                completionHandler(error)
                return
            }
            if let self = self {
                if routeMode != "core" {
                    if case .failure(let tunErr) = self.startTUNForwarding(mtu: 1400) {
                        _ = GhostMobileBridge.stopEngine()
                        self.stopNetworkMonitor()
                        completionHandler(tunErr)
                        return
                    }
                }
                self.notifyControlCenterReload()
            }
            completionHandler(nil)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        stopTUNForwarding()
        stopNetworkMonitor()
        _ = GhostMobileBridge.stopEngine()
        notifyControlCenterReload()
        completionHandler()
    }

    private func collectServerHosts(primaryHost: String, cfg: GhostEngineConfig?) -> [String] {
        var result: [String] = []
        var seen = Set<String>()
        func addHost(_ raw: String) {
            let clean = raw.trimmingCharacters(in: CharacterSet.whitespacesAndNewlines.union(CharacterSet(charactersIn: "[]")))
            guard !clean.isEmpty else { return }
            let key = clean.lowercased()
            if seen.insert(key).inserted {
                result.append(clean)
            }
        }
        addHost(primaryHost)
        if let nodes = cfg?.nodes {
            for item in nodes {
                if case .success(let parsed) = GhostMobileBridge.parseLink(uri: item.uri) {
                    addHost(parsed.host)
                }
            }
        }
        if let bindings = cfg?.portBindings {
            for b in bindings where b.enabled {
                if case .success(let parsed) = GhostMobileBridge.parseLink(uri: b.linkURI) {
                    addHost(parsed.host)
                }
            }
        }
        return result
    }

    private func startTUNForwarding(mtu: Int) -> Result<Void, Error> {
        let writer = PacketFlowTunWriter(flow: self.packetFlow)
        self.tunWriter = writer
        switch GhostMobileBridge.startTUN(writer: writer, mtu: mtu) {
        case .failure(let err):
            return .failure(err)
        case .success:
            break
        }

        tunLock.lock()
        tunGeneration &+= 1
        let gen = tunGeneration
        tunReading = true
        tunLock.unlock()

        readPacketsLoop(generation: gen)
        return .success(())
    }

    private func stopTUNForwarding() {
        tunLock.lock()
        tunReading = false
        tunGeneration &+= 1
        tunLock.unlock()
        GhostMobileBridge.stopTUN()
        tunWriter = nil
    }

    private func readPacketsLoop(generation: UInt64) {
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self = self else { return }
            self.tunLock.lock()
            let active = self.tunReading && self.tunGeneration == generation
            self.tunLock.unlock()
            guard active else { return }

            autoreleasepool {
                var totalBytes = 0
                var validCount = 0
                for (idx, pkt) in packets.enumerated() {
                    if idx < protocols.count && (protocols[idx].int32Value == AF_INET || protocols[idx].int32Value == AF_INET6) && pkt.count > 0 && pkt.count <= 0xFFFF {
                        totalBytes += pkt.count
                        validCount += 1
                    }
                }
                if validCount > 0 {
                    var concat = Data(capacity: totalBytes)
                    var lens = Data(capacity: validCount * 2)
                    for (idx, pkt) in packets.enumerated() {
                        if idx < protocols.count && (protocols[idx].int32Value == AF_INET || protocols[idx].int32Value == AF_INET6) && pkt.count > 0 && pkt.count <= 0xFFFF {
                            let n = pkt.count
                            lens.append(UInt8((n >> 8) & 0xFF))
                            lens.append(UInt8(n & 0xFF))
                            concat.append(pkt)
                        }
                    }
                    GhostMobileBridge.pushTunPacketBatch(concat, lens: lens, count: validCount)
                }
            }
            self.readPacketsLoop(generation: generation)
        }
    }

    private func notifyControlCenterReload() {
        if #available(iOS 18.0, *) {
            ControlCenter.shared.reloadControls(ofKind: "KestrelDuoControlToggle")
            ControlCenter.shared.reloadAllControls()
        }
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        completionHandler()
    }

    override func wake() {
        GhostMobileBridge.onNetworkChanged(ifaceName: lastPhysicalIface)
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        guard let req = try? JSONDecoder().decode(TunnelIPCRequest.self, from: messageData) else {
            replyIPC(TunnelIPCResponse(ok: false, payload: nil, error: "Invalid IPC request JSON"), completionHandler: completionHandler)
            return
        }

        if req.action == "ping" {
            replyIPC(TunnelIPCResponse(ok: true, payload: "pong", error: nil), completionHandler: completionHandler)
            return
        }

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else {
                completionHandler?(nil)
                return
            }

            switch req.action {
            case "status":
                self.replyIPC(TunnelIPCResponse(ok: true, payload: GhostMobileBridge.getStatusJSON(), error: nil), completionHandler: completionHandler)

            case "diag":
                self.replyIPC(TunnelIPCResponse(ok: true, payload: GhostMobileBridge.getDiagnosticSnapshot(), error: nil), completionHandler: completionHandler)

            case "clearLogs":
                GhostMobileBridge.clearLogs()
                self.replyIPC(TunnelIPCResponse(ok: true, payload: nil, error: nil), completionHandler: completionHandler)

            case "updateRules":
                let raw = GhostMobileBridge.updateRuleBundleRaw(url: req.configJSON ?? "")
                switch GhostMobileBridge.decodeRuleStats(fromJSON: raw) {
                case .success:
                    self.replyIPC(TunnelIPCResponse(ok: true, payload: raw, error: nil), completionHandler: completionHandler)
                case .failure(let err):
                    self.replyIPC(TunnelIPCResponse(ok: false, payload: raw, error: err.localizedDescription), completionHandler: completionHandler)
                }

            case "networkWake":
                GhostMobileBridge.onNetworkChanged(ifaceName: req.iface ?? self.lastPhysicalIface)
                self.replyIPC(TunnelIPCResponse(ok: true, payload: nil, error: nil), completionHandler: completionHandler)

            case "invoke":
                self.handleInvokeAction(subAction: req.subAction ?? "", payloadJSON: req.configJSON ?? "{}", completionHandler: completionHandler)

            case "reload":
                guard let cfgJSON = req.configJSON, !cfgJSON.isEmpty else {
                    self.replyIPC(TunnelIPCResponse(ok: false, payload: nil, error: "Missing configJSON for reload"), completionHandler: completionHandler)
                    return
                }
                self.reloadQueue.async { [weak self] in
                    guard let self = self else {
                        completionHandler?(nil)
                        return
                    }
                    self.reloadGeneration &+= 1
                    let myReloadGen = self.reloadGeneration

                    let replyLock = NSLock()
                    var replied = false
                    let replyOnce: (TunnelIPCResponse) -> Void = { resp in
                        replyLock.lock()
                        let shouldSend = !replied
                        replied = true
                        replyLock.unlock()
                        if shouldSend {
                            self.replyIPC(resp, completionHandler: completionHandler)
                        }
                    }

                    let prevConfigJSON = self.currentConfigJSON
                    let prevHTTPPort = self.currentHTTPPort
                    let prevServerHost = self.currentServerHost
                    let prevServerHosts = self.currentServerHosts
                    let prevExcludedHosts = self.currentExcludedHosts
                    let prevRouteMode = self.currentRouteMode
                    let prevEnableIPv6 = self.currentEnableIPv6

                    let decodedCfg = GhostEngineConfig.decode(from: cfgJSON)
                    var serverHost = ""
                    if let linkURI = decodedCfg?.linkURI, case .success(let node) = GhostMobileBridge.parseLink(uri: linkURI) {
                        serverHost = node.host
                    }
                    let allHosts = self.collectServerHosts(primaryHost: serverHost, cfg: decodedCfg)
                    let hostSet = Set(allHosts.map { $0.lowercased() })
                    let newHTTPPort = decodedCfg?.httpPort ?? prevHTTPPort
                    let newRouteMode = (decodedCfg?.routeMode ?? prevRouteMode).lowercased()
                    let newEnableIPv6 = decodedCfg?.enableIPv6 ?? prevEnableIPv6
                    let startConfigJSON: String
                    if var cfg = decodedCfg {
                        cfg.asyncConnect = true
                        startConfigJSON = cfg.toJSONString()
                    } else {
                        startConfigJSON = cfgJSON
                    }

                    let needsSettingsUpdate = (
                        newHTTPPort != prevHTTPPort ||
                        !hostSet.isSubset(of: prevExcludedHosts) ||
                        newRouteMode != prevRouteMode ||
                        newEnableIPv6 != prevEnableIPv6
                    )

                    // Fast path: keep existing PacketFlowTunWriter & readPacketsLoop alive across Go reload.
                    if !needsSettingsUpdate {
                        switch GhostMobileBridge.reloadEngine(configJSON: startConfigJSON) {
                        case .success:
                            self.currentConfigJSON = startConfigJSON
                            self.currentServerHost = serverHost
                            self.currentServerHosts = allHosts
                            self.notifyControlCenterReload()
                            replyOnce(TunnelIPCResponse(ok: true, payload: GhostMobileBridge.getStatusJSON(), error: nil))
                        case .failure(let err):
                            replyOnce(TunnelIPCResponse(ok: false, payload: nil, error: err.localizedDescription))
                        }
                        return
                    }

                    let rollbackAndFail: (String) -> Void = { reason in
                        if myReloadGen != self.reloadGeneration {
                            replyOnce(TunnelIPCResponse(ok: false, payload: nil, error: "Reload superseded by newer request"))
                            return
                        }
                        self.stopTUNForwarding()
                        _ = GhostMobileBridge.stopEngine()
                        if !prevConfigJSON.isEmpty, case .success = GhostMobileBridge.startEngine(configJSON: prevConfigJSON) {
                            let prevSettings = self.buildNetworkSettings(
                                httpPort: prevHTTPPort,
                                serverHosts: prevServerHosts.isEmpty ? [prevServerHost] : prevServerHosts,
                                routeMode: prevRouteMode,
                                enableIPv6: prevEnableIPv6
                            )
                            let rbSem = DispatchSemaphore(value: 0)
                            var rbSettingsErr: Error?
                            var rbCallbackArrived = false
                            self.setTunnelNetworkSettings(prevSettings) { err in
                                rbSettingsErr = err
                                rbCallbackArrived = true
                                rbSem.signal()
                            }
                            let rbWait = rbSem.wait(timeout: .now() + 5)
                            if rbWait == .timedOut || !rbCallbackArrived {
                                _ = GhostMobileBridge.stopEngine()
                                let timeoutErr = NSError(
                                    domain: "com.kestrel.duo.tunnel",
                                    code: 1003,
                                    userInfo: [NSLocalizedDescriptionKey: "Timed out restoring previous tunnel network settings"]
                                )
                                self.cancelTunnelWithError(timeoutErr)
                                replyOnce(TunnelIPCResponse(ok: false, payload: nil, error: reason))
                                return
                            }
                            if let rbErr = rbSettingsErr {
                                _ = GhostMobileBridge.stopEngine()
                                self.cancelTunnelWithError(rbErr)
                                replyOnce(TunnelIPCResponse(ok: false, payload: nil, error: reason))
                                return
                            }
                            if prevRouteMode != "core", case .failure(let rbTunErr) = self.startTUNForwarding(mtu: 1400) {
                                _ = GhostMobileBridge.stopEngine()
                                self.cancelTunnelWithError(rbTunErr)
                            }
                        } else {
                            let fatalErr = NSError(
                                domain: "com.kestrel.duo.tunnel",
                                code: 1002,
                                userInfo: [NSLocalizedDescriptionKey: reason]
                            )
                            self.cancelTunnelWithError(fatalErr)
                        }
                        replyOnce(TunnelIPCResponse(ok: false, payload: nil, error: reason))
                    }

                    self.stopTUNForwarding()
                    _ = GhostMobileBridge.stopEngine()
                    if case .failure(let err) = GhostMobileBridge.startEngine(configJSON: startConfigJSON) {
                        rollbackAndFail(err.localizedDescription)
                        return
                    }

                    let settings = self.buildNetworkSettings(
                        httpPort: newHTTPPort,
                        serverHosts: allHosts,
                        routeMode: newRouteMode,
                        enableIPv6: newEnableIPv6
                    )
                    let applySem = DispatchSemaphore(value: 0)
                    var settingsErr: Error?
                    var callbackArrived = false
                    self.setTunnelNetworkSettings(settings) { err in
                        settingsErr = err
                        callbackArrived = true
                        applySem.signal()
                    }
                    let waitRes = applySem.wait(timeout: .now() + 6)
                    if myReloadGen != self.reloadGeneration {
                        replyOnce(TunnelIPCResponse(ok: false, payload: nil, error: "Reload superseded by newer request"))
                        return
                    }
                    if waitRes == .timedOut || !callbackArrived {
                        rollbackAndFail("Timed out applying tunnel network settings")
                        return
                    }
                    if let err = settingsErr {
                        rollbackAndFail(err.localizedDescription)
                        return
                    }

                    if newRouteMode != "core" {
                        if case .failure(let tunErr) = self.startTUNForwarding(mtu: 1400) {
                            rollbackAndFail(tunErr.localizedDescription)
                            return
                        }
                    }

                    self.currentConfigJSON = startConfigJSON
                    self.currentHTTPPort = newHTTPPort
                    self.currentServerHost = serverHost
                    self.currentServerHosts = allHosts
                    self.currentExcludedHosts = hostSet
                    self.currentRouteMode = newRouteMode
                    self.currentEnableIPv6 = newEnableIPv6
                    self.notifyControlCenterReload()
                    replyOnce(TunnelIPCResponse(ok: true, payload: GhostMobileBridge.getStatusJSON(), error: nil))
                }

            default:
                self.replyIPC(TunnelIPCResponse(ok: false, payload: nil, error: "Unknown IPC action: \(req.action)"), completionHandler: completionHandler)
            }
        }
    }

    private func handleInvokeAction(subAction: String, payloadJSON: String, completionHandler: ((Data?) -> Void)?) {
        let act = subAction.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let payloadData = payloadJSON.data(using: .utf8)
        let payloadObj = payloadData.flatMap { (try? JSONSerialization.jsonObject(with: $0)) as? [String: Any] }

        // Ensure newly added node host is excluded from utun before switching onto it.
        if act == "select_node",
           let uri = payloadObj?["uri"] as? String,
           case .success(let parsed) = GhostMobileBridge.parseLink(uri: uri) {
            let key = parsed.host.lowercased()
            if !key.isEmpty && !currentExcludedHosts.contains(key) {
                var merged = currentServerHosts
                merged.insert(parsed.host, at: 0)
                let settings = buildNetworkSettings(
                    httpPort: currentHTTPPort,
                    serverHosts: merged,
                    routeMode: currentRouteMode,
                    enableIPv6: currentEnableIPv6
                )
                let sem = DispatchSemaphore(value: 0)
                setTunnelNetworkSettings(settings) { [weak self] err in
                    if err == nil {
                        self?.currentServerHosts = merged
                        self?.currentExcludedHosts.insert(key)
                    }
                    sem.signal()
                }
                _ = sem.wait(timeout: .now() + 4)
            }
        }

        let raw = GhostMobileBridge.invokeAction(act, payloadJSON: payloadJSON)
        let ok: Bool
        let errText: String?
        if let d = raw.data(using: .utf8),
           let env = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any] {
            ok = (env["ok"] as? Bool) ?? false
            errText = env["error"] as? String
        } else {
            ok = false
            errText = "Invalid action response"
        }

        if ok {
            syncNetworkSettingsAfterInvoke(action: act, payloadObj: payloadObj)
        }
        replyIPC(TunnelIPCResponse(ok: ok, payload: raw, error: errText), completionHandler: completionHandler)
    }

    private func syncNetworkSettingsAfterInvoke(action: String, payloadObj: [String: Any]?) {
        switch action {
        case "set_route_mode":
            guard let mode = (payloadObj?["mode"] as? String)?.lowercased(),
                  mode != currentRouteMode else { return }
            let prev = currentRouteMode
            currentRouteMode = mode
            let settings = buildNetworkSettings(
                httpPort: currentHTTPPort,
                serverHosts: currentServerHosts,
                routeMode: mode,
                enableIPv6: currentEnableIPv6
            )
            let sem = DispatchSemaphore(value: 0)
            setTunnelNetworkSettings(settings) { _ in sem.signal() }
            _ = sem.wait(timeout: .now() + 5)
            if mode == "core" {
                stopTUNForwarding()
            } else if prev == "core" {
                _ = startTUNForwarding(mtu: 1400)
            }

        case "set_ipv6":
            guard let enabled = payloadObj?["enabled"] as? Bool,
                  enabled != currentEnableIPv6 else { return }
            currentEnableIPv6 = enabled
            let settings = buildNetworkSettings(
                httpPort: currentHTTPPort,
                serverHosts: currentServerHosts,
                routeMode: currentRouteMode,
                enableIPv6: enabled
            )
            let sem = DispatchSemaphore(value: 0)
            setTunnelNetworkSettings(settings) { _ in sem.signal() }
            _ = sem.wait(timeout: .now() + 5)

        case "set_ports":
            guard let hp = payloadObj?["http_port"] as? Int,
                  hp > 0, hp != currentHTTPPort else { return }
            currentHTTPPort = hp
            let settings = buildNetworkSettings(
                httpPort: hp,
                serverHosts: currentServerHosts,
                routeMode: currentRouteMode,
                enableIPv6: currentEnableIPv6
            )
            let sem = DispatchSemaphore(value: 0)
            setTunnelNetworkSettings(settings) { _ in sem.signal() }
            _ = sem.wait(timeout: .now() + 5)

        default:
            break
        }
    }

    private func replyIPC(_ resp: TunnelIPCResponse, completionHandler: ((Data?) -> Void)?) {
        let data = try? JSONEncoder().encode(resp)
        completionHandler?(data)
    }

    private func buildNetworkSettings(httpPort: Int, serverHosts: [String], routeMode: String, enableIPv6: Bool) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "198.18.0.1")
        settings.mtu = 1400

        let ipv4 = NEIPv4Settings(addresses: ["198.18.0.2"], subnetMasks: ["255.255.255.0"])
        if routeMode == "core" {
            ipv4.includedRoutes = []
            ipv4.excludedRoutes = [NEIPv4Route.default()]
            settings.ipv4Settings = ipv4
            return settings
        }

        ipv4.includedRoutes = [NEIPv4Route.default()]

        var excluded: [NEIPv4Route] = [
            NEIPv4Route(destinationAddress: "127.0.0.0", subnetMask: "255.0.0.0"),
            NEIPv4Route(destinationAddress: "10.0.0.0", subnetMask: "255.0.0.0"),
            NEIPv4Route(destinationAddress: "100.64.0.0", subnetMask: "255.192.0.0"),
            NEIPv4Route(destinationAddress: "172.16.0.0", subnetMask: "255.240.0.0"),
            NEIPv4Route(destinationAddress: "192.168.0.0", subnetMask: "255.255.0.0"),
            NEIPv4Route(destinationAddress: "169.254.0.0", subnetMask: "255.255.0.0"),
            NEIPv4Route(destinationAddress: "224.0.0.0", subnetMask: "240.0.0.0"),
            NEIPv4Route(destinationAddress: "255.255.255.255", subnetMask: "255.255.255.255")
        ]
        var excluded6: [NEIPv6Route] = [
            NEIPv6Route(destinationAddress: "::1", networkPrefixLength: 128),
            NEIPv6Route(destinationAddress: "fe80::", networkPrefixLength: 10),
            NEIPv6Route(destinationAddress: "fc00::", networkPrefixLength: 7),
            NEIPv6Route(destinationAddress: "ff00::", networkPrefixLength: 8),
            NEIPv6Route(destinationAddress: "64:ff9b::", networkPrefixLength: 96)
        ]

        var seenV4 = Set<String>()
        var seenV6 = Set<String>()
        var exceptions = [
            "localhost",
            "127.0.0.1",
            "::1",
            "*.local",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "fc00::/7",
            "fe80::/10"
        ]
        var resolvedDomainCount = 0
        for rawHost in serverHosts {
            let clean = rawHost.trimmingCharacters(in: CharacterSet.whitespacesAndNewlines.union(CharacterSet(charactersIn: "[]")))
            guard !clean.isEmpty else { continue }
            if !exceptions.contains(clean) {
                exceptions.append(clean)
            }
            if isValidIPv4(clean) {
                if seenV4.insert(clean).inserted {
                    excluded.append(NEIPv4Route(destinationAddress: clean, subnetMask: "255.255.255.255"))
                }
            } else if isValidIPv6(clean) {
                if seenV6.insert(clean).inserted {
                    excluded6.append(NEIPv6Route(destinationAddress: clean, networkPrefixLength: 128))
                }
            } else if resolvedDomainCount < 3 {
                // Only synchronously resolve primary + top 2 domain nodes to avoid stalling startTunnel.
                resolvedDomainCount += 1
                let res = GhostMobileBridge.resolveHostIPs(host: clean)
                for ip4 in res.v4 where seenV4.insert(ip4).inserted {
                    excluded.append(NEIPv4Route(destinationAddress: ip4, subnetMask: "255.255.255.255"))
                }
                for ip6 in res.v6 where seenV6.insert(ip6).inserted {
                    excluded6.append(NEIPv6Route(destinationAddress: ip6, networkPrefixLength: 128))
                }
            }
        }
        ipv4.excludedRoutes = excluded
        settings.ipv4Settings = ipv4

        let ipv6 = NEIPv6Settings(addresses: ["fd18:c612::2"], networkPrefixLengths: [64])
        ipv6.includedRoutes = [NEIPv6Route.default()]
        ipv6.excludedRoutes = excluded6
        settings.ipv6Settings = ipv6

        let dnsServers = enableIPv6 ? ["198.18.0.1", "fd18:c612::1"] : ["198.18.0.1"]
        let dns = NEDNSSettings(servers: dnsServers)
        dns.matchDomains = [""]
        settings.dnsSettings = dns

        let proxy = NEProxySettings()
        proxy.httpEnabled = true
        proxy.httpServer = NEProxyServer(address: "127.0.0.1", port: httpPort)
        proxy.httpsEnabled = true
        proxy.httpsServer = NEProxyServer(address: "127.0.0.1", port: httpPort)
        proxy.matchDomains = [""]
        proxy.excludeSimpleHostnames = true
        proxy.exceptionList = exceptions
        settings.proxySettings = proxy

        return settings
    }

    private func isValidIPv4(_ host: String) -> Bool {
        var addr = in_addr()
        return host.withCString { inet_pton(AF_INET, $0, &addr) == 1 }
    }

    private func isValidIPv6(_ host: String) -> Bool {
        var addr = in6_addr()
        return host.withCString { inet_pton(AF_INET6, $0, &addr) == 1 }
    }

    private func startNetworkMonitorAndDetectInitialInterface(timeout: TimeInterval) -> String {
        stopNetworkMonitor()
        let monitor = NWPathMonitor()
        let sem = DispatchSemaphore(value: 0)
        let lock = NSLock()
        var initialIface = ""
        var initialSig = ""
        var signaled = false
        var timedOut = false

        monitor.pathUpdateHandler = { [weak self] path in
            let iface = GhostNetworkHelper.preferredPhysicalInterface(from: path)
            let sig = Self.buildPathSignature(path: path, iface: iface)

            lock.lock()
            if !signaled {
                initialIface = iface
                initialSig = sig
                signaled = true
                let wasTimedOut = timedOut
                lock.unlock()
                sem.signal()
                if !wasTimedOut {
                    return
                }
                guard let self = self else { return }
                if !sig.isEmpty {
                    self.lastPathSignature = sig
                }
                if !iface.isEmpty {
                    self.lastPhysicalIface = iface
                    GhostMobileBridge.onNetworkChanged(ifaceName: iface)
                }
                return
            }
            lock.unlock()

            guard let self = self else { return }
            guard !sig.isEmpty, sig != self.lastPathSignature else { return }
            self.lastPathSignature = sig
            if !iface.isEmpty {
                self.lastPhysicalIface = iface
            }

            self.pathDebounceWorkItem?.cancel()
            let targetIface = iface.isEmpty ? self.lastPhysicalIface : iface
            let work = DispatchWorkItem { [weak self] in
                guard self != nil else { return }
                GhostMobileBridge.onNetworkChanged(ifaceName: targetIface)
            }
            self.pathDebounceWorkItem = work
            self.monitorQueue.asyncAfter(deadline: .now() + 0.30, execute: work)
        }
        monitor.start(queue: monitorQueue)
        pathMonitor = monitor
        _ = sem.wait(timeout: .now() + timeout)
        lock.lock()
        if !signaled {
            timedOut = true
        }
        let resolved = initialIface
        let resolvedSig = initialSig
        lock.unlock()
        if !resolved.isEmpty {
            lastPhysicalIface = resolved
        }
        if !resolvedSig.isEmpty {
            lastPathSignature = resolvedSig
        }
        return resolved
    }

    private func stopNetworkMonitor() {
        pathDebounceWorkItem?.cancel()
        pathDebounceWorkItem = nil
        pathMonitor?.cancel()
        pathMonitor = nil
    }

    private static func buildPathSignature(path: Network.NWPath, iface: String) -> String {
        let statusStr: String
        switch path.status {
        case .satisfied: statusStr = "satisfied"
        case .unsatisfied: statusStr = "unsatisfied"
        case .requiresConnection: statusStr = "requiresConnection"
        @unknown default: statusStr = "unknown"
        }
        let ips = iface.isEmpty ? "" : interfaceAddressList(ifaceName: iface)
        return "\(statusStr)|\(iface)|\(ips)|v4=\(path.supportsIPv4)|v6=\(path.supportsIPv6)"
    }

    private static func interfaceAddressList(ifaceName: String) -> String {
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else { return "" }
        defer { freeifaddrs(ifaddrPtr) }

        var addrs: [String] = []
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let current = cursor {
            defer { cursor = current.pointee.ifa_next }
            guard let addr = current.pointee.ifa_addr else { continue }
            let name = String(cString: current.pointee.ifa_name)
            guard name == ifaceName else { continue }
            let family = Int32(addr.pointee.sa_family)
            guard family == AF_INET || family == AF_INET6 else { continue }

            var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let len = socklen_t(addr.pointee.sa_len)
            if getnameinfo(addr, len, &hostBuf, socklen_t(hostBuf.count), nil, 0, NI_NUMERICHOST) == 0 {
                addrs.append(String(cString: hostBuf))
            }
        }
        return addrs.sorted().joined(separator: ",")
    }
}
