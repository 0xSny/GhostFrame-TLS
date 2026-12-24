import Foundation
import Combine

@MainActor
protocol GhostBackend: AnyObject {
    var detectedExtensionBundleID: String { get }
    var keepAliveActive: Bool { get }
    var isConnected: Bool { get }
    var isTransitioning: Bool { get }
    var backendStateLabel: String { get }

    var onStateChange: (() -> Void)? { get set }
    var onStatusUpdate: ((GhostStatusSnapshot) -> Void)? { get set }
    var onErrorReport: ((GhostTunnelErrorReport) -> Void)? { get set }
    var onLogMessage: ((String) -> Void)? { get set }

    func connect(config: GhostEngineConfig, node: GhostNode)
    func disconnect()
    func applyLiveConfig(config: GhostEngineConfig, node: GhostNode)
    func syncProviderConfiguration(config: GhostEngineConfig, node: GhostNode)
    func invokeAction(
        _ action: String,
        payloadJSON: String,
        timeout: TimeInterval,
        completion: @escaping (Result<String, Error>) -> Void
    )
    func fetchDiagnostic(completion: @escaping (String) -> Void)
    func clearLogs()
    func updateRuleBundle(url: String?, completion: @escaping (Result<GhostRuleStats, Error>) -> Void)
}

@MainActor
final class GhostAppViewModel: ObservableObject {
    let edition: GhostEdition
    private let backend: GhostBackend

    @Published var nodes: [GhostNode] = []
    @Published var nodeGroups: [String] = []
    @Published var selectedNodeID: String = ""
    @Published var residentialNodes: [GhostResidentialNode] = []
    @Published var activeResidentialID: String = ""
    @Published var routeMode: GhostRouteMode = .rule
    @Published var transportMode: GhostTransportMode = .rtc
    @Published var hopRangeText: String = ""
    @Published var upMbpsText: String = "0"
    @Published var downMbpsText: String = "0"
    @Published var socksPortText: String = "10808"
    @Published var httpPortText: String = "10809"
    @Published var enableIPv6: Bool = false
    @Published var blockStunBypass: Bool = true
    @Published var autoFailover: Bool = false
    @Published var customRulesText: String = ""
    @Published var portBindings: [GhostPortBindingConfig] = []

    // Live runtime & MAX-aligned UI states
    @Published var status: GhostStatusSnapshot = .empty
    @Published var isConnected: Bool = false
    @Published var isTransitioning: Bool = false
    @Published var backendStateLabel: String = "Standby"
    @Published var detectedExtensionBundleID: String = ""
    @Published var keepAliveActive: Bool = false

    @Published var nodeLatencies: [String: GhostNodePingResult] = [:]
    @Published var isPingingAll: Bool = false
    @Published var isRotatingSNI: Bool = false
    @Published var resLatencies: [String: GhostResidentialPingResult] = [:]
    @Published var resChecks: [String: GhostResidentialCheckResult] = [:]
    @Published var checkingResIDs: Set<String> = []
    @Published var trafficStats: GhostTrafficStatsSnapshot = .init()
    @Published var isLoadingTraffic: Bool = false
    @Published var updateInfo: GhostUpdateCheckResult? = nil
    @Published var isCheckingUpdate: Bool = false

    @Published var localLogs: [GhostLogEntry] = []
    @Published var ruleStats: GhostRuleStats = GhostMobileBridge.getRuleStats()
    @Published var isUpdatingRules: Bool = false
    @Published var diagnosticText: String = ""
    @Published var errorBanner: String = ""
    @Published var tunnelErrorReport: GhostTunnelErrorReport?
    @Published var toastMessage: String = ""

    private let defaults = UserDefaults.standard
    private let storageKeyNodes: String
    private let storageKeyNodeGroups: String
    private let storageKeySelectedID: String
    private let storageKeyResidentialNodes: String
    private let storageKeyActiveResidential: String
    private let storageKeyRouteMode: String
    private let storageKeyTransport: String
    private let storageKeyHopRange: String
    private let storageKeyUpMbps: String
    private let storageKeyDownMbps: String
    private let storageKeySocksPort: String
    private let storageKeyHttpPort: String
    private let storageKeyEnableIPv6: String
    private let storageKeyBlockStun: String
    private let storageKeyAutoFailover: String
    private let storageKeyCustomRules: String
    private let storageKeyChainProxyLegacy: String
    private let storageKeyPortBindings: String

    private var toastClearTask: DispatchWorkItem?
    private var isProgrammaticSync: Bool = false
    private var isSwitchingNode: Bool = false

    init(edition: GhostEdition, backend: GhostBackend) {
        self.edition = edition
        self.backend = backend

        let prefix = "ghostframe.\(edition.rawValue)."
        storageKeyNodes = prefix + "nodes"
        storageKeyNodeGroups = prefix + "nodeGroups"
        storageKeySelectedID = prefix + "selectedNodeID"
        storageKeyResidentialNodes = prefix + "residentialNodes"
        storageKeyActiveResidential = prefix + "activeResidentialID"
        storageKeyRouteMode = prefix + "routeMode"
        storageKeyTransport = prefix + "transportMode"
        storageKeyHopRange = prefix + "hopRange"
        storageKeyUpMbps = prefix + "upMbps"
        storageKeyDownMbps = prefix + "downMbps"
        storageKeySocksPort = prefix + "socksPort"
        storageKeyHttpPort = prefix + "httpPort"
        storageKeyEnableIPv6 = prefix + "enableIPv6"
        storageKeyBlockStun = prefix + "blockStunBypass"
        storageKeyAutoFailover = prefix + "autoFailover"
        storageKeyCustomRules = prefix + "customRules"
        storageKeyChainProxyLegacy = prefix + "chainProxy"
        storageKeyPortBindings = prefix + "portBindings"

        loadPreferences()
        bindBackend()
        syncFromBackendState()
        appendLocalLog("\(edition.title) \(GhostStatusSnapshot.bundleVersionLabel) initialized")
    }

    var activeNode: GhostNode? {
        if let hit = nodes.first(where: { $0.id == selectedNodeID }) {
            return hit
        }
        return nodes.first
    }

    var activeResidentialNode: GhostResidentialNode? {
        guard !activeResidentialID.isEmpty else { return nil }
        return residentialNodes.first(where: { $0.id == activeResidentialID })
    }

    var effectiveSocksPort: Int {
        let parsed = Int(socksPortText.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 10808
        return (1024...65535).contains(parsed) ? parsed : 10808
    }

    var effectiveHttpPort: Int {
        let parsed = Int(httpPortText.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 10809
        if (1024...65535).contains(parsed) && parsed != effectiveSocksPort {
            return parsed
        }
        return effectiveSocksPort == 10809 ? 10810 : 10809
    }

    var effectiveUpMbps: Int {
        max(0, Int(upMbpsText.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0)
    }

    var effectiveDownMbps: Int {
        max(0, Int(downMbpsText.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0)
    }

    var combinedLogs: [GhostLogEntry] {
        if status.logs.isEmpty {
            return localLogs
        }
        var merged = localLogs
        var seen = Set(localLogs.map(\.id))
        for entry in status.logs where !seen.contains(entry.id) {
            seen.insert(entry.id)
            merged.append(entry)
        }
        if merged.count > 120 {
            merged.removeFirst(merged.count - 120)
        }
        return merged
    }

    // MARK: - Connection

    func toggleConnection() {
        errorBanner = ""
        if isConnected || isTransitioning {
            appendLocalLog("Disconnecting tunnel...")
            backend.disconnect()
            return
        }
        guard let node = activeNode else {
            errorBanner = "请先点击右上角「导入」添加节点"
            showToast(errorBanner)
            return
        }
        savePreferences()
        let config = buildEngineConfig(for: node)
        appendLocalLog("Connecting to \(node.host):\(node.port) (transport=\(config.transport), route=\(config.routeMode))")
        backend.connect(config: config, node: node)
    }

    private func beginProgrammaticSync(_ body: () -> Void) {
        isProgrammaticSync = true
        body()
        DispatchQueue.main.async { [weak self] in
            self?.isProgrammaticSync = false
        }
    }

    func applySettingsFromPicker() {
        guard !isProgrammaticSync else { return }
        applyRouteOrTransportLive()
    }

    private func applyRouteOrTransportLive() {
        saveNodeParamsLocally()
        savePreferences()
        guard let node = activeNode else { return }
        if isConnected || isTransitioning {
            syncProviderPrefs()
            sendAction("set_route_mode", payload: ["mode": routeMode.rawValue]) { _ in }
            sendAction("set_transport", payload: ["transport": transportMode.rawValue]) { _ in }
            showToast("模式已热切换")
        } else {
            showToast("参数已保存")
        }
    }

    func setRouteMode(_ mode: GhostRouteMode) {
        guard routeMode != mode else { return }
        routeMode = mode
        savePreferences()
        if isConnected || isTransitioning {
            syncProviderPrefs()
            sendAction("set_route_mode", payload: ["mode": mode.rawValue]) { [weak self] result in
                if case .failure(let err) = result {
                    self?.showToast("切换模式失败: \(err.localizedDescription)")
                } else {
                    self?.showToast("运行模式已切换: \(mode.label)")
                }
            }
        }
    }

    func setTransportMode(_ mode: GhostTransportMode) {
        guard transportMode != mode else { return }
        transportMode = mode
        saveNodeParamsLocally()
        savePreferences()
        if isConnected || isTransitioning {
            syncProviderPrefs()
            sendAction("set_transport", payload: ["transport": mode.rawValue]) { [weak self] result in
                if case .failure(let err) = result {
                    self?.showToast("切换内核失败: \(err.localizedDescription)")
                } else {
                    self?.showToast("传输内核已切换: \(mode.label)")
                }
            }
        }
    }

    func setEnableIPv6(_ enabled: Bool) {
        enableIPv6 = enabled
        savePreferences()
        if isConnected || isTransitioning {
            syncProviderPrefs()
            sendAction("set_ipv6", payload: ["enabled": enabled]) { [weak self] result in
                if case .failure(let err) = result {
                    self?.showToast("切换 IPv6 失败: \(err.localizedDescription)")
                } else {
                    self?.showToast(enabled ? "已开启 IPv6 双栈分流" : "已关闭 IPv6 (防泄露纯 IPv4)")
                }
            }
        }
    }

    func setBlockStunBypass(_ enabled: Bool) {
        blockStunBypass = enabled
        savePreferences()
        if isConnected || isTransitioning {
            syncProviderPrefs()
            sendAction("set_block_stun", payload: ["enabled": enabled]) { [weak self] result in
                if case .failure(let err) = result {
                    self?.showToast("设置 STUN 防泄露失败: \(err.localizedDescription)")
                } else {
                    self?.showToast(enabled ? "已开启 STUN 防泄露" : "已允许 STUN/TURN 绕过直连")
                }
            }
        }
    }

    func setAutoFailover(_ enabled: Bool) {
        autoFailover = enabled
        savePreferences()
        if isConnected || isTransitioning {
            syncProviderPrefs()
            sendAction("set_auto_failover", payload: ["enabled": enabled]) { [weak self] result in
                if case .failure(let err) = result {
                    self?.showToast("设置故障转移失败: \(err.localizedDescription)")
                } else {
                    self?.showToast(enabled ? "已开启节点自动故障转移" : "已关闭自动故障转移")
                }
            }
        }
    }

    // MARK: - Console Actions (Ping, Rotate SNI, Prev/Next, Draining)

    func pingActiveTunnel() {
        guard isConnected else {
            if let node = activeNode { pingSingleNode(node) }
            return
        }
        sendAction("ping_now", payload: [:]) { [weak self] result in
            guard let self = self else { return }
            switch result {
            case .success(let raw):
                struct PingResp: Decodable { let rtt_ms: Int64?; let transport: String? }
                if case .success(let res) = GhostMobileBridge.decodeEnvelope(PingResp.self, from: raw),
                   let rtt = res.rtt_ms {
                    let tr = res.transport ?? ""
                    self.showToast("测速成功: \(rtt)ms\(tr.isEmpty ? "" : " (\(tr))")")
                } else {
                    self.showToast("测速完成")
                }
            case .failure(let err):
                self.showToast("测速失败: \(err.localizedDescription)")
            }
        }
    }

    func rotateActiveSNI(targetSNI: String = "") {
        guard isConnected else {
            showToast("请先连接安全隧道后再换 SNI")
            return
        }
        guard !isRotatingSNI else { return }
        if activeNode?.verify != "spki" {
            showToast("当前节点为 CA 域名证书，不支持换 SNI")
            return
        }
        isRotatingSNI = true
        showToast("正在请求服务端热切换 SNI...")
        sendAction("rotate_sni", payload: ["sni": targetSNI], timeout: 22.0) { [weak self] result in
            guard let self = self else { return }
            self.isRotatingSNI = false
            switch result {
            case .success(let raw):
                switch GhostMobileBridge.decodeEnvelope(GhostRotateSNIResult.self, from: raw) {
                case .success(let res):
                    self.persistRotatedSNI(res.sni)
                    let rttPart = res.sniRttMs > 0 ? " (\(res.sniRttMs)ms)" : ""
                    self.showToast("已更换 SNI: \(res.sni)\(rttPart)")
                case .failure(let err):
                    self.showToast("换 SNI 失败: \(err.localizedDescription)")
                }
            case .failure(let err):
                self.showToast("换 SNI 失败: \(err.localizedDescription)")
            }
        }
    }

    private func persistRotatedSNI(_ newSNI: String) {
        let clean = newSNI.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty,
              let idx = nodes.firstIndex(where: { $0.id == selectedNodeID }) else { return }
        let cur = nodes[idx]
        guard cur.verify == "spki", cur.sni != clean else { return }
        if case .success(let updated) = GhostMobileBridge.updateLinkURI(uri: cur.uri, sni: clean) {
            var n = cur
            n.sni = updated.sni
            n.uri = updated.uri
            nodes[idx] = n
            for i in portBindings.indices where portBindings[i].nodeID == n.id {
                portBindings[i].linkURI = updated.uri
            }
            savePreferences()
            syncProviderPrefs()
            appendLocalLog("Synced rotated SNI -> \(clean)")
        }
    }

    func switchAdjacentNode(delta: Int) {
        guard nodes.count > 1,
              let idx = nodes.firstIndex(where: { $0.id == selectedNodeID }) else { return }
        let nextIdx = (idx + delta + nodes.count) % nodes.count
        selectNode(nodes[nextIdx])
    }

    func disconnectDraining(id: UInt64 = 0) {
        sendAction("disconnect_draining", payload: ["id": id]) { [weak self] _ in
            self?.showToast("已断开旧节点保留连接")
        }
    }

    // MARK: - Nodes & Groups

    @discardableResult
    func importLink(_ rawURI: String, targetGroup: String = "") -> Bool {
        let trimmed = rawURI.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            errorBanner = "请输入有效的 ksl4:// 或 gft3:// 节点链接"
            return false
        }
        let lines = trimmed
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let schemeLines = lines.filter { line in
            let lower = line.lowercased()
            return lower.hasPrefix("ksl4://") || lower.hasPrefix("gft3://") || lower.hasPrefix("gft2://") || lower.hasPrefix("gft://")
        }
        let candidates = schemeLines.isEmpty ? [trimmed] : schemeLines

        let cleanGroup = targetGroup.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveGroup = (cleanGroup == "全部" || cleanGroup == "家宽") ? "" : cleanGroup
        if !effectiveGroup.isEmpty && !nodeGroups.contains(effectiveGroup) {
            nodeGroups.append(effectiveGroup)
        }

        var importedNodes: [GhostNode] = []
        var firstImportedID: String?
        var lastError: Error?

        for candidate in candidates {
            switch GhostMobileBridge.parseLink(uri: candidate) {
            case .success(let parsed):
                var targetNode = parsed
                if let existingIdx = nodes.firstIndex(where: { $0.uri == parsed.uri || ($0.host == parsed.host && $0.port == parsed.port && $0.sni == parsed.sni) }) {
                    targetNode.id = nodes[existingIdx].id
                    targetNode.group = effectiveGroup.isEmpty ? nodes[existingIdx].group : effectiveGroup
                    targetNode.monthlyQuotaGB = nodes[existingIdx].monthlyQuotaGB
                    nodes[existingIdx] = targetNode
                } else {
                    targetNode.group = effectiveGroup
                    nodes.append(targetNode)
                }
                if firstImportedID == nil {
                    firstImportedID = targetNode.id
                }
                importedNodes.append(targetNode)
                appendLocalLog("Imported node \(targetNode.remark) (\(targetNode.host):\(targetNode.port))")
            case .failure(let err):
                lastError = err
            }
        }

        guard let activeImported = importedNodes.first, let targetID = firstImportedID else {
            let msg = lastError?.localizedDescription ?? "无效的节点链接"
            errorBanner = msg
            showToast("解析失败：\(msg)")
            return false
        }

        let hadActiveNode = !selectedNodeID.isEmpty && nodes.contains(where: { $0.id == selectedNodeID })
        if !hadActiveNode {
            selectedNodeID = targetID
            beginProgrammaticSync {
                transportMode = GhostTransportMode(fromRaw: activeImported.transport)
                hopRangeText = activeImported.hopRange
                upMbpsText = "\(activeImported.upMbps)"
                downMbpsText = "\(activeImported.downMbps)"
            }
        }
        savePreferences()
        syncNodesToRunningEngine()
        errorBanner = ""
        if importedNodes.count > 1 {
            showToast("已添加 \(importedNodes.count) 个节点到列表")
        } else {
            showToast("已添加节点：\(activeImported.remark)")
        }
        return true
    }

    func selectNode(_ node: GhostNode) {
        selectedNodeID = node.id
        beginProgrammaticSync {
            transportMode = GhostTransportMode(fromRaw: node.transport)
            hopRangeText = node.hopRange
            upMbpsText = "\(node.upMbps)"
            downMbpsText = "\(node.downMbps)"
        }
        // Clear pinned residential node locally if manually switching main node.
        if let activeRes = activeResidentialNode, !activeRes.frontNodeID.isEmpty {
            activeResidentialID = ""
        }
        savePreferences()
        appendLocalLog("Switched node -> \(node.remark)")
        if isConnected {
            isSwitchingNode = true
            let idx = nodes.firstIndex(where: { $0.id == node.id }) ?? 0
            let payload: [String: Any] = [
                "index": idx,
                "uri": node.uri,
                "group": node.group,
                "monthly_quota_gb": node.monthlyQuotaGB
            ]
            showToast("正在无损切换至 \(node.remark)...")
            sendAction("select_node", payload: payload, timeout: 14.0) { [weak self] result in
                guard let self = self else { return }
                self.isSwitchingNode = false
                switch result {
                case .success(let raw):
                    struct SelectResp: Decodable { let deactivated_residential: Bool? }
                    if case .success(let r) = GhostMobileBridge.decodeEnvelope(SelectResp.self, from: raw),
                       r.deactivated_residential == true {
                        self.activeResidentialID = ""
                        self.savePreferences()
                    }
                    self.syncProviderPrefs()
                    self.showToast("已无损切换至 \(node.remark)")
                case .failure(let err):
                    self.showToast("切换失败: \(err.localizedDescription)")
                }
            }
        } else {
            showToast("已选择节点：\(node.remark)")
        }
    }

    func pingSingleNode(_ node: GhostNode) {
        let idx = nodes.firstIndex(where: { $0.id == node.id }) ?? 0
        let payload: [String: Any] = ["index": idx, "uri": node.uri]
        sendAction("ping_node", payload: payload, timeout: 8.0) { [weak self] result in
            guard let self = self else { return }
            switch result {
            case .success(let raw):
                if case .success(let pr) = GhostMobileBridge.decodeEnvelope(GhostNodePingResult.self, from: raw) {
                    self.nodeLatencies[node.id] = pr
                    if pr.ok {
                        self.showToast("\(node.remark): \(pr.rttMs)ms")
                    } else {
                        self.showToast("\(node.remark): \(pr.error.isEmpty ? "不可达" : pr.error)")
                    }
                }
            case .failure(let err):
                self.nodeLatencies[node.id] = GhostNodePingResult(index: idx, rttMs: -1, error: err.localizedDescription)
            }
        }
    }

    func pingAllNodes() {
        guard !nodes.isEmpty, !isPingingAll else { return }
        isPingingAll = true
        let snapshot = nodes
        let payload: [String: Any] = ["uris": snapshot.map(\.uri)]
        showToast("正在测速全部 \(snapshot.count) 个节点...")
        sendAction("ping_all_nodes", payload: payload, timeout: 18.0) { [weak self] result in
            guard let self = self else { return }
            self.isPingingAll = false
            switch result {
            case .success(let raw):
                if case .success(let arr) = GhostMobileBridge.decodeEnvelope([GhostNodePingResult].self, from: raw) {
                    var okCount = 0
                    for item in arr where item.index >= 0 && item.index < snapshot.count {
                        self.nodeLatencies[snapshot[item.index].id] = item
                        if item.ok { okCount += 1 }
                    }
                    self.showToast("测速完成: \(okCount)/\(snapshot.count) 可用")
                }
            case .failure(let err):
                self.showToast("全部测速失败: \(err.localizedDescription)")
            }
        }
    }

    func deleteNode(_ node: GhostNode) {
        nodes.removeAll { $0.id == node.id }
        nodeLatencies.removeValue(forKey: node.id)
        portBindings.removeAll { $0.nodeID == node.id }
        for i in residentialNodes.indices where residentialNodes[i].frontNodeID == node.id {
            residentialNodes[i].frontNodeID = ""
        }
        if selectedNodeID == node.id {
            selectedNodeID = nodes.first?.id ?? ""
            if let next = activeNode {
                beginProgrammaticSync {
                    transportMode = GhostTransportMode(fromRaw: next.transport)
                    hopRangeText = next.hopRange
                    upMbpsText = "\(next.upMbps)"
                    downMbpsText = "\(next.downMbps)"
                }
            }
        }
        savePreferences()
        if isConnected || isTransitioning, let active = activeNode {
            backend.applyLiveConfig(config: buildEngineConfig(for: active), node: active)
        }
        showToast("已删除节点")
    }

    func renameNode(_ node: GhostNode, remark: String) {
        guard let idx = nodes.firstIndex(where: { $0.id == node.id }) else { return }
        let trimmed = remark.trimmingCharacters(in: .whitespacesAndNewlines)
        let clean = trimmed.isEmpty ? "\(node.host):\(node.port)" : String(trimmed.prefix(64))
        var updated = nodes[idx]
        updated.remark = clean
        if case .success(let res) = GhostMobileBridge.updateLinkURI(uri: updated.uri, remark: clean) {
            updated.uri = res.uri
        }
        nodes[idx] = updated
        for i in portBindings.indices where portBindings[i].nodeID == node.id {
            portBindings[i].linkURI = updated.uri
        }
        savePreferences()
        syncNodesToRunningEngine()
        appendLocalLog("Renamed node -> \(clean)")
        showToast("节点备注已更新：\(clean)")
    }

    func addNodeGroup(_ name: String) -> Bool {
        let clean = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty, clean != "全部", clean != "家宽" else {
            showToast("分组名无效或为系统保留名")
            return false
        }
        if !nodeGroups.contains(clean) {
            nodeGroups.append(clean)
            savePreferences()
            syncNodesToRunningEngine()
        }
        showToast("已新建分组: \(clean)")
        return true
    }

    func deleteNodeGroup(_ name: String) {
        nodeGroups.removeAll { $0 == name }
        for i in nodes.indices where nodes[i].group == name {
            nodes[i].group = ""
        }
        savePreferences()
        syncNodesToRunningEngine()
        showToast("已删除分组: \(name)")
    }

    func setNodeGroup(_ node: GhostNode, group: String) {
        guard let idx = nodes.firstIndex(where: { $0.id == node.id }) else { return }
        let clean = (group == "全部" || group == "家宽") ? "" : group.trimmingCharacters(in: .whitespacesAndNewlines)
        if !clean.isEmpty && !nodeGroups.contains(clean) {
            nodeGroups.append(clean)
        }
        nodes[idx].group = clean
        savePreferences()
        syncNodesToRunningEngine()
        showToast(clean.isEmpty ? "已移出分组" : "已移至分组: \(clean)")
    }

    func setNodeMonthlyQuota(_ node: GhostNode, quotaGB: Double) {
        guard let idx = nodes.firstIndex(where: { $0.id == node.id }) else { return }
        let clean = max(0, (quotaGB * 100).rounded() / 100)
        nodes[idx].monthlyQuotaGB = clean < 0.01 ? 0 : clean
        savePreferences()
        syncNodesToRunningEngine()
        showToast(clean < 0.01 ? "已清除月流量限额" : "已设置月配额: \(clean) GB")
    }

    func nodeMonthUsedBytes(for node: GhostNode) -> UInt64 {
        if let hit = status.nodes.first(where: { $0.host == node.host && $0.port == node.port }) {
            return hit.monthUsedBytes
        }
        return 0
    }

    private func syncNodesToRunningEngine() {
        guard isConnected || isTransitioning else { return }
        let wires: [[String: Any]] = nodes.map {
            ["uri": $0.uri, "group": $0.group, "monthly_quota_gb": $0.monthlyQuotaGB]
        }
        sendAction("sync_nodes", payload: ["nodes": wires, "node_groups": nodeGroups]) { [weak self] _ in
            self?.syncProviderPrefs()
        }
    }

    // MARK: - Residential Proxy Matrix (家宽链式矩阵)

    @discardableResult
    func importResidentialText(_ raw: String, frontNodeID: String = "") -> Bool {
        let lines = raw
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        guard !lines.isEmpty else {
            showToast("请输入代理 URI 或 ip:port:user:pass")
            return false
        }
        var imported = 0
        for line in lines {
            if case .success(let parsed) = GhostMobileBridge.parseChainURI(line) {
                let name = parsed.remark.isEmpty ? "\(parsed.host):\(parsed.port)" : parsed.remark
                if let idx = residentialNodes.firstIndex(where: {
                    $0.protocolType == parsed.protocolType &&
                    $0.host == parsed.host &&
                    $0.port == parsed.port &&
                    $0.username == parsed.username
                }) {
                    residentialNodes[idx].name = name
                    residentialNodes[idx].password = parsed.password
                    if !frontNodeID.isEmpty {
                        residentialNodes[idx].frontNodeID = frontNodeID
                    }
                } else {
                    residentialNodes.append(GhostResidentialNode(
                        name: name,
                        protocolType: parsed.protocolType,
                        host: parsed.host,
                        port: parsed.port,
                        username: parsed.username,
                        password: parsed.password,
                        blockUDP: true,
                        frontNodeID: frontNodeID
                    ))
                }
                imported += 1
            }
        }
        if imported == 0 {
            showToast("未能解析出有效的家宽代理")
            return false
        }
        savePreferences()
        syncResidentialToRunningEngine()
        showToast("已导入 \(imported) 个家宽节点")
        return true
    }

    func updateResidentialNode(id: String, name: String, uri: String) -> Bool {
        guard let idx = residentialNodes.firstIndex(where: { $0.id == id }) else { return false }
        guard case .success(let parsed) = GhostMobileBridge.parseChainURI(uri) else {
            showToast("家宽代理格式无效")
            return false
        }
        residentialNodes[idx].name = name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? (parsed.remark.isEmpty ? "\(parsed.host):\(parsed.port)" : parsed.remark)
            : name.trimmingCharacters(in: .whitespacesAndNewlines)
        residentialNodes[idx].protocolType = parsed.protocolType
        residentialNodes[idx].host = parsed.host
        residentialNodes[idx].port = parsed.port
        residentialNodes[idx].username = parsed.username
        residentialNodes[idx].password = parsed.password
        savePreferences()
        syncResidentialToRunningEngine()
        showToast("家宽节点已更新")
        return true
    }

    func deleteResidentialNode(_ id: String) {
        residentialNodes.removeAll { $0.id == id }
        resLatencies.removeValue(forKey: id)
        resChecks.removeValue(forKey: id)
        if activeResidentialID == id {
            activeResidentialID = ""
        }
        savePreferences()
        syncResidentialToRunningEngine()
        showToast("已删除家宽节点")
    }

    func setResidentialFrontNode(id: String, frontNodeID: String) {
        guard let idx = residentialNodes.firstIndex(where: { $0.id == id }) else { return }
        residentialNodes[idx].frontNodeID = frontNodeID
        if id == activeResidentialID {
            syncSelectedNodeToPinnedFrontIfNeeded(for: residentialNodes[idx])
        }
        savePreferences()
        syncResidentialToRunningEngine()
        showToast("前置节点已更新")
    }

    func activateResidentialNode(_ id: String) {
        let nextID = (activeResidentialID == id) ? "" : id
        activeResidentialID = nextID
        if let rn = residentialNodes.first(where: { $0.id == nextID }) {
            syncSelectedNodeToPinnedFrontIfNeeded(for: rn)
        }
        savePreferences()
        syncResidentialToRunningEngine()
        if nextID.isEmpty {
            showToast("已停用家宽代理（恢复 VPS 直出）")
        } else if let rn = residentialNodes.first(where: { $0.id == nextID }) {
            showToast("已启用家宽: \(rn.displayName)")
        }
    }

    private func syncSelectedNodeToPinnedFrontIfNeeded(for rn: GhostResidentialNode) {
        guard !rn.frontNodeID.isEmpty,
              let frontNode = nodes.first(where: { $0.id == rn.frontNodeID }),
              selectedNodeID != frontNode.id else { return }
        selectedNodeID = frontNode.id
        beginProgrammaticSync {
            transportMode = GhostTransportMode(fromRaw: frontNode.transport)
            hopRangeText = frontNode.hopRange
            upMbpsText = "\(frontNode.upMbps)"
            downMbpsText = "\(frontNode.downMbps)"
        }
    }

    func pingResidentialNode(_ id: String) {
        guard isConnected else {
            showToast("请先连接安全隧道后再测速家宽")
            return
        }
        var payload: [String: Any] = ["id": id]
        if let rn = residentialNodes.first(where: { $0.id == id }) {
            payload["protocol"] = rn.protocolType
            payload["host"] = rn.host
            payload["port"] = rn.port
            payload["username"] = rn.username
        }
        sendAction("residential_ping", payload: payload, timeout: 10.0) { [weak self] result in
            guard let self = self else { return }
            switch result {
            case .success(let raw):
                if case .success(let pr) = GhostMobileBridge.decodeEnvelope(GhostResidentialPingResult.self, from: raw) {
                    self.resLatencies[id] = pr
                    self.showToast(pr.ok ? "家宽延迟: \(pr.rttMs)ms" : "家宽测速失败: \(pr.error)")
                }
            case .failure(let err):
                self.resLatencies[id] = GhostResidentialPingResult(id: id, ok: false, rttMs: -1, error: err.localizedDescription)
            }
        }
    }

    func checkResidentialNode(_ id: String) {
        guard isConnected else {
            showToast("请先连接安全隧道后再体检家宽")
            return
        }
        guard !checkingResIDs.contains(id) else { return }
        checkingResIDs.insert(id)
        showToast("正在执行 5 源家宽纯净度体检...")
        var payload: [String: Any] = ["id": id]
        if let rn = residentialNodes.first(where: { $0.id == id }) {
            payload["protocol"] = rn.protocolType
            payload["host"] = rn.host
            payload["port"] = rn.port
            payload["username"] = rn.username
        }
        sendAction("residential_check", payload: payload, timeout: 25.0) { [weak self] result in
            guard let self = self else { return }
            self.checkingResIDs.remove(id)
            switch result {
            case .success(let raw):
                switch GhostMobileBridge.decodeEnvelope(GhostResidentialCheckResult.self, from: raw) {
                case .success(let res):
                    self.resChecks[id] = res
                    if res.ok {
                        self.showToast("体检完成: \(res.verdict) (综合分 \(res.compositeScore))")
                    } else {
                        self.showToast("体检失败: \(res.error)")
                    }
                case .failure(let err):
                    self.showToast("体检失败: \(err.localizedDescription)")
                }
            case .failure(let err):
                self.showToast("体检失败: \(err.localizedDescription)")
            }
        }
    }

    func formatResidentialReport(_ res: GhostResidentialCheckResult) -> String {
        var lines = [
            "=== Kestrel 家宽 IP 体检报告 ===",
            "出口 IP: \(res.exitIP)",
            "归属地: \(res.countryCode) / \(res.region) / \(res.city)",
            "运营商: \(res.isp) (\(res.asInfo))",
            "rDNS: \(res.hostname.isEmpty ? "无" : res.hostname) [\(res.rdnsType)]",
            "类型: \(res.ipType) · 综合风险分: \(res.compositeScore) · 结论: \(res.verdict)",
            "黑名单: \(res.blacklistsHit.isEmpty ? "无命中 (\(res.blacklistsChecked) 项已检)" : res.blacklistsHit.joined(separator: ", "))",
            "多源明细:"
        ]
        for s in res.sources {
            let st = s.ok ? "OK (\(s.latencyMs)ms) \(s.summary)" : "ERR (\(s.error))"
            lines.append("  - \(s.source): \(st)")
        }
        return lines.joined(separator: "\n")
    }

    private func syncResidentialToRunningEngine() {
        guard isConnected || isTransitioning else { return }
        let wires: [[String: Any]] = residentialNodes.map { rn in
            let frontIdx = rn.frontNodeID.isEmpty ? -1 : (nodes.firstIndex(where: { $0.id == rn.frontNodeID }) ?? -1)
            return [
                "id": rn.id,
                "name": rn.displayName,
                "protocol": rn.protocolType,
                "host": rn.host,
                "port": rn.port,
                "username": rn.username,
                "password": rn.password,
                "block_udp": rn.blockUDP,
                "front_node_idx": frontIdx
            ]
        }
        let payload: [String: Any] = [
            "nodes": wires,
            "active": activeResidentialID
        ]
        sendAction("residential_sync", payload: payload, timeout: 10.0) { [weak self] _ in
            self?.syncProviderPrefs()
        }
    }

    // MARK: - Port Bindings

    @discardableResult
    func addOrUpdatePortBinding(portText: String, nodeID: String, remark: String) -> Bool {
        guard let port = Int(portText.trimmingCharacters(in: .whitespacesAndNewlines)),
              (1024...65535).contains(port) else {
            showToast("端口需在 1024-65535 之间")
            return false
        }
        if port == effectiveSocksPort || port == effectiveHttpPort {
            showToast("不能与主端口 (\(effectiveSocksPort)/\(effectiveHttpPort)) 冲突")
            return false
        }
        guard let node = nodes.first(where: { $0.id == nodeID }) else {
            showToast("请先选择绑定节点")
            return false
        }
        let item = GhostPortBindingConfig(
            port: port,
            nodeID: node.id,
            linkURI: node.uri,
            enabled: true,
            remark: remark.trimmingCharacters(in: .whitespacesAndNewlines)
        )
        if let idx = portBindings.firstIndex(where: { $0.port == port }) {
            portBindings[idx] = item
        } else {
            portBindings.append(item)
        }
        savePreferences()
        pushPortBindingsLive()
        showToast("已添加独立端口 127.0.0.1:\(port) → \(node.remark)")
        return true
    }

    func togglePortBinding(port: Int) {
        guard let idx = portBindings.firstIndex(where: { $0.port == port }) else { return }
        portBindings[idx].enabled.toggle()
        savePreferences()
        pushPortBindingsLive()
    }

    func removePortBinding(port: Int) {
        portBindings.removeAll { $0.port == port }
        savePreferences()
        pushPortBindingsLive()
    }

    private func pushPortBindingsLive() {
        guard isConnected || isTransitioning else { return }
        let items: [[String: Any]] = portBindings.compactMap { b in
            guard b.enabled, (1024...65535).contains(b.port) else { return nil }
            let uri = nodes.first(where: { $0.id == b.nodeID })?.uri ?? b.linkURI
            guard !uri.isEmpty else { return nil }
            return ["port": b.port, "link_uri": uri, "enabled": true, "remark": b.remark]
        }
        sendAction("set_port_bindings", payload: ["bindings": items]) { [weak self] _ in
            self?.syncProviderPrefs()
        }
    }

    func nodeRemarkForPortBinding(_ b: GhostPortBindingConfig) -> String {
        if let n = nodes.first(where: { $0.id == b.nodeID }) {
            return n.remark
        }
        return b.remark.isEmpty ? "节点" : b.remark
    }

    // MARK: - Settings, Rules & Traffic

    private func saveNodeParamsLocally() {
        if let idx = nodes.firstIndex(where: { $0.id == selectedNodeID }) {
            var n = nodes[idx]
            n.transport = transportMode.rawValue
            n.hopRange = hopRangeText.trimmingCharacters(in: .whitespacesAndNewlines)
            n.upMbps = effectiveUpMbps
            n.downMbps = effectiveDownMbps
            if case .success(let updated) = GhostMobileBridge.updateLinkURI(
                uri: n.uri,
                transport: n.transport,
                hopRange: n.hopRange,
                upMbps: n.upMbps,
                downMbps: n.downMbps
            ) {
                n.uri = updated.uri
            }
            nodes[idx] = n
        }
    }

    func applySettings() {
        socksPortText = "\(effectiveSocksPort)"
        httpPortText = "\(effectiveHttpPort)"
        upMbpsText = "\(effectiveUpMbps)"
        downMbpsText = "\(effectiveDownMbps)"
        hopRangeText = hopRangeText.trimmingCharacters(in: .whitespacesAndNewlines)
        saveNodeParamsLocally()
        savePreferences()

        if let node = activeNode, (isConnected || isTransitioning) {
            let paramsPayload: [String: Any] = [
                "up_mbps": effectiveUpMbps,
                "down_mbps": effectiveDownMbps,
                "hop_range": hopRangeText
            ]
            sendAction("set_params", payload: paramsPayload) { _ in }
            sendAction("set_ports", payload: ["socks_port": effectiveSocksPort, "http_port": effectiveHttpPort]) { _ in }
            sendAction("set_custom_rules", payload: ["lines": parsedCustomRules]) { _ in }
            syncProviderPrefs()
            appendLocalLog("Applied settings in-place (ports=\(effectiveSocksPort)/\(effectiveHttpPort), hop=\(hopRangeText), rules=\(parsedCustomRules.count))")
            showToast("参数已保存并热应用生效")
        } else {
            showToast("参数已保存")
        }
    }

    func refreshTrafficStats() {
        guard !isLoadingTraffic else { return }
        isLoadingTraffic = true
        sendAction("traffic_stats", payload: [:]) { [weak self] result in
            guard let self = self else { return }
            self.isLoadingTraffic = false
            if case .success(let raw) = result,
               case .success(let snap) = GhostMobileBridge.decodeEnvelope(GhostTrafficStatsSnapshot.self, from: raw) {
                self.trafficStats = snap
            }
        }
    }

    func flushTrafficStats() {
        sendAction("traffic_flush", payload: [:]) { [weak self] result in
            guard let self = self else { return }
            if case .success(let raw) = result,
               case .success(let snap) = GhostMobileBridge.decodeEnvelope(GhostTrafficStatsSnapshot.self, from: raw) {
                self.trafficStats = snap
                self.showToast("流量统计已刷盘保存")
            }
        }
    }

    func resetTrafficStats() {
        sendAction("traffic_reset", payload: [:]) { [weak self] result in
            guard let self = self else { return }
            if case .success(let raw) = result,
               case .success(let snap) = GhostMobileBridge.decodeEnvelope(GhostTrafficStatsSnapshot.self, from: raw) {
                self.trafficStats = snap
                self.showToast("历史流量统计已清空")
            }
        }
    }

    func checkAppUpdate() {
        guard !isCheckingUpdate else { return }
        isCheckingUpdate = true
        let cur = GhostStatusSnapshot.bundleVersionLabel
        sendAction("check_update", payload: ["current_version": cur, "asset_name": "Kestrel-Duo-Unsigned.ipa"], timeout: 22.0) { [weak self] result in
            guard let self = self else { return }
            self.isCheckingUpdate = false
            switch result {
            case .success(let raw):
                switch GhostMobileBridge.decodeEnvelope(GhostUpdateCheckResult.self, from: raw) {
                case .success(let info):
                    self.updateInfo = info
                    if info.hasUpdate {
                        self.showToast("发现新版本: \(info.tagName)")
                    } else {
                        self.showToast("当前已是最新版本 (\(info.tagName))")
                    }
                case .failure(let err):
                    self.showToast("检查更新失败: \(err.localizedDescription)")
                }
            case .failure(let err):
                self.showToast("检查更新失败: \(err.localizedDescription)")
            }
        }
    }

    func clearLogs() {
        localLogs.removeAll()
        status.logs.removeAll()
        backend.clearLogs()
        showToast("日志已清空")
    }

    func updateRuleBundle() {
        guard !isUpdatingRules else { return }
        isUpdatingRules = true
        showToast("正在拉取最新 10万+ KSLR 规则库...")
        backend.updateRuleBundle(url: nil) { [weak self] result in
            Task { @MainActor in
                guard let self = self else { return }
                self.isUpdatingRules = false
                switch result {
                case .success(let stats):
                    self.ruleStats = stats
                    self.status.ruleStats = stats
                    self.appendLocalLog("Updated rule bundle: \(stats.builtinDomains) domains")
                    self.showToast("分流规则已更新：共 \(stats.builtinDomains) 条域名")
                case .failure(let err):
                    self.appendLocalLog("Rule update failed: \(err.localizedDescription)")
                    self.showToast(err.localizedDescription)
                }
            }
        }
    }

    func refreshDiagnostic() {
        backend.fetchDiagnostic { [weak self] text in
            Task { @MainActor in
                self?.diagnosticText = text
            }
        }
    }

    func buildShadowrocketURLString() -> String {
        let remark = activeNode?.remark ?? "Kestrel Local"
        return GhostMobileBridge.buildShadowrocketAddURL(socksPort: effectiveSocksPort, remark: remark)
    }

    func buildBypassRuleString() -> String {
        guard let host = activeNode?.host, !host.isEmpty else {
            return ""
        }
        return GhostMobileBridge.buildBypassRule(serverHost: host)
    }

    func showToast(_ message: String) {
        toastMessage = message
        toastClearTask?.cancel()
        let task = DispatchWorkItem { [weak self] in
            if self?.toastMessage == message {
                self?.toastMessage = ""
            }
        }
        toastClearTask = task
        DispatchQueue.main.asyncAfter(deadline: .now() + 2.8, execute: task)
    }

    var parsedCustomRules: [String] {
        customRulesText
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    func quickAddCustomRule(host: String, action: String) {
        let cleanHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            .lowercased()
        let act = action.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard !cleanHost.isEmpty, act == "DIRECT" || act == "PROXY" || act == "REJECT" else { return }

        let ruleLine: String
        var ipv4 = in_addr()
        var ipv6 = in6_addr()
        if cleanHost.withCString({ inet_pton(AF_INET, $0, &ipv4) }) == 1 {
            ruleLine = "IP-CIDR,\(cleanHost)/32,\(act)"
        } else if cleanHost.withCString({ inet_pton(AF_INET6, $0, &ipv6) }) == 1 {
            ruleLine = "IP-CIDR6,\(cleanHost)/128,\(act)"
        } else {
            ruleLine = "DOMAIN-SUFFIX,\(cleanHost),\(act)"
        }

        let ruleParts = ruleLine.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
        let targetType = ruleParts.first ?? ""
        let targetValue = ruleParts.count >= 2 ? ruleParts[1] : cleanHost
        var lines = parsedCustomRules.filter { existing in
            let parts = existing.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            return !(parts.count >= 2 && parts[0] == targetType && parts[1] == targetValue)
        }
        lines.insert(ruleLine, at: 0)
        customRulesText = lines.joined(separator: "\n")
        savePreferences()
        if isConnected || isTransitioning {
            sendAction("append_custom_rule", payload: ["rule": ruleLine]) { [weak self] _ in
                self?.syncProviderPrefs()
            }
        }
        showToast("已追加规则: \(ruleLine)")
    }

    // MARK: - Helpers & Persistence

    private func sendAction(
        _ action: String,
        payload: [String: Any],
        timeout: TimeInterval = 12.0,
        completion: @escaping (Result<String, Error>) -> Void
    ) {
        let jsonStr: String
        if let data = try? JSONSerialization.data(withJSONObject: payload),
           let s = String(data: data, encoding: .utf8) {
            jsonStr = s
        } else {
            jsonStr = "{}"
        }
        backend.invokeAction(action, payloadJSON: jsonStr, timeout: timeout) { result in
            Task { @MainActor in
                completion(result)
            }
        }
    }

    private func syncProviderPrefs() {
        guard let node = activeNode, (isConnected || isTransitioning) else { return }
        backend.syncProviderConfiguration(config: buildEngineConfig(for: node), node: node)
    }

    private func buildEngineConfig(for node: GhostNode) -> GhostEngineConfig {
        let nodeWires = nodes.map {
            GhostNodeWire(uri: $0.uri, group: $0.group.isEmpty ? nil : $0.group, monthlyQuotaGB: $0.monthlyQuotaGB > 0 ? $0.monthlyQuotaGB : nil)
        }
        let resWires: [GhostResidentialNodeWire] = residentialNodes.map { rn in
            let frontIdx = rn.frontNodeID.isEmpty ? -1 : (nodes.firstIndex(where: { $0.id == rn.frontNodeID }) ?? -1)
            return GhostResidentialNodeWire(
                id: rn.id,
                name: rn.displayName,
                protocolType: rn.protocolType,
                host: rn.host,
                port: rn.port,
                username: rn.username.isEmpty ? nil : rn.username,
                password: rn.password.isEmpty ? nil : rn.password,
                blockUDP: rn.blockUDP,
                frontNodeIdx: frontIdx
            )
        }
        let pbWires: [GhostPortBindingWire] = portBindings.compactMap { b in
            guard b.enabled, (1024...65535).contains(b.port) else { return nil }
            let uri = nodes.first(where: { $0.id == b.nodeID })?.uri ?? b.linkURI
            guard !uri.isEmpty else { return nil }
            return GhostPortBindingWire(port: b.port, linkURI: uri, enabled: true, remark: b.remark)
        }
        return GhostEngineConfig(
            linkURI: node.uri,
            nodes: nodeWires,
            nodeGroups: nodeGroups.isEmpty ? nil : nodeGroups,
            residentialNodes: resWires.isEmpty ? nil : resWires,
            activeResidential: activeResidentialID.isEmpty ? nil : activeResidentialID,
            socksPort: effectiveSocksPort,
            httpPort: effectiveHttpPort,
            routeMode: routeMode.rawValue,
            transport: transportMode.rawValue,
            hopRange: hopRangeText.trimmingCharacters(in: .whitespacesAndNewlines),
            upMbps: effectiveUpMbps,
            downMbps: effectiveDownMbps,
            asyncConnect: true,
            enableIPv6: enableIPv6,
            blockStunBypass: blockStunBypass,
            autoFailover: autoFailover,
            customRules: parsedCustomRules,
            chainProxy: nil,
            portBindings: pbWires
        )
    }

    private func bindBackend() {
        backend.onStateChange = { [weak self] in
            self?.syncFromBackendState()
        }
        backend.onStatusUpdate = { [weak self] snap in
            guard let self = self else { return }
            self.status = snap
            if snap.ruleStats.builtinDomains > 0 {
                self.ruleStats = snap.ruleStats
            }
            if snap.state == "connected" {
                self.errorBanner = ""
                // Auto-sync rotated server SNI into persisted ksl4:// URI.
                if !snap.sni.isEmpty,
                   let active = self.activeNode,
                   active.verify == "spki",
                   active.host == snap.nodeHost,
                   active.port == snap.nodePort,
                   active.sni != snap.sni {
                    self.persistRotatedSNI(snap.sni)
                }
                // Sync active node selection when AutoFailover switches nodes inside extension.
                if self.autoFailover && !self.isSwitchingNode && !snap.nodeHost.isEmpty {
                    if let active = self.activeNode,
                       (active.host != snap.nodeHost || active.port != snap.nodePort),
                       let matched = self.nodes.first(where: { $0.host == snap.nodeHost && $0.port == snap.nodePort }) {
                        self.selectedNodeID = matched.id
                        self.beginProgrammaticSync {
                            self.transportMode = GhostTransportMode(fromRaw: matched.transport)
                            self.hopRangeText = matched.hopRange
                            self.upMbpsText = "\(matched.upMbps)"
                            self.downMbpsText = "\(matched.downMbps)"
                        }
                        self.savePreferences()
                    }
                }
            } else if !snap.lastErr.isEmpty {
                self.errorBanner = snap.lastErr
            }
            self.syncFromBackendState()
        }
        backend.onErrorReport = { [weak self] report in
            guard let self = self else { return }
            self.tunnelErrorReport = report
            self.errorBanner = "[\(report.domain) Code=\(report.code)] \(report.message)"
            self.appendLocalLog("ERROR [\(report.domain):\(report.code)] \(report.message)")
        }
        backend.onLogMessage = { [weak self] line in
            self?.appendLocalLog(line)
        }
    }

    private func syncFromBackendState() {
        isConnected = backend.isConnected
        isTransitioning = backend.isTransitioning
        backendStateLabel = backend.backendStateLabel
        detectedExtensionBundleID = backend.detectedExtensionBundleID
        keepAliveActive = backend.keepAliveActive
    }

    private func appendLocalLog(_ msg: String) {
        let df = DateFormatter()
        df.dateFormat = "HH:mm:ss"
        let entry = GhostLogEntry(time: df.string(from: Date()), message: msg)
        localLogs.append(entry)
        if localLogs.count > 120 {
            localLogs.removeFirst(localLogs.count - 120)
        }
    }

    private func loadPreferences() {
        if let data = defaults.data(forKey: storageKeyNodes),
           let decoded = try? JSONDecoder().decode([GhostNode].self, from: data) {
            nodes = decoded
        }
        if let groups = defaults.stringArray(forKey: storageKeyNodeGroups) {
            nodeGroups = groups.filter { !$0.isEmpty && $0 != "全部" && $0 != "家宽" }
        }
        selectedNodeID = defaults.string(forKey: storageKeySelectedID) ?? nodes.first?.id ?? ""
        if let resData = defaults.data(forKey: storageKeyResidentialNodes),
           let decodedRes = try? JSONDecoder().decode([GhostResidentialNode].self, from: resData) {
            residentialNodes = decodedRes
        }
        activeResidentialID = defaults.string(forKey: storageKeyActiveResidential) ?? ""
        // Seamless one-time migration from legacy single chainProxy config.
        if residentialNodes.isEmpty,
           let cpData = defaults.data(forKey: storageKeyChainProxyLegacy),
           let cp = try? JSONDecoder().decode(GhostChainProxyConfig.self, from: cpData),
           !cp.host.isEmpty, cp.port > 0 {
            let migrated = GhostResidentialNode(
                id: "res-migrated-1",
                name: cp.remark.isEmpty ? "\(cp.host):\(cp.port)" : cp.remark,
                protocolType: cp.protocolType == "http" ? "http" : "socks5",
                host: cp.host,
                port: cp.port,
                username: cp.username,
                password: cp.password,
                blockUDP: true,
                frontNodeID: ""
            )
            residentialNodes = [migrated]
            if cp.enabled {
                activeResidentialID = migrated.id
            }
        }
        if !activeResidentialID.isEmpty && !residentialNodes.contains(where: { $0.id == activeResidentialID }) {
            activeResidentialID = ""
        }
        if let rmRaw = defaults.string(forKey: storageKeyRouteMode),
           let rm = GhostRouteMode(rawValue: rmRaw) {
            routeMode = rm
        }
        if let active = nodes.first(where: { $0.id == selectedNodeID }) ?? nodes.first {
            transportMode = GhostTransportMode(fromRaw: active.transport)
            hopRangeText = active.hopRange
            upMbpsText = "\(active.upMbps)"
            downMbpsText = "\(active.downMbps)"
        } else {
            if let tmRaw = defaults.string(forKey: storageKeyTransport) {
                transportMode = GhostTransportMode(fromRaw: tmRaw)
            }
            hopRangeText = defaults.string(forKey: storageKeyHopRange) ?? ""
            if defaults.object(forKey: storageKeyUpMbps) != nil {
                upMbpsText = "\(defaults.integer(forKey: storageKeyUpMbps))"
            }
            if defaults.object(forKey: storageKeyDownMbps) != nil {
                downMbpsText = "\(defaults.integer(forKey: storageKeyDownMbps))"
            }
        }
        if defaults.object(forKey: storageKeySocksPort) != nil {
            let sp = defaults.integer(forKey: storageKeySocksPort)
            if sp > 0 { socksPortText = "\(sp)" }
        }
        if defaults.object(forKey: storageKeyHttpPort) != nil {
            let hp = defaults.integer(forKey: storageKeyHttpPort)
            if hp > 0 { httpPortText = "\(hp)" }
        }
        enableIPv6 = defaults.bool(forKey: storageKeyEnableIPv6)
        if defaults.object(forKey: storageKeyBlockStun) != nil {
            blockStunBypass = defaults.bool(forKey: storageKeyBlockStun)
        } else {
            blockStunBypass = true
        }
        autoFailover = defaults.bool(forKey: storageKeyAutoFailover)
        customRulesText = defaults.string(forKey: storageKeyCustomRules) ?? ""
        if let pbData = defaults.data(forKey: storageKeyPortBindings),
           let decodedPB = try? JSONDecoder().decode([GhostPortBindingConfig].self, from: pbData) {
            portBindings = decodedPB
        }
    }

    private func savePreferences() {
        if let encoded = try? JSONEncoder().encode(nodes) {
            defaults.set(encoded, forKey: storageKeyNodes)
        }
        defaults.set(nodeGroups, forKey: storageKeyNodeGroups)
        defaults.set(selectedNodeID, forKey: storageKeySelectedID)
        if let resEncoded = try? JSONEncoder().encode(residentialNodes) {
            defaults.set(resEncoded, forKey: storageKeyResidentialNodes)
        }
        defaults.set(activeResidentialID, forKey: storageKeyActiveResidential)
        defaults.set(routeMode.rawValue, forKey: storageKeyRouteMode)
        defaults.set(transportMode.rawValue, forKey: storageKeyTransport)
        defaults.set(hopRangeText, forKey: storageKeyHopRange)
        defaults.set(effectiveUpMbps, forKey: storageKeyUpMbps)
        defaults.set(effectiveDownMbps, forKey: storageKeyDownMbps)
        defaults.set(effectiveSocksPort, forKey: storageKeySocksPort)
        defaults.set(effectiveHttpPort, forKey: storageKeyHttpPort)
        defaults.set(enableIPv6, forKey: storageKeyEnableIPv6)
        defaults.set(blockStunBypass, forKey: storageKeyBlockStun)
        defaults.set(autoFailover, forKey: storageKeyAutoFailover)
        defaults.set(customRulesText, forKey: storageKeyCustomRules)
        if let pbEncoded = try? JSONEncoder().encode(portBindings) {
            defaults.set(pbEncoded, forKey: storageKeyPortBindings)
        }
    }
}
