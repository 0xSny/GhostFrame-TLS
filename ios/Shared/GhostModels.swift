import Foundation
import Network

enum GhostEdition: String {
    case vpn
    case companion

    var title: String {
        switch self {
        case .vpn:
            return "Kestrel Duo"
        case .companion:
            return "Kestrel Air"
        }
    }

    var subtitle: String {
        switch self {
        case .vpn:
            return "系统级 NEPacketTunnel · 重签自适应 (零 App Group)"
        case .companion:
            return "单进程保活伴侣 · Shadowrocket 串联"
        }
    }
}

enum GhostRouteMode: String, CaseIterable, Codable, Identifiable {
    case rule = "rule"
    case global = "global"
    case core = "core"

    var id: String { rawValue }

    var label: String {
        switch self {
        case .rule: return "Rule 智能"
        case .global: return "Global 全局"
        case .core: return "Core 仅端口"
        }
    }
}

enum GhostTransportMode: String, CaseIterable, Codable, Identifiable {
    case rtc = "rtc"
    case tcp = "tcp"

    var id: String { rawValue }

    var label: String {
        switch self {
        case .rtc: return "UDP 优先"
        case .tcp: return "TCP 优先"
        }
    }

    init(fromRaw raw: String?) {
        let norm = (raw ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if norm == "tcp" || norm == "tcp_first" {
            self = .tcp
        } else {
            self = .rtc
        }
    }
}

struct GhostNode: Identifiable, Codable, Equatable {
    var id: String
    var remark: String
    var host: String
    var port: Int
    var sni: String
    var verify: String
    var transport: String
    var hopRange: String
    var upMbps: Int
    var downMbps: Int
    var uri: String
    var group: String = ""
    var monthlyQuotaGB: Double = 0

    enum CodingKeys: String, CodingKey {
        case id
        case remark
        case host
        case port
        case sni
        case verify
        case transport
        case hopRange = "hop_range"
        case upMbps = "up_mbps"
        case downMbps = "down_mbps"
        case uri
        case group
        case monthlyQuotaGB = "monthly_quota_gb"
    }

    init(
        id: String = UUID().uuidString,
        remark: String,
        host: String,
        port: Int,
        sni: String,
        verify: String,
        transport: String,
        hopRange: String,
        upMbps: Int,
        downMbps: Int,
        uri: String,
        group: String = "",
        monthlyQuotaGB: Double = 0
    ) {
        self.id = id
        self.remark = remark
        self.host = host
        self.port = port
        self.sni = sni
        self.verify = verify
        self.transport = transport
        self.hopRange = hopRange
        self.upMbps = upMbps
        self.downMbps = downMbps
        self.uri = uri
        self.group = group
        self.monthlyQuotaGB = monthlyQuotaGB
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = (try? c.decode(String.self, forKey: .id)) ?? UUID().uuidString
        self.host = (try? c.decode(String.self, forKey: .host)) ?? ""
        self.port = (try? c.decode(Int.self, forKey: .port)) ?? 443
        let rawRemark = (try? c.decode(String.self, forKey: .remark)) ?? ""
        self.remark = rawRemark.isEmpty ? "\(host):\(port)" : rawRemark
        self.sni = (try? c.decode(String.self, forKey: .sni)) ?? ""
        self.verify = (try? c.decode(String.self, forKey: .verify)) ?? "ca"
        self.transport = (try? c.decode(String.self, forKey: .transport)) ?? "rtc"
        self.hopRange = (try? c.decode(String.self, forKey: .hopRange)) ?? ""
        self.upMbps = (try? c.decode(Int.self, forKey: .upMbps)) ?? 0
        self.downMbps = (try? c.decode(Int.self, forKey: .downMbps)) ?? 0
        self.uri = (try? c.decode(String.self, forKey: .uri)) ?? ""
        self.group = (try? c.decode(String.self, forKey: .group)) ?? ""
        self.monthlyQuotaGB = (try? c.decode(Double.self, forKey: .monthlyQuotaGB)) ?? 0
    }
}

struct GhostNodeWire: Codable, Equatable {
    var uri: String
    var group: String? = nil
    var monthlyQuotaGB: Double? = nil

    enum CodingKeys: String, CodingKey {
        case uri
        case group
        case monthlyQuotaGB = "monthly_quota_gb"
    }
}

struct GhostChainProxyConfig: Codable, Equatable {
    var enabled: Bool = false
    var protocolType: String = "socks5"
    var host: String = ""
    var port: Int = 0
    var username: String = ""
    var password: String = ""
    var remark: String = ""

    enum CodingKeys: String, CodingKey {
        case enabled
        case protocolType = "protocol"
        case host
        case port
        case username
        case password
        case remark
    }
}

struct GhostResidentialNode: Identifiable, Codable, Equatable {
    var id: String = "res-" + UUID().uuidString.prefix(8)
    var name: String = ""
    var protocolType: String = "socks5"
    var host: String = ""
    var port: Int = 0
    var username: String = ""
    var password: String = ""
    var blockUDP: Bool = true
    var frontNodeID: String = "" // empty = follow current active node

    var displayName: String {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? "\(host):\(port)" : trimmed
    }

    var addressString: String {
        host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
    }

    func formattedURI() -> String {
        var comps = URLComponents()
        comps.scheme = protocolType.isEmpty ? "socks5" : protocolType
        comps.host = host
        comps.port = port
        if !username.isEmpty || !password.isEmpty {
            comps.user = username
            comps.password = password
        }
        if !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            comps.fragment = name.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return comps.string ?? "\(protocolType)://\(addressString)"
    }
}

struct GhostResidentialNodeWire: Codable, Equatable {
    var id: String
    var name: String
    var protocolType: String
    var host: String
    var port: Int
    var username: String?
    var password: String?
    var blockUDP: Bool?
    var frontNodeIdx: Int

    enum CodingKeys: String, CodingKey {
        case id
        case name
        case protocolType = "protocol"
        case host
        case port
        case username
        case password
        case blockUDP = "block_udp"
        case frontNodeIdx = "front_node_idx"
    }
}

struct GhostPortBindingConfig: Codable, Identifiable, Equatable {
    var id: Int { port }
    var port: Int
    var nodeID: String
    var linkURI: String
    var enabled: Bool = true
    var remark: String = ""
}

struct GhostPortBindingWire: Codable, Equatable {
    var port: Int
    var linkURI: String
    var enabled: Bool = true
    var remark: String = ""

    enum CodingKeys: String, CodingKey {
        case port
        case linkURI = "link_uri"
        case enabled
        case remark
    }
}

struct GhostPortBindingStatus: Codable, Identifiable, Equatable {
    var id: Int { port }
    var port: Int
    var nodeIndex: Int
    var nodeName: String
    var enabled: Bool
    var state: String
    var lastErr: String
    var rttMs: Int64
    var activeTransport: String
    var remark: String

    enum CodingKeys: String, CodingKey {
        case port
        case nodeIndex = "node_index"
        case nodeName = "node_name"
        case enabled
        case state
        case lastErr = "last_err"
        case rttMs = "rtt_ms"
        case activeTransport = "active_transport"
        case remark
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        port = (try? c.decode(Int.self, forKey: .port)) ?? 0
        nodeIndex = (try? c.decode(Int.self, forKey: .nodeIndex)) ?? 0
        nodeName = (try? c.decode(String.self, forKey: .nodeName)) ?? ""
        enabled = (try? c.decode(Bool.self, forKey: .enabled)) ?? false
        state = (try? c.decode(String.self, forKey: .state)) ?? "disconnected"
        lastErr = (try? c.decode(String.self, forKey: .lastErr)) ?? ""
        rttMs = (try? c.decode(Int64.self, forKey: .rttMs)) ?? 0
        activeTransport = (try? c.decode(String.self, forKey: .activeTransport)) ?? ""
        remark = (try? c.decode(String.self, forKey: .remark)) ?? ""
    }
}

struct GhostEngineConfig: Codable, Equatable {
    var linkURI: String
    var nodes: [GhostNodeWire]? = nil
    var nodeGroups: [String]? = nil
    var residentialNodes: [GhostResidentialNodeWire]? = nil
    var activeResidential: String? = nil
    var socksPort: Int
    var httpPort: Int
    var routeMode: String
    var transport: String
    var hopRange: String? = nil
    var upMbps: Int
    var downMbps: Int
    var asyncConnect: Bool = true
    var enableIPv6: Bool = false
    var blockStunBypass: Bool? = nil
    var autoFailover: Bool? = nil
    var customRules: [String] = []
    var chainProxy: GhostChainProxyConfig? = nil
    var portBindings: [GhostPortBindingWire]? = nil
    var mgmtToken: String? = nil

    enum CodingKeys: String, CodingKey {
        case linkURI = "link_uri"
        case nodes
        case nodeGroups = "node_groups"
        case residentialNodes = "residential_nodes"
        case activeResidential = "active_residential"
        case socksPort = "socks_port"
        case httpPort = "http_port"
        case routeMode = "route_mode"
        case transport
        case hopRange = "hop_range"
        case upMbps = "up_mbps"
        case downMbps = "down_mbps"
        case asyncConnect = "async_connect"
        case enableIPv6 = "enable_ipv6"
        case blockStunBypass = "block_stun_bypass"
        case autoFailover = "auto_failover"
        case customRules = "custom_rules"
        case chainProxy = "chain_proxy"
        case portBindings = "port_bindings"
        case mgmtToken = "mgmt_token"
    }

    init(
        linkURI: String,
        nodes: [GhostNodeWire]? = nil,
        nodeGroups: [String]? = nil,
        residentialNodes: [GhostResidentialNodeWire]? = nil,
        activeResidential: String? = nil,
        socksPort: Int,
        httpPort: Int,
        routeMode: String,
        transport: String,
        hopRange: String? = nil,
        upMbps: Int,
        downMbps: Int,
        asyncConnect: Bool = true,
        enableIPv6: Bool = false,
        blockStunBypass: Bool? = true,
        autoFailover: Bool? = false,
        customRules: [String] = [],
        chainProxy: GhostChainProxyConfig? = nil,
        portBindings: [GhostPortBindingWire]? = nil,
        mgmtToken: String? = nil
    ) {
        self.linkURI = linkURI
        self.nodes = nodes
        self.nodeGroups = nodeGroups
        self.residentialNodes = residentialNodes
        self.activeResidential = activeResidential
        self.socksPort = socksPort
        self.httpPort = httpPort
        self.routeMode = routeMode
        self.transport = transport
        self.hopRange = hopRange
        self.upMbps = upMbps
        self.downMbps = downMbps
        self.asyncConnect = asyncConnect
        self.enableIPv6 = enableIPv6
        self.blockStunBypass = blockStunBypass
        self.autoFailover = autoFailover
        self.customRules = customRules
        self.chainProxy = chainProxy
        self.portBindings = portBindings
        self.mgmtToken = mgmtToken
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        linkURI = (try? c.decode(String.self, forKey: .linkURI)) ?? ""
        nodes = try? c.decodeIfPresent([GhostNodeWire].self, forKey: .nodes)
        nodeGroups = try? c.decodeIfPresent([String].self, forKey: .nodeGroups)
        residentialNodes = try? c.decodeIfPresent([GhostResidentialNodeWire].self, forKey: .residentialNodes)
        activeResidential = try? c.decodeIfPresent(String.self, forKey: .activeResidential)
        socksPort = (try? c.decode(Int.self, forKey: .socksPort)) ?? 10808
        httpPort = (try? c.decode(Int.self, forKey: .httpPort)) ?? 10809
        routeMode = (try? c.decode(String.self, forKey: .routeMode)) ?? "rule"
        transport = (try? c.decode(String.self, forKey: .transport)) ?? "rtc"
        hopRange = try? c.decodeIfPresent(String.self, forKey: .hopRange)
        upMbps = (try? c.decode(Int.self, forKey: .upMbps)) ?? 0
        downMbps = (try? c.decode(Int.self, forKey: .downMbps)) ?? 0
        asyncConnect = (try? c.decode(Bool.self, forKey: .asyncConnect)) ?? true
        enableIPv6 = (try? c.decode(Bool.self, forKey: .enableIPv6)) ?? false
        blockStunBypass = try? c.decodeIfPresent(Bool.self, forKey: .blockStunBypass)
        autoFailover = try? c.decodeIfPresent(Bool.self, forKey: .autoFailover)
        customRules = (try? c.decode([String].self, forKey: .customRules)) ?? []
        chainProxy = try? c.decodeIfPresent(GhostChainProxyConfig.self, forKey: .chainProxy)
        portBindings = try? c.decodeIfPresent([GhostPortBindingWire].self, forKey: .portBindings)
        mgmtToken = try? c.decodeIfPresent(String.self, forKey: .mgmtToken)
    }

    func toJSONString() -> String {
        let encoder = JSONEncoder()
        guard let data = try? encoder.encode(self),
              let str = String(data: data, encoding: .utf8) else {
            return "{}"
        }
        return str
    }

    static func decode(from jsonString: String) -> GhostEngineConfig? {
        guard let data = jsonString.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(GhostEngineConfig.self, from: data)
    }
}

struct GhostLogEntry: Codable, Identifiable, Equatable {
    var id: String { "\(time)-\(message)" }
    var time: String
    var message: String
}

struct GhostTrafficPoint: Codable, Identifiable, Equatable {
    var id: Int64 { t }
    var t: Int64
    var up: UInt64
    var down: UInt64
}

struct GhostTrafficTotals: Codable, Equatable {
    var up: UInt64 = 0
    var down: UInt64 = 0
    var total: UInt64 = 0

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        up = (try? c.decode(UInt64.self, forKey: .up)) ?? 0
        down = (try? c.decode(UInt64.self, forKey: .down)) ?? 0
        total = (try? c.decode(UInt64.self, forKey: .total)) ?? (up + down)
    }
}

struct GhostTrafficOverview: Codable, Equatable {
    var today: GhostTrafficTotals = .init()
    var week: GhostTrafficTotals = .init()
    var month: GhostTrafficTotals = .init()
    var allTime: GhostTrafficTotals = .init()

    enum CodingKeys: String, CodingKey {
        case today
        case week
        case month
        case allTime = "all_time"
    }

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        today = (try? c.decode(GhostTrafficTotals.self, forKey: .today)) ?? .init()
        week = (try? c.decode(GhostTrafficTotals.self, forKey: .week)) ?? .init()
        month = (try? c.decode(GhostTrafficTotals.self, forKey: .month)) ?? .init()
        allTime = (try? c.decode(GhostTrafficTotals.self, forKey: .allTime)) ?? .init()
    }
}

struct GhostTrafficPeriodBucket: Codable, Identifiable, Equatable {
    var id: String { key }
    var key: String = ""
    var label: String = ""
    var up: UInt64 = 0
    var down: UInt64 = 0
    var total: UInt64 = 0
}

struct GhostTrafficNodeStat: Codable, Identifiable, Equatable {
    var id: String { key.isEmpty ? name : key }
    var key: String = ""
    var name: String = ""
    var up: UInt64 = 0
    var down: UInt64 = 0
    var total: UInt64 = 0
    var pct: Double = 0
}

struct GhostTrafficStatsSnapshot: Codable, Equatable {
    var today: GhostTrafficTotals = .init()
    var week: GhostTrafficTotals = .init()
    var month: GhostTrafficTotals = .init()
    var allTime: GhostTrafficTotals = .init()
    var daily: [GhostTrafficPeriodBucket] = []
    var weekly: [GhostTrafficPeriodBucket] = []
    var monthly: [GhostTrafficPeriodBucket] = []
    var nodesToday: [GhostTrafficNodeStat] = []
    var nodesWeek: [GhostTrafficNodeStat] = []
    var nodesMonth: [GhostTrafficNodeStat] = []
    var nodesAll: [GhostTrafficNodeStat] = []
    var pendingBytes: UInt64 = 0
    var lastFlushAt: String = ""

    enum CodingKeys: String, CodingKey {
        case today, week, month, daily, weekly, monthly
        case allTime = "all_time"
        case nodesToday = "nodes_today"
        case nodesWeek = "nodes_week"
        case nodesMonth = "nodes_month"
        case nodesAll = "nodes_all"
        case pendingBytes = "pending_bytes"
        case lastFlushAt = "last_flush_at"
    }

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        today = (try? c.decode(GhostTrafficTotals.self, forKey: .today)) ?? .init()
        week = (try? c.decode(GhostTrafficTotals.self, forKey: .week)) ?? .init()
        month = (try? c.decode(GhostTrafficTotals.self, forKey: .month)) ?? .init()
        allTime = (try? c.decode(GhostTrafficTotals.self, forKey: .allTime)) ?? .init()
        daily = (try? c.decode([GhostTrafficPeriodBucket].self, forKey: .daily)) ?? []
        weekly = (try? c.decode([GhostTrafficPeriodBucket].self, forKey: .weekly)) ?? []
        monthly = (try? c.decode([GhostTrafficPeriodBucket].self, forKey: .monthly)) ?? []
        nodesToday = (try? c.decode([GhostTrafficNodeStat].self, forKey: .nodesToday)) ?? []
        nodesWeek = (try? c.decode([GhostTrafficNodeStat].self, forKey: .nodesWeek)) ?? []
        nodesMonth = (try? c.decode([GhostTrafficNodeStat].self, forKey: .nodesMonth)) ?? []
        nodesAll = (try? c.decode([GhostTrafficNodeStat].self, forKey: .nodesAll)) ?? []
        pendingBytes = (try? c.decode(UInt64.self, forKey: .pendingBytes)) ?? 0
        lastFlushAt = (try? c.decode(String.self, forKey: .lastFlushAt)) ?? ""
    }
}

struct GhostNodeSummary: Codable, Identifiable, Equatable {
    var id: String { "\(host):\(port)-\(index)" }
    var index: Int = 0
    var name: String = ""
    var host: String = ""
    var port: Int = 0
    var sni: String = ""
    var sniRttMs: Int64 = 0
    var verify: String = ""
    var transport: String = ""
    var hopRange: String = ""
    var group: String = ""
    var monthlyQuotaGB: Double = 0
    var monthUsedBytes: UInt64 = 0

    enum CodingKeys: String, CodingKey {
        case index, name, host, port, sni, verify, transport, group
        case sniRttMs = "sni_rtt_ms"
        case hopRange = "hop_range"
        case monthlyQuotaGB = "monthly_quota_gb"
        case monthUsedBytes = "month_used_bytes"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        index = (try? c.decode(Int.self, forKey: .index)) ?? 0
        name = (try? c.decode(String.self, forKey: .name)) ?? ""
        host = (try? c.decode(String.self, forKey: .host)) ?? ""
        port = (try? c.decode(Int.self, forKey: .port)) ?? 0
        sni = (try? c.decode(String.self, forKey: .sni)) ?? ""
        sniRttMs = (try? c.decode(Int64.self, forKey: .sniRttMs)) ?? 0
        verify = (try? c.decode(String.self, forKey: .verify)) ?? ""
        transport = (try? c.decode(String.self, forKey: .transport)) ?? ""
        hopRange = (try? c.decode(String.self, forKey: .hopRange)) ?? ""
        group = (try? c.decode(String.self, forKey: .group)) ?? ""
        monthlyQuotaGB = (try? c.decode(Double.self, forKey: .monthlyQuotaGB)) ?? 0
        monthUsedBytes = (try? c.decode(UInt64.self, forKey: .monthUsedBytes)) ?? 0
    }
}

struct GhostDrainingNodeInfo: Codable, Identifiable, Equatable {
    var id: UInt64
    var nodeName: String
    var activeStreams: Int

    enum CodingKeys: String, CodingKey {
        case id
        case nodeName = "node_name"
        case activeStreams = "active_streams"
    }
}

struct GhostActiveStreamInfo: Codable, Identifiable, Equatable {
    var id: UInt64
    var source: String
    var target: String
    var action: String
    var app: String
    var startedAt: Int64
    var durationS: Int64
    var upBytes: UInt64
    var downBytes: UInt64

    enum CodingKeys: String, CodingKey {
        case id, source, target, action, app
        case startedAt = "started_at"
        case durationS = "duration_s"
        case upBytes = "up_bytes"
        case downBytes = "down_bytes"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = (try? c.decode(UInt64.self, forKey: .id)) ?? 0
        source = (try? c.decode(String.self, forKey: .source)) ?? ""
        target = (try? c.decode(String.self, forKey: .target)) ?? ""
        action = (try? c.decode(String.self, forKey: .action)) ?? ""
        app = (try? c.decode(String.self, forKey: .app)) ?? ""
        startedAt = (try? c.decode(Int64.self, forKey: .startedAt)) ?? 0
        durationS = (try? c.decode(Int64.self, forKey: .durationS)) ?? 0
        upBytes = (try? c.decode(UInt64.self, forKey: .upBytes)) ?? 0
        downBytes = (try? c.decode(UInt64.self, forKey: .downBytes)) ?? 0
    }
}

struct GhostTopUploadStat: Codable, Identifiable, Equatable {
    var id: String { target }
    var target: String
    var hits: UInt64
    var upBytes: UInt64
    var downBytes: UInt64
    var window10sUp: UInt64
    var highUpload: Bool

    enum CodingKeys: String, CodingKey {
        case target, hits
        case upBytes = "total_up"
        case downBytes = "total_down"
        case window10sUp = "window_10s_up"
        case highUpload = "high_upload"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        target = (try? c.decode(String.self, forKey: .target)) ?? ""
        hits = (try? c.decode(UInt64.self, forKey: .hits)) ?? 0
        upBytes = (try? c.decode(UInt64.self, forKey: .upBytes)) ?? 0
        downBytes = (try? c.decode(UInt64.self, forKey: .downBytes)) ?? 0
        window10sUp = (try? c.decode(UInt64.self, forKey: .window10sUp)) ?? 0
        highUpload = (try? c.decode(Bool.self, forKey: .highUpload)) ?? false
    }
}

struct GhostNodePingResult: Codable, Equatable {
    var index: Int = 0
    var rttMs: Int64 = -1
    var transport: String = ""
    var error: String = ""

    var ok: Bool { rttMs > 0 && error.isEmpty }

    enum CodingKeys: String, CodingKey {
        case index
        case rttMs = "rtt_ms"
        case transport
        case error
    }

    init(index: Int = 0, rttMs: Int64 = -1, transport: String = "", error: String = "") {
        self.index = index
        self.rttMs = rttMs
        self.transport = transport
        self.error = error
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        index = (try? c.decode(Int.self, forKey: .index)) ?? 0
        rttMs = (try? c.decode(Int64.self, forKey: .rttMs)) ?? -1
        transport = (try? c.decode(String.self, forKey: .transport)) ?? ""
        error = (try? c.decode(String.self, forKey: .error)) ?? ""
    }
}

struct GhostRotateSNIResult: Codable, Equatable {
    var oldSNI: String = ""
    var sni: String = ""
    var sniRttMs: Int64 = 0

    enum CodingKeys: String, CodingKey {
        case oldSNI = "old_sni"
        case sni
        case sniRttMs = "sni_rtt_ms"
    }
}

struct GhostResidentialPingResult: Codable, Equatable {
    var id: String = ""
    var ok: Bool = false
    var rttMs: Int64 = -1
    var error: String = ""

    enum CodingKeys: String, CodingKey {
        case id, ok, error
        case rttMs = "rtt_ms"
    }

    init(id: String = "", ok: Bool = false, rttMs: Int64 = -1, error: String = "") {
        self.id = id
        self.ok = ok
        self.rttMs = rttMs
        self.error = error
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = (try? c.decode(String.self, forKey: .id)) ?? ""
        ok = (try? c.decode(Bool.self, forKey: .ok)) ?? false
        rttMs = (try? c.decode(Int64.self, forKey: .rttMs)) ?? -1
        error = (try? c.decode(String.self, forKey: .error)) ?? ""
    }
}

struct GhostIPSourceResult: Codable, Identifiable, Equatable {
    var id: String { source }
    var source: String = ""
    var ok: Bool = false
    var latencyMs: Int64 = 0
    var riskScore: Int = -1
    var riskLevel: String = ""
    var countryCode: String = ""
    var city: String = ""
    var isp: String = ""
    var summary: String = ""
    var error: String = ""

    enum CodingKeys: String, CodingKey {
        case source, ok, city, isp, summary, error
        case latencyMs = "latency_ms"
        case riskScore = "risk_score"
        case riskLevel = "risk_level"
        case countryCode = "country_code"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        source = (try? c.decode(String.self, forKey: .source)) ?? ""
        ok = (try? c.decode(Bool.self, forKey: .ok)) ?? false
        latencyMs = (try? c.decode(Int64.self, forKey: .latencyMs)) ?? 0
        riskScore = (try? c.decode(Int.self, forKey: .riskScore)) ?? -1
        riskLevel = (try? c.decode(String.self, forKey: .riskLevel)) ?? ""
        countryCode = (try? c.decode(String.self, forKey: .countryCode)) ?? ""
        city = (try? c.decode(String.self, forKey: .city)) ?? ""
        isp = (try? c.decode(String.self, forKey: .isp)) ?? ""
        summary = (try? c.decode(String.self, forKey: .summary)) ?? ""
        error = (try? c.decode(String.self, forKey: .error)) ?? ""
    }
}

struct GhostResidentialCheckResult: Codable, Identifiable, Equatable {
    var id: String = ""
    var ok: Bool = false
    var rttMs: Int64 = -1
    var exitIP: String = ""
    var countryCode: String = ""
    var region: String = ""
    var city: String = ""
    var timezone: String = ""
    var isp: String = ""
    var org: String = ""
    var asInfo: String = ""
    var hostname: String = ""
    var rdnsType: String = ""
    var hosting: Bool = false
    var proxy: Bool = false
    var vpn: Bool = false
    var tor: Bool = false
    var mobile: Bool = false
    var geoConsistent: Bool = true
    var geoCountries: [String] = []
    var sharedDevicesIP: Int = -1
    var blacklistsHit: [String] = []
    var blacklistsChecked: Int = 0
    var cleanSourceCount: Int = 0
    var totalRiskSources: Int = 0
    var compositeScore: Int = -1
    var verdict: String = ""
    var ipType: String = ""
    var fraudScore: Int = -1
    var risk: String = ""
    var sources: [GhostIPSourceResult] = []
    var checkedAt: String = ""
    var error: String = ""

    enum CodingKeys: String, CodingKey {
        case id, ok, region, city, timezone, isp, org, hostname, hosting, proxy, vpn, tor, mobile, verdict, risk, sources, error
        case rttMs = "rtt_ms"
        case exitIP = "exit_ip"
        case countryCode = "country_code"
        case asInfo = "as"
        case rdnsType = "rdns_type"
        case geoConsistent = "geo_consistent"
        case geoCountries = "geo_countries"
        case sharedDevicesIP = "shared_devices_ip"
        case blacklistsHit = "blacklists_hit"
        case blacklistsChecked = "blacklists_checked"
        case cleanSourceCount = "clean_source_count"
        case totalRiskSources = "total_risk_sources"
        case compositeScore = "composite_score"
        case ipType = "ip_type"
        case fraudScore = "fraud_score"
        case checkedAt = "checked_at"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = (try? c.decode(String.self, forKey: .id)) ?? ""
        ok = (try? c.decode(Bool.self, forKey: .ok)) ?? false
        rttMs = (try? c.decode(Int64.self, forKey: .rttMs)) ?? -1
        exitIP = (try? c.decode(String.self, forKey: .exitIP)) ?? ""
        countryCode = (try? c.decode(String.self, forKey: .countryCode)) ?? ""
        region = (try? c.decode(String.self, forKey: .region)) ?? ""
        city = (try? c.decode(String.self, forKey: .city)) ?? ""
        timezone = (try? c.decode(String.self, forKey: .timezone)) ?? ""
        isp = (try? c.decode(String.self, forKey: .isp)) ?? ""
        org = (try? c.decode(String.self, forKey: .org)) ?? ""
        asInfo = (try? c.decode(String.self, forKey: .asInfo)) ?? ""
        hostname = (try? c.decode(String.self, forKey: .hostname)) ?? ""
        rdnsType = (try? c.decode(String.self, forKey: .rdnsType)) ?? ""
        hosting = (try? c.decode(Bool.self, forKey: .hosting)) ?? false
        proxy = (try? c.decode(Bool.self, forKey: .proxy)) ?? false
        vpn = (try? c.decode(Bool.self, forKey: .vpn)) ?? false
        tor = (try? c.decode(Bool.self, forKey: .tor)) ?? false
        mobile = (try? c.decode(Bool.self, forKey: .mobile)) ?? false
        geoConsistent = (try? c.decode(Bool.self, forKey: .geoConsistent)) ?? true
        geoCountries = (try? c.decode([String].self, forKey: .geoCountries)) ?? []
        sharedDevicesIP = (try? c.decode(Int.self, forKey: .sharedDevicesIP)) ?? -1
        blacklistsHit = (try? c.decode([String].self, forKey: .blacklistsHit)) ?? []
        blacklistsChecked = (try? c.decode(Int.self, forKey: .blacklistsChecked)) ?? 0
        cleanSourceCount = (try? c.decode(Int.self, forKey: .cleanSourceCount)) ?? 0
        totalRiskSources = (try? c.decode(Int.self, forKey: .totalRiskSources)) ?? 0
        compositeScore = (try? c.decode(Int.self, forKey: .compositeScore)) ?? -1
        verdict = (try? c.decode(String.self, forKey: .verdict)) ?? ""
        ipType = (try? c.decode(String.self, forKey: .ipType)) ?? ""
        fraudScore = (try? c.decode(Int.self, forKey: .fraudScore)) ?? -1
        risk = (try? c.decode(String.self, forKey: .risk)) ?? ""
        sources = (try? c.decode([GhostIPSourceResult].self, forKey: .sources)) ?? []
        checkedAt = (try? c.decode(String.self, forKey: .checkedAt)) ?? ""
        error = (try? c.decode(String.self, forKey: .error)) ?? ""
    }
}

struct GhostUpdateCheckResult: Codable, Equatable {
    var tagName: String = ""
    var currentVersion: String = ""
    var hasUpdate: Bool = false
    var assetName: String = ""
    var assetSize: Int64 = 0
    var binaryURL: String = ""
    var releaseURL: String = ""
    var publishedAt: String = ""
    var releaseNotes: String = ""
    var omniSignSourceURL: String = "https://github.com/0xSny/Ghost/releases/latest/download/source.json"

    enum CodingKeys: String, CodingKey {
        case tagName = "tag_name"
        case currentVersion = "current_version"
        case hasUpdate = "has_update"
        case assetName = "asset_name"
        case assetSize = "asset_size"
        case binaryURL = "binary_url"
        case releaseURL = "release_url"
        case publishedAt = "published_at"
        case releaseNotes = "release_notes"
        case omniSignSourceURL = "omnisign_source_url"
    }

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        tagName = (try? c.decode(String.self, forKey: .tagName)) ?? ""
        currentVersion = (try? c.decode(String.self, forKey: .currentVersion)) ?? ""
        hasUpdate = (try? c.decode(Bool.self, forKey: .hasUpdate)) ?? false
        assetName = (try? c.decode(String.self, forKey: .assetName)) ?? ""
        assetSize = (try? c.decode(Int64.self, forKey: .assetSize)) ?? 0
        binaryURL = (try? c.decode(String.self, forKey: .binaryURL)) ?? ""
        releaseURL = (try? c.decode(String.self, forKey: .releaseURL)) ?? ""
        publishedAt = (try? c.decode(String.self, forKey: .publishedAt)) ?? ""
        releaseNotes = (try? c.decode(String.self, forKey: .releaseNotes)) ?? ""
        omniSignSourceURL = (try? c.decode(String.self, forKey: .omniSignSourceURL)) ?? "https://github.com/0xSny/Ghost/releases/latest/download/source.json"
    }
}

struct GhostRecentRoute: Codable, Identifiable, Equatable {
    var id: String { "\(time)-\(target)-\(action)-\(reason)" }
    var time: String
    var target: String
    var host: String
    var action: String
    var reason: String
}

struct GhostRuleStats: Codable, Equatable {
    var rulesetVersion: String = "v4.3-KSLR100K"
    var builtinDomains: Int = 0
    var builtinCidrs: Int = 0
    var customRules: Int = 0
    var directHits: UInt64 = 0
    var proxyHits: UInt64 = 0
    var rejectHits: UInt64 = 0
    var rulesSource: String = "embedded"

    enum CodingKeys: String, CodingKey {
        case rulesetVersion = "ruleset_version"
        case builtinDomains = "builtin_domains"
        case builtinCidrs = "builtin_cidrs"
        case customRules = "custom_rules"
        case directHits = "direct_hits"
        case proxyHits = "proxy_hits"
        case rejectHits = "reject_hits"
        case rulesSource = "rules_source"
    }

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        rulesetVersion = (try? c.decode(String.self, forKey: .rulesetVersion)) ?? rulesetVersion
        builtinDomains = (try? c.decode(Int.self, forKey: .builtinDomains)) ?? 0
        builtinCidrs = (try? c.decode(Int.self, forKey: .builtinCidrs)) ?? 0
        customRules = (try? c.decode(Int.self, forKey: .customRules)) ?? 0
        directHits = (try? c.decode(UInt64.self, forKey: .directHits)) ?? 0
        proxyHits = (try? c.decode(UInt64.self, forKey: .proxyHits)) ?? 0
        rejectHits = (try? c.decode(UInt64.self, forKey: .rejectHits)) ?? 0
        rulesSource = (try? c.decode(String.self, forKey: .rulesSource)) ?? "embedded"
    }
}

struct GhostStatusSnapshot: Codable, Equatable {
    var version: String
    var state: String
    var lastErr: String
    var activeTransport: String
    var transportPref: String
    var routeMode: String
    var verifyMode: String
    var hopRange: String
    var rtcPort: Int
    var rtcPorts: [Int]
    var hopCount: UInt64
    var hopState: String
    var rekeyCount: UInt64
    var srttMs: Int64
    var minRttMs: Int64
    var fecRecovered: UInt64
    var lossPct: Double
    var pacingMbps: Double
    var upMbps: Int
    var downMbps: Int
    var activeConns: Int
    var activeStreams: Int
    var pingMs: Int64
    var upBps: UInt64
    var downBps: UInt64
    var totalUp: UInt64
    var totalDown: UInt64
    var history: [GhostTrafficPoint]
    var socksAddr: String
    var httpAddr: String
    var nodeName: String
    var nodeHost: String
    var nodePort: Int
    var sni: String
    var sniRttMs: Int64
    var sniRotating: Bool
    var autoFailover: Bool
    var blockStunBypass: Bool
    var qosDegraded: Bool
    var drainingNodes: [GhostDrainingNodeInfo]
    var nodeGroups: [String]
    var activeResidential: String
    var chainActive: Bool
    var chainSummary: String
    var chainProxyUdpBlocked: UInt64
    var nodes: [GhostNodeSummary]
    var trafficOverview: GhostTrafficOverview
    var liveStreams: [GhostActiveStreamInfo]
    var topUploads: [GhostTopUploadStat]
    var isTunnelExt: Bool
    var enableIPv6: Bool
    var lowMemMode: Bool
    var netbindEnabled: Bool
    var physicalIface: String
    var memAllocMB: Double
    var memSysMB: Double
    var logs: [GhostLogEntry]
    var customRules: [String]
    var recentRoutes: [GhostRecentRoute]
    var ruleStats: GhostRuleStats
    var portBindings: [GhostPortBindingStatus]

    static let empty = GhostStatusSnapshot()

    static var bundleVersionLabel: String {
        let short = (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if !short.isEmpty {
            return short.hasPrefix("v") ? short : "v\(short)"
        }
        return "v4.2.33"
    }

    init() {
        version = Self.bundleVersionLabel
        state = "disconnected"
        lastErr = ""
        activeTransport = ""
        transportPref = "rtc"
        routeMode = "rule"
        verifyMode = ""
        hopRange = ""
        rtcPort = 0
        rtcPorts = []
        hopCount = 0
        hopState = ""
        rekeyCount = 0
        srttMs = 0
        minRttMs = 0
        fecRecovered = 0
        lossPct = 0
        pacingMbps = 0
        upMbps = 0
        downMbps = 0
        activeConns = 0
        activeStreams = 0
        pingMs = 0
        upBps = 0
        downBps = 0
        totalUp = 0
        totalDown = 0
        history = []
        socksAddr = "127.0.0.1:10808"
        httpAddr = "127.0.0.1:10809"
        nodeName = ""
        nodeHost = ""
        nodePort = 0
        sni = ""
        sniRttMs = 0
        sniRotating = false
        autoFailover = false
        blockStunBypass = true
        qosDegraded = false
        drainingNodes = []
        nodeGroups = []
        activeResidential = ""
        chainActive = false
        chainSummary = ""
        chainProxyUdpBlocked = 0
        nodes = []
        trafficOverview = GhostTrafficOverview()
        liveStreams = []
        topUploads = []
        isTunnelExt = false
        enableIPv6 = false
        lowMemMode = false
        netbindEnabled = false
        physicalIface = ""
        memAllocMB = 0
        memSysMB = 0
        logs = []
        customRules = []
        recentRoutes = []
        ruleStats = GhostRuleStats()
        portBindings = []
    }

    enum CodingKeys: String, CodingKey {
        case version
        case state
        case lastErr = "last_err"
        case activeTransport = "active_transport"
        case transportPref = "transport_pref"
        case routeMode = "route_mode"
        case verifyMode = "verify_mode"
        case hopRange = "hop_range"
        case rtcPort = "rtc_port"
        case rtcPorts = "rtc_ports"
        case hopCount = "hop_count"
        case hopState = "hop_state"
        case rekeyCount = "rekey_count"
        case srttMs = "srtt_ms"
        case minRttMs = "min_rtt_ms"
        case fecRecovered = "fec_recovered"
        case lossPct = "loss_pct"
        case pacingMbps = "pacing_mbps"
        case upMbps = "up_mbps"
        case downMbps = "down_mbps"
        case activeConns = "active_conns"
        case activeStreams = "active_streams"
        case pingMs = "ping_ms"
        case upBps = "up_bps"
        case downBps = "down_bps"
        case totalUp = "total_up"
        case totalDown = "total_down"
        case history
        case socksAddr = "socks_addr"
        case httpAddr = "http_addr"
        case nodeName = "node_name"
        case nodeHost = "node_host"
        case nodePort = "node_port"
        case sni = "sni"
        case sniRttMs = "sni_rtt_ms"
        case sniRotating = "sni_rotating"
        case autoFailover = "auto_failover"
        case blockStunBypass = "block_stun_bypass"
        case qosDegraded = "qos_degraded"
        case drainingNodes = "draining_nodes"
        case nodeGroups = "node_groups"
        case activeResidential = "active_residential"
        case chainActive = "chain_active"
        case chainSummary = "chain_summary"
        case chainProxyUdpBlocked = "chain_proxy_udp_blocked"
        case nodes
        case trafficOverview = "traffic_overview"
        case liveStreams = "live_streams"
        case topUploads = "top_uploads"
        case isTunnelExt = "is_tunnel_ext"
        case enableIPv6 = "enable_ipv6"
        case lowMemMode = "low_mem_mode"
        case netbindEnabled = "netbind_enabled"
        case physicalIface = "physical_iface"
        case memAllocMB = "mem_alloc_mb"
        case memSysMB = "mem_sys_mb"
        case logs
        case customRules = "custom_rules"
        case recentRoutes = "recent_routes"
        case ruleStats = "rule_stats"
        case portBindings = "port_bindings"
    }

    init(from decoder: Decoder) throws {
        self.init()
        let c = try decoder.container(keyedBy: CodingKeys.self)
        version = (try? c.decode(String.self, forKey: .version)) ?? version
        state = (try? c.decode(String.self, forKey: .state)) ?? state
        lastErr = (try? c.decode(String.self, forKey: .lastErr)) ?? ""
        activeTransport = (try? c.decode(String.self, forKey: .activeTransport)) ?? ""
        transportPref = (try? c.decode(String.self, forKey: .transportPref)) ?? "rtc"
        routeMode = (try? c.decode(String.self, forKey: .routeMode)) ?? "rule"
        verifyMode = (try? c.decode(String.self, forKey: .verifyMode)) ?? ""
        hopRange = (try? c.decode(String.self, forKey: .hopRange)) ?? ""
        rtcPort = (try? c.decode(Int.self, forKey: .rtcPort)) ?? 0
        rtcPorts = (try? c.decode([Int].self, forKey: .rtcPorts)) ?? []
        hopCount = (try? c.decode(UInt64.self, forKey: .hopCount)) ?? 0
        hopState = (try? c.decode(String.self, forKey: .hopState)) ?? ""
        rekeyCount = (try? c.decode(UInt64.self, forKey: .rekeyCount)) ?? 0
        srttMs = (try? c.decode(Int64.self, forKey: .srttMs)) ?? 0
        minRttMs = (try? c.decode(Int64.self, forKey: .minRttMs)) ?? 0
        fecRecovered = (try? c.decode(UInt64.self, forKey: .fecRecovered)) ?? 0
        lossPct = (try? c.decode(Double.self, forKey: .lossPct)) ?? 0
        pacingMbps = (try? c.decode(Double.self, forKey: .pacingMbps)) ?? 0
        upMbps = (try? c.decode(Int.self, forKey: .upMbps)) ?? 0
        downMbps = (try? c.decode(Int.self, forKey: .downMbps)) ?? 0
        activeConns = (try? c.decode(Int.self, forKey: .activeConns)) ?? 0
        activeStreams = (try? c.decode(Int.self, forKey: .activeStreams)) ?? 0
        pingMs = (try? c.decode(Int64.self, forKey: .pingMs)) ?? 0
        upBps = (try? c.decode(UInt64.self, forKey: .upBps)) ?? 0
        downBps = (try? c.decode(UInt64.self, forKey: .downBps)) ?? 0
        totalUp = (try? c.decode(UInt64.self, forKey: .totalUp)) ?? 0
        totalDown = (try? c.decode(UInt64.self, forKey: .totalDown)) ?? 0
        history = (try? c.decode([GhostTrafficPoint].self, forKey: .history)) ?? []
        socksAddr = (try? c.decode(String.self, forKey: .socksAddr)) ?? socksAddr
        httpAddr = (try? c.decode(String.self, forKey: .httpAddr)) ?? httpAddr
        nodeName = (try? c.decode(String.self, forKey: .nodeName)) ?? ""
        nodeHost = (try? c.decode(String.self, forKey: .nodeHost)) ?? ""
        nodePort = (try? c.decode(Int.self, forKey: .nodePort)) ?? 0
        sni = (try? c.decode(String.self, forKey: .sni)) ?? ""
        sniRttMs = (try? c.decode(Int64.self, forKey: .sniRttMs)) ?? 0
        sniRotating = (try? c.decode(Bool.self, forKey: .sniRotating)) ?? false
        autoFailover = (try? c.decode(Bool.self, forKey: .autoFailover)) ?? false
        blockStunBypass = (try? c.decode(Bool.self, forKey: .blockStunBypass)) ?? true
        qosDegraded = (try? c.decode(Bool.self, forKey: .qosDegraded)) ?? false
        drainingNodes = (try? c.decode([GhostDrainingNodeInfo].self, forKey: .drainingNodes)) ?? []
        nodeGroups = (try? c.decode([String].self, forKey: .nodeGroups)) ?? []
        activeResidential = (try? c.decode(String.self, forKey: .activeResidential)) ?? ""
        chainActive = (try? c.decode(Bool.self, forKey: .chainActive)) ?? false
        chainSummary = (try? c.decode(String.self, forKey: .chainSummary)) ?? ""
        chainProxyUdpBlocked = (try? c.decode(UInt64.self, forKey: .chainProxyUdpBlocked)) ?? 0
        nodes = (try? c.decode([GhostNodeSummary].self, forKey: .nodes)) ?? []
        trafficOverview = (try? c.decode(GhostTrafficOverview.self, forKey: .trafficOverview)) ?? GhostTrafficOverview()
        liveStreams = (try? c.decode([GhostActiveStreamInfo].self, forKey: .liveStreams)) ?? []
        topUploads = (try? c.decode([GhostTopUploadStat].self, forKey: .topUploads)) ?? []
        isTunnelExt = (try? c.decode(Bool.self, forKey: .isTunnelExt)) ?? false
        enableIPv6 = (try? c.decode(Bool.self, forKey: .enableIPv6)) ?? false
        lowMemMode = (try? c.decode(Bool.self, forKey: .lowMemMode)) ?? false
        netbindEnabled = (try? c.decode(Bool.self, forKey: .netbindEnabled)) ?? false
        physicalIface = (try? c.decode(String.self, forKey: .physicalIface)) ?? ""
        memAllocMB = (try? c.decode(Double.self, forKey: .memAllocMB)) ?? 0
        memSysMB = (try? c.decode(Double.self, forKey: .memSysMB)) ?? 0
        logs = (try? c.decode([GhostLogEntry].self, forKey: .logs)) ?? []
        customRules = (try? c.decode([String].self, forKey: .customRules)) ?? []
        recentRoutes = (try? c.decode([GhostRecentRoute].self, forKey: .recentRoutes)) ?? []
        ruleStats = (try? c.decode(GhostRuleStats.self, forKey: .ruleStats)) ?? GhostRuleStats()
        portBindings = (try? c.decode([GhostPortBindingStatus].self, forKey: .portBindings)) ?? []
    }
}

struct TunnelIPCRequest: Codable {
    var action: String
    var subAction: String?
    var configJSON: String?
    var iface: String?
}

struct TunnelIPCResponse: Codable {
    var ok: Bool
    var payload: String?
    var error: String?
}

struct GhostTunnelErrorReport: Identifiable, Equatable {
    let id = UUID()
    let title: String
    let domain: String
    let code: Int
    let message: String
    let mainBundleID: String
    let extensionBundleID: String
    let hint: String
}

enum GhostNetworkHelper {
    private static let excludedPrefixes = [
        "lo", "utun", "ipsec", "ppp", "awdl", "llw", "bridge", "ap",
        "anpi", "xhc", "pktap", "stf", "gif", "feth", "vmenet"
    ]

    static func preferredPhysicalInterface(from path: NWPath) -> String {
        let candidates = path.availableInterfaces.filter { iface in
            let lower = iface.name.lowercased()
            return !excludedPrefixes.contains(where: { lower.hasPrefix($0) })
        }
        return candidates.first?.name ?? ""
    }

    static func appSupportDirectory(subdir: String) -> String {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        let dir = base.appendingPathComponent(subdir, isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.path
    }
}

enum GhostByteFormatter {
    static func formatRate(_ bps: UInt64) -> String {
        "\(formatBytes(bps))/s"
    }

    static func formatBytes(_ bytes: UInt64) -> String {
        let value = Double(bytes)
        if value < 1024 {
            return "\(bytes) B"
        }
        if value < 1024 * 1024 {
            return String(format: "%.1f KB", value / 1024.0)
        }
        if value < 1024 * 1024 * 1024 {
            return String(format: "%.2f MB", value / (1024.0 * 1024.0))
        }
        return String(format: "%.2f GB", value / (1024.0 * 1024.0 * 1024.0))
    }

    static func formatDuration(_ seconds: Int64) -> String {
        if seconds < 60 { return "\(max(0, seconds))s" }
        let m = seconds / 60
        let s = seconds % 60
        if m < 60 { return "\(m)m\(s)s" }
        let h = m / 60
        return "\(h)h\(m % 60)m"
    }
}
