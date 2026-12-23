import CoreImage.CIFilterBuiltins
import SwiftUI
import UIKit

private enum KestrelPalette {
    static let background = Color(red: 0.965, green: 0.969, blue: 0.980) // #F6F7FA
    static let card = Color.white                                       // #FFFFFF
    static let cardAlt = Color(red: 0.945, green: 0.961, blue: 0.976)    // #F1F5F9
    static let border = Color(red: 0.886, green: 0.910, blue: 0.941)     // #E2E8F0
    static let brand = Color(red: 0.008, green: 0.518, blue: 0.780)      // #0284C7
    static let emerald = Color(red: 0.020, green: 0.588, blue: 0.412)    // #059669
    static let amber = Color(red: 0.851, green: 0.467, blue: 0.024)      // #D97706
    static let crimson = Color(red: 0.863, green: 0.149, blue: 0.149)    // #DC2626
    static let textPrimary = Color(red: 0.059, green: 0.090, blue: 0.165)// #0F172A
    static let textSecondary = Color(red: 0.392, green: 0.455, blue: 0.545)// #64748B
}

private enum ConsoleMainTab: Hashable {
    case console
    case nodes
    case routingAndLogs
    case settings
}

private enum RouteLogSegment: Int, CaseIterable {
    case streams = 0
    case routes = 1
    case stats = 2
    case topUploads = 3
    case logs = 4

    var label: String {
        switch self {
        case .streams: return "实时"
        case .routes: return "分流"
        case .stats: return "统计"
        case .topUploads: return "高上行"
        case .logs: return "日志"
        }
    }
}

private enum TrafficStatsTab: Int, CaseIterable {
    case daily = 0
    case weekly = 1
    case monthly = 2
    case nodes = 3

    var label: String {
        switch self {
        case .daily: return "按日"
        case .weekly: return "按周"
        case .monthly: return "按月"
        case .nodes: return "按节点"
        }
    }
}

private enum NodeGroupSelection: Hashable {
    case all
    case residential
    case custom(String)
}

private enum ConsoleActiveSheet: Identifiable {
    case importNode
    case qrScanner
    case diagnostic
    case addResidential
    case editResidential(GhostResidentialNode)
    case residentialCheck(GhostResidentialCheckResult)
    case qrShare(GhostNode)
    case assignGroup(GhostNode)

    var id: String {
        switch self {
        case .importNode: return "importNode"
        case .qrScanner: return "qrScanner"
        case .diagnostic: return "diagnostic"
        case .addResidential: return "addResidential"
        case .editResidential(let item): return "editRes-\(item.id)"
        case .residentialCheck(let res): return "resCheck-\(res.id)"
        case .qrShare(let node): return "qrShare-\(node.id)"
        case .assignGroup(let node): return "assignGroup-\(node.id)"
        }
    }
}

private enum ConsoleHelpers {
    @MainActor
    static func dynamicVersionText(for viewModel: GhostAppViewModel) -> String {
        let v = viewModel.status.version.trimmingCharacters(in: .whitespacesAndNewlines)
        return v.isEmpty ? GhostStatusSnapshot.bundleVersionLabel : v
    }

    @MainActor
    static func statusColor(for viewModel: GhostAppViewModel) -> Color {
        if viewModel.isConnected { return KestrelPalette.emerald }
        if viewModel.isTransitioning { return KestrelPalette.amber }
        if !viewModel.errorBanner.isEmpty { return KestrelPalette.crimson }
        return KestrelPalette.textSecondary
    }

    @MainActor
    static func primaryButtonColor(for viewModel: GhostAppViewModel) -> Color {
        if viewModel.isConnected { return KestrelPalette.crimson }
        if viewModel.isTransitioning { return KestrelPalette.amber }
        return KestrelPalette.brand
    }

    @MainActor
    static func primaryButtonTitle(for viewModel: GhostAppViewModel) -> String {
        if viewModel.isConnected { return "断开安全隧道" }
        if viewModel.isTransitioning { return "正在建立通道... (点击取消)" }
        return "连接 Kestrel"
    }

    @MainActor
    static func rttText(for viewModel: GhostAppViewModel) -> String {
        let ms = viewModel.status.srttMs > 0 ? viewModel.status.srttMs : viewModel.status.pingMs
        return ms > 0 ? "\(ms)ms" : "--"
    }

    @MainActor
    static func activeTransportText(for viewModel: GhostAppViewModel) -> String {
        if !viewModel.status.activeTransport.isEmpty {
            return viewModel.status.activeTransport.uppercased()
        }
        return viewModel.transportMode.rawValue.uppercased()
    }

    @MainActor
    static func hopPortsText(for viewModel: GhostAppViewModel) -> String {
        let nonZero = viewModel.status.rtcPorts.filter { $0 > 0 }
        if !nonZero.isEmpty {
            return nonZero.map(String.init).joined(separator: "/")
        }
        if viewModel.status.rtcPort > 0 {
            return ":\(String(viewModel.status.rtcPort))"
        }
        return "--"
    }

    static func routeActionColor(_ action: String) -> Color {
        switch action.lowercased() {
        case "direct": return KestrelPalette.emerald
        case "reject": return KestrelPalette.crimson
        case "chain": return KestrelPalette.amber
        default: return KestrelPalette.brand
        }
    }

    static func logColor(for msg: String) -> Color {
        let lower = msg.lowercased()
        if lower.contains("error") || lower.contains("fail") || lower.contains("timeout") || lower.contains("rejected") {
            return KestrelPalette.crimson
        }
        if lower.contains("connected") || lower.contains("rekey") || lower.contains("hopped") {
            return KestrelPalette.emerald
        }
        return KestrelPalette.textPrimary
    }

    static func portBindingStateLabel(config: GhostPortBindingConfig, live: GhostPortBindingStatus?) -> String {
        if !config.enabled { return "已停用 · 全局直通" }
        guard let live = live else { return "待机 · 全局直通 (HTTP/SOCKS5)" }
        switch live.state {
        case "connected":
            let rtt = live.rttMs > 0 ? " · \(live.rttMs)ms" : ""
            let tr = live.activeTransport.isEmpty ? "" : " · \(live.activeTransport.uppercased())"
            return "已连通\(tr)\(rtt) · 全局"
        case "connecting": return "连接中..."
        case "error": return live.lastErr.isEmpty ? "连接失败" : "失败: \(live.lastErr)"
        default: return "待机 · 全局直通 (HTTP/SOCKS5)"
        }
    }

    static func portBindingStateColor(config: GhostPortBindingConfig, live: GhostPortBindingStatus?) -> Color {
        if !config.enabled { return KestrelPalette.textSecondary }
        guard let live = live else { return KestrelPalette.textSecondary }
        switch live.state {
        case "connected": return KestrelPalette.emerald
        case "connecting": return KestrelPalette.amber
        case "error": return KestrelPalette.crimson
        default: return KestrelPalette.textSecondary
        }
    }

    static func renderQRCodeImage(from text: String) -> UIImage? {
        guard let data = text.data(using: .utf8) else { return nil }
        let filter = CIFilter.qrCodeGenerator()
        filter.setValue(data, forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let output = filter.outputImage else { return nil }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        let ctx = CIContext()
        guard let cg = ctx.createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cg)
    }
}

// MARK: - Root Shell View (Shallow Generic Tree)

struct ConsoleView: View {
    @ObservedObject var viewModel: GhostAppViewModel

    @State private var selectedTab: ConsoleMainTab = .console
    @State private var routeLogSegment: RouteLogSegment = .routes
    @State private var nodeFilter: NodeGroupSelection = .all

    @State private var activeSheet: ConsoleActiveSheet? = nil
    @State private var importURIText = ""
    @State private var showAddGroupAlert = false
    @State private var newGroupName = ""
    @State private var quotaNode: GhostNode? = nil
    @State private var quotaDraftText = ""

    private var currentCustomGroupName: String {
        if case .custom(let g) = nodeFilter { return g }
        return ""
    }

    var body: some View {
        ZStack {
            KestrelPalette.background.ignoresSafeArea()

            VStack(spacing: 0) {
                ConsoleTopBarView(
                    viewModel: viewModel,
                    onTapScan: { activeSheet = .qrScanner },
                    onTapImport: openImportSheetWithClipboardCheck
                )

                TabView(selection: $selectedTab) {
                    ConsoleTabView(
                        viewModel: viewModel,
                        onSelectNodesTab: { selectedTab = .nodes },
                        onOpenTrafficStats: {
                            routeLogSegment = .stats
                            selectedTab = .routingAndLogs
                            viewModel.refreshTrafficStats()
                        }
                    )
                    .tabItem {
                        Label("控制台", systemImage: "bolt.horizontal.circle.fill")
                    }
                    .tag(ConsoleMainTab.console)

                    NodesTabView(
                        viewModel: viewModel,
                        nodeFilter: $nodeFilter,
                        onSwitchToConsole: { selectedTab = .console },
                        onTapScan: { activeSheet = .qrScanner },
                        onTapImport: openImportSheetWithClipboardCheck,
                        onTapAddGroup: {
                            newGroupName = ""
                            showAddGroupAlert = true
                        },
                        onTapAddResidential: { activeSheet = .addResidential },
                        onEditResidential: { activeSheet = .editResidential($0) },
                        onShowResidentialCheck: { activeSheet = .residentialCheck($0) },
                        onShareQR: { activeSheet = .qrShare($0) },
                        onAssignGroup: { activeSheet = .assignGroup($0) },
                        onEditQuota: { node in
                            quotaNode = node
                            quotaDraftText = node.monthlyQuotaGB > 0 ? String(format: "%g", node.monthlyQuotaGB) : ""
                        }
                    )
                    .tabItem {
                        Label("节点", systemImage: "server.rack")
                    }
                    .tag(ConsoleMainTab.nodes)

                    RoutingAndLogsTabView(
                        viewModel: viewModel,
                        routeLogSegment: $routeLogSegment,
                        onTapDiagnostic: {
                            viewModel.refreshDiagnostic()
                            activeSheet = .diagnostic
                        }
                    )
                    .tabItem {
                        Label("流量与分流", systemImage: "list.bullet.rectangle")
                    }
                    .tag(ConsoleMainTab.routingAndLogs)

                    SettingsTabView(viewModel: viewModel)
                        .tabItem {
                            Label("设置", systemImage: "slider.horizontal.3")
                        }
                        .tag(ConsoleMainTab.settings)
                }
                .tint(KestrelPalette.brand)
            }

            if !viewModel.toastMessage.isEmpty {
                ConsoleToastOverlayView(message: viewModel.toastMessage)
            }
        }
        .preferredColorScheme(.light)
        .sheet(item: $activeSheet) { sheet in
            ConsoleSheetRouterView(
                sheet: sheet,
                viewModel: viewModel,
                importURIText: $importURIText,
                currentCustomGroupName: currentCustomGroupName,
                onDismiss: { activeSheet = nil },
                onPresentImportAfterScanFailure: { scanned in
                    importURIText = scanned
                    activeSheet = nil
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) {
                        activeSheet = .importNode
                    }
                }
            )
        }
        .sheet(item: $viewModel.tunnelErrorReport) { report in
            TunnelErrorSheetView(report: report, viewModel: viewModel)
        }
        .alert("新建分组", isPresented: $showAddGroupAlert) {
            TextField("分组名称 (如 HK / US)", text: $newGroupName)
            Button("创建") {
                let name = newGroupName
                newGroupName = ""
                if viewModel.addNodeGroup(name) {
                    nodeFilter = .custom(name.trimmingCharacters(in: .whitespacesAndNewlines))
                }
            }
            Button("取消", role: .cancel) { newGroupName = "" }
        }
        .alert("设置月流量配额 (GB)", isPresented: Binding(
            get: { quotaNode != nil },
            set: { if !$0 { quotaNode = nil } }
        )) {
            TextField("0 表示不限额", text: $quotaDraftText)
                .keyboardType(.decimalPad)
            Button("保存") {
                if let n = quotaNode {
                    let gb = Double(quotaDraftText.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
                    viewModel.setNodeMonthlyQuota(n, quotaGB: gb)
                }
                quotaNode = nil
            }
            Button("取消", role: .cancel) { quotaNode = nil }
        } message: {
            Text("超过配额时节点卡片将高亮提示（0=取消限额）")
        }
    }

    private func openImportSheetWithClipboardCheck() {
        if let clip = UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines),
           clip.hasPrefix("ksl") || clip.hasPrefix("gft") {
            importURIText = clip
        }
        activeSheet = .importNode
    }
}

// MARK: - Top Bar & Toast

private struct ConsoleTopBarView: View {
    @ObservedObject var viewModel: GhostAppViewModel
    let onTapScan: () -> Void
    let onTapImport: () -> Void

    @State private var pulseBreath = false

    var body: some View {
        let statusColor = ConsoleHelpers.statusColor(for: viewModel)
        let activePulse = (viewModel.isConnected || viewModel.isTransitioning) && pulseBreath

        HStack(spacing: 10) {
            Circle()
                .fill(statusColor)
                .frame(width: 10, height: 10)
                .scaleEffect(activePulse ? 1.22 : 1.0)
                .opacity(activePulse ? 0.72 : 1.0)

            Text("Kestrel")
                .font(.system(size: 20, weight: .bold, design: .rounded))
                .foregroundColor(KestrelPalette.textPrimary)

            Text("Duo")
                .font(.system(size: 11, weight: .bold))
                .foregroundColor(KestrelPalette.brand)
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(KestrelPalette.brand.opacity(0.10))
                .cornerRadius(6)

            Text(ConsoleHelpers.dynamicVersionText(for: viewModel))
                .font(.system(size: 11, weight: .medium, design: .monospaced))
                .monospacedDigit()
                .foregroundColor(KestrelPalette.textSecondary)
                .lineLimit(1)

            Spacer()

            Button(action: onTapScan) {
                Image(systemName: "qrcode.viewfinder")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundColor(KestrelPalette.textPrimary)
                    .frame(width: 34, height: 34)
                    .background(KestrelPalette.cardAlt)
                    .overlay(RoundedRectangle(cornerRadius: 9).stroke(KestrelPalette.border, lineWidth: 1))
                    .cornerRadius(9)
            }

            Button(action: onTapImport) {
                HStack(spacing: 4) {
                    Image(systemName: "plus")
                        .font(.system(size: 12, weight: .bold))
                    Text("导入")
                        .font(.system(size: 13, weight: .semibold))
                }
                .foregroundColor(.white)
                .padding(.horizontal, 12)
                .padding(.vertical, 7)
                .background(KestrelPalette.brand)
                .cornerRadius(9)
            }
        }
        .padding(.horizontal, 16)
        .padding(.top, 10)
        .padding(.bottom, 10)
        .background(KestrelPalette.card)
        .overlay(
            Rectangle()
                .frame(height: 1)
                .foregroundColor(KestrelPalette.border),
            alignment: .bottom
        )
        .onAppear {
            withAnimation(.easeInOut(duration: 1.4).repeatForever(autoreverses: true)) {
                pulseBreath = true
            }
        }
    }
}

private struct ConsoleToastOverlayView: View {
    let message: String

    var body: some View {
        VStack {
            Spacer()
            Text(message)
                .font(.system(size: 12, weight: .semibold))
                .foregroundColor(KestrelPalette.textPrimary)
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
                .background(KestrelPalette.card.opacity(0.97))
                .overlay(RoundedRectangle(cornerRadius: 20).stroke(KestrelPalette.brand.opacity(0.6), lineWidth: 1))
                .cornerRadius(20)
                .shadow(color: Color.black.opacity(0.10), radius: 10, x: 0, y: 4)
                .padding(.bottom, 64)
        }
        .frame(maxWidth: .infinity)
        .allowsHitTesting(false)
        .transition(.opacity)
    }
}

// MARK: - Tab 1: 控制台

private struct ConsoleTabView: View {
    @ObservedObject var viewModel: GhostAppViewModel
    let onSelectNodesTab: () -> Void
    let onOpenTrafficStats: () -> Void

    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                ConnectionHeroCardView(
                    viewModel: viewModel,
                    onSelectNodesTab: onSelectNodesTab
                )
                if !viewModel.status.drainingNodes.isEmpty {
                    DrainingBannerCardView(viewModel: viewModel)
                }
                TrafficNumericCardView(
                    viewModel: viewModel,
                    onOpenTrafficStats: onOpenTrafficStats
                )
                QuickModeCardView(viewModel: viewModel)
                TelemetryGridView(viewModel: viewModel)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 14)
        }
        .background(KestrelPalette.background)
    }
}

private struct ConnectionHeroCardView: View {
    @ObservedObject var viewModel: GhostAppViewModel
    let onSelectNodesTab: () -> Void

    var body: some View {
        let primaryColor = ConsoleHelpers.primaryButtonColor(for: viewModel)
        let statusColor = ConsoleHelpers.statusColor(for: viewModel)

        VStack(spacing: 12) {
            HStack(spacing: 8) {
                Button(action: { viewModel.switchAdjacentNode(delta: -1) }) {
                    Image(systemName: "chevron.left")
                        .font(.system(size: 13, weight: .bold))
                        .foregroundColor(viewModel.nodes.count > 1 ? KestrelPalette.textPrimary : KestrelPalette.border)
                        .frame(width: 30, height: 48)
                        .background(KestrelPalette.cardAlt)
                        .overlay(RoundedRectangle(cornerRadius: 10).stroke(KestrelPalette.border, lineWidth: 1))
                        .cornerRadius(10)
                }
                .disabled(viewModel.nodes.count <= 1)

                Button(action: onSelectNodesTab) {
                    HStack(spacing: 8) {
                        VStack(alignment: .leading, spacing: 3) {
                            if let node = viewModel.activeNode {
                                HStack(spacing: 6) {
                                    Text(node.remark)
                                        .font(.system(size: 15, weight: .bold))
                                        .foregroundColor(KestrelPalette.textPrimary)
                                        .lineLimit(1)
                                    if viewModel.status.chainActive || viewModel.activeResidentialNode != nil {
                                        Text("家宽链式")
                                            .font(.system(size: 9, weight: .bold))
                                            .foregroundColor(KestrelPalette.amber)
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 2)
                                            .background(KestrelPalette.amber.opacity(0.12))
                                            .cornerRadius(4)
                                    }
                                    Spacer()
                                    Text(node.transport.uppercased())
                                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                                        .foregroundColor(KestrelPalette.brand)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(KestrelPalette.brand.opacity(0.10))
                                        .cornerRadius(5)
                                }
                                HStack(spacing: 6) {
                                    Text("\(node.host):\(String(node.port))")
                                        .font(.system(size: 12, design: .monospaced))
                                        .monospacedDigit()
                                        .foregroundColor(KestrelPalette.textSecondary)
                                        .lineLimit(1)
                                    if !node.hopRange.isEmpty {
                                        Text("· Hop \(node.hopRange)")
                                            .font(.system(size: 11, design: .monospaced))
                                            .monospacedDigit()
                                            .foregroundColor(KestrelPalette.textSecondary)
                                            .lineLimit(1)
                                    }
                                }
                            } else {
                                Text("尚未配置节点")
                                    .font(.system(size: 15, weight: .semibold))
                                    .foregroundColor(KestrelPalette.textPrimary)
                                Text("点击选择节点或右上角扫码/导入 ksl4:// 链接")
                                    .font(.system(size: 12))
                                    .foregroundColor(KestrelPalette.textSecondary)
                            }
                        }
                    }
                    .padding(.horizontal, 11)
                    .padding(.vertical, 8)
                    .background(KestrelPalette.cardAlt)
                    .overlay(RoundedRectangle(cornerRadius: 10).stroke(KestrelPalette.border, lineWidth: 1))
                    .cornerRadius(10)
                }
                .buttonStyle(.plain)

                Button(action: { viewModel.switchAdjacentNode(delta: 1) }) {
                    Image(systemName: "chevron.right")
                        .font(.system(size: 13, weight: .bold))
                        .foregroundColor(viewModel.nodes.count > 1 ? KestrelPalette.textPrimary : KestrelPalette.border)
                        .frame(width: 30, height: 48)
                        .background(KestrelPalette.cardAlt)
                        .overlay(RoundedRectangle(cornerRadius: 10).stroke(KestrelPalette.border, lineWidth: 1))
                        .cornerRadius(10)
                }
                .disabled(viewModel.nodes.count <= 1)
            }

            Button(action: { viewModel.toggleConnection() }) {
                HStack(spacing: 10) {
                    if viewModel.isTransitioning {
                        ProgressView()
                            .progressViewStyle(CircularProgressViewStyle(tint: .white))
                    } else {
                        Image(systemName: viewModel.isConnected ? "stop.circle.fill" : "bolt.fill")
                            .font(.system(size: 18, weight: .bold))
                    }
                    Text(ConsoleHelpers.primaryButtonTitle(for: viewModel))
                        .font(.system(size: 16, weight: .bold))
                }
                .foregroundColor(.white)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 14)
                .background(primaryColor)
                .cornerRadius(12)
                .shadow(color: primaryColor.opacity(0.24), radius: 8, x: 0, y: 4)
            }

            if viewModel.isConnected {
                HStack(spacing: 10) {
                    Button(action: { viewModel.pingActiveTunnel() }) {
                        Label("测速", systemImage: "speedometer")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundColor(KestrelPalette.brand)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 8)
                            .background(KestrelPalette.brand.opacity(0.09))
                            .cornerRadius(8)
                    }

                    if viewModel.activeNode?.verify == "spki" {
                        Button(action: { viewModel.rotateActiveSNI() }) {
                            HStack(spacing: 5) {
                                if viewModel.isRotatingSNI || viewModel.status.sniRotating {
                                    ProgressView()
                                        .progressViewStyle(CircularProgressViewStyle(tint: KestrelPalette.emerald))
                                        .scaleEffect(0.75)
                                } else {
                                    Image(systemName: "arrow.triangle.2.circlepath")
                                        .font(.system(size: 12, weight: .semibold))
                                }
                                Text(viewModel.isRotatingSNI ? "切换中..." : "一键换 SNI")
                                    .font(.system(size: 12, weight: .semibold))
                            }
                            .foregroundColor(KestrelPalette.emerald)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 8)
                            .background(KestrelPalette.emerald.opacity(0.10))
                            .cornerRadius(8)
                        }
                        .disabled(viewModel.isRotatingSNI || viewModel.status.sniRotating)
                    }
                }
            }

            HStack {
                HStack(spacing: 6) {
                    Circle()
                        .fill(statusColor)
                        .frame(width: 7, height: 7)
                    Text(viewModel.backendStateLabel)
                        .font(.system(size: 12, weight: .medium))
                        .foregroundColor(KestrelPalette.textSecondary)
                }
                Spacer()
                Text("SOCKS :\(String(viewModel.effectiveSocksPort)) · HTTP :\(String(viewModel.effectiveHttpPort))")
                    .font(.system(size: 11, design: .monospaced))
                    .monospacedDigit()
                    .foregroundColor(KestrelPalette.textSecondary)
            }

            if !viewModel.errorBanner.isEmpty {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 13))
                        .foregroundColor(KestrelPalette.crimson)
                        .padding(.top, 1)
                    Text(viewModel.errorBanner)
                        .font(.system(size: 12, weight: .medium))
                        .foregroundColor(KestrelPalette.crimson)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .padding(10)
                .background(KestrelPalette.crimson.opacity(0.08))
                .overlay(RoundedRectangle(cornerRadius: 9).stroke(KestrelPalette.crimson.opacity(0.25), lineWidth: 1))
                .cornerRadius(9)
            }
        }
        .kestrelCard()
    }
}

private struct DrainingBannerCardView: View {
    @ObservedObject var viewModel: GhostAppViewModel

    var body: some View {
        let totalStreams = viewModel.status.drainingNodes.reduce(0) { $0 + $1.activeStreams }
        HStack(spacing: 10) {
            Image(systemName: "arrow.left.arrow.right.circle.fill")
                .foregroundColor(KestrelPalette.amber)
            VStack(alignment: .leading, spacing: 2) {
                Text("无损切节点排空中")
                    .font(.system(size: 12, weight: .bold))
                    .foregroundColor(KestrelPalette.textPrimary)
                Text("\(viewModel.status.drainingNodes.count) 个旧节点仍有 \(totalStreams) 条连接")
                    .font(.system(size: 11))
                    .foregroundColor(KestrelPalette.textSecondary)
            }
            Spacer()
            Button("断开旧连接") {
                viewModel.disconnectDraining(id: 0)
            }
            .font(.system(size: 11, weight: .bold))
            .foregroundColor(KestrelPalette.crimson)
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .background(KestrelPalette.crimson.opacity(0.10))
            .cornerRadius(7)
        }
        .padding(12)
        .background(KestrelPalette.amber.opacity(0.08))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(KestrelPalette.amber.opacity(0.30), lineWidth: 1))
        .cornerRadius(12)
    }
}

private struct TrafficNumericCardView: View {
    @ObservedObject var viewModel: GhostAppViewModel
    let onOpenTrafficStats: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("实时流量统计")
                    .font(.system(size: 13, weight: .bold))
                    .foregroundColor(KestrelPalette.textPrimary)
                Spacer()
                Text("活跃连接 \(viewModel.status.activeConns) · 流 \(viewModel.status.activeStreams)")
                    .font(.system(size: 11, design: .monospaced))
                    .monospacedDigit()
                    .foregroundColor(KestrelPalette.textSecondary)
            }

            LazyVGrid(columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)], spacing: 10) {
                NumericTrafficCellView(
                    label: "实时上行速率",
                    value: "↑ \(GhostByteFormatter.formatRate(viewModel.status.upBps))",
                    accent: KestrelPalette.brand
                )
                NumericTrafficCellView(
                    label: "实时下行速率",
                    value: "↓ \(GhostByteFormatter.formatRate(viewModel.status.downBps))",
                    accent: KestrelPalette.emerald
                )
                NumericTrafficCellView(
                    label: "本次上行",
                    value: GhostByteFormatter.formatBytes(viewModel.status.totalUp),
                    accent: KestrelPalette.textPrimary
                )
                NumericTrafficCellView(
                    label: "本次下行",
                    value: GhostByteFormatter.formatBytes(viewModel.status.totalDown),
                    accent: KestrelPalette.textPrimary
                )
            }

            Button(action: onOpenTrafficStats) {
                HStack(spacing: 6) {
                    OverviewPillView(title: "今日", bytes: viewModel.status.trafficOverview.today.total)
                    OverviewPillView(title: "本周", bytes: viewModel.status.trafficOverview.week.total)
                    OverviewPillView(title: "本月", bytes: viewModel.status.trafficOverview.month.total)
                    OverviewPillView(title: "累计", bytes: viewModel.status.trafficOverview.allTime.total)
                }
            }
            .buttonStyle(.plain)
        }
        .kestrelCard()
    }
}

private struct OverviewPillView: View {
    let title: String
    let bytes: UInt64

    var body: some View {
        VStack(spacing: 2) {
            Text(title)
                .font(.system(size: 10))
                .foregroundColor(KestrelPalette.textSecondary)
            Text(GhostByteFormatter.formatBytes(bytes))
                .font(.system(size: 10, weight: .bold, design: .monospaced))
                .monospacedDigit()
                .foregroundColor(KestrelPalette.textPrimary)
                .lineLimit(1)
                .minimumScaleFactor(0.7)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 6)
        .padding(.horizontal, 4)
        .background(KestrelPalette.cardAlt)
        .cornerRadius(7)
    }
}

private struct NumericTrafficCellView: View {
    let label: String
    let value: String
    let accent: Color

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label)
                .font(.system(size: 11))
                .foregroundColor(KestrelPalette.textSecondary)
            Text(value)
                .font(.system(size: 16, weight: .bold, design: .monospaced))
                .monospacedDigit()
                .foregroundColor(accent)
                .lineLimit(1)
                .minimumScaleFactor(0.75)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(10)
        .background(KestrelPalette.cardAlt)
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(KestrelPalette.border, lineWidth: 1))
        .cornerRadius(10)
    }
}

private struct QuickModeCardView: View {
    @ObservedObject var viewModel: GhostAppViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 6) {
                Text("运行模式")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundColor(KestrelPalette.textSecondary)
                Picker("运行模式", selection: Binding(
                    get: { viewModel.routeMode },
                    set: { viewModel.setRouteMode($0) }
                )) {
                    ForEach(GhostRouteMode.allCases) { mode in
                        Text(mode.label).tag(mode)
                    }
                }
                .pickerStyle(.segmented)
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("传输内核")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundColor(KestrelPalette.textSecondary)
                Picker("传输内核", selection: Binding(
                    get: { viewModel.transportMode },
                    set: { viewModel.setTransportMode($0) }
                )) {
                    ForEach(GhostTransportMode.allCases) { mode in
                        Text(mode.label).tag(mode)
                    }
                }
                .pickerStyle(.segmented)
            }

            if viewModel.routeMode == .core {
                HStack(spacing: 10) {
                    Button(action: openInShadowrocket) {
                        Label("导入 Shadowrocket", systemImage: "paperplane.fill")
                            .font(.system(size: 12, weight: .bold))
                            .foregroundColor(.white)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 10)
                            .background(KestrelPalette.brand)
                            .cornerRadius(9)
                    }

                    Button(action: copyBypassRule) {
                        Label("防回环规则", systemImage: "doc.on.doc")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundColor(KestrelPalette.textPrimary)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 10)
                            .background(KestrelPalette.cardAlt)
                            .overlay(RoundedRectangle(cornerRadius: 9).stroke(KestrelPalette.border, lineWidth: 1))
                            .cornerRadius(9)
                    }
                }
                .padding(.top, 2)
            }
        }
        .kestrelCard()
    }

    private func openInShadowrocket() {
        let deepLink = viewModel.buildShadowrocketURLString()
        guard let url = URL(string: deepLink) else {
            viewModel.showToast("生成 Shadowrocket 链接失败")
            return
        }
        UIApplication.shared.open(url) { success in
            if !success {
                UIPasteboard.general.string = deepLink
                viewModel.showToast("未检测到 Shadowrocket，已复制节点导入链接")
            } else {
                viewModel.showToast("已拉起 Shadowrocket 导入本地节点")
            }
        }
    }

    private func copyBypassRule() {
        let rule = viewModel.buildBypassRuleString()
        if rule.isEmpty {
            viewModel.showToast("请先导入并选择一个节点")
            return
        }
        UIPasteboard.general.string = rule
        viewModel.showToast("已复制：\(rule)")
    }
}

private struct TelemetryGridView: View {
    @ObservedObject var viewModel: GhostAppViewModel

    var body: some View {
        LazyVGrid(columns: [GridItem(.flexible(), spacing: 12), GridItem(.flexible(), spacing: 12)], spacing: 12) {
            TelemetryTileView(
                title: "延迟 · 协议",
                value: "\(ConsoleHelpers.rttText(for: viewModel)) · \(ConsoleHelpers.activeTransportText(for: viewModel))",
                subtitle: String(format: "丢包 %.1f%% · FEC %llu", viewModel.status.lossPct, viewModel.status.fecRecovered),
                accent: KestrelPalette.brand
            )
            TelemetryTileView(
                title: "通道端口 · 跃迁",
                value: "\(ConsoleHelpers.hopPortsText(for: viewModel))  H\(viewModel.status.hopCount)/R\(viewModel.status.rekeyCount)",
                subtitle: viewModel.status.hopState.isEmpty ? "等待跃迁探测" : viewModel.status.hopState,
                accent: KestrelPalette.emerald
            )
            TelemetryTileView(
                title: "物理网卡 · 绑定",
                value: viewModel.status.physicalIface.isEmpty ? "自动探测" : viewModel.status.physicalIface,
                subtitle: viewModel.status.netbindEnabled ? "IP_BOUND_IF 已启用" : "系统默认路由",
                accent: viewModel.status.netbindEnabled ? KestrelPalette.emerald : KestrelPalette.amber
            )
            TelemetryTileView(
                title: "扩展内存",
                value: String(format: "%.1f / 50 MB", viewModel.status.memAllocMB),
                subtitle: viewModel.status.lowMemMode ? "LowMem 守护中" : "标准模式",
                accent: viewModel.status.memAllocMB > 40.0 ? KestrelPalette.crimson : KestrelPalette.textPrimary
            )
            if !viewModel.status.sni.isEmpty {
                let sniMs = viewModel.status.sniRttMs
                Button(action: {
                    if viewModel.activeNode?.verify == "spki" {
                        viewModel.rotateActiveSNI()
                    }
                }) {
                    TelemetryTileView(
                        title: "伪装 SNI (点按更换)",
                        value: sniMs > 0 ? "\(sniMs) ms" : "--",
                        subtitle: viewModel.status.sni,
                        accent: sniMs <= 0 ? KestrelPalette.textPrimary : (sniMs <= 20 ? KestrelPalette.emerald : (sniMs <= 50 ? KestrelPalette.amber : KestrelPalette.crimson))
                    )
                }
                .buttonStyle(.plain)
            }
        }
    }
}

private struct TelemetryTileView: View {
    let title: String
    let value: String
    let subtitle: String
    let accent: Color

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title)
                .font(.system(size: 11, weight: .semibold))
                .foregroundColor(KestrelPalette.textSecondary)
            Text(value)
                .font(.system(size: 14, weight: .bold, design: .monospaced))
                .monospacedDigit()
                .foregroundColor(accent)
                .lineLimit(1)
                .minimumScaleFactor(0.75)
            Text(subtitle)
                .font(.system(size: 11))
                .monospacedDigit()
                .foregroundColor(KestrelPalette.textSecondary)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .kestrelCard()
    }
}

// MARK: - Tab 2: 节点矩阵 (分组 + 测速 + 配额 + 家宽)

private struct NodesTabView: View {
    @ObservedObject var viewModel: GhostAppViewModel
    @Binding var nodeFilter: NodeGroupSelection
    let onSwitchToConsole: () -> Void
    let onTapScan: () -> Void
    let onTapImport: () -> Void
    let onTapAddGroup: () -> Void
    let onTapAddResidential: () -> Void
    let onEditResidential: (GhostResidentialNode) -> Void
    let onShowResidentialCheck: (GhostResidentialCheckResult) -> Void
    let onShareQR: (GhostNode) -> Void
    let onAssignGroup: (GhostNode) -> Void
    let onEditQuota: (GhostNode) -> Void

    @State private var renamingNodeID: String? = nil
    @State private var renameDraftText = ""

    private var filteredNodes: [GhostNode] {
        switch nodeFilter {
        case .all:
            return viewModel.nodes
        case .residential:
            return []
        case .custom(let g):
            return viewModel.nodes.filter { $0.group == g }
        }
    }

    var body: some View {
        VStack(spacing: 10) {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    NodeGroupChipView(label: "全部 (\(viewModel.nodes.count))", active: nodeFilter == .all) {
                        nodeFilter = .all
                    }
                    NodeGroupChipView(label: "家宽 (\(viewModel.residentialNodes.count))", active: nodeFilter == .residential) {
                        nodeFilter = .residential
                    }
                    ForEach(viewModel.nodeGroups, id: \.self) { g in
                        let cnt = viewModel.nodes.filter { $0.group == g }.count
                        NodeGroupChipView(label: "\(g) (\(cnt))", active: nodeFilter == .custom(g)) {
                            nodeFilter = .custom(g)
                        }
                        .contextMenu {
                            Button(role: .destructive) {
                                viewModel.deleteNodeGroup(g)
                                if nodeFilter == .custom(g) { nodeFilter = .all }
                            } label: {
                                Label("删除分组", systemImage: "trash")
                            }
                        }
                    }
                    Button(action: onTapAddGroup) {
                        HStack(spacing: 3) {
                            Image(systemName: "plus")
                            Text("分组")
                        }
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundColor(KestrelPalette.brand)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(KestrelPalette.brand.opacity(0.08))
                        .cornerRadius(16)
                    }
                }
                .padding(.horizontal, 16)
            }
            .padding(.top, 10)

            HStack(spacing: 8) {
                if nodeFilter == .residential {
                    Button(action: onTapAddResidential) {
                        Label("添加家宽", systemImage: "plus.circle.fill")
                            .font(.system(size: 12, weight: .bold))
                            .foregroundColor(.white)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 9)
                            .background(KestrelPalette.brand)
                            .cornerRadius(9)
                    }
                    Button(action: {
                        if let clip = UIPasteboard.general.string {
                            viewModel.importResidentialText(clip)
                        }
                    }) {
                        Label("剪贴板导入", systemImage: "doc.on.clipboard")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundColor(KestrelPalette.textPrimary)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 9)
                            .background(KestrelPalette.card)
                            .overlay(RoundedRectangle(cornerRadius: 9).stroke(KestrelPalette.border, lineWidth: 1))
                            .cornerRadius(9)
                    }
                } else {
                    Button(action: { viewModel.pingAllNodes() }) {
                        HStack(spacing: 5) {
                            if viewModel.isPingingAll {
                                ProgressView()
                                    .progressViewStyle(CircularProgressViewStyle(tint: KestrelPalette.brand))
                                    .scaleEffect(0.75)
                            } else {
                                Image(systemName: "speedometer")
                            }
                            Text(viewModel.isPingingAll ? "测速中..." : "全部测速")
                        }
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundColor(KestrelPalette.brand)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 9)
                        .background(KestrelPalette.brand.opacity(0.09))
                        .cornerRadius(9)
                    }
                    .disabled(viewModel.isPingingAll || viewModel.nodes.isEmpty)

                    Button(action: onTapImport) {
                        Label("导入链接", systemImage: "plus")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundColor(KestrelPalette.textPrimary)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 9)
                            .background(KestrelPalette.card)
                            .overlay(RoundedRectangle(cornerRadius: 9).stroke(KestrelPalette.border, lineWidth: 1))
                            .cornerRadius(9)
                    }
                }
            }
            .padding(.horizontal, 16)

            ScrollView {
                VStack(spacing: 12) {
                    if nodeFilter == .residential {
                        if viewModel.residentialNodes.isEmpty {
                            EmptyResidentialCardView()
                        } else {
                            ForEach(viewModel.residentialNodes) { rn in
                                ResidentialRowCardView(
                                    rn: rn,
                                    viewModel: viewModel,
                                    onEdit: { onEditResidential(rn) },
                                    onShowCheck: onShowResidentialCheck
                                )
                            }
                        }
                    } else if filteredNodes.isEmpty {
                        EmptyNodesCardView(
                            onTapScan: onTapScan,
                            onTapImport: onTapImport
                        )
                    } else {
                        ForEach(filteredNodes) { node in
                            NodeRowCardView(
                                node: node,
                                viewModel: viewModel,
                                renamingNodeID: $renamingNodeID,
                                renameDraftText: $renameDraftText,
                                onSwitchToConsole: onSwitchToConsole,
                                onShareQR: { onShareQR(node) },
                                onAssignGroup: { onAssignGroup(node) },
                                onEditQuota: { onEditQuota(node) }
                            )
                        }
                    }
                }
                .padding(.horizontal, 16)
                .padding(.bottom, 16)
            }
        }
        .background(KestrelPalette.background)
    }
}

private struct NodeGroupChipView: View {
    let label: String
    let active: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Text(label)
                .font(.system(size: 12, weight: active ? .bold : .medium))
                .foregroundColor(active ? .white : KestrelPalette.textPrimary)
                .padding(.horizontal, 12)
                .padding(.vertical, 6)
                .background(active ? KestrelPalette.brand : KestrelPalette.card)
                .overlay(RoundedRectangle(cornerRadius: 16).stroke(active ? KestrelPalette.brand : KestrelPalette.border, lineWidth: 1))
                .cornerRadius(16)
        }
    }
}

private struct EmptyNodesCardView: View {
    let onTapScan: () -> Void
    let onTapImport: () -> Void

    var body: some View {
        VStack(spacing: 14) {
            Image(systemName: "antenna.radiowaves.left.and.right")
                .font(.system(size: 34))
                .foregroundColor(KestrelPalette.brand)
            Text("暂无可用节点")
                .font(.system(size: 16, weight: .bold))
                .foregroundColor(KestrelPalette.textPrimary)
            Text("支持扫描节点二维码，或直接粘贴 ksl4://、gft3://、gft2:// 链接导入。")
                .font(.system(size: 13))
                .foregroundColor(KestrelPalette.textSecondary)
                .multilineTextAlignment(.center)
            HStack(spacing: 10) {
                Button(action: onTapScan) {
                    Label("扫码导入", systemImage: "qrcode.viewfinder")
                        .font(.system(size: 13, weight: .bold))
                        .foregroundColor(.white)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 11)
                        .background(KestrelPalette.brand)
                        .cornerRadius(10)
                }
                Button(action: onTapImport) {
                    Label("粘贴链接", systemImage: "doc.on.clipboard")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundColor(KestrelPalette.textPrimary)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 11)
                        .background(KestrelPalette.cardAlt)
                        .overlay(RoundedRectangle(cornerRadius: 10).stroke(KestrelPalette.border, lineWidth: 1))
                        .cornerRadius(10)
                }
            }
        }
        .padding(.vertical, 20)
        .kestrelCard()
    }
}

private struct EmptyResidentialCardView: View {
    var body: some View {
        VStack(spacing: 12) {
            Image(systemName: "house.fill")
                .font(.system(size: 32))
                .foregroundColor(KestrelPalette.amber)
            Text("暂无家宽链式代理")
                .font(.system(size: 15, weight: .bold))
                .foregroundColor(KestrelPalette.textPrimary)
            Text("支持批量导入 socks5:// / http:// / https:// 或 ip:port:user:pass，经由 Kestrel VPS 加密转发出口。")
                .font(.system(size: 12))
                .foregroundColor(KestrelPalette.textSecondary)
                .multilineTextAlignment(.center)
        }
        .padding(.vertical, 22)
        .frame(maxWidth: .infinity)
        .kestrelCard()
    }
}

private struct NodeRowCardView: View {
    let node: GhostNode
    @ObservedObject var viewModel: GhostAppViewModel
    @Binding var renamingNodeID: String?
    @Binding var renameDraftText: String
    let onSwitchToConsole: () -> Void
    let onShareQR: () -> Void
    let onAssignGroup: () -> Void
    let onEditQuota: () -> Void

    var body: some View {
        let isSelected = (viewModel.activeNode?.id == node.id)
        let lat = viewModel.nodeLatencies[node.id]
        let usedBytes = viewModel.nodeMonthUsedBytes(for: node)
        let quotaBytes = node.monthlyQuotaGB > 0 ? UInt64(node.monthlyQuotaGB * 1024 * 1024 * 1024) : 0

        VStack(alignment: .leading, spacing: 8) {
            if renamingNodeID == node.id {
                HStack(spacing: 8) {
                    TextField("输入新节点名称", text: $renameDraftText)
                        .font(.system(size: 14))
                        .foregroundColor(KestrelPalette.textPrimary)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 8)
                        .background(KestrelPalette.cardAlt)
                        .overlay(RoundedRectangle(cornerRadius: 8).stroke(KestrelPalette.brand, lineWidth: 1))
                        .cornerRadius(8)
                    Button("保存") {
                        viewModel.renameNode(node, remark: renameDraftText)
                        renamingNodeID = nil
                        renameDraftText = ""
                    }
                    .font(.system(size: 13, weight: .bold))
                    .foregroundColor(.white)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .background(KestrelPalette.brand)
                    .cornerRadius(8)
                    Button("取消") {
                        renamingNodeID = nil
                        renameDraftText = ""
                    }
                    .font(.system(size: 13))
                    .foregroundColor(KestrelPalette.textSecondary)
                }
            } else {
                HStack(alignment: .center, spacing: 8) {
                    Button(action: {
                        viewModel.selectNode(node)
                        onSwitchToConsole()
                    }) {
                        HStack(spacing: 9) {
                            Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                                .font(.system(size: 18))
                                .foregroundColor(isSelected ? KestrelPalette.brand : KestrelPalette.border)

                            VStack(alignment: .leading, spacing: 3) {
                                HStack(spacing: 5) {
                                    Text(node.remark)
                                        .font(.system(size: 14, weight: .bold))
                                        .foregroundColor(KestrelPalette.textPrimary)
                                        .lineLimit(1)
                                    if !node.group.isEmpty {
                                        Text(node.group)
                                            .font(.system(size: 9, weight: .bold))
                                            .foregroundColor(KestrelPalette.textSecondary)
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 1.5)
                                            .background(KestrelPalette.cardAlt)
                                            .cornerRadius(4)
                                    }
                                    if isSelected {
                                        Text(viewModel.isConnected ? "当前" : "已选")
                                            .font(.system(size: 9, weight: .bold))
                                            .foregroundColor(viewModel.isConnected ? KestrelPalette.emerald : KestrelPalette.brand)
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 1.5)
                                            .background((viewModel.isConnected ? KestrelPalette.emerald : KestrelPalette.brand).opacity(0.12))
                                            .cornerRadius(4)
                                    }
                                }
                                Text("\(node.host):\(String(node.port)) · \(node.transport.uppercased())\(node.hopRange.isEmpty ? "" : " · Hop \(node.hopRange)")")
                                    .font(.system(size: 11, design: .monospaced))
                                    .monospacedDigit()
                                    .foregroundColor(KestrelPalette.textSecondary)
                                    .lineLimit(1)
                            }
                            Spacer()
                        }
                    }
                    .buttonStyle(.plain)

                    Button(action: { viewModel.pingSingleNode(node) }) {
                        let label: String = {
                            guard let lat = lat else { return "测速" }
                            return lat.ok ? "\(lat.rttMs)ms" : "超时"
                        }()
                        let col: Color = {
                            guard let lat = lat else { return KestrelPalette.textSecondary }
                            if !lat.ok { return KestrelPalette.crimson }
                            if lat.rttMs <= 120 { return KestrelPalette.emerald }
                            if lat.rttMs <= 260 { return KestrelPalette.amber }
                            return KestrelPalette.crimson
                        }()
                        Text(label)
                            .font(.system(size: 11, weight: .bold, design: .monospaced))
                            .monospacedDigit()
                            .foregroundColor(col)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 5)
                            .background(col.opacity(0.10))
                            .cornerRadius(6)
                    }

                    Menu {
                        Button {
                            UIPasteboard.general.string = node.uri
                            viewModel.showToast("已复制节点链接")
                        } label: {
                            Label("复制 ksl4:// 链接", systemImage: "doc.on.doc")
                        }
                        Button(action: onShareQR) {
                            Label("分享二维码", systemImage: "qrcode")
                        }
                        Button {
                            renamingNodeID = node.id
                            renameDraftText = node.remark
                        } label: {
                            Label("重命名", systemImage: "pencil")
                        }
                        Button(action: onAssignGroup) {
                            Label("设置分组", systemImage: "folder")
                        }
                        Button(action: onEditQuota) {
                            Label("设置月流量配额", systemImage: "chart.bar")
                        }
                        Divider()
                        Button(role: .destructive) {
                            viewModel.deleteNode(node)
                        } label: {
                            Label("删除节点", systemImage: "trash")
                        }
                    } label: {
                        Image(systemName: "ellipsis")
                            .font(.system(size: 14, weight: .bold))
                            .foregroundColor(KestrelPalette.textSecondary)
                            .frame(width: 28, height: 28)
                            .background(KestrelPalette.cardAlt)
                            .cornerRadius(7)
                    }
                }

                if quotaBytes > 0 {
                    let ratio = min(1.0, Double(usedBytes) / Double(quotaBytes))
                    let barColor: Color = ratio >= 0.9 ? KestrelPalette.crimson : (ratio >= 0.7 ? KestrelPalette.amber : KestrelPalette.emerald)
                    VStack(spacing: 3) {
                        HStack {
                            Text("本月已用 \(GhostByteFormatter.formatBytes(usedBytes)) / \(String(format: "%g GB", node.monthlyQuotaGB))")
                                .font(.system(size: 10, design: .monospaced))
                                .monospacedDigit()
                                .foregroundColor(barColor)
                            Spacer()
                            Text(String(format: "%.0f%%", ratio * 100))
                                .font(.system(size: 10, weight: .bold, design: .monospaced))
                                .foregroundColor(barColor)
                        }
                        GeometryReader { geo in
                            ZStack(alignment: .leading) {
                                RoundedRectangle(cornerRadius: 2)
                                    .fill(KestrelPalette.cardAlt)
                                RoundedRectangle(cornerRadius: 2)
                                    .fill(barColor)
                                    .frame(width: geo.size.width * CGFloat(ratio))
                            }
                        }
                        .frame(height: 4)
                    }
                }
            }
        }
        .padding(12)
        .background(KestrelPalette.card)
        .overlay(
            RoundedRectangle(cornerRadius: 13)
                .stroke(isSelected ? KestrelPalette.brand : KestrelPalette.border, lineWidth: isSelected ? 1.5 : 1)
        )
        .cornerRadius(13)
        .shadow(color: Color.black.opacity(0.03), radius: 5, x: 0, y: 2)
    }
}

private struct ResidentialRowCardView: View {
    let rn: GhostResidentialNode
    @ObservedObject var viewModel: GhostAppViewModel
    let onEdit: () -> Void
    let onShowCheck: (GhostResidentialCheckResult) -> Void

    var body: some View {
        let isActive = (viewModel.activeResidentialID == rn.id)
        let ping = viewModel.resLatencies[rn.id]
        let check = viewModel.resChecks[rn.id]
        let isChecking = viewModel.checkingResIDs.contains(rn.id)
        let frontLabel = rn.frontNodeID.isEmpty
            ? "跟随当前节点"
            : (viewModel.nodes.first(where: { $0.id == rn.frontNodeID })?.remark ?? "跟随当前节点")

        VStack(alignment: .leading, spacing: 9) {
            HStack(spacing: 8) {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(rn.displayName)
                            .font(.system(size: 14, weight: .bold))
                            .foregroundColor(KestrelPalette.textPrimary)
                            .lineLimit(1)
                        Text(rn.protocolType.uppercased())
                            .font(.system(size: 9, weight: .bold, design: .monospaced))
                            .foregroundColor(KestrelPalette.amber)
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1.5)
                            .background(KestrelPalette.amber.opacity(0.12))
                            .cornerRadius(4)
                        if isActive {
                            Text("已启用")
                                .font(.system(size: 9, weight: .bold))
                                .foregroundColor(KestrelPalette.emerald)
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1.5)
                                .background(KestrelPalette.emerald.opacity(0.12))
                                .cornerRadius(4)
                        }
                    }
                    Text("\(rn.addressString) · 前置: \(frontLabel)")
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundColor(KestrelPalette.textSecondary)
                        .lineLimit(1)
                }
                Spacer()
                Button(isActive ? "停用" : "启用") {
                    viewModel.activateResidentialNode(rn.id)
                }
                .font(.system(size: 12, weight: .bold))
                .foregroundColor(isActive ? KestrelPalette.crimson : .white)
                .padding(.horizontal, 12)
                .padding(.vertical, 6)
                .background(isActive ? KestrelPalette.crimson.opacity(0.12) : KestrelPalette.brand)
                .cornerRadius(8)
            }

            if let check = check, check.ok {
                Button(action: { onShowCheck(check) }) {
                    HStack(spacing: 6) {
                        Text("\(check.ipType) · 综合分 \(check.compositeScore)")
                            .font(.system(size: 11, weight: .bold))
                            .foregroundColor(check.compositeScore <= 35 ? KestrelPalette.emerald : (check.compositeScore <= 60 ? KestrelPalette.amber : KestrelPalette.crimson))
                        Text("· \(check.countryCode)/\(check.city) · \(check.exitIP)")
                            .font(.system(size: 10, design: .monospaced))
                            .foregroundColor(KestrelPalette.textSecondary)
                            .lineLimit(1)
                        Spacer()
                        Image(systemName: "chevron.right")
                            .font(.system(size: 10))
                            .foregroundColor(KestrelPalette.textSecondary)
                    }
                    .padding(8)
                    .background(KestrelPalette.cardAlt)
                    .cornerRadius(7)
                }
                .buttonStyle(.plain)
            }

            HStack(spacing: 6) {
                Button(action: { viewModel.pingResidentialNode(rn.id) }) {
                    let pingLabel: String = {
                        guard let ping = ping else { return "测速" }
                        return ping.ok ? "\(ping.rttMs)ms" : "超时"
                    }()
                    Text(pingLabel)
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .foregroundColor(KestrelPalette.brand)
                        .padding(.horizontal, 9)
                        .padding(.vertical, 5)
                        .background(KestrelPalette.brand.opacity(0.10))
                        .cornerRadius(6)
                }

                Button(action: { viewModel.checkResidentialNode(rn.id) }) {
                    Text(isChecking ? "体检中..." : "5源体检")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundColor(KestrelPalette.emerald)
                        .padding(.horizontal, 9)
                        .padding(.vertical, 5)
                        .background(KestrelPalette.emerald.opacity(0.10))
                        .cornerRadius(6)
                }
                .disabled(isChecking)

                Menu {
                    Button("跟随当前节点") {
                        viewModel.setResidentialFrontNode(id: rn.id, frontNodeID: "")
                    }
                    ForEach(viewModel.nodes) { n in
                        Button(n.remark) {
                            viewModel.setResidentialFrontNode(id: rn.id, frontNodeID: n.id)
                        }
                    }
                } label: {
                    Text("前置")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundColor(KestrelPalette.textPrimary)
                        .padding(.horizontal, 9)
                        .padding(.vertical, 5)
                        .background(KestrelPalette.cardAlt)
                        .cornerRadius(6)
                }

                Spacer()

                Menu {
                    Button(action: onEdit) {
                        Label("编辑", systemImage: "pencil")
                    }
                    Button {
                        UIPasteboard.general.string = rn.formattedURI()
                        viewModel.showToast("已复制家宽代理 URI")
                    } label: {
                        Label("复制 URI", systemImage: "doc.on.doc")
                    }
                    if let c = check, c.ok {
                        Button {
                            onShowCheck(c)
                        } label: {
                            Label("查看体检详情", systemImage: "checkmark.shield")
                        }
                    }
                    Divider()
                    Button(role: .destructive) {
                        viewModel.deleteResidentialNode(rn.id)
                    } label: {
                        Label("删除", systemImage: "trash")
                    }
                } label: {
                    Image(systemName: "ellipsis")
                        .font(.system(size: 13, weight: .bold))
                        .foregroundColor(KestrelPalette.textSecondary)
                        .frame(width: 28, height: 26)
                        .background(KestrelPalette.cardAlt)
                        .cornerRadius(6)
                }
            }
        }
        .padding(12)
        .background(KestrelPalette.card)
        .overlay(
            RoundedRectangle(cornerRadius: 13)
                .stroke(isActive ? KestrelPalette.emerald : KestrelPalette.border, lineWidth: isActive ? 1.5 : 1)
        )
        .cornerRadius(13)
    }
}

// MARK: - Tab 3: 流量与分流 (5 子视图)

private struct RoutingAndLogsTabView: View {
    @ObservedObject var viewModel: GhostAppViewModel
    @Binding var routeLogSegment: RouteLogSegment
    let onTapDiagnostic: () -> Void

    @State private var trafficStatsTab: TrafficStatsTab = .daily

    var body: some View {
        VStack(spacing: 10) {
            HStack(spacing: 8) {
                Picker("视图切换", selection: $routeLogSegment) {
                    ForEach(RouteLogSegment.allCases, id: \.self) { seg in
                        Text(seg.label).tag(seg)
                    }
                }
                .pickerStyle(.segmented)
                .onChange(of: routeLogSegment) { seg in
                    if seg == .stats {
                        viewModel.refreshTrafficStats()
                    }
                }

                Button(action: onTapDiagnostic) {
                    Image(systemName: "stethoscope")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundColor(KestrelPalette.brand)
                        .frame(width: 34, height: 32)
                        .background(KestrelPalette.card)
                        .overlay(RoundedRectangle(cornerRadius: 8).stroke(KestrelPalette.border, lineWidth: 1))
                        .cornerRadius(8)
                }
            }
            .padding(.horizontal, 16)
            .padding(.top, 10)

            ScrollView {
                VStack(spacing: 10) {
                    switch routeLogSegment {
                    case .streams:
                        LiveStreamsTabView(viewModel: viewModel)
                    case .routes:
                        RecentRoutesTabView(viewModel: viewModel)
                    case .stats:
                        TrafficStatsTabView(viewModel: viewModel, trafficStatsTab: $trafficStatsTab)
                    case .topUploads:
                        TopUploadsTabView(viewModel: viewModel)
                    case .logs:
                        RuntimeLogsTabView(viewModel: viewModel)
                    }
                }
                .padding(.horizontal, 16)
                .padding(.bottom, 16)
            }
        }
        .background(KestrelPalette.background)
    }
}

private struct LiveStreamsTabView: View {
    @ObservedObject var viewModel: GhostAppViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            let items = viewModel.status.liveStreams
            if items.isEmpty {
                Text("当前暂无活跃连接")
                    .font(.system(size: 12))
                    .foregroundColor(KestrelPalette.textSecondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .kestrelCard()
            } else {
                ForEach(items) { st in
                    let actColor = ConsoleHelpers.routeActionColor(st.action)
                    HStack(spacing: 8) {
                        VStack(alignment: .leading, spacing: 3) {
                            Text(st.target)
                                .font(.system(size: 12, weight: .semibold, design: .monospaced))
                                .foregroundColor(KestrelPalette.textPrimary)
                                .lineLimit(1)
                            HStack(spacing: 6) {
                                Text(st.action.uppercased())
                                    .font(.system(size: 9, weight: .bold, design: .monospaced))
                                    .foregroundColor(actColor)
                                    .padding(.horizontal, 5)
                                    .padding(.vertical, 1.5)
                                    .background(actColor.opacity(0.10))
                                    .cornerRadius(4)
                                Text("\(st.source) · \(GhostByteFormatter.formatDuration(st.durationS))")
                                    .font(.system(size: 10, design: .monospaced))
                                    .foregroundColor(KestrelPalette.textSecondary)
                            }
                        }
                        Spacer()
                        VStack(alignment: .trailing, spacing: 2) {
                            Text("↑ \(GhostByteFormatter.formatBytes(st.upBytes))")
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundColor(KestrelPalette.brand)
                            Text("↓ \(GhostByteFormatter.formatBytes(st.downBytes))")
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundColor(KestrelPalette.emerald)
                        }
                    }
                    .padding(10)
                    .background(KestrelPalette.card)
                    .overlay(RoundedRectangle(cornerRadius: 10).stroke(KestrelPalette.border, lineWidth: 1))
                    .cornerRadius(10)
                }
            }
        }
    }
}

private struct HitCounterBadgeView: View {
    let title: String
    let count: UInt64
    let accent: Color

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title)
                .font(.system(size: 11))
                .foregroundColor(KestrelPalette.textSecondary)
            Text("\(count)")
                .font(.system(size: 16, weight: .bold, design: .monospaced))
                .monospacedDigit()
                .foregroundColor(accent)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(10)
        .background(KestrelPalette.card)
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(KestrelPalette.border, lineWidth: 1))
        .cornerRadius(10)
    }
}

private struct RecentRoutesTabView: View {
    @ObservedObject var viewModel: GhostAppViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                HitCounterBadgeView(title: "直连命中", count: viewModel.ruleStats.directHits, accent: KestrelPalette.emerald)
                HitCounterBadgeView(title: "代理命中", count: viewModel.ruleStats.proxyHits, accent: KestrelPalette.brand)
                HitCounterBadgeView(title: "拦截", count: viewModel.ruleStats.rejectHits, accent: KestrelPalette.crimson)
            }

            let items = viewModel.status.recentRoutes
            if items.isEmpty {
                Text("暂无最近分流记录，连接后发起访问即可查看实时命中明细。")
                    .font(.system(size: 12))
                    .foregroundColor(KestrelPalette.textSecondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .kestrelCard()
            } else {
                ForEach(items) { item in
                    let actColor = ConsoleHelpers.routeActionColor(item.action)
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(alignment: .center, spacing: 8) {
                            Text(item.action.uppercased())
                                .font(.system(size: 9, weight: .bold, design: .monospaced))
                                .foregroundColor(actColor)
                                .padding(.horizontal, 5)
                                .padding(.vertical, 2)
                                .background(actColor.opacity(0.10))
                                .cornerRadius(4)
                            Text(item.target.isEmpty ? item.host : item.target)
                                .font(.system(size: 12, weight: .semibold, design: .monospaced))
                                .foregroundColor(KestrelPalette.textPrimary)
                                .lineLimit(1)
                            Spacer()
                            Text(item.time)
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundColor(KestrelPalette.textSecondary)
                        }
                        HStack(spacing: 6) {
                            Text(item.reason)
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundColor(KestrelPalette.textSecondary)
                                .lineLimit(1)
                            Spacer()
                            if !item.host.isEmpty {
                                Button("+代理") { viewModel.quickAddCustomRule(host: item.host, action: "PROXY") }
                                    .font(.system(size: 10, weight: .semibold))
                                    .foregroundColor(KestrelPalette.brand)
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 3)
                                    .background(KestrelPalette.brand.opacity(0.10))
                                    .cornerRadius(5)
                                Button("+直连") { viewModel.quickAddCustomRule(host: item.host, action: "DIRECT") }
                                    .font(.system(size: 10, weight: .semibold))
                                    .foregroundColor(KestrelPalette.emerald)
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 3)
                                    .background(KestrelPalette.emerald.opacity(0.10))
                                    .cornerRadius(5)
                                Button("+拦截") { viewModel.quickAddCustomRule(host: item.host, action: "REJECT") }
                                    .font(.system(size: 10, weight: .semibold))
                                    .foregroundColor(KestrelPalette.crimson)
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 3)
                                    .background(KestrelPalette.crimson.opacity(0.10))
                                    .cornerRadius(5)
                            }
                        }
                    }
                    .padding(10)
                    .background(KestrelPalette.card)
                    .overlay(RoundedRectangle(cornerRadius: 10).stroke(KestrelPalette.border, lineWidth: 1))
                    .cornerRadius(10)
                }
            }
        }
    }
}

private struct TrafficStatsTabView: View {
    @ObservedObject var viewModel: GhostAppViewModel
    @Binding var trafficStatsTab: TrafficStatsTab

    var body: some View {
        VStack(spacing: 10) {
            LazyVGrid(columns: [GridItem(.flexible(), spacing: 8), GridItem(.flexible(), spacing: 8)], spacing: 8) {
                NumericTrafficCellView(label: "今日合计", value: GhostByteFormatter.formatBytes(viewModel.trafficStats.today.total), accent: KestrelPalette.brand)
                NumericTrafficCellView(label: "本周合计", value: GhostByteFormatter.formatBytes(viewModel.trafficStats.week.total), accent: KestrelPalette.emerald)
                NumericTrafficCellView(label: "本月合计", value: GhostByteFormatter.formatBytes(viewModel.trafficStats.month.total), accent: KestrelPalette.textPrimary)
                NumericTrafficCellView(label: "累计总流量", value: GhostByteFormatter.formatBytes(viewModel.trafficStats.allTime.total), accent: KestrelPalette.textPrimary)
            }

            HStack(spacing: 8) {
                Picker("维度", selection: $trafficStatsTab) {
                    ForEach(TrafficStatsTab.allCases, id: \.self) { t in
                        Text(t.label).tag(t)
                    }
                }
                .pickerStyle(.segmented)

                Button("刷盘") { viewModel.flushTrafficStats() }
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(KestrelPalette.brand)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 6)
                    .background(KestrelPalette.brand.opacity(0.10))
                    .cornerRadius(6)

                Button("清空") { viewModel.resetTrafficStats() }
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(KestrelPalette.crimson)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 6)
                    .background(KestrelPalette.crimson.opacity(0.10))
                    .cornerRadius(6)
            }

            VStack(spacing: 6) {
                switch trafficStatsTab {
                case .daily:
                    PeriodBucketRowsView(buckets: viewModel.trafficStats.daily)
                case .weekly:
                    PeriodBucketRowsView(buckets: viewModel.trafficStats.weekly)
                case .monthly:
                    PeriodBucketRowsView(buckets: viewModel.trafficStats.monthly)
                case .nodes:
                    let rows = viewModel.trafficStats.nodesMonth
                    if rows.isEmpty {
                        Text("本月暂无节点流量记录")
                            .font(.system(size: 12))
                            .foregroundColor(KestrelPalette.textSecondary)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    } else {
                        ForEach(rows) { item in
                            HStack {
                                Text(item.name)
                                    .font(.system(size: 12, weight: .semibold))
                                    .foregroundColor(KestrelPalette.textPrimary)
                                    .lineLimit(1)
                                Spacer()
                                Text("\(GhostByteFormatter.formatBytes(item.total)) · \(String(format: "%.1f%%", item.pct))")
                                    .font(.system(size: 11, design: .monospaced))
                                    .monospacedDigit()
                                    .foregroundColor(KestrelPalette.brand)
                            }
                            .padding(.vertical, 4)
                        }
                    }
                }
            }
            .kestrelCard()
        }
    }
}

private struct PeriodBucketRowsView: View {
    let buckets: [GhostTrafficPeriodBucket]

    var body: some View {
        let nonEmpty = buckets.filter { $0.total > 0 }
        let display = nonEmpty.isEmpty ? Array(buckets.prefix(7)) : nonEmpty
        if display.isEmpty {
            Text("暂无统计数据")
                .font(.system(size: 12))
                .foregroundColor(KestrelPalette.textSecondary)
                .frame(maxWidth: .infinity, alignment: .leading)
        } else {
            ForEach(display) { b in
                HStack {
                    Text(b.label)
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundColor(KestrelPalette.textPrimary)
                    Spacer()
                    Text("↑\(GhostByteFormatter.formatBytes(b.up))")
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundColor(KestrelPalette.brand)
                    Text("↓\(GhostByteFormatter.formatBytes(b.down))")
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundColor(KestrelPalette.emerald)
                }
                .padding(.vertical, 3)
            }
        }
    }
}

private struct TopUploadsTabView: View {
    @ObservedObject var viewModel: GhostAppViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            let items = viewModel.status.topUploads
            if items.isEmpty {
                Text("暂无上传目标统计")
                    .font(.system(size: 12))
                    .foregroundColor(KestrelPalette.textSecondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .kestrelCard()
            } else {
                ForEach(items) { item in
                    HStack(spacing: 8) {
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 5) {
                                Text(item.target)
                                    .font(.system(size: 12, weight: .semibold, design: .monospaced))
                                    .foregroundColor(KestrelPalette.textPrimary)
                                    .lineLimit(1)
                                if item.highUpload {
                                    Text("高上行")
                                        .font(.system(size: 9, weight: .bold))
                                        .foregroundColor(KestrelPalette.crimson)
                                        .padding(.horizontal, 4)
                                        .padding(.vertical, 1)
                                        .background(KestrelPalette.crimson.opacity(0.12))
                                        .cornerRadius(4)
                                }
                            }
                            Text("命中 \(item.hits) · 近10s ↑\(GhostByteFormatter.formatBytes(item.window10sUp))")
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundColor(KestrelPalette.textSecondary)
                        }
                        Spacer()
                        VStack(alignment: .trailing, spacing: 2) {
                            Text("↑ \(GhostByteFormatter.formatBytes(item.upBytes))")
                                .font(.system(size: 11, weight: .bold, design: .monospaced))
                                .foregroundColor(item.highUpload ? KestrelPalette.crimson : KestrelPalette.brand)
                            Text("↓ \(GhostByteFormatter.formatBytes(item.downBytes))")
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundColor(KestrelPalette.emerald)
                        }
                    }
                    .padding(10)
                    .background(KestrelPalette.card)
                    .overlay(RoundedRectangle(cornerRadius: 10).stroke(KestrelPalette.border, lineWidth: 1))
                    .cornerRadius(10)
                }
            }
        }
    }
}

private struct RuntimeLogsTabView: View {
    @ObservedObject var viewModel: GhostAppViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("运行日志 (\(viewModel.combinedLogs.count))")
                    .font(.system(size: 13, weight: .bold))
                    .foregroundColor(KestrelPalette.textPrimary)
                    .monospacedDigit()
                Spacer()
                Button("复制全部") {
                    let text = viewModel.combinedLogs.map { "\($0.time) \($0.message)" }.joined(separator: "\n")
                    UIPasteboard.general.string = text
                    viewModel.showToast("已复制运行日志")
                }
                .font(.system(size: 12, weight: .semibold))
                .foregroundColor(KestrelPalette.brand)

                Button("清空") {
                    viewModel.clearLogs()
                }
                .font(.system(size: 12, weight: .semibold))
                .foregroundColor(KestrelPalette.textSecondary)
                .padding(.leading, 10)
            }

            VStack(alignment: .leading, spacing: 6) {
                let entries = Array(viewModel.combinedLogs.suffix(80).reversed())
                if entries.isEmpty {
                    Text("等待引擎事件...")
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundColor(KestrelPalette.textSecondary)
                } else {
                    ForEach(entries) { item in
                        HStack(alignment: .top, spacing: 6) {
                            Text(item.time)
                                .font(.system(size: 10, design: .monospaced))
                                .monospacedDigit()
                                .foregroundColor(KestrelPalette.textSecondary)
                            Text(item.message)
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundColor(ConsoleHelpers.logColor(for: item.message))
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                }
            }
            .kestrelCard()
        }
    }
}

// MARK: - Tab 4: 设置

private struct SettingsTabView: View {
    @ObservedObject var viewModel: GhostAppViewModel

    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                SettingsAvailabilityCardView(viewModel: viewModel)
                SettingsNetworkParamsCardView(viewModel: viewModel)
                SettingsRulesetCardView(viewModel: viewModel)
                SettingsCustomRulesCardView(viewModel: viewModel)
                SettingsPortBindingsCardView(viewModel: viewModel)
                SettingsUpdateCardView(viewModel: viewModel)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 14)
        }
        .background(KestrelPalette.background)
    }
}

private struct SettingsAvailabilityCardView: View {
    @ObservedObject var viewModel: GhostAppViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("高可用与防泄露")
                .font(.system(size: 14, weight: .bold))
                .foregroundColor(KestrelPalette.textPrimary)

            Toggle(isOn: Binding(
                get: { viewModel.autoFailover },
                set: { viewModel.setAutoFailover($0) }
            )) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("节点自动故障转移")
                        .font(.system(size: 14, weight: .medium))
                        .foregroundColor(KestrelPalette.textPrimary)
                    Text("当前节点失联 15s 自动测速切换至最快备用节点。")
                        .font(.system(size: 11))
                        .foregroundColor(KestrelPalette.textSecondary)
                }
            }
            .tint(KestrelPalette.brand)

            Toggle(isOn: Binding(
                get: { viewModel.blockStunBypass },
                set: { viewModel.setBlockStunBypass($0) }
            )) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("STUN / WebRTC 防泄露")
                        .font(.system(size: 14, weight: .medium))
                        .foregroundColor(KestrelPalette.textPrimary)
                    Text("强制 STUN/TURN 流量走代理，避免真实 IP 泄露。")
                        .font(.system(size: 11))
                        .foregroundColor(KestrelPalette.textSecondary)
                }
            }
            .tint(KestrelPalette.brand)

            Toggle(isOn: Binding(
                get: { viewModel.enableIPv6 },
                set: { viewModel.setEnableIPv6($0) }
            )) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("开启 IPv6 双栈分流")
                        .font(.system(size: 14, weight: .medium))
                        .foregroundColor(KestrelPalette.textPrimary)
                    Text("关闭时 AAAA 立即返回 NODATA 防泄露；纯 IPv6 蜂窝仍自动走 NAT64。")
                        .font(.system(size: 11))
                        .foregroundColor(KestrelPalette.textSecondary)
                }
            }
            .tint(KestrelPalette.brand)
        }
        .kestrelCard()
    }
}

private struct LabeledNumberFieldView: View {
    let title: String
    @Binding var text: String

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.system(size: 11, weight: .medium))
                .foregroundColor(KestrelPalette.textSecondary)
            TextField("", text: $text)
                .keyboardType(.numberPad)
                .font(.system(size: 14, design: .monospaced))
                .monospacedDigit()
                .foregroundColor(KestrelPalette.textPrimary)
                .padding(.horizontal, 10)
                .padding(.vertical, 9)
                .background(KestrelPalette.cardAlt)
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(KestrelPalette.border, lineWidth: 1))
                .cornerRadius(8)
        }
    }
}

private struct SettingsNetworkParamsCardView: View {
    @ObservedObject var viewModel: GhostAppViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("带宽限速、端口跃迁与本地端口")
                .font(.system(size: 14, weight: .bold))
                .foregroundColor(KestrelPalette.textPrimary)

            HStack(spacing: 10) {
                LabeledNumberFieldView(title: "上行限速 (Mbps, 0=自动)", text: $viewModel.upMbpsText)
                LabeledNumberFieldView(title: "下行限速 (Mbps, 0=自动)", text: $viewModel.downMbpsText)
            }

            VStack(alignment: .leading, spacing: 4) {
                Text("UDP 端口跃迁范围 (如 20000-32000)")
                    .font(.system(size: 11, weight: .medium))
                    .foregroundColor(KestrelPalette.textSecondary)
                TextField("留空关闭跃迁", text: $viewModel.hopRangeText)
                    .font(.system(size: 13, design: .monospaced))
                    .foregroundColor(KestrelPalette.textPrimary)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 9)
                    .background(KestrelPalette.cardAlt)
                    .overlay(RoundedRectangle(cornerRadius: 8).stroke(KestrelPalette.border, lineWidth: 1))
                    .cornerRadius(8)
            }

            HStack(spacing: 10) {
                LabeledNumberFieldView(title: "SOCKS5 本地端口", text: $viewModel.socksPortText)
                LabeledNumberFieldView(title: "HTTP 本地端口", text: $viewModel.httpPortText)
            }

            Button(action: { viewModel.applySettings() }) {
                Text("保存并热应用参数")
                    .font(.system(size: 14, weight: .bold))
                    .foregroundColor(.white)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 11)
                    .background(KestrelPalette.brand)
                    .cornerRadius(10)
            }
        }
        .kestrelCard()
    }
}

private struct SettingsRulesetCardView: View {
    @ObservedObject var viewModel: GhostAppViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("离线 KSLR 规则库")
                    .font(.system(size: 14, weight: .bold))
                    .foregroundColor(KestrelPalette.textPrimary)
                Spacer()
                Text(viewModel.ruleStats.rulesetVersion)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundColor(KestrelPalette.brand)
            }

            Text("内置域名 \(viewModel.ruleStats.builtinDomains) 条 · CIDR \(viewModel.ruleStats.builtinCidrs) 条 · 自定义 \(viewModel.ruleStats.customRules) 条 · 来源: \(viewModel.ruleStats.rulesSource)")
                .font(.system(size: 12))
                .monospacedDigit()
                .foregroundColor(KestrelPalette.textSecondary)

            Button(action: { viewModel.updateRuleBundle() }) {
                HStack(spacing: 8) {
                    if viewModel.isUpdatingRules {
                        ProgressView()
                            .progressViewStyle(CircularProgressViewStyle(tint: KestrelPalette.brand))
                    } else {
                        Image(systemName: "arrow.triangle.2.circlepath")
                            .font(.system(size: 13, weight: .semibold))
                    }
                    Text(viewModel.isUpdatingRules ? "正在更新规则库..." : "更新分流规则库")
                        .font(.system(size: 13, weight: .semibold))
                }
                .foregroundColor(KestrelPalette.brand)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 10)
                .background(KestrelPalette.brand.opacity(0.09))
                .cornerRadius(9)
            }
            .disabled(viewModel.isUpdatingRules)
        }
        .kestrelCard()
    }
}

private struct SettingsCustomRulesCardView: View {
    @ObservedObject var viewModel: GhostAppViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("自定义规则 (Clash / Surge 格式)")
                .font(.system(size: 14, weight: .bold))
                .foregroundColor(KestrelPalette.textPrimary)
            Text("每行一条，例如：DOMAIN-SUFFIX,baidu.com,DIRECT 或 IP-CIDR,1.1.1.1/32,PROXY")
                .font(.system(size: 11))
                .foregroundColor(KestrelPalette.textSecondary)

            TextEditor(text: $viewModel.customRulesText)
                .font(.system(size: 12, design: .monospaced))
                .foregroundColor(KestrelPalette.textPrimary)
                .frame(minHeight: 100)
                .padding(8)
                .background(KestrelPalette.cardAlt)
                .overlay(RoundedRectangle(cornerRadius: 9).stroke(KestrelPalette.border, lineWidth: 1))
                .cornerRadius(9)

            Button(action: { viewModel.applySettings() }) {
                Text("保存自定义规则")
                    .font(.system(size: 14, weight: .bold))
                    .foregroundColor(.white)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 11)
                    .background(KestrelPalette.brand)
                    .cornerRadius(10)
            }
        }
        .kestrelCard()
    }
}

private struct SettingsPortBindingsCardView: View {
    @ObservedObject var viewModel: GhostAppViewModel

    @State private var newPortBindPortText: String = ""
    @State private var newPortBindNodeID: String = ""
    @State private var newPortBindRemark: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("多端口节点映射（独立端口 · 全局直通）")
                .font(.system(size: 14, weight: .bold))
                .foregroundColor(KestrelPalette.textPrimary)
            Text("同一端口同时支持 HTTP 与 SOCKS5，接入该端口的流量全部全局走对应节点。")
                .font(.system(size: 11))
                .foregroundColor(KestrelPalette.textSecondary)

            if viewModel.nodes.isEmpty {
                Text("请先导入至少一个节点")
                    .font(.system(size: 12))
                    .foregroundColor(KestrelPalette.textSecondary)
            } else {
                let effectiveNodeID = viewModel.nodes.contains(where: { $0.id == newPortBindNodeID })
                    ? newPortBindNodeID
                    : (viewModel.nodes.first?.id ?? "")

                HStack(spacing: 8) {
                    TextField("端口 如 7894", text: $newPortBindPortText)
                        .textFieldStyle(.plain)
                        .keyboardType(.numberPad)
                        .font(.system(size: 13, design: .monospaced))
                        .frame(width: 96)
                        .padding(8)
                        .background(KestrelPalette.cardAlt)
                        .cornerRadius(8)

                    Picker("节点", selection: Binding(
                        get: { effectiveNodeID },
                        set: { newPortBindNodeID = $0 }
                    )) {
                        ForEach(viewModel.nodes) { node in
                            Text(node.remark).tag(node.id)
                        }
                    }
                    .pickerStyle(.menu)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(KestrelPalette.cardAlt)
                    .cornerRadius(8)

                    Button("添加") {
                        if viewModel.addOrUpdatePortBinding(
                            portText: newPortBindPortText,
                            nodeID: effectiveNodeID,
                            remark: newPortBindRemark
                        ) {
                            newPortBindPortText = ""
                            newPortBindRemark = ""
                        }
                    }
                    .font(.system(size: 13, weight: .bold))
                    .foregroundColor(.white)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .background(KestrelPalette.brand)
                    .cornerRadius(8)
                }

                if viewModel.portBindings.isEmpty {
                    Text("暂无独立端口映射")
                        .font(.system(size: 12))
                        .foregroundColor(KestrelPalette.textSecondary)
                        .padding(.vertical, 4)
                } else {
                    ForEach(viewModel.portBindings) { b in
                        let live = viewModel.status.portBindings.first(where: { $0.port == b.port })
                        HStack(spacing: 8) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("127.0.0.1:\(b.port) → \(viewModel.nodeRemarkForPortBinding(b))")
                                    .font(.system(size: 12, weight: .semibold, design: .monospaced))
                                    .foregroundColor(KestrelPalette.textPrimary)
                                    .lineLimit(1)
                                Text(ConsoleHelpers.portBindingStateLabel(config: b, live: live))
                                    .font(.system(size: 11))
                                    .foregroundColor(ConsoleHelpers.portBindingStateColor(config: b, live: live))
                            }
                            Spacer()
                            Button(b.enabled ? "停用" : "启用") {
                                viewModel.togglePortBinding(port: b.port)
                            }
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundColor(KestrelPalette.brand)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 5)
                            .background(KestrelPalette.brand.opacity(0.10))
                            .cornerRadius(6)

                            Button("删除") {
                                viewModel.removePortBinding(port: b.port)
                            }
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundColor(KestrelPalette.crimson)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 5)
                            .background(KestrelPalette.crimson.opacity(0.10))
                            .cornerRadius(6)
                        }
                        .padding(8)
                        .background(KestrelPalette.cardAlt)
                        .cornerRadius(8)
                    }
                }
            }
        }
        .kestrelCard()
    }
}

private struct SettingsUpdateCardView: View {
    @ObservedObject var viewModel: GhostAppViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("版本更新与全能签源")
                .font(.system(size: 14, weight: .bold))
                .foregroundColor(KestrelPalette.textPrimary)

            HStack(spacing: 10) {
                Button(action: { viewModel.checkAppUpdate() }) {
                    HStack(spacing: 6) {
                        if viewModel.isCheckingUpdate {
                            ProgressView()
                                .progressViewStyle(CircularProgressViewStyle(tint: KestrelPalette.brand))
                                .scaleEffect(0.75)
                        } else {
                            Image(systemName: "arrow.down.circle")
                        }
                        Text(viewModel.isCheckingUpdate ? "检查中..." : "检查新版本")
                    }
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundColor(KestrelPalette.brand)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 9)
                    .background(KestrelPalette.brand.opacity(0.09))
                    .cornerRadius(8)
                }
                .disabled(viewModel.isCheckingUpdate)

                Button(action: {
                    let srcURL = viewModel.updateInfo?.omniSignSourceURL ?? "https://github.com/0xSny/Ghost/releases/latest/download/source.json"
                    UIPasteboard.general.string = srcURL
                    viewModel.showToast("已复制全能签源订阅地址")
                }) {
                    Label("复制软件源", systemImage: "doc.on.doc")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundColor(KestrelPalette.textPrimary)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 9)
                        .background(KestrelPalette.cardAlt)
                        .overlay(RoundedRectangle(cornerRadius: 8).stroke(KestrelPalette.border, lineWidth: 1))
                        .cornerRadius(8)
                }
            }

            if let info = viewModel.updateInfo {
                Text(info.hasUpdate
                     ? "发现新版 \(info.tagName)（当前 \(info.currentVersion)），请在全能签下拉刷新软件源重签更新。"
                     : "当前已是最新版本 (\(info.tagName))")
                    .font(.system(size: 11))
                    .foregroundColor(info.hasUpdate ? KestrelPalette.emerald : KestrelPalette.textSecondary)
            }

            Divider()
            Text("Kestrel Duo · \(ConsoleHelpers.dynamicVersionText(for: viewModel))")
                .font(.system(size: 11, weight: .bold))
                .foregroundColor(KestrelPalette.textPrimary)
            Text("Main Bundle: \(Bundle.main.bundleIdentifier ?? "-")")
                .font(.system(size: 10, design: .monospaced))
                .foregroundColor(KestrelPalette.textSecondary)
                .lineLimit(1)
            Text("Tunnel Extension: \(viewModel.detectedExtensionBundleID)")
                .font(.system(size: 10, design: .monospaced))
                .foregroundColor(KestrelPalette.textSecondary)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .kestrelCard()
    }
}

// MARK: - Sheet Router & Standalone Sheet Views

private struct ConsoleSheetRouterView: View {
    let sheet: ConsoleActiveSheet
    @ObservedObject var viewModel: GhostAppViewModel
    @Binding var importURIText: String
    let currentCustomGroupName: String
    let onDismiss: () -> Void
    let onPresentImportAfterScanFailure: (String) -> Void

    var body: some View {
        switch sheet {
        case .importNode:
            ImportNodeSheetView(
                viewModel: viewModel,
                importURIText: $importURIText,
                targetGroup: currentCustomGroupName,
                onDismiss: onDismiss
            )
        case .qrScanner:
            QRScannerSheetView { scanned in
                if viewModel.importLink(scanned, targetGroup: currentCustomGroupName) {
                    importURIText = ""
                    onDismiss()
                } else {
                    onPresentImportAfterScanFailure(scanned)
                }
            }
            .preferredColorScheme(.dark)
        case .diagnostic:
            DiagnosticSheetView(viewModel: viewModel, onDismiss: onDismiss)
        case .addResidential:
            AddOrEditResidentialSheetView(editing: nil, viewModel: viewModel, onDismiss: onDismiss)
        case .editResidential(let item):
            AddOrEditResidentialSheetView(editing: item, viewModel: viewModel, onDismiss: onDismiss)
        case .residentialCheck(let res):
            ResidentialCheckSheetView(res: res, viewModel: viewModel, onDismiss: onDismiss)
        case .qrShare(let node):
            QRShareSheetView(node: node, viewModel: viewModel, onDismiss: onDismiss)
        case .assignGroup(let node):
            AssignGroupSheetView(node: node, viewModel: viewModel, onDismiss: onDismiss)
        }
    }
}

private struct ImportNodeSheetView: View {
    @ObservedObject var viewModel: GhostAppViewModel
    @Binding var importURIText: String
    let targetGroup: String
    let onDismiss: () -> Void

    var body: some View {
        NavigationView {
            VStack(alignment: .leading, spacing: 14) {
                Text("粘贴 ksl4://、gft3://、gft2:// 或 gft:// 节点链接（支持多行批量导入）")
                    .font(.system(size: 13))
                    .foregroundColor(KestrelPalette.textSecondary)

                TextEditor(text: $importURIText)
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundColor(KestrelPalette.textPrimary)
                    .frame(height: 150)
                    .padding(10)
                    .background(KestrelPalette.card)
                    .overlay(RoundedRectangle(cornerRadius: 10).stroke(KestrelPalette.border, lineWidth: 1))
                    .cornerRadius(10)

                HStack(spacing: 10) {
                    Button("从剪贴板粘贴") {
                        if let clip = UIPasteboard.general.string {
                            importURIText = clip.trimmingCharacters(in: .whitespacesAndNewlines)
                        }
                    }
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundColor(KestrelPalette.textPrimary)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 11)
                    .background(KestrelPalette.cardAlt)
                    .overlay(RoundedRectangle(cornerRadius: 10).stroke(KestrelPalette.border, lineWidth: 1))
                    .cornerRadius(10)

                    Button("解析并导入") {
                        if viewModel.importLink(importURIText, targetGroup: targetGroup) {
                            importURIText = ""
                            onDismiss()
                        }
                    }
                    .font(.system(size: 13, weight: .bold))
                    .foregroundColor(.white)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 11)
                    .background(KestrelPalette.brand)
                    .cornerRadius(10)
                }
                Spacer()
            }
            .padding(16)
            .background(KestrelPalette.background.ignoresSafeArea())
            .navigationTitle("导入节点链接")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("关闭", action: onDismiss)
                }
            }
        }
        .preferredColorScheme(.light)
    }
}

private struct AddOrEditResidentialSheetView: View {
    let editing: GhostResidentialNode?
    @ObservedObject var viewModel: GhostAppViewModel
    let onDismiss: () -> Void

    @State private var nameDraft: String
    @State private var uriDraft: String

    init(editing: GhostResidentialNode?, viewModel: GhostAppViewModel, onDismiss: @escaping () -> Void) {
        self.editing = editing
        self.viewModel = viewModel
        self.onDismiss = onDismiss
        _nameDraft = State(initialValue: editing?.name ?? "")
        _uriDraft = State(initialValue: editing?.formattedURI() ?? "")
    }

    var body: some View {
        NavigationView {
            VStack(alignment: .leading, spacing: 12) {
                Text("支持 socks5://user:pass@ip:port、http://、https:// 或 ip:port:user:pass")
                    .font(.system(size: 12))
                    .foregroundColor(KestrelPalette.textSecondary)

                if editing != nil {
                    TextField("备注名称", text: $nameDraft)
                        .font(.system(size: 13))
                        .padding(10)
                        .background(KestrelPalette.card)
                        .overlay(RoundedRectangle(cornerRadius: 8).stroke(KestrelPalette.border, lineWidth: 1))
                        .cornerRadius(8)
                }

                TextEditor(text: $uriDraft)
                    .font(.system(size: 12, design: .monospaced))
                    .frame(height: 120)
                    .padding(8)
                    .background(KestrelPalette.card)
                    .overlay(RoundedRectangle(cornerRadius: 8).stroke(KestrelPalette.border, lineWidth: 1))
                    .cornerRadius(8)

                Button(editing == nil ? "解析并添加" : "保存修改") {
                    let ok: Bool
                    if let ed = editing {
                        ok = viewModel.updateResidentialNode(id: ed.id, name: nameDraft, uri: uriDraft)
                    } else {
                        ok = viewModel.importResidentialText(uriDraft)
                    }
                    if ok {
                        onDismiss()
                    }
                }
                .font(.system(size: 14, weight: .bold))
                .foregroundColor(.white)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 12)
                .background(KestrelPalette.brand)
                .cornerRadius(10)

                Spacer()
            }
            .padding(16)
            .background(KestrelPalette.background.ignoresSafeArea())
            .navigationTitle(editing == nil ? "添加家宽代理" : "编辑家宽代理")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("关闭", action: onDismiss)
                }
            }
        }
        .preferredColorScheme(.light)
    }
}

private struct ResidentialCheckSheetView: View {
    let res: GhostResidentialCheckResult
    @ObservedObject var viewModel: GhostAppViewModel
    let onDismiss: () -> Void

    var body: some View {
        NavigationView {
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text(res.verdict.isEmpty ? "体检结果" : res.verdict)
                                .font(.system(size: 16, weight: .bold))
                                .foregroundColor(res.compositeScore <= 35 ? KestrelPalette.emerald : (res.compositeScore <= 60 ? KestrelPalette.amber : KestrelPalette.crimson))
                            Spacer()
                            Text("综合分 \(res.compositeScore)")
                                .font(.system(size: 14, weight: .bold, design: .monospaced))
                                .foregroundColor(KestrelPalette.textPrimary)
                        }
                        Text("出口 IP: \(res.exitIP)  ·  延迟 \(res.rttMs)ms")
                            .font(.system(size: 12, design: .monospaced))
                        Text("地区: \(res.countryCode) / \(res.region) / \(res.city)")
                            .font(.system(size: 12))
                        Text("ISP: \(res.isp) (\(res.asInfo))")
                            .font(.system(size: 12))
                        Text("rDNS: \(res.hostname.isEmpty ? "无" : res.hostname) [\(res.rdnsType)]")
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundColor(KestrelPalette.textSecondary)
                        Text("黑名单: \(res.blacklistsHit.isEmpty ? "纯净无命中 (\(res.blacklistsChecked) 项已检)" : res.blacklistsHit.joined(separator: ", "))")
                            .font(.system(size: 11))
                            .foregroundColor(res.blacklistsHit.isEmpty ? KestrelPalette.emerald : KestrelPalette.crimson)
                    }
                    .kestrelCard()

                    VStack(alignment: .leading, spacing: 8) {
                        Text("5 源情报明细")
                            .font(.system(size: 13, weight: .bold))
                        ForEach(res.sources) { s in
                            VStack(alignment: .leading, spacing: 2) {
                                HStack {
                                    Text(s.source)
                                        .font(.system(size: 12, weight: .bold))
                                    Spacer()
                                    Text(s.ok ? "OK · \(s.latencyMs)ms" : "失败")
                                        .font(.system(size: 10, design: .monospaced))
                                        .foregroundColor(s.ok ? KestrelPalette.emerald : KestrelPalette.crimson)
                                }
                                Text(s.ok ? s.summary : s.error)
                                    .font(.system(size: 11))
                                    .foregroundColor(KestrelPalette.textSecondary)
                            }
                            .padding(8)
                            .background(KestrelPalette.cardAlt)
                            .cornerRadius(7)
                        }
                    }
                    .kestrelCard()

                    Button("复制体检报告") {
                        UIPasteboard.general.string = viewModel.formatResidentialReport(res)
                        viewModel.showToast("已复制家宽体检报告")
                    }
                    .font(.system(size: 13, weight: .bold))
                    .foregroundColor(.white)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 12)
                    .background(KestrelPalette.brand)
                    .cornerRadius(10)
                }
                .padding(16)
            }
            .background(KestrelPalette.background.ignoresSafeArea())
            .navigationTitle("家宽纯净度体检")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("关闭", action: onDismiss)
                }
            }
        }
        .preferredColorScheme(.light)
    }
}

private struct QRShareSheetView: View {
    let node: GhostNode
    @ObservedObject var viewModel: GhostAppViewModel
    let onDismiss: () -> Void

    var body: some View {
        NavigationView {
            VStack(spacing: 16) {
                Text(node.remark)
                    .font(.system(size: 16, weight: .bold))
                    .foregroundColor(KestrelPalette.textPrimary)

                if let img = ConsoleHelpers.renderQRCodeImage(from: node.uri) {
                    Image(uiImage: img)
                        .interpolation(.none)
                        .resizable()
                        .scaledToFit()
                        .frame(width: 240, height: 240)
                        .padding(16)
                        .background(Color.white)
                        .cornerRadius(16)
                        .shadow(color: Color.black.opacity(0.08), radius: 8, x: 0, y: 4)
                }

                Text(node.uri)
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundColor(KestrelPalette.textSecondary)
                    .lineLimit(3)
                    .padding(.horizontal, 12)

                Button("复制节点链接") {
                    UIPasteboard.general.string = node.uri
                    viewModel.showToast("已复制 ksl4:// 链接")
                }
                .font(.system(size: 14, weight: .bold))
                .foregroundColor(.white)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 12)
                .background(KestrelPalette.brand)
                .cornerRadius(10)

                Spacer()
            }
            .padding(20)
            .background(KestrelPalette.background.ignoresSafeArea())
            .navigationTitle("节点分享二维码")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("关闭", action: onDismiss)
                }
            }
        }
        .preferredColorScheme(.light)
    }
}

private struct AssignGroupSheetView: View {
    let node: GhostNode
    @ObservedObject var viewModel: GhostAppViewModel
    let onDismiss: () -> Void

    var body: some View {
        NavigationView {
            List {
                Button("未分组") {
                    viewModel.setNodeGroup(node, group: "")
                    onDismiss()
                }
                ForEach(viewModel.nodeGroups, id: \.self) { g in
                    Button {
                        viewModel.setNodeGroup(node, group: g)
                        onDismiss()
                    } label: {
                        HStack {
                            Text(g)
                            Spacer()
                            if node.group == g {
                                Image(systemName: "checkmark")
                                    .foregroundColor(KestrelPalette.brand)
                            }
                        }
                    }
                }
            }
            .navigationTitle("设置节点分组")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("关闭", action: onDismiss)
                }
            }
        }
        .preferredColorScheme(.light)
    }
}

private struct DiagnosticSheetView: View {
    @ObservedObject var viewModel: GhostAppViewModel
    let onDismiss: () -> Void

    var body: some View {
        NavigationView {
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    Text(viewModel.diagnosticText.isEmpty ? "正在采集诊断信息..." : viewModel.diagnosticText)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundColor(KestrelPalette.textPrimary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(12)
                        .background(KestrelPalette.card)
                        .overlay(RoundedRectangle(cornerRadius: 10).stroke(KestrelPalette.border, lineWidth: 1))
                        .cornerRadius(10)

                    Button("复制诊断报告") {
                        UIPasteboard.general.string = viewModel.diagnosticText
                        viewModel.showToast("已复制诊断报告")
                    }
                    .font(.system(size: 13, weight: .bold))
                    .foregroundColor(.white)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 12)
                    .background(KestrelPalette.brand)
                    .cornerRadius(10)
                }
                .padding(16)
            }
            .background(KestrelPalette.background.ignoresSafeArea())
            .navigationTitle("脱敏诊断报告")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("关闭", action: onDismiss)
                }
            }
        }
        .preferredColorScheme(.light)
    }
}

private struct TunnelErrorSheetView: View {
    let report: GhostTunnelErrorReport
    @ObservedObject var viewModel: GhostAppViewModel

    var body: some View {
        NavigationView {
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    Text(report.title)
                        .font(.system(size: 16, weight: .bold))
                        .foregroundColor(KestrelPalette.crimson)

                    VStack(alignment: .leading, spacing: 6) {
                        Text("Domain: \(report.domain)")
                        Text("Code: \(report.code)")
                            .monospacedDigit()
                        Text("Main Bundle: \(report.mainBundleID)")
                        Text("Extension Bundle: \(report.extensionBundleID)")
                        Text("Message: \(report.message)")
                    }
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundColor(KestrelPalette.textPrimary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(12)
                    .background(KestrelPalette.card)
                    .overlay(RoundedRectangle(cornerRadius: 10).stroke(KestrelPalette.border, lineWidth: 1))
                    .cornerRadius(10)

                    Text(report.hint)
                        .font(.system(size: 12, weight: .medium))
                        .foregroundColor(KestrelPalette.amber)
                        .padding(12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(KestrelPalette.amber.opacity(0.10))
                        .overlay(RoundedRectangle(cornerRadius: 10).stroke(KestrelPalette.amber.opacity(0.25), lineWidth: 1))
                        .cornerRadius(10)

                    Button("复制完整错误详情") {
                        UIPasteboard.general.string = "\(report.title)\nDomain: \(report.domain)\nCode: \(report.code)\nMain: \(report.mainBundleID)\nExt: \(report.extensionBundleID)\nMessage: \(report.message)\nHint: \(report.hint)"
                        viewModel.showToast("已复制系统错误报告")
                    }
                    .font(.system(size: 13, weight: .bold))
                    .foregroundColor(.white)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 12)
                    .background(KestrelPalette.brand)
                    .cornerRadius(10)
                }
                .padding(16)
            }
            .background(KestrelPalette.background.ignoresSafeArea())
            .navigationTitle("NetworkExtension 错误详情")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("关闭") { viewModel.tunnelErrorReport = nil }
                }
            }
        }
        .preferredColorScheme(.light)
    }
}

private extension View {
    func kestrelCard() -> some View {
        self
            .padding(14)
            .background(KestrelPalette.card)
            .overlay(RoundedRectangle(cornerRadius: 14).stroke(KestrelPalette.border, lineWidth: 1))
            .cornerRadius(14)
            .shadow(color: Color.black.opacity(0.03), radius: 6, x: 0, y: 2)
    }
}
