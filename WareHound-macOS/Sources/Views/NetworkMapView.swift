import SwiftUI
import AppKit

struct NetworkMapView: View {
    enum Mode: String, CaseIterable, Identifiable {
        case map = "Map"
        case devices = "Devices"
        var id: String { rawValue }
    }

    @Bindable var viewModel: NetworkMapViewModel
    let capture: CaptureViewModel
    var onShowInCapture: (String) -> Void = { _ in }

    @State private var mode: Mode = .map
    @State private var showLabels = true
    @State private var isHelpPresented = false

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            HStack(spacing: 0) {
                Group {
                    switch mode {
                    case .map: mapPane
                    case .devices: devicesPane
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                Divider()
                inspector
                    .frame(width: 292)
            }
        }
        .task {
            viewModel.isVisible = true
            viewModel.scan(sweep: true)
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(20))
                guard !Task.isCancelled else { break }
                viewModel.scan(sweep: false)
            }
        }
        .onDisappear { viewModel.isVisible = false }
    }

    private var header: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text("Network")
                    .font(.title3.weight(.semibold))
                Text(headerSubtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 12)

            Picker("View", selection: $mode) {
                ForEach(Mode.allCases) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .frame(width: 170)

            Toggle(isOn: $showLabels) {
                Label("Labels", systemImage: "tag")
            }
            .toggleStyle(.button)
            .help("Show the protocol name on moving traffic")

            Button {
                viewModel.scan(sweep: true)
            } label: {
                if viewModel.isScanning {
                    HStack(spacing: 6) {
                        ProgressView().controlSize(.small)
                        Text("Scanning…")
                    }
                } else {
                    Label("Scan", systemImage: "arrow.clockwise")
                }
            }
            .disabled(viewModel.isScanning)
            .help("Probe every address of the subnet and re-read the ARP table")

            Button {
                capture.captureButtonPressed()
            } label: {
                Label(capture.isCapturing ? "Stop Capture" : "Start Capture",
                      systemImage: capture.isCapturing ? "stop.fill" : "play.fill")
            }
            .tint(capture.isCapturing ? AppColors.error : AppColors.accent)
            .help("Live traffic on the map comes from the capture")

            Button {
                isHelpPresented.toggle()
            } label: {
                Image(systemName: "questionmark.circle")
            }
            .buttonStyle(.borderless)
            .help("What the map shows")
            .popover(isPresented: $isHelpPresented, arrowEdge: .bottom) { helpPopover }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }

    private var headerSubtitle: String {
        let info = viewModel.local
        guard info.hasSubnet else { return "No active network connection found" }
        var parts = [info.cidr, info.name]
        parts.append("\(viewModel.onlineCount) of \(viewModel.deviceCount) devices online")
        return parts.filter { !$0.isEmpty }.joined(separator: " · ")
    }

    private var helpPopover: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label("How the Network map works", systemImage: "point.3.filled.connected.trianglepath.dotted")
                .font(.headline)
            helpRow("Devices", "Found with a subnet sweep and the ARP table, then enriched from captured ARP, DHCP and mDNS and from reverse DNS.")
            helpRow("Icons", "Chosen from the host name, the services a device announces, and the vendor behind its MAC address.")
            helpRow("Flows", "Each dot is captured traffic moving from sender to receiver, coloured by protocol. Internet traffic passes through the router.")
            helpRow("Pulses", "Broadcast and multicast (ARP, mDNS, SSDP, DHCP) have no single receiver, so the sender pulses instead.")
            Divider()
            Text("On switched Wi-Fi or Ethernet a capture sees this Mac's own traffic plus broadcast and multicast, not other devices' private conversations. They still appear on the map, but their flows stay quiet unless you capture on a mirror port.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(14)
        .frame(width: 380)
    }

    private func helpRow(_ title: String, _ text: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Text(title)
                .font(.caption.weight(.semibold))
                .frame(width: 58, alignment: .leading)
            Text(text)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var mapPane: some View {
        GeometryReader { geometry in
            let layout = NetworkMapLayout(devices: viewModel.devices, size: geometry.size)
            ZStack {
                NetworkMapCanvas(store: viewModel.flowStore, layout: layout, showLabels: showLabels)

                InternetNodeView(activity: viewModel.internet,
                                 isSelected: viewModel.selectedID == NetworkMapViewModel.internetID)
                    .onTapGesture { viewModel.selectedID = NetworkMapViewModel.internetID }
                    .position(layout.internetPoint)

                ForEach(layout.nodes) { node in
                    DeviceNodeView(device: node.device,
                                   size: node.size,
                                   isSelected: viewModel.selectedID == node.id)
                        .onTapGesture { viewModel.selectedID = node.id }
                        .position(node.point)
                }
            }
            .contentShape(Rectangle())
            .onTapGesture { viewModel.selectedID = nil }
            .overlay(alignment: .bottomLeading) { legend.padding(12) }
        }
        .background(Color(hex: 0x070A16))
        .clipped()
    }

    private var legend: some View {
        let active = Array(viewModel.protocols.filter(\.isActive).prefix(8))
        return HStack(spacing: 10) {
            if !capture.isCapturing && active.isEmpty {
                Text("Capture is stopped")
                    .font(.system(size: 10, weight: .medium))
                    .foregroundStyle(Color.white.opacity(0.6))
                Button("Start Capture") { capture.captureButtonPressed() }
                    .controlSize(.small)
                    .buttonStyle(.borderedProminent)
                    .tint(AppColors.accent)
            } else if active.isEmpty {
                Text("Waiting for traffic…")
                    .font(.system(size: 10, weight: .medium))
                    .foregroundStyle(Color.white.opacity(0.6))
            } else {
                ForEach(active) { item in
                    HStack(spacing: 4) {
                        Circle()
                            .fill(NetworkMapViewModel.flowColor(item.name))
                            .frame(width: 7, height: 7)
                        Text(item.name)
                            .font(.system(size: 10, weight: .semibold, design: .rounded))
                            .foregroundStyle(Color.white.opacity(0.85))
                    }
                }
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(Color.black.opacity(0.45), in: Capsule())
        .overlay(Capsule().strokeBorder(Color.white.opacity(0.08), lineWidth: 1))
    }

    private var devicesPane: some View {
        ScrollView {
            LazyVGrid(columns: [GridItem(.adaptive(minimum: 230), spacing: 12)], spacing: 12) {
                ForEach(viewModel.devices) { device in
                    deviceCard(device)
                        .onTapGesture { viewModel.selectedID = device.id }
                }
            }
            .padding(16)
        }
        .background(Color(nsColor: .windowBackgroundColor))
    }

    private func deviceCard(_ device: LanDevice) -> some View {
        let isSelected = viewModel.selectedID == device.id
        return HStack(spacing: 12) {
            DeviceBadge(kind: device.kind, size: 44)
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(device.displayName)
                        .font(.system(size: 13, weight: .semibold))
                        .lineLimit(1)
                    Circle()
                        .fill(device.isOnline ? AppColors.success : AppColors.textDisabled)
                        .frame(width: 7, height: 7)
                }
                Text(device.subtitle)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                Text(device.vendor.isEmpty ? device.kind.title : "\(device.vendor) · \(device.kind.title)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                if device.totalBytes > 0 {
                    Text("↑ \(Self.bytes(device.bytesSent))   ↓ \(Self.bytes(device.bytesReceived))")
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(12)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12))
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .strokeBorder(isSelected ? AppColors.accent : Color.primary.opacity(0.08),
                              lineWidth: isSelected ? 2 : 1)
        )
        .contentShape(RoundedRectangle(cornerRadius: 12))
        .opacity(device.isOnline ? 1 : 0.6)
    }

    private var inspector: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                if let device = viewModel.selectedDevice {
                    deviceDetail(device)
                } else if viewModel.selectedID == NetworkMapViewModel.internetID {
                    internetDetail
                } else {
                    overview
                }
            }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(Color(nsColor: .windowBackgroundColor))
    }

    private func deviceDetail(_ device: LanDevice) -> some View {
        let kind = device.kind
        return Group {
            HStack(spacing: 12) {
                DeviceBadge(kind: kind, size: 56)
                VStack(alignment: .leading, spacing: 3) {
                    Text(device.displayName)
                        .font(.headline)
                        .lineLimit(2)
                    Text(kind.title)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    HStack(spacing: 5) {
                        Circle()
                            .fill(device.isOnline ? AppColors.success : AppColors.textDisabled)
                            .frame(width: 7, height: 7)
                        Text(device.isOnline ? "Online" : "Not seen recently")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }

            panel("Identity") {
                infoRow("IPv4", device.ip.isEmpty ? "—" : device.ip, copyable: !device.ip.isEmpty)
                if !device.ipv6.isEmpty { infoRow("IPv6", device.ipv6, copyable: true) }
                infoRow("MAC", device.mac.isEmpty ? "—" : device.mac, copyable: !device.mac.isEmpty)
                infoRow("Vendor", device.vendorDisplay)
                if !device.hostName.isEmpty { infoRow("Host name", device.hostName, copyable: true) }
                infoRow("Found via", device.sources.map(\.rawValue).sorted().joined(separator: ", "))
                infoRow("First seen", device.firstSeen.formatted(date: .omitted, time: .standard))
                infoRow("Last seen", device.lastSeen.formatted(date: .omitted, time: .standard))
            }

            panel("Traffic in this capture") {
                infoRow("Sent", "\(Self.bytes(device.bytesSent)) · \(device.packetsSent) pkts")
                infoRow("Received", "\(Self.bytes(device.bytesReceived)) · \(device.packetsReceived) pkts")
                protocolBars(device.protocolBytes)
            }

            if !device.services.isEmpty {
                panel("Announced services") {
                    Text(device.services.sorted().joined(separator: "  "))
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            if let filter = viewModel.captureFilter(for: device) {
                Button {
                    onShowInCapture(filter)
                } label: {
                    Label("Show Packets in Capture", systemImage: "line.3.horizontal.decrease.circle")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .tint(AppColors.accent)
                .help("Opens Capture with the filter \(filter)")
            }
        }
    }

    private var internetDetail: some View {
        let activity = viewModel.internet
        return Group {
            HStack(spacing: 12) {
                DeviceBadge(kind: .internet, size: 56)
                VStack(alignment: .leading, spacing: 3) {
                    Text("Internet").font(.headline)
                    Text("Everything beyond the router")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            panel("Traffic in this capture") {
                infoRow("Upload", Self.bytes(activity.bytesUp))
                infoRow("Download", Self.bytes(activity.bytesDown))
                infoRow("Packets", "\(activity.packets)")
                protocolBars(activity.protocolBytes)
            }
            if !activity.recentHosts.isEmpty {
                panel("Recent destinations") {
                    ForEach(activity.recentHosts, id: \.self) { host in
                        Text(host)
                            .font(.system(size: 11, design: .monospaced))
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }
            }
        }
    }

    private var overview: some View {
        let info = viewModel.local
        return Group {
            Text("This network").font(.headline)

            panel("Connection") {
                infoRow("Interface", info.name.isEmpty ? "—" : info.name)
                infoRow("Subnet", info.cidr)
                infoRow("This Mac", info.ipv4.isEmpty ? "—" : info.ipv4, copyable: !info.ipv4.isEmpty)
                infoRow("Router", info.gateway.isEmpty ? "—" : info.gateway, copyable: !info.gateway.isEmpty)
                infoRow("Devices", "\(viewModel.onlineCount) online · \(viewModel.deviceCount) known")
                infoRow("Last scan", viewModel.lastScan?.formatted(date: .omitted, time: .standard) ?? "—")
            }

            panel("Internet") {
                infoRow("Upload", Self.bytes(viewModel.internet.bytesUp))
                infoRow("Download", Self.bytes(viewModel.internet.bytesDown))
            }

            panel("Protocols") {
                if viewModel.protocols.isEmpty {
                    Text("Nothing captured yet.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(viewModel.protocols.prefix(10)) { item in
                        HStack(spacing: 6) {
                            Circle()
                                .fill(NetworkMapViewModel.flowColor(item.name))
                                .frame(width: 8, height: 8)
                                .opacity(item.isActive ? 1 : 0.35)
                            Text(item.name)
                                .font(.system(size: 11, weight: .semibold))
                            Spacer()
                            Text(Self.bytes(item.bytes))
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }

            Text("Select a device on the map to see its address, vendor and traffic.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func panel<Content: View>(_ title: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 7) {
            Text(title.uppercased())
                .font(.system(size: 10, weight: .semibold))
                .foregroundStyle(.secondary)
            content()
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12))
        .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(Color.primary.opacity(0.06), lineWidth: 1))
    }

    private func infoRow(_ label: String, _ value: String, copyable: Bool = false) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(label)
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
                .frame(width: 70, alignment: .leading)
            Text(value)
                .font(.system(size: 11, design: .monospaced))
                .lineLimit(2)
                .truncationMode(.middle)
                .textSelection(.enabled)
            Spacer(minLength: 0)
            if copyable {
                Button {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(value, forType: .string)
                } label: {
                    Image(systemName: "doc.on.doc")
                        .font(.system(size: 10))
                }
                .buttonStyle(.borderless)
                .help("Copy")
            }
        }
    }

    @ViewBuilder
    private func protocolBars(_ protocolBytes: [String: Int64]) -> some View {
        let rows = Self.topProtocols(protocolBytes)
        let peak = CGFloat(max(rows.first?.bytes ?? 0, 1))
        if !rows.isEmpty {
            VStack(alignment: .leading, spacing: 5) {
                ForEach(rows) { row in
                    HStack(spacing: 6) {
                        Text(row.name)
                            .font(.system(size: 10, weight: .semibold))
                            .frame(width: 52, alignment: .leading)
                        GeometryReader { proxy in
                            Capsule()
                                .fill(NetworkMapViewModel.flowColor(row.name))
                                .frame(width: max(3, proxy.size.width * CGFloat(row.bytes) / peak))
                        }
                        .frame(height: 6)
                        Text(Self.bytes(row.bytes))
                            .font(.system(size: 10, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .frame(width: 62, alignment: .trailing)
                    }
                }
            }
            .padding(.top, 2)
        }
    }

    private static func topProtocols(_ protocolBytes: [String: Int64]) -> [ProtocolActivity] {
        let all = protocolBytes.map { ProtocolActivity(name: $0.key, bytes: $0.value, packets: 0, isActive: true) }
        return Array(all.sorted { $0.bytes > $1.bytes }.prefix(6))
    }

    private static func bytes(_ count: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: count, countStyle: .binary)
    }
}

struct NetworkMapLayout {
    struct Node: Identifiable {
        let id: String
        let device: LanDevice
        let point: CGPoint
        let size: CGFloat
    }

    let size: CGSize
    let nodes: [Node]
    let points: [String: CGPoint]
    let internetPoint: CGPoint
    let hubID: String?

    init(devices: [LanDevice], size: CGSize) {
        let width = max(size.width, 360)
        let height = max(size.height, 360)
        let center = CGPoint(x: width / 2, y: height / 2 + 4)
        let internetPoint = CGPoint(x: width / 2, y: max(58, height * 0.12))
        let selfPoint = CGPoint(x: width / 2, y: height - max(116, height * 0.18))

        var nodes: [Node] = []
        var points: [String: CGPoint] = [NetworkMapViewModel.internetID: internetPoint]
        var hubID: String?

        let router = devices.first { $0.isRouter }
        let me = devices.first { $0.isSelf }
        if let router {
            nodes.append(Node(id: router.id, device: router, point: center, size: 64))
            points[router.id] = center
            hubID = router.id
            if let me {
                nodes.append(Node(id: me.id, device: me, point: selfPoint, size: 70))
                points[me.id] = selfPoint
            }
        } else if let me {
            nodes.append(Node(id: me.id, device: me, point: center, size: 70))
            points[me.id] = center
            hubID = me.id
        }

        let others = devices.filter { !$0.isRouter && !$0.isSelf }
        let count = others.count
        let nodeSize: CGFloat = count > 26 ? 36 : (count > 14 ? 44 : 52)
        let radiusX = max(130, width / 2 - 92)
        let radiusY = max(120, height / 2 - 96)

        for (index, device) in others.enumerated() {
            let fraction = (Double(index) + 0.5) / Double(count)
            let degrees: Double
            if count == 1 {
                degrees = 0
            } else if fraction < 0.5 {
                degrees = -56 + (fraction / 0.5) * 112
            } else {
                degrees = 124 + ((fraction - 0.5) / 0.5) * 112
            }
            let ring: CGFloat = (count > 10 && index % 2 == 1) ? 0.66 : 1.0
            let angle = CGFloat(degrees * Double.pi / 180)
            let point = CGPoint(x: center.x + cos(angle) * radiusX * ring,
                                y: center.y + sin(angle) * radiusY * ring)
            nodes.append(Node(id: device.id, device: device, point: point, size: nodeSize))
            points[device.id] = point
        }

        self.size = CGSize(width: width, height: height)
        self.nodes = nodes
        self.points = points
        self.internetPoint = internetPoint
        self.hubID = hubID
    }
}

private struct NetworkMapCanvas: View {
    let store: FlowStore
    let layout: NetworkMapLayout
    let showLabels: Bool

    var body: some View {
        let renderer = NetworkMapRenderer(store: store, layout: layout, showLabels: showLabels)
        TimelineView(.animation) { timeline in
            Canvas { context, size in
                renderer.draw(&context, size: size, now: timeline.date.timeIntervalSinceReferenceDate)
            }
        }
    }
}

private struct NetworkMapRenderer {
    let store: FlowStore
    let layout: NetworkMapLayout
    let showLabels: Bool

    func draw(_ context: inout GraphicsContext, size: CGSize, now: TimeInterval) {
        drawBackdrop(&context, size: size, now: now)
        drawLinks(&context)
        drawSegments(&context, now: now)
        drawRipples(&context, now: now)
        drawParticles(&context, now: now)
    }

    private func drawBackdrop(_ context: inout GraphicsContext, size: CGSize, now: TimeInterval) {
        let rect = CGRect(origin: .zero, size: size)
        context.fill(Path(rect), with: .linearGradient(
            Gradient(colors: [Color(hex: 0x101A3A), Color(hex: 0x070A16)]),
            startPoint: .zero,
            endPoint: CGPoint(x: 0, y: size.height)))

        var dots = Path()
        let spacing: CGFloat = 34
        var y = spacing / 2
        while y < size.height {
            var x = spacing / 2
            while x < size.width {
                dots.addEllipse(in: CGRect(x: x - 0.8, y: y - 0.8, width: 1.6, height: 1.6))
                x += spacing
            }
            y += spacing
        }
        context.fill(dots, with: .color(Color.white.opacity(0.06)))

        guard let hubID = layout.hubID, let hub = layout.points[hubID] else { return }
        let reach = max(size.width, size.height) * 0.55
        context.fill(Path(ellipseIn: Self.circle(hub, reach)), with: .radialGradient(
            Gradient(colors: [Color(hex: 0x2F6BFF).opacity(0.22), Color(hex: 0x2F6BFF).opacity(0)]),
            center: hub, startRadius: 0, endRadius: reach))

        let step = min(size.width, size.height) / 7
        for ring in 1...4 {
            context.stroke(Path(ellipseIn: Self.circle(hub, CGFloat(ring) * step)),
                           with: .color(Color.white.opacity(0.045)), lineWidth: 1)
        }

        let phase = now.truncatingRemainder(dividingBy: 5) / 5
        context.stroke(Path(ellipseIn: Self.circle(hub, CGFloat(phase) * step * 4.4)),
                       with: .color(Color(hex: 0x5AC8FA).opacity(0.16 * (1 - phase))), lineWidth: 1.5)
    }

    private func drawLinks(_ context: inout GraphicsContext) {
        guard let hubID = layout.hubID, let hub = layout.points[hubID] else { return }
        var spokes = Path()
        for node in layout.nodes where node.id != hubID {
            spokes.move(to: hub)
            spokes.addLine(to: node.point)
        }
        context.stroke(spokes, with: .color(Color.white.opacity(0.09)), lineWidth: 1)

        var uplink = Path()
        uplink.move(to: hub)
        uplink.addLine(to: layout.internetPoint)
        context.stroke(uplink, with: .color(Color.white.opacity(0.16)),
                       style: StrokeStyle(lineWidth: 1.2, dash: [4, 5]))
    }

    private func drawSegments(_ context: inout GraphicsContext, now: TimeInterval) {
        for segment in store.segments.values {
            let age = now - segment.last
            guard age >= 0, age < FlowStore.segmentFade,
                  let from = layout.points[segment.from],
                  let to = layout.points[segment.to] else { continue }
            let strength = 1 - age / FlowStore.segmentFade

            var lane = Path()
            lane.move(to: from)
            lane.addQuadCurve(to: to, control: Self.control(from, to))
            context.stroke(lane, with: .color(segment.color.opacity(0.5 * strength)), lineWidth: 1.6)

            let middle = Self.arcPoint(from, to, 0.5)
            let dx = to.x - from.x
            let dy = to.y - from.y
            let length = max(sqrt(dx * dx + dy * dy), 0.001)
            let ux = dx / length
            let uy = dy / length
            let tip = CGPoint(x: middle.x + ux * 7, y: middle.y + uy * 7)
            let backX: CGFloat = middle.x - ux * 4
            let backY: CGFloat = middle.y - uy * 4
            let sideX: CGFloat = uy * 4.5
            let sideY: CGFloat = ux * 4.5
            var arrow = Path()
            arrow.move(to: tip)
            arrow.addLine(to: CGPoint(x: backX - sideX, y: backY + sideY))
            arrow.addLine(to: CGPoint(x: backX + sideX, y: backY - sideY))
            arrow.closeSubpath()
            context.fill(arrow, with: .color(segment.color.opacity(0.9 * strength)))
        }
    }

    private func drawRipples(_ context: inout GraphicsContext, now: TimeInterval) {
        for ripple in store.ripples {
            let elapsed = now - ripple.start
            guard elapsed >= 0, elapsed <= ripple.duration, let origin = layout.points[ripple.node] else { continue }
            let progress = elapsed / ripple.duration
            for wave in 0..<2 {
                let local = progress - Double(wave) * 0.22
                guard local > 0 else { continue }
                let radius = 30 + CGFloat(local) * 64
                context.stroke(Path(ellipseIn: Self.circle(origin, radius)),
                               with: .color(ripple.color.opacity(0.75 * (1 - local))),
                               lineWidth: 2.2 * (1 - CGFloat(local)) + 0.6)
            }
            if showLabels, let label = ripple.label, progress < 0.7 {
                let anchor = CGPoint(x: origin.x + 44, y: origin.y - 40 - CGFloat(progress) * 14)
                drawTag(&context, label, at: anchor, color: ripple.color, opacity: 1 - progress / 0.7)
            }
        }
    }

    private func drawParticles(_ context: inout GraphicsContext, now: TimeInterval) {
        for particle in store.particles {
            let elapsed = now - particle.start
            guard elapsed >= 0, elapsed <= particle.duration else { continue }

            var route: [CGPoint] = []
            route.reserveCapacity(particle.path.count)
            for id in particle.path {
                guard let point = layout.points[id] else { break }
                route.append(point)
            }
            guard route.count == particle.path.count, route.count >= 2 else { continue }

            let progress = elapsed / particle.duration
            let fade = min(1, min(progress / 0.08, (1 - progress) / 0.1))

            for step in stride(from: 6, through: 1, by: -1) {
                let trailing = progress - Double(step) * 0.017
                guard trailing > 0 else { continue }
                let point = Self.position(on: route, at: CGFloat(trailing))
                let radius = particle.radius * (1 - CGFloat(step) * 0.11)
                context.fill(Path(ellipseIn: Self.circle(point, radius)),
                             with: .color(particle.color.opacity(fade * (0.5 - Double(step) * 0.07))))
            }

            let head = Self.position(on: route, at: CGFloat(progress))
            let glow = particle.radius * 3.4
            context.fill(Path(ellipseIn: Self.circle(head, glow)), with: .radialGradient(
                Gradient(colors: [particle.color.opacity(0.55 * fade), particle.color.opacity(0)]),
                center: head, startRadius: 0, endRadius: glow))
            context.fill(Path(ellipseIn: Self.circle(head, particle.radius)),
                         with: .color(particle.color.opacity(fade)))
            context.fill(Path(ellipseIn: Self.circle(head, particle.radius * 0.45)),
                         with: .color(Color.white.opacity(0.9 * fade)))

            if showLabels, let label = particle.label {
                drawTag(&context, label, at: CGPoint(x: head.x, y: head.y - 15), color: particle.color, opacity: fade)
            }
        }
    }

    private func drawTag(_ context: inout GraphicsContext, _ label: String, at point: CGPoint, color: Color, opacity: Double) {
        let text = context.resolve(
            Text(label)
                .font(.system(size: 9, weight: .heavy, design: .rounded))
                .foregroundColor(Color.white.opacity(opacity)))
        let measured = text.measure(in: CGSize(width: 140, height: 30))
        let pill = CGRect(x: point.x - measured.width / 2 - 5,
                          y: point.y - measured.height / 2 - 2,
                          width: measured.width + 10,
                          height: measured.height + 4)
        context.fill(Path(roundedRect: pill, cornerRadius: pill.height / 2),
                     with: .color(color.opacity(0.88 * opacity)))
        context.draw(text, at: CGPoint(x: pill.midX, y: pill.midY), anchor: .center)
    }

    private static func circle(_ center: CGPoint, _ radius: CGFloat) -> CGRect {
        CGRect(x: center.x - radius, y: center.y - radius, width: radius * 2, height: radius * 2)
    }

    private static func control(_ from: CGPoint, _ to: CGPoint) -> CGPoint {
        let dx: CGFloat = to.x - from.x
        let dy: CGFloat = to.y - from.y
        let midX: CGFloat = (from.x + to.x) / 2
        let midY: CGFloat = (from.y + to.y) / 2
        return CGPoint(x: midX - dy * 0.16, y: midY + dx * 0.16)
    }

    private static func arcPoint(_ from: CGPoint, _ to: CGPoint, _ t: CGFloat) -> CGPoint {
        let c = control(from, to)
        let u: CGFloat = 1 - t
        let a: CGFloat = u * u
        let b: CGFloat = 2 * u * t
        let d: CGFloat = t * t
        let x: CGFloat = a * from.x + b * c.x + d * to.x
        let y: CGFloat = a * from.y + b * c.y + d * to.y
        return CGPoint(x: x, y: y)
    }

    private static func position(on route: [CGPoint], at t: CGFloat) -> CGPoint {
        let legs = route.count - 1
        let scaled = min(max(t, 0), 1) * CGFloat(legs)
        let index = min(Int(scaled), legs - 1)
        return arcPoint(route[index], route[index + 1], scaled - CGFloat(index))
    }
}

struct DeviceBadge: View {
    let kind: DeviceKind
    var size: CGFloat = 52

    var body: some View {
        ZStack {
            Circle()
                .fill(LinearGradient(colors: kind.colors, startPoint: .topLeading, endPoint: .bottomTrailing))
            Circle()
                .fill(RadialGradient(colors: [Color.white.opacity(0.5), Color.white.opacity(0)],
                                     center: UnitPoint(x: 0.3, y: 0.18),
                                     startRadius: 0,
                                     endRadius: size * 0.62))
            Circle()
                .strokeBorder(Color.white.opacity(0.4), lineWidth: 1)
            symbol
        }
        .frame(width: size, height: size)
        .shadow(color: kind.tint.opacity(0.6), radius: size * 0.2)
    }

    @ViewBuilder
    private var symbol: some View {
        if kind == .thisMac, let image = NSImage(named: NSImage.computerName) {
            Image(nsImage: image)
                .resizable()
                .scaledToFit()
                .frame(width: size * 0.74, height: size * 0.74)
                .shadow(color: Color.black.opacity(0.3), radius: 2, y: 1)
        } else {
            Image(systemName: kind.resolvedSymbol)
                .font(.system(size: size * 0.4, weight: .semibold))
                .foregroundStyle(Color.white)
                .shadow(color: Color.black.opacity(0.25), radius: 1, y: 1)
        }
    }
}

private struct PulseRing: View {
    let color: Color
    let size: CGFloat
    @State private var expanded = false

    var body: some View {
        Circle()
            .stroke(color, lineWidth: 2)
            .frame(width: size, height: size)
            .scaleEffect(expanded ? 1.5 : 1.0)
            .opacity(expanded ? 0 : 0.9)
            .onAppear {
                withAnimation(.easeOut(duration: 1.1).repeatForever(autoreverses: false)) {
                    expanded = true
                }
            }
    }
}

private struct NodeCaption: View {
    let title: String
    let subtitle: String
    var alignment: Alignment = .center

    var body: some View {
        VStack(alignment: alignment.horizontal, spacing: 1) {
            Text(title)
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(Color.white)
                .lineLimit(1)
                .truncationMode(.middle)
            if !subtitle.isEmpty {
                Text(subtitle)
                    .font(.system(size: 9.5, design: .monospaced))
                    .foregroundStyle(Color.white.opacity(0.6))
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
        }
        .padding(.horizontal, 7)
        .padding(.vertical, 3)
        .background(Color.black.opacity(0.4), in: RoundedRectangle(cornerRadius: 7))
        .frame(width: 136, alignment: alignment)
    }
}

private struct DeviceNodeView: View {
    let device: LanDevice
    let size: CGFloat
    let isSelected: Bool

    var body: some View {
        let kind = device.kind
        let isActive = device.lastTraffic.map { Date().timeIntervalSince($0) < 2.5 } ?? false
        ZStack {
            if isActive { PulseRing(color: kind.tint, size: size) }
            if isSelected {
                Circle()
                    .strokeBorder(Color.white, lineWidth: 2)
                    .frame(width: size + 10, height: size + 10)
            }
            DeviceBadge(kind: kind, size: size)
        }
        .frame(width: size + 12, height: size + 12)
        .contentShape(Circle())
        .overlay(alignment: .top) {
            NodeCaption(title: device.displayName, subtitle: device.subtitle)
                .offset(y: size + 14)
        }
        .opacity(device.isOnline ? 1 : 0.45)
        .help("\(device.displayName)\n\(device.ip)  \(device.mac)\n\(device.vendorDisplay)")
    }
}

private struct InternetNodeView: View {
    let activity: InternetActivity
    let isSelected: Bool
    private let size: CGFloat = 58

    var body: some View {
        let isActive = activity.lastTraffic.map { Date().timeIntervalSince($0) < 2.5 } ?? false
        ZStack {
            if isActive { PulseRing(color: DeviceKind.internet.tint, size: size) }
            if isSelected {
                Circle()
                    .strokeBorder(Color.white, lineWidth: 2)
                    .frame(width: size + 10, height: size + 10)
            }
            DeviceBadge(kind: .internet, size: size)
        }
        .frame(width: size + 12, height: size + 12)
        .contentShape(Circle())
        .overlay(alignment: .leading) {
            NodeCaption(title: "Internet", subtitle: activity.recentHosts.first ?? "", alignment: .leading)
                .offset(x: size + 18)
        }
        .help("Everything beyond the router")
    }
}
