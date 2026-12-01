import SwiftUI
import Observation

private struct ScanResult: Sendable {
    let info: LocalInterfaceInfo
    let entries: [ArpEntry]
    let computerName: String
}

private struct FlowKey: Hashable {
    let from: String
    let to: String
    let proto: String
}

private struct FlowTotal {
    var packets = 0
    var bytes: Int64 = 0
}

@MainActor
@Observable
final class NetworkMapViewModel {
    nonisolated static let selfID = "self"
    nonisolated static let routerID = "router"
    nonisolated static let internetID = "internet"

    private(set) var devices: [LanDevice] = []
    private(set) var internet = InternetActivity()
    private(set) var protocols: [ProtocolActivity] = []
    private(set) var local = LocalInterfaceInfo()
    private(set) var isScanning = false
    private(set) var lastScan: Date?
    var selectedID: String?

    var selectedDevice: LanDevice? {
        guard let selectedID else { return nil }
        return devices.first { $0.id == selectedID }
    }

    var hasRouter: Bool { !local.gateway.isEmpty }
    var deviceCount: Int { devices.count }
    var onlineCount: Int { devices.filter(\.isOnline).count }

    @ObservationIgnored let flowStore = FlowStore()
    @ObservationIgnored var isVisible = false

    @ObservationIgnored private var live: [String: LanDevice] = [:]
    @ObservationIgnored private var macIndex: [String: String] = [:]
    @ObservationIgnored private var ipIndex: [String: String] = [:]
    @ObservationIgnored private var macCache: [String: String] = [:]
    @ObservationIgnored private var pendingNames: [String: String] = [:]
    @ObservationIgnored private var lookedUp: Set<String> = []
    @ObservationIgnored private var liveInternet = InternetActivity()
    @ObservationIgnored private var liveProtocols: [String: ProtocolActivity] = [:]
    @ObservationIgnored private var protocolLastSeen: [String: Date] = [:]
    @ObservationIgnored private var routerMAC = ""
    @ObservationIgnored private var publishScheduled = false

    func scan(sweep: Bool) {
        guard !isScanning else { return }
        isScanning = true
        Task { [weak self] in
            let result = await Task.detached(priority: .utility) { () -> ScanResult in
                let info = NetworkScanner.localInterface()
                if sweep {
                    NetworkScanner.sweep(info)
                    try? await Task.sleep(for: .milliseconds(1_200))
                }
                return ScanResult(info: info,
                                  entries: NetworkScanner.arpTable(),
                                  computerName: NetworkScanner.computerName())
            }.value
            self?.apply(result)
        }
    }

    private func apply(_ result: ScanResult) {
        let now = Date()
        let info = result.info
        if info.name != local.name || info.gateway != local.gateway || info.address != local.address {
            if local.hasSubnet { forgetDevices() }
        }
        local = info

        var me = live[Self.selfID] ?? LanDevice(id: Self.selfID)
        me.isSelf = true
        me.ip = info.ipv4
        me.mac = info.mac
        me.sources.insert(.system)
        me.lastSeen = now
        me.isOnline = true
        if !result.computerName.isEmpty {
            me.hostName = result.computerName
            me.nameRank = .system
        }
        me.vendor = "Apple"
        live[Self.selfID] = me

        if !info.gateway.isEmpty {
            var router = live[Self.routerID] ?? LanDevice(id: Self.routerID)
            router.isRouter = true
            router.ip = info.gateway
            router.sources.insert(.system)
            if let entry = result.entries.first(where: { $0.ip == info.gateway }) {
                router.mac = entry.mac
                router.sources.insert(.arp)
                router.lastSeen = now
                router.isOnline = true
                adoptRouterMAC(entry.mac)
            }
            applyVendor(&router)
            live[Self.routerID] = router
        } else {
            live[Self.routerID] = nil
        }

        var seen: Set<String> = [Self.selfID, Self.routerID]
        for entry in result.entries {
            if !info.name.isEmpty, !entry.interface.isEmpty, entry.interface != info.name { continue }
            guard NetworkScanner.isUnicastMAC(entry.mac),
                  let value = NetworkScanner.ipv4Value(entry.ip),
                  info.contains(value),
                  value != info.broadcast,
                  entry.ip != info.gateway,
                  entry.ip != info.ipv4,
                  entry.mac != info.mac,
                  entry.mac != routerMAC else { continue }
            let id = device(ip: entry.ip, mac: entry.mac, source: .arp, now: now)
            live[id]?.lastSeen = now
            live[id]?.isOnline = true
            seen.insert(id)
        }

        for id in Array(live.keys) where !seen.contains(id) {
            let recentlyActive = live[id]?.lastTraffic.map { now.timeIntervalSince($0) < 300 } ?? false
            live[id]?.isOnline = recentlyActive
        }

        lastScan = now
        isScanning = false
        resolveNames()
        publish()
    }

    private func forgetDevices() {
        live.removeAll()
        macIndex.removeAll()
        ipIndex.removeAll()
        lookedUp.removeAll()
        routerMAC = ""
        selectedID = nil
        flowStore.reset()
    }

    private func resolveNames() {
        var targets: [(id: String, ip: String)] = []
        for device in live.values where !device.isSelf && device.hostName.isEmpty && !device.ip.isEmpty {
            guard !lookedUp.contains(device.ip), NetworkScanner.ipv4Value(device.ip) != nil else { continue }
            targets.append((device.id, device.ip))
        }
        for target in targets {
            lookedUp.insert(target.ip)
            Task { [weak self] in
                guard let name = await NetworkScanner.reverseLookup(target.ip) else { return }
                self?.setName(name, rank: .reverseDns, source: .dns, for: target.id)
                self?.schedulePublish()
            }
        }
    }

    func onCaptureStateChanged(isCapturing: Bool) {
        if isCapturing { resetTraffic() }
    }

    func resetTraffic() {
        for id in Array(live.keys) { live[id]?.resetTraffic() }
        liveInternet = InternetActivity()
        liveProtocols.removeAll()
        protocolLastSeen.removeAll()
        flowStore.reset()
        publish()
    }

    func ingest(_ batch: [PacketModel]) {
        guard !batch.isEmpty else { return }
        let now = Date()
        var flows: [FlowKey: FlowTotal] = [:]

        for packet in batch {
            let srcMAC = normalized(packet.sourceMac)
            let dstMAC = normalized(packet.destMac)
            let size = Int64(packet.originalLen)
            let proto = Self.protocolLabel(packet.proto)

            var srcIP = Self.cleanAddress(packet.sourceIp)
            var dstIP = Self.cleanAddress(packet.destIp)
            if let arp = packet.arp {
                srcIP = Self.cleanAddress(arp.senderIp)
                dstIP = Self.cleanAddress(arp.targetIp)
            }

            guard let from = resolve(ip: srcIP, mac: srcMAC, now: now) else { continue }
            learn(from: packet, sender: from, senderMAC: srcMAC, now: now)

            let to: String?
            if NetworkScanner.isGroupMAC(dstMAC) || isGroupAddress(dstIP) {
                to = nil
            } else {
                guard let resolved = resolve(ip: dstIP, mac: dstMAC, now: now), resolved != from else { continue }
                to = resolved
            }

            record(sender: from, receiver: to, bytes: size, proto: proto, packet: packet, now: now)
            var activity = liveProtocols[proto] ?? ProtocolActivity(name: proto, bytes: 0, packets: 0, isActive: true)
            activity.bytes += size
            activity.packets += 1
            liveProtocols[proto] = activity
            protocolLastSeen[proto] = now

            let key = FlowKey(from: from, to: to ?? "", proto: proto)
            var total = flows[key] ?? FlowTotal()
            total.packets += 1
            total.bytes += size
            flows[key] = total
        }

        if isVisible { animate(flows) }
        schedulePublish()
    }

    private func record(sender: String, receiver: String?, bytes: Int64, proto: String, packet: PacketModel, now: Date) {
        if sender == Self.internetID {
            liveInternet.bytesDown += bytes
            liveInternet.packets += 1
            liveInternet.protocolBytes[proto, default: 0] += bytes
            liveInternet.lastTraffic = now
        } else {
            live[sender]?.recordSent(bytes: bytes, proto: proto, at: now)
        }
        guard let receiver else { return }
        if receiver == Self.internetID {
            liveInternet.bytesUp += bytes
            liveInternet.packets += 1
            liveInternet.protocolBytes[proto, default: 0] += bytes
            liveInternet.lastTraffic = now
            liveInternet.noteHost(packet.hostName)
        } else {
            live[receiver]?.recordReceived(bytes: bytes, proto: proto, at: now)
        }
    }

    private func animate(_ flows: [FlowKey: FlowTotal]) {
        let now = Date().timeIntervalSinceReferenceDate
        let viaRouter = live[Self.routerID] != nil
        for (key, total) in flows {
            let color = Self.flowColor(key.proto)
            if key.to.isEmpty {
                flowStore.ripple(node: key.from, proto: key.proto, color: color, now: now)
                continue
            }
            var path = [key.from, key.to]
            let touchesInternet = key.from == Self.internetID || key.to == Self.internetID
            if touchesInternet, viaRouter, key.from != Self.routerID, key.to != Self.routerID {
                path = [key.from, Self.routerID, key.to]
            }
            flowStore.emit(path: path, proto: key.proto, color: color,
                           packets: total.packets, bytes: total.bytes, now: now)
        }
        flowStore.prune(now: now)
    }

    private func resolve(ip: String, mac: String, now: Date) -> String? {
        if !mac.isEmpty {
            if !local.mac.isEmpty, mac == local.mac { return Self.selfID }
            if !routerMAC.isEmpty, mac == routerMAC {
                if ip.isEmpty || ip == local.gateway || isOnLink(ip) { return Self.routerID }
                return Self.internetID
            }
            if let id = macIndex[mac] {
                noteAddress(ip, for: id)
                return id
            }
        }

        if ip.isEmpty {
            guard NetworkScanner.isUnicastMAC(mac) else { return nil }
            return device(ip: "", mac: mac, source: .capture, now: now)
        }
        if local.allAddresses.contains(ip) { return Self.selfID }
        if !local.gateway.isEmpty, ip == local.gateway {
            if NetworkScanner.isUnicastMAC(mac) { adoptRouterMAC(mac) }
            return live[Self.routerID] != nil ? Self.routerID : Self.internetID
        }
        if let id = ipIndex[ip] { return id }
        if isOnLink(ip) {
            return device(ip: ip, mac: NetworkScanner.isUnicastMAC(mac) ? mac : "", source: .capture, now: now)
        }
        if Self.isPrivateAddress(ip) {
            return device(ip: ip, mac: "", source: .capture, now: now)
        }
        return Self.internetID
    }

    @discardableResult
    private func device(ip: String, mac: String, source: LanDevice.Source, now: Date) -> String {
        if !mac.isEmpty, let id = macIndex[mac] {
            noteAddress(ip, for: id)
            live[id]?.sources.insert(source)
            return id
        }
        if !ip.isEmpty, let id = ipIndex[ip] {
            if !mac.isEmpty, live[id]?.mac.isEmpty == true, id != Self.selfID, id != Self.routerID {
                live[id]?.mac = mac
                macIndex[mac] = id
                if var known = live[id] {
                    applyVendor(&known)
                    live[id] = known
                }
            }
            live[id]?.sources.insert(source)
            return id
        }

        let id = mac.isEmpty ? ip : mac
        var created = LanDevice(id: id)
        created.mac = mac
        if ip.contains(":") { created.ipv6 = ip } else { created.ip = ip }
        created.sources = [source]
        created.firstSeen = now
        created.lastSeen = now
        if let name = pendingNames[mac], !name.isEmpty {
            created.hostName = name
            created.nameRank = .dhcp
            created.sources.insert(.dhcp)
        }
        applyVendor(&created)
        live[id] = created
        if !mac.isEmpty { macIndex[mac] = id }
        if !ip.isEmpty { ipIndex[ip] = id }
        return id
    }

    private func noteAddress(_ ip: String, for id: String) {
        guard !ip.isEmpty, ipIndex[ip] == nil, isOnLink(ip) else { return }
        ipIndex[ip] = id
        if ip.contains(":") {
            if live[id]?.ipv6.isEmpty == true { live[id]?.ipv6 = ip }
        } else {
            live[id]?.ip = ip
        }
    }

    private func adoptRouterMAC(_ mac: String) {
        guard routerMAC != mac else { return }
        routerMAC = mac
        if live[Self.routerID]?.mac.isEmpty == true {
            live[Self.routerID]?.mac = mac
            if var router = live[Self.routerID] {
                applyVendor(&router)
                live[Self.routerID] = router
            }
        }
        if let wrong = macIndex.removeValue(forKey: mac), wrong != Self.routerID {
            if let ip = live[wrong]?.ip, !ip.isEmpty { ipIndex[ip] = nil }
            live[wrong] = nil
            if selectedID == wrong { selectedID = nil }
        }
    }

    private func applyVendor(_ device: inout LanDevice) {
        guard device.vendor.isEmpty, !device.mac.isEmpty, !device.isPrivateMAC,
              let vendor = OUIDatabase.vendor(forMAC: device.mac) else { return }
        device.vendor = vendor.name
        device.vendorHint = vendor.hint
    }

    private func learn(from packet: PacketModel, sender: String, senderMAC: String, now: Date) {
        if let dhcp = packet.dhcp, !dhcp.hostName.isEmpty,
           let clientMAC = NetworkScanner.normalizeMAC(dhcp.clientMac) {
            pendingNames[clientMAC] = dhcp.hostName
            if let id = macIndex[clientMAC] {
                setName(dhcp.hostName, rank: .dhcp, source: .dhcp, for: id)
            }
        }

        guard packet.isMdns, let dns = packet.dns, dns.kind == .answer,
              sender != Self.internetID else { return }
        for record in dns.records {
            if record.type == 1 || record.type == 28 {
                if record.value == packet.sourceIp, record.name.lowercased().hasSuffix(".local") {
                    setName(record.name, rank: .mdns, source: .mdns, for: sender)
                }
            } else if let service = Self.serviceType(in: record.name) {
                live[sender]?.services.insert(service)
                live[sender]?.sources.insert(.mdns)
            }
        }
    }

    private func setName(_ raw: String, rank: LanDevice.NameRank, source: LanDevice.Source, for id: String) {
        var name = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if name.hasSuffix(".") { name.removeLast() }
        guard !name.isEmpty, NetworkScanner.ipv4Value(name) == nil,
              let current = live[id], rank.rawValue >= current.nameRank.rawValue else { return }
        live[id]?.hostName = name
        live[id]?.nameRank = rank
        live[id]?.sources.insert(source)
    }

    private static func serviceType(in name: String) -> String? {
        let labels = name.lowercased().split(separator: ".")
        for (index, label) in labels.enumerated() where label == "_tcp" || label == "_udp" {
            guard index > 0 else { continue }
            let service = labels[index - 1]
            if service.hasPrefix("_"), service != "_services" { return String(service) }
        }
        return nil
    }

    private static func cleanAddress(_ ip: String) -> String {
        if ip.isEmpty || ip == "0.0.0.0" || ip == "::" { return "" }
        if ip.contains(":") { return ip }
        return NetworkScanner.ipv4Value(ip) == nil ? "" : ip
    }

    private func normalized(_ mac: String) -> String {
        if mac.isEmpty { return "" }
        if let cached = macCache[mac] { return cached }
        let value = NetworkScanner.normalizeMAC(mac) ?? ""
        if macCache.count > 4_096 { macCache.removeAll(keepingCapacity: true) }
        macCache[mac] = value
        return value
    }

    private func isOnLink(_ ip: String) -> Bool {
        if ip.contains(":") { return ip.lowercased().hasPrefix("fe80") }
        guard let value = NetworkScanner.ipv4Value(ip) else { return false }
        if (value >> 16) == 0xA9FE { return true }
        return local.contains(value)
    }

    private func isGroupAddress(_ ip: String) -> Bool {
        if ip.isEmpty { return false }
        if ip.contains(":") { return ip.lowercased().hasPrefix("ff") }
        guard let value = NetworkScanner.ipv4Value(ip) else { return false }
        if value == 0xFFFF_FFFF || (value >> 28) == 0xE { return true }
        return local.hasSubnet && value == local.broadcast
    }

    private static func isPrivateAddress(_ ip: String) -> Bool {
        if ip.contains(":") {
            let lower = ip.lowercased()
            return lower.hasPrefix("fc") || lower.hasPrefix("fd") || lower.hasPrefix("fe80")
        }
        guard let value = NetworkScanner.ipv4Value(ip) else { return false }
        return (value >> 24) == 10
            || (value >> 20) == 0xAC1
            || (value >> 16) == 0xC0A8
            || (value >> 16) == 0xA9FE
            || (value >> 22) == 0x191
    }

    static func protocolLabel(_ raw: String) -> String {
        let upper = raw.uppercased()
        if upper.hasPrefix("TLS") { return "TLS" }
        if upper == "MDNS" { return "mDNS" }
        if upper == "ICMPV6" { return "ICMPv6" }
        return upper.isEmpty ? "OTHER" : upper
    }

    static func flowColor(_ proto: String) -> Color {
        switch proto.uppercased() {
        case "SSDP":  return Color(hex: 0xFF6FB5)
        case "NTP":   return Color(hex: 0xC7F464)
        case "SSH":   return Color(hex: 0xFFD166)
        case "IGMP":  return Color(hex: 0xB0BEC5)
        default:      return AppColors.chartColor(forProtocol: proto)
        }
    }

    private func schedulePublish() {
        guard !publishScheduled else { return }
        publishScheduled = true
        Task { @MainActor [weak self] in
            try? await Task.sleep(for: .milliseconds(450))
            guard let self else { return }
            self.publishScheduled = false
            self.publish()
        }
    }

    private func publish() {
        let now = Date()
        devices = live.values.sorted(by: Self.mapOrder)
        internet = liveInternet
        protocols = liveProtocols.values
            .map { activity in
                var copy = activity
                copy.isActive = protocolLastSeen[activity.name].map { now.timeIntervalSince($0) < 4 } ?? false
                return copy
            }
            .sorted { $0.bytes > $1.bytes }
        if let selectedID, live[selectedID] == nil { self.selectedID = nil }
    }

    private static func mapOrder(_ a: LanDevice, _ b: LanDevice) -> Bool {
        func rank(_ d: LanDevice) -> Int { d.isRouter ? 0 : (d.isSelf ? 1 : 2) }
        if rank(a) != rank(b) { return rank(a) < rank(b) }
        let av = NetworkScanner.ipv4Value(a.ip)
        let bv = NetworkScanner.ipv4Value(b.ip)
        switch (av, bv) {
        case let (x?, y?) where x != y: return x < y
        case (.some, .none):            return true
        case (.none, .some):            return false
        default:                        return a.id < b.id
        }
    }

    func captureFilter(for device: LanDevice) -> String? {
        if !device.ip.isEmpty { return "ip == \(device.ip)" }
        if !device.mac.isEmpty { return "mac == \(device.mac)" }
        return nil
    }
}
