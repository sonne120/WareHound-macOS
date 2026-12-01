import SwiftUI
import AppKit

enum DeviceKind: String, Sendable {
    case thisMac, router, internet
    case appleDevice, mac, iphone, ipad, watch, appleTV, homePod
    case phone, tablet, computer, tv, speaker, printer, camera, console
    case nas, server, iot, network, unknown

    var title: String {
        switch self {
        case .thisMac:     "This Mac"
        case .router:      "Router"
        case .internet:    "Internet"
        case .appleDevice: "Apple device"
        case .mac:         "Mac"
        case .iphone:      "iPhone"
        case .ipad:        "iPad"
        case .watch:       "Watch"
        case .appleTV:     "Apple TV"
        case .homePod:     "HomePod"
        case .phone:       "Phone"
        case .tablet:      "Tablet"
        case .computer:    "Computer"
        case .tv:          "TV / media"
        case .speaker:     "Speaker"
        case .printer:     "Printer"
        case .camera:      "Camera"
        case .console:     "Game console"
        case .nas:         "NAS"
        case .server:      "Server"
        case .iot:         "Smart home"
        case .network:     "Network gear"
        case .unknown:     "Device"
        }
    }

    var symbol: String {
        switch self {
        case .thisMac:     "laptopcomputer"
        case .router:      "wifi.router.fill"
        case .internet:    "globe"
        case .appleDevice: "laptopcomputer.and.iphone"
        case .mac:         "laptopcomputer"
        case .iphone:      "iphone"
        case .ipad:        "ipad"
        case .watch:       "applewatch"
        case .appleTV:     "appletv.fill"
        case .homePod:     "homepod.fill"
        case .phone:       "iphone"
        case .tablet:      "ipad.landscape"
        case .computer:    "desktopcomputer"
        case .tv:          "tv.fill"
        case .speaker:     "hifispeaker.fill"
        case .printer:     "printer.fill"
        case .camera:      "video.fill"
        case .console:     "gamecontroller.fill"
        case .nas:         "externaldrive.fill"
        case .server:      "server.rack"
        case .iot:         "lightbulb.fill"
        case .network:     "wifi.router"
        case .unknown:     "antenna.radiowaves.left.and.right"
        }
    }

    var resolvedSymbol: String {
        NSImage(systemSymbolName: symbol, accessibilityDescription: nil) != nil ? symbol : "network"
    }

    var colors: [Color] {
        switch self {
        case .thisMac:               [Color(hex: 0x6CB6FF), Color(hex: 0x007AFF)]
        case .router:                [Color(hex: 0xFFC46B), Color(hex: 0xFF7A00)]
        case .internet:              [Color(hex: 0x7FE0FF), Color(hex: 0x0A84FF)]
        case .appleDevice, .mac, .computer:
                                     [Color(hex: 0x9D9BFF), Color(hex: 0x5E5CE6)]
        case .iphone:                [Color(hex: 0x6FD3FF), Color(hex: 0x0A84FF)]
        case .ipad, .tablet:         [Color(hex: 0x7FE5D8), Color(hex: 0x00A7A0)]
        case .watch:                 [Color(hex: 0xFF8FB8), Color(hex: 0xFF2D55)]
        case .appleTV, .tv:          [Color(hex: 0xDFA3FF), Color(hex: 0xAF52DE)]
        case .homePod, .speaker:     [Color(hex: 0xFFAE94), Color(hex: 0xFF6B4A)]
        case .phone:                 [Color(hex: 0x86E79B), Color(hex: 0x28A745)]
        case .printer:               [Color(hex: 0xB8C6D1), Color(hex: 0x607D8B)]
        case .camera:                [Color(hex: 0xFF9A90), Color(hex: 0xFF3B30)]
        case .console:               [Color(hex: 0xC9ABFF), Color(hex: 0x7D4CDB)]
        case .nas, .server:          [Color(hex: 0xA9BCD0), Color(hex: 0x52667A)]
        case .iot:                   [Color(hex: 0xFFE27A), Color(hex: 0xF5A700)]
        case .network:               [Color(hex: 0xFFD79A), Color(hex: 0xFF9500)]
        case .unknown:               [Color(hex: 0xB4BAC6), Color(hex: 0x6B7280)]
        }
    }

    var tint: Color { colors[1] }
}

struct LanDevice: Identifiable, Hashable, Sendable {
    enum Source: String, Hashable, Sendable {
        case system = "This Mac"
        case arp = "ARP table"
        case capture = "Capture"
        case mdns = "mDNS"
        case dhcp = "DHCP"
        case dns = "Reverse DNS"
    }

    enum NameRank: Int, Sendable {
        case none = 0, reverseDns, dhcp, mdns, system
    }

    let id: String
    var ip = ""
    var ipv6 = ""
    var mac = ""
    var hostName = ""
    var nameRank = NameRank.none
    var vendor = ""
    var vendorHint = ""
    var services: Set<String> = []
    var sources: Set<Source> = []
    var firstSeen = Date()
    var lastSeen = Date()
    var lastTraffic: Date?
    var isOnline = true
    var isSelf = false
    var isRouter = false

    var packetsSent: Int64 = 0
    var packetsReceived: Int64 = 0
    var bytesSent: Int64 = 0
    var bytesReceived: Int64 = 0
    var protocolBytes: [String: Int64] = [:]

    var totalBytes: Int64 { bytesSent + bytesReceived }
    var totalPackets: Int64 { packetsSent + packetsReceived }

    var isPrivateMAC: Bool {
        guard mac.count >= 2, let first = UInt8(mac.prefix(2), radix: 16) else { return false }
        return first & 0x02 != 0
    }

    var kind: DeviceKind {
        if isSelf { return .thisMac }
        if isRouter { return .router }
        if let byName = Self.kind(fromName: hostName.lowercased()) { return byName }
        if let byService = kindFromServices { return byService }
        switch vendorHint {
        case "apple":   return .appleDevice
        case "phone":   return .phone
        case "network": return .network
        case "pc":      return .computer
        case "server":  return .server
        case "iot":     return .iot
        case "smart":   return .speaker
        case "speaker": return .speaker
        case "tv":      return .tv
        case "printer": return .printer
        case "camera":  return .camera
        case "console": return .console
        case "nas":     return .nas
        default:        return .unknown
        }
    }

    private static func kind(fromName name: String) -> DeviceKind? {
        guard !name.isEmpty else { return nil }
        let tokens = Set(name.split { !$0.isLetter && !$0.isNumber }.map(String.init))
        func has(_ words: String...) -> Bool { words.contains { name.contains($0) } }
        func token(_ words: String...) -> Bool { words.contains { tokens.contains($0) } }

        if has("iphone") { return .iphone }
        if has("ipad") { return .ipad }
        if has("apple-tv", "appletv") { return .appleTV }
        if has("homepod") { return .homePod }
        if has("macbook", "imac", "mac-mini", "macmini", "mac-studio", "macstudio", "mac-pro") || token("mbp", "mba", "mac") { return .mac }
        if has("watch") { return .watch }
        if has("playstation", "xbox", "nintendo", "steamdeck") || token("ps4", "ps5") { return .console }
        if has("chromecast", "bravia", "firetv", "fire-tv", "roku", "smarttv", "webos", "tizen", "mibox") || token("tv") { return .tv }
        if has("printer", "laserjet", "officejet", "deskjet", "epson", "canon", "brother", "pixma") { return .printer }
        if has("camera", "ipcam", "webcam", "doorbell") || token("cam", "nvr", "dvr") { return .camera }
        if has("sonos", "speaker", "nest-mini", "nest-audio", "google-home", "soundbar") || token("echo") { return .speaker }
        if has("synology", "diskstation", "qnap", "timecapsule", "time-capsule") || token("nas") { return .nas }
        if has("raspberry", "server", "proxmox", "ubuntu", "debian", "docker", "esxi") { return .server }
        if has("galaxy-tab", "tablet", "mipad") { return .tablet }
        if has("android", "galaxy", "pixel", "redmi", "xiaomi", "poco", "oneplus", "huawei", "honor", "oppo", "realme", "phone") { return .phone }
        if has("desktop", "laptop", "thinkpad", "workstation", "notebook") || token("pc", "win") { return .computer }
        if has("esp32", "esp8266", "shelly", "tasmota", "sonoff", "tuya", "bulb", "sensor", "vacuum", "roborock", "yeelight", "wled")
            || token("esp", "hue", "plug") { return .iot }
        if has("router", "gateway", "mikrotik", "openwrt", "keenetic", "access-point", "unifi") || token("switch", "ap") { return .network }
        return nil
    }

    private var kindFromServices: DeviceKind? {
        guard !services.isEmpty else { return nil }
        func has(_ names: String...) -> Bool { names.contains { services.contains($0) } }

        if has("_ipp", "_ipps", "_printer", "_pdl-datastream", "_scanner", "_uscan") { return .printer }
        if has("_sonos", "_spotify-connect") && vendorHint != "apple" { return .speaker }
        if has("_googlecast", "_androidtvremote2", "_amzn-wplay") { return .tv }
        if has("_hap", "_matter", "_matterc", "_hue", "_miio", "_shelly") && vendorHint != "apple" { return .iot }
        if has("_adisk", "_smb", "_afpovertcp", "_nfs") && vendorHint != "apple" { return .nas }
        if has("_airplay", "_raop") && vendorHint != "apple" { return .tv }
        if has("_ssh", "_sftp-ssh", "_workstation", "_rfb") && vendorHint != "apple" { return .computer }
        if has("_ssh", "_sftp-ssh", "_rfb", "_smb", "_afpovertcp") && vendorHint == "apple" { return .mac }
        return nil
    }

    var displayName: String {
        if !hostName.isEmpty { return Self.shortName(hostName) }
        if isSelf { return "This Mac" }
        if isRouter { return vendor.isEmpty ? "Router" : "\(vendor) router" }
        if !vendor.isEmpty { return kind == .unknown ? vendor : "\(vendor) · \(kind.title)" }
        if isPrivateMAC { return "Private device" }
        if !ip.isEmpty { return ip }
        return mac.isEmpty ? "Unknown" : mac
    }

    var subtitle: String {
        if !ip.isEmpty { return ip }
        if !ipv6.isEmpty { return ipv6 }
        return mac
    }

    var vendorDisplay: String {
        if !vendor.isEmpty { return vendor }
        if isPrivateMAC { return "Private Wi-Fi address" }
        return "—"
    }

    static func shortName(_ name: String) -> String {
        var s = name
        if s.hasSuffix(".") { s.removeLast() }
        for suffix in [".local", ".lan", ".home", ".localdomain", ".home.arpa", ".fritz.box", ".internal"] where s.lowercased().hasSuffix(suffix) {
            s.removeLast(suffix.count)
            break
        }
        return s
    }

    mutating func recordSent(bytes: Int64, proto: String, at time: Date) {
        packetsSent += 1
        bytesSent += bytes
        protocolBytes[proto, default: 0] += bytes
        lastTraffic = time
        lastSeen = time
        isOnline = true
    }

    mutating func recordReceived(bytes: Int64, proto: String, at time: Date) {
        packetsReceived += 1
        bytesReceived += bytes
        protocolBytes[proto, default: 0] += bytes
        lastTraffic = time
    }

    mutating func resetTraffic() {
        packetsSent = 0
        packetsReceived = 0
        bytesSent = 0
        bytesReceived = 0
        protocolBytes.removeAll()
        lastTraffic = nil
    }
}

struct InternetActivity: Sendable {
    var bytesUp: Int64 = 0
    var bytesDown: Int64 = 0
    var packets: Int64 = 0
    var protocolBytes: [String: Int64] = [:]
    var lastTraffic: Date?
    var recentHosts: [String] = []

    mutating func noteHost(_ host: String) {
        guard !host.isEmpty, recentHosts.first != host else { return }
        recentHosts.removeAll { $0 == host }
        recentHosts.insert(host, at: 0)
        if recentHosts.count > 8 { recentHosts.removeLast(recentHosts.count - 8) }
    }
}

struct ProtocolActivity: Identifiable, Hashable, Sendable {
    let name: String
    var bytes: Int64
    var packets: Int64
    var isActive: Bool
    var id: String { name }
}

final class FlowStore {
    struct Particle {
        let path: [String]
        let color: Color
        let label: String?
        let start: TimeInterval
        let duration: TimeInterval
        let radius: CGFloat
    }

    struct Ripple {
        let node: String
        let color: Color
        let label: String?
        let start: TimeInterval
        let duration: TimeInterval
    }

    struct Segment {
        let from: String
        let to: String
        var color: Color
        var last: TimeInterval
    }

    static let maxParticles = 280
    static let segmentFade: TimeInterval = 3.0

    private(set) var particles: [Particle] = []
    private(set) var ripples: [Ripple] = []
    private(set) var segments: [String: Segment] = [:]
    private var lastLabel: [String: TimeInterval] = [:]
    private var lastRipple: [String: TimeInterval] = [:]

    func emit(path: [String], proto: String, color: Color, packets: Int, bytes: Int64, now: TimeInterval) {
        guard path.count >= 2 else { return }
        for i in 0..<(path.count - 1) {
            let key = path[i] + ">" + path[i + 1]
            segments[key] = Segment(from: path[i], to: path[i + 1], color: color, last: now)
        }
        guard particles.count < Self.maxParticles else { return }

        let labelKey = path.joined(separator: ">") + "|" + proto
        let wantsLabel = now - (lastLabel[labelKey] ?? 0) > 1.8
        if wantsLabel { lastLabel[labelKey] = now }

        let count = min(3, 1 + Int(log2(Double(max(packets, 1)))))
        let magnitude = log10(Double(max(bytes, 1)) + 1)
        let radius = CGFloat(2.6 + min(3.0, magnitude * 0.55))
        let duration = 0.95 * Double(path.count - 1) + 0.25
        for i in 0..<count {
            particles.append(Particle(
                path: path,
                color: color,
                label: (i == 0 && wantsLabel) ? proto : nil,
                start: now + Double(i) * 0.13,
                duration: duration,
                radius: radius))
        }
    }

    func ripple(node: String, proto: String, color: Color, now: TimeInterval) {
        let key = node + "|" + proto
        guard now - (lastRipple[key] ?? 0) > 0.9, ripples.count < 60 else { return }
        lastRipple[key] = now
        ripples.append(Ripple(node: node, color: color, label: proto, start: now, duration: 1.6))
    }

    func prune(now: TimeInterval) {
        if !particles.isEmpty { particles.removeAll { now - $0.start > $0.duration } }
        if !ripples.isEmpty { ripples.removeAll { now - $0.start > $0.duration } }
        if segments.count > 64 {
            segments = segments.filter { now - $0.value.last <= Self.segmentFade }
        }
        if lastLabel.count > 512 { lastLabel.removeAll(keepingCapacity: true) }
        if lastRipple.count > 512 { lastRipple.removeAll(keepingCapacity: true) }
    }

    func reset() {
        particles.removeAll()
        ripples.removeAll()
        segments.removeAll()
        lastLabel.removeAll()
        lastRipple.removeAll()
    }
}
