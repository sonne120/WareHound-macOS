import Foundation
import SystemConfiguration
import Darwin

struct LocalInterfaceInfo: Sendable, Equatable {
    var name = ""
    var ipv4 = ""
    var address: UInt32 = 0
    var netmask: UInt32 = 0
    var mac = ""
    var gateway = ""
    var allAddresses: Set<String> = []

    var hasSubnet: Bool { address != 0 && netmask != 0 }
    var prefixLength: Int { netmask.nonzeroBitCount }
    var network: UInt32 { address & netmask }
    var broadcast: UInt32 { (address & netmask) | ~netmask }

    var cidr: String {
        hasSubnet ? "\(NetworkScanner.ipv4String(network))/\(prefixLength)" : "—"
    }

    func contains(_ ip: UInt32) -> Bool {
        hasSubnet && (ip & netmask) == network
    }
}

struct ArpEntry: Sendable, Hashable {
    let ip: String
    let mac: String
    let interface: String
}

enum NetworkScanner {

    static func ipv4Value(_ text: String) -> UInt32? {
        var value: UInt32 = 0
        var octets = 0
        for part in text.split(separator: ".", omittingEmptySubsequences: false) {
            guard let octet = UInt8(part) else { return nil }
            value = (value << 8) | UInt32(octet)
            octets += 1
        }
        return octets == 4 ? value : nil
    }

    static func ipv4String(_ value: UInt32) -> String {
        "\((value >> 24) & 0xFF).\((value >> 16) & 0xFF).\((value >> 8) & 0xFF).\(value & 0xFF)"
    }

    static func normalizeMAC(_ raw: String) -> String? {
        let parts = raw.split(whereSeparator: { $0 == ":" || $0 == "-" })
        guard parts.count == 6 else { return nil }
        var bytes: [String] = []
        bytes.reserveCapacity(6)
        for part in parts {
            guard part.count <= 2, let value = UInt8(part, radix: 16) else { return nil }
            bytes.append(value < 16 ? "0" + String(value, radix: 16) : String(value, radix: 16))
        }
        return bytes.joined(separator: ":")
    }

    static func isGroupMAC(_ mac: String) -> Bool {
        guard mac.count >= 2, let first = UInt8(mac.prefix(2), radix: 16) else { return false }
        return first & 0x01 != 0
    }

    static func isUnicastMAC(_ mac: String) -> Bool {
        guard mac.count == 17, mac != "00:00:00:00:00:00" else { return false }
        return !isGroupMAC(mac)
    }

    static func computerName() -> String {
        (SCDynamicStoreCopyComputerName(nil, nil) as String?) ?? ""
    }

    static func localInterface() -> LocalInterfaceInfo {
        var info = LocalInterfaceInfo()
        if let store = SCDynamicStoreCreate(nil, "WareHound.NetworkMap" as CFString, nil, nil),
           let global = SCDynamicStoreCopyValue(store, "State:/Network/Global/IPv4" as CFString) as? [String: Any] {
            info.gateway = global["Router"] as? String ?? ""
            info.name = global["PrimaryInterface"] as? String ?? ""
        }

        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0 else { return info }
        defer { freeifaddrs(head) }

        var cursor = head
        while let entry = cursor {
            cursor = entry.pointee.ifa_next
            guard let sa = entry.pointee.ifa_addr else { continue }
            let interfaceName = String(cString: entry.pointee.ifa_name)
            let isPrimary = !info.name.isEmpty && interfaceName == info.name
            let family = Int32(sa.pointee.sa_family)

            if family == AF_INET {
                let address = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                    UInt32(bigEndian: $0.pointee.sin_addr.s_addr)
                }
                info.allAddresses.insert(ipv4String(address))
                if isPrimary, info.address == 0 {
                    info.address = address
                    info.ipv4 = ipv4String(address)
                    if let mask = entry.pointee.ifa_netmask {
                        info.netmask = mask.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                            UInt32(bigEndian: $0.pointee.sin_addr.s_addr)
                        }
                    }
                }
            } else if family == AF_INET6 {
                var address6 = sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee.sin6_addr }
                var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                if inet_ntop(AF_INET6, &address6, &buffer, socklen_t(INET6_ADDRSTRLEN)) != nil {
                    info.allAddresses.insert(String(cString: buffer).lowercased())
                }
            } else if family == AF_LINK, isPrimary {
                let lengths = sa.withMemoryRebound(to: sockaddr_dl.self, capacity: 1) {
                    (name: Int($0.pointee.sdl_nlen), address: Int($0.pointee.sdl_alen))
                }
                if lengths.address == 6 {
                    let raw = UnsafeRawPointer(sa)
                    let base = 8 + lengths.name
                    var octets: [String] = []
                    for i in 0..<6 {
                        let byte = raw.load(fromByteOffset: base + i, as: UInt8.self)
                        octets.append(byte < 16 ? "0" + String(byte, radix: 16) : String(byte, radix: 16))
                    }
                    info.mac = octets.joined(separator: ":")
                }
            }
        }
        return info
    }

    static func arpTable() -> [ArpEntry] {
        guard let output = run("/usr/sbin/arp", ["-an"]) else { return [] }
        var entries: [ArpEntry] = []
        for line in output.split(separator: "\n") {
            guard let open = line.firstIndex(of: "("),
                  let close = line.firstIndex(of: ")"),
                  open < close,
                  let atRange = line.range(of: ") at ") else { continue }
            let ip = String(line[line.index(after: open)..<close])
            let afterAt = line[atRange.upperBound...]
            guard let macToken = afterAt.split(separator: " ").first,
                  let mac = normalizeMAC(String(macToken)) else { continue }
            var interface = ""
            if let onRange = afterAt.range(of: " on ") {
                interface = afterAt[onRange.upperBound...].split(separator: " ").first.map(String.init) ?? ""
            }
            entries.append(ArpEntry(ip: ip, mac: mac, interface: interface))
        }
        return entries
    }

    static func sweep(_ info: LocalInterfaceInfo) {
        guard info.hasSubnet else { return }
        let mask: UInt32 = info.prefixLength >= 22 ? info.netmask : 0xFFFF_FF00
        let network = info.address & mask
        let broadcast = network | ~mask
        guard broadcast > network &+ 1 else { return }

        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return }
        defer { close(fd) }
        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

        let payload: [UInt8] = [0]
        let length = socklen_t(MemoryLayout<sockaddr_in>.size)
        var sent = 0
        var host = network &+ 1
        while host < broadcast {
            if host != info.address {
                var target = sockaddr_in()
                target.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                target.sin_family = sa_family_t(AF_INET)
                target.sin_port = in_port_t(9).bigEndian
                target.sin_addr.s_addr = host.bigEndian
                withUnsafePointer(to: &target) { pointer in
                    pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        _ = sendto(fd, payload, payload.count, 0, sa, length)
                    }
                }
                sent += 1
                if sent % 32 == 0 { usleep(15_000) }
            }
            host &+= 1
        }
    }

    private static let lookupQueue = DispatchQueue(label: "com.warehound.network.rdns",
                                                   qos: .utility,
                                                   attributes: .concurrent)

    static func reverseLookup(_ ip: String) async -> String? {
        await withCheckedContinuation { continuation in
            lookupQueue.async {
                continuation.resume(returning: blockingReverseLookup(ip))
            }
        }
    }

    private static func blockingReverseLookup(_ ip: String) -> String? {
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        guard inet_pton(AF_INET, ip, &address.sin_addr) == 1 else { return nil }

        let hostLength = Int(NI_MAXHOST)
        var host = [CChar](repeating: 0, count: hostLength)
        let length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let status = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                getnameinfo(sa, length, &host, socklen_t(hostLength), nil, 0, NI_NAMEREQD)
            }
        }
        guard status == 0 else { return nil }
        let name = String(cString: host)
        return (name.isEmpty || name == ip) ? nil : name
    }

    private static func run(_ path: String, _ arguments: [String]) -> String? {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = Pipe()
        do { try process.run() } catch { return nil }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return String(data: data, encoding: .utf8)
    }
}
