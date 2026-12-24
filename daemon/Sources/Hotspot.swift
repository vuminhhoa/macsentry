import Foundation

// MARK: - Hotspot (Internet Sharing): bật / tắt, thiết bị vào / rời
// macOS không báo gì khi có thiết bị vào hotspot. Nguồn dữ liệu:
//   - /var/db/dhcpd_leases (FSEvents → báo sau ~1–2 giây): thiết bị xin IP, kèm tên
//   - Bảng MAC của bridge và bảng ARP (30 giây/lần, chỉ khi hotspot bật): thiết bị đang có mặt, kể cả máy tự đặt IP
//     tĩnh nên không có trong file lease
// Nhận diện bằng MAC. MAC giả được và điện thoại dùng MAC riêng tư có thể đổi → đây là để BIẾT ai đang vào, không phải
// để chặn; muốn chặn thì đổi mật khẩu hotspot.

let leasesPath = env["LEASES"] ?? "/var/db/dhcpd_leases"
let devicesPath = env["DEVICES"] ?? "/etc/macsentry.devices"

struct SharingBridge { let name: String, ip: UInt32, mask: UInt32, members: [String], macs: Set<String> }
private struct Client { var ip = "", name = "", seen = 0 }

/// Địa chỉ IPv4 của các bridge đang chạy có số ≥ 100 (macOS tạo cho Internet Sharing và máy ảo; bridge0 là Thunderbolt)
/// và MAC của chính máy này (có trong bảng của bridge, không phải thiết bị khách)
private func localInterfaces() -> (bridges: [(name: String, ip: UInt32, mask: UInt32)], macs: Set<String>) {
    var out: [(String, UInt32, UInt32)] = [], macs = Set<String>()
    var head: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&head) == 0 else { return ([], []) }
    defer { freeifaddrs(head) }
    func addr(_ p: UnsafeMutablePointer<sockaddr>) -> UInt32 {
        p.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt32(bigEndian: $0.pointee.sin_addr.s_addr) }
    }
    var p = head
    while let i = p {
        p = i.pointee.ifa_next
        guard let a = i.pointee.ifa_addr else { continue }
        let name = String(cString: i.pointee.ifa_name)
        if a.pointee.sa_family == UInt8(AF_LINK) {
            if let m = linkMAC(UnsafeRawPointer(a)) { macs.insert(m) }
        } else if a.pointee.sa_family == UInt8(AF_INET), name.hasPrefix("bridge"), Int(name.dropFirst(6)) ?? 0 >= 100,
                  i.pointee.ifa_flags & UInt32(IFF_UP) != 0, let m = i.pointee.ifa_netmask {
            out.append((name, addr(a), addr(m)))
        }
    }
    return (out, macs)
}

/// MAC trong sockaddr_dl (đọc theo offset: sdl_data dài hơn khai báo của struct)
private func linkMAC(_ p: UnsafeRawPointer) -> String? {
    let nlen = Int(p.load(fromByteOffset: 5, as: UInt8.self)), alen = Int(p.load(fromByteOffset: 6, as: UInt8.self))
    guard alen == 6, Int(p.load(as: UInt8.self)) >= 8 + nlen + alen else { return nil }
    return (0..<6).map { String(format: "%02x", p.load(fromByteOffset: 8 + nlen + $0, as: UInt8.self)) }.joined(separator: ":")
}

/// Bảng ARP của interface `ifname` — nguồn phụ, có thể RỖNG mà không báo lỗi: macOS giấu bảng này (cả khi đọc bằng sysctl)
/// nếu tiến trình không được phép truy cập mạng cục bộ. Chỉ chạy khi hotspot bật.
func arpTable(_ ifname: String) -> [(ip: UInt32, mac: String)] { parseARP(run("/usr/sbin/arp", ["-an", "-i", ifname], timeout: 5)) }

/// Các bridge của Internet Sharing đang bật. `ifconfig` chỉ chạy khi có bridge ≥ 100 (không có API công khai cho bảng này)
func sharingBridges() -> [SharingBridge] {
    let local = localInterfaces()
    return local.bridges.compactMap { b in
        let info = parseBridge(run("/sbin/ifconfig", [b.name], timeout: 5))
        let ports = sharingMembers(info.members)
        guard !ports.isEmpty else { return nil }
        let macs = Set(info.macs.filter { ports.contains($0.value) }.keys).subtracting(local.macs)
        return SharingBridge(name: b.name, ip: b.ip, mask: b.mask, members: ports, macs: macs)
    }
}

private func ipText(_ v: UInt32) -> String { "\(v >> 24).\(v >> 16 & 255).\(v >> 8 & 255).\(v & 255)" }
/// MAC nhóm (multicast / broadcast) không phải thiết bị
private func isUnicast(_ mac: String) -> Bool { (UInt8(mac.prefix(2), radix: 16) ?? 1) & 1 == 0 }

private var online: [String: Client] = [:]        // đang có mặt (theo MAC)
private var leaseExpiry: [String: Int]?           // giờ hết hạn lần trước: đổi → thiết bị vừa xin / gia hạn IP
private var waiting: [String: Int] = [:]          // vừa thấy MAC, đang chờ DHCP xong (để tin có đủ IP và tên)
private var onlineLoaded = false

/// Thiết bị có mặt ngay lúc này trên các bridge
private func present(_ bridges: [SharingBridge], _ leases: [String: Lease]) -> [String: Client] {
    var out: [String: Client] = [:]
    let now = Int(Date().timeIntervalSince1970)
    for b in bridges {
        let arp = Dictionary(arpTable(b.name).map { ($0.mac, $0.ip) }, uniquingKeysWith: { a, _ in a })
        let inNet = leases.filter { l in ipv4(l.value.ip).map { $0 & b.mask == b.ip & b.mask } ?? false }
        // Vừa được cấp IP: báo ngay, chưa cần chờ bảng ARP / bridge
        let fresh = leaseExpiry.map { old in inNet.filter { $0.value.expires > now && old[$0.key] != $0.value.expires }.map(\.key) } ?? []
        for mac in b.macs.union(arp.keys).union(fresh) where isUnicast(mac) && arp[mac] != b.ip {
            out[mac] = Client(ip: arp[mac].map(ipText) ?? inNet[mac]?.ip ?? "", name: inNet[mac]?.name ?? "", seen: now)
        }
    }
    return out
}

private func describe(_ mac: String, _ c: Client, _ known: [String: String]) -> String {
    let label = known[mac].map { $0.isEmpty ? "thiết bị quen" : $0 } ?? (c.name.isEmpty ? "không rõ tên" : "“\(c.name)” (tên tự khai)")
    return "\(label) — \(c.ip.isEmpty ? "chưa rõ IP" : c.ip) — \(mac)"
}

func hotspotClients() -> [String] {
    let known = parseDevices(readText(devicesPath) ?? "")
    return online.sorted { $0.key < $1.key }.map { (known[$0.key] == nil ? "❓ " : "✅ ") + describe($0.key, $0.value, known) }
}

/// Gọi khi file lease / địa chỉ mạng đổi, và mỗi 30 giây (hotspot tắt thì chỉ tốn một lần getifaddrs)
func checkHotspot() {
    let bridges = sharingBridges()
    let leases = parseLeases(readText(leasesPath) ?? "")
    defer { leaseExpiry = leases.mapValues(\.expires) }

    let d = diffState("hotspot", bridges.map(\.name))
    for n in d.added {
        let b = bridges.first { $0.name == n }
        info("📶 Hotspot (Internet Sharing) vừa BẬT\nMạng: \(b.map { ipText($0.ip) } ?? "?") | Cổng: \(b?.members.joined(separator: ", ") ?? "?")")
    }
    if !d.removed.isEmpty { info("📶 Hotspot (Internet Sharing) đã TẮT") }

    // Khởi động lại daemon: không báo lại thiết bị đang có mặt từ trước
    if !onlineLoaded {
        onlineLoaded = true
        for mac in lines(readText(sp("hotspot_online"))) { online[mac] = Client(seen: Int(Date().timeIntervalSince1970)) }
    }
    if bridges.isEmpty {
        waiting = [:]
        if !online.isEmpty { online = [:]; saveOnline() }
        return
    }

    let known = parseDevices(readText(devicesPath) ?? "")
    let seen = Set(lines(readText(sp("hotspot_seen"))))
    let now = present(bridges, leases)
    let t = Int(Date().timeIntervalSince1970)
    func hasLease(_ mac: String) -> Bool { leases[mac].map { $0.expires > t } ?? false }
    // Máy mới vào Wi-Fi cần vài giây mới có IP: chờ tới lượt quét sau, quá 25 giây vẫn không có lease thì báo luôn
    waiting = waiting.filter { now[$0.key] != nil }
    let joined = now.filter { mac, _ in
        guard online[mac] == nil else { return false }
        if hasLease(mac) { return true }
        if waiting[mac] == nil { waiting[mac] = t }
        return t - waiting[mac]! >= 25
    }
    for mac in joined.keys { waiting[mac] = nil }
    for (mac, c) in now where online[mac] != nil || joined[mac] != nil {
        // Lượt này có thể chỉ thấy MAC: giữ IP / tên đã biết
        online[mac] = Client(ip: c.ip.isEmpty ? online[mac]?.ip ?? "" : c.ip, name: c.name.isEmpty ? online[mac]?.name ?? "" : c.name, seen: c.seen)
    }
    // Vắng khỏi mọi bảng > 2 phút → đã rời. Bridge nhớ MAC 20 phút sau gói cuối, nên giờ rời chỉ là gần đúng → chỉ ghi log
    let limit = t - 120
    // Không bảng nào thấy ai (macOS có thể giấu ARP với binary không phải của Apple): còn lease là coi như còn kết nối
    let left = online.filter { $0.value.seen < limit && !(now.isEmpty && hasLease($0.key)) }
    for (mac, c) in left { online[mac] = nil; log("📶 Thiết bị rời hotspot: \(describe(mac, c, known))") }
    if !joined.isEmpty || !left.isEmpty { saveOnline() }
    guard !joined.isEmpty else { return }

    for (mac, c) in joined.sorted(by: { $0.key < $1.key }) where known[mac] != nil {
        log("📶 Thiết bị quen vào hotspot: \(describe(mac, c, known))")
    }
    // Thiết bị chưa khai là quen: có chuông, gộp một tin. Mỗi MAC tối đa một lần mỗi giờ (điện thoại ngủ/thức vào ra liên
    // tục); tối đa 10 tin mỗi giờ để máy đổi MAC liên tục không làm ngập Telegram — phần còn lại vẫn nằm trong log.
    let strangers = joined.filter { known[$0.key] == nil }.sorted { $0.key < $1.key }
    guard !strangers.isEmpty else { return }
    let fresh = strangers.filter { throttle("hotspot_\($0.key)", 3600) }
    writeText(sp("hotspot_seen"), (seen.subtracting(strangers.map(\.key)).sorted().suffix(1000) + strangers.map(\.key)).joined(separator: "\n") + "\n")
    guard !fresh.isEmpty else {
        for (mac, c) in strangers { log("📶 Thiết bị vào lại hotspot: \(describe(mac, c, known))") }
        return
    }
    let items = fresh.prefix(10).map { mac, c in
        "• \(describe(mac, c, known))\n  \(seen.contains(mac) ? "đã từng vào" : "LẦN ĐẦU thấy")\(isPrivateMAC(mac) ? ", MAC riêng tư (có thể đổi)" : "")"
            + (!hasLease(mac) ? ", KHÔNG xin IP qua DHCP" : "")
    }.joined(separator: "\n") + (fresh.count > 10 ? "\n… và \(fresh.count - 10) thiết bị nữa" : "")
    let text = """
        🚨 Thiết bị LẠ vào hotspot của máy (\(fresh.count))
        \(items)
        Đang kết nối: \(online.count) thiết bị
        — Không phải người quen: đổi mật khẩu hotspot (Cài đặt hệ thống → Cài đặt chung → Chia sẻ → Chia sẻ Internet).
        — Là thiết bị của bạn: thêm dòng "\(fresh[0].key) tên" vào \(devicesPath) để lần sau chỉ ghi log.
        """
    if hotspotBudget() { alert(text) } else {
        log(text)
        if throttle("hotspot_flood", 3600) { alert("🚨 Quá nhiều thiết bị lạ vào hotspot trong một giờ, các tin tiếp theo chỉ ghi vào \(logPath)\n(có thể có máy đổi MAC liên tục → nên tắt hotspot hoặc đổi mật khẩu)") }
    }
}

private var sentTimes: [Date] = []
private func hotspotBudget() -> Bool {
    sentTimes = sentTimes.filter { Date().timeIntervalSince($0) < 3600 }
    guard sentTimes.count < 10 else { return false }
    sentTimes.append(Date())
    return true
}
private func saveOnline() { writeText(sp("hotspot_online"), online.keys.sorted().map { $0 + "\n" }.joined()) }
