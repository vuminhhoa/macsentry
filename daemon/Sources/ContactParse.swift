import Foundation

// MARK: - Đọc dữ liệu về các đường tiếp xúc với máy (hàm thuần, có test: tests/contact)
// Tên / serial của thiết bị do chính thiết bị khai → làm sạch bằng cleanDeviceName, không bao giờ dùng một mình để tin cậy.

/// Nhận diện thiết bị cắm: "tên [vid:pid serial]". Chỉ dùng tên thì thiết bị giả đặt trùng tên được coi là quen.
func deviceID(name: String, vendor: Int?, product: Int?, serial: String?) -> String {
    func hex(_ v: Int?) -> String { v.map { String(format: "%04x", $0 & 0xFFFF) } ?? "?" }
    let s = cleanDeviceName(serial ?? "").replacingOccurrences(of: "]", with: "")
    let n = cleanDeviceName(name).replacingOccurrences(of: "[", with: "(")
    return "\(n.isEmpty ? "không tên" : n) [\(hex(vendor)):\(hex(product))\(s.isEmpty ? "" : " " + s)]"
}
/// Thiết bị đã biết nào trùng tên nhưng khác mã / serial
func sameNameOther(_ id: String, in known: [String]) -> String? {
    func name(_ s: String) -> Substring { s.range(of: " [", options: .backwards).map { s[..<$0.lowerBound] } ?? s[...] }
    return known.first { $0 != id && name($0) == name(id) }
}

struct BTDevice: Equatable { let mac: String, name: String, type: String, connected: Bool }
/// `system_profiler SPBluetoothDataType -json`. nil: không đọc được (không có bộ điều khiển trong kết quả)
func parseBluetooth(_ data: Data) -> (on: Bool, discoverable: Bool, devices: [BTDevice])? {
    guard let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
          let d = (root["SPBluetoothDataType"] as? [[String: Any]])?.first,
          let c = d["controller_properties"] as? [String: Any] else { return nil }
    var out: [BTDevice] = []
    for (key, connected) in [("device_connected", true), ("device_not_connected", false)] {
        for entry in d[key] as? [[String: Any]] ?? [] {
            for (name, v) in entry {
                guard let p = v as? [String: Any], let mac = (p["device_address"] as? String).flatMap(normMAC) else { continue }
                out.append(BTDevice(mac: mac, name: cleanDeviceName(name), type: cleanDeviceName(p["device_minorType"] as? String ?? ""), connected: connected))
            }
        }
    }
    return ((c["controller_state"] as? String) == "attrib_on", (c["controller_discoverable"] as? String) == "attrib_on",
            out.sorted { $0.mac < $1.mac })
}

/// "addr.port" của netstat → địa chỉ (bỏ "%scope" và "::ffff:")
func remoteIP(_ s: String) -> String? {
    guard let dot = s.lastIndex(of: ".") else { return nil }
    var a = String(s[..<dot])
    if let pct = a.firstIndex(of: "%") { a = String(a[..<pct]) }
    if a.hasPrefix("::ffff:") { a.removeFirst(7) }
    return a.isEmpty || a == "*" ? nil : a
}

struct Inbound: Hashable { let ip: String, port: Int }
/// Kết nối từ máy khác VÀO một cổng đang lắng nghe → đang mở (true) hay vừa đóng (false). Tính cả TIME_WAIT… (giữ ~30 giây
/// sau khi đóng) để lần quét 2–4 giây không sót kết nối ngắn. `local`: địa chỉ của chính máy này.
func inboundConnections(_ rows: [(state: String, lPort: Int, remote: String)], local: Set<String>) -> [Inbound: Bool] {
    let listening = Set(rows.lazy.filter { $0.state == "LISTEN" }.map(\.lPort))
    var out: [Inbound: Bool] = [:]
    for r in rows where r.state != "LISTEN" && r.state != "SYN_SENT" && listening.contains(r.lPort) {
        guard let ip = remoteIP(r.remote), !ip.hasPrefix("127."), ip != "::1", !local.contains(ip) else { continue }
        let k = Inbound(ip: ip, port: r.lPort)
        out[k] = (out[k] ?? false) || r.state == "ESTABLISHED"
    }
    return out
}

/// Địa chỉ nội bộ (LAN, link-local, CGNAT) — còn lại là từ Internet
func isPrivateIP(_ ip: String) -> Bool {
    if let v = ipv4(ip) {
        return v >> 24 == 10 || v >> 20 == 0xAC1 || v >> 16 == 0xC0A8 || v >> 16 == 0xA9FE || v >> 22 == 0x6440 >> 6
    }
    let l = ip.lowercased()
    return l.hasPrefix("fe80:") || l.hasPrefix("fc") || l.hasPrefix("fd")
}

/// Dò cổng: một địa chỉ chạm từ `limit` cổng khác nhau trong `window` giây
struct ScanDetector {
    var limit = 4, window: TimeInterval = 60
    private var hits: [String: [Int: TimeInterval]] = [:]
    init() {}
    /// Trả về các cổng nếu địa chỉ này đang dò
    mutating func touch(_ c: Inbound, at t: TimeInterval) -> [Int]? {
        if hits.count > 500 { hits = hits.filter { $0.value.values.contains { t - $0 < window } } }
        var p = (hits[c.ip] ?? [:]).filter { t - $0.value < window }
        p[c.port] = t
        hits[c.ip] = p
        return p.count >= limit ? p.keys.sorted() : nil
    }
}

/// com.apple.quarantine: "cờ;giờ hex;chương trình;uuid" → (chương trình, giờ gắn)
func parseQuarantine(_ s: String) -> (agent: String, time: Int)? {
    let f = s.split(separator: ";", omittingEmptySubsequences: false)
    guard f.count >= 3, let t = Int(f[1], radix: 16) else { return nil }
    return (cleanDeviceName(String(f[2])), t)
}
func isAirDropAgent(_ a: String) -> Bool { ["sharingd", "airdrop"].contains(a.lowercased()) }
