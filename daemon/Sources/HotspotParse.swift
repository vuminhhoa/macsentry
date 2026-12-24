import Foundation

// MARK: - Đọc dữ liệu hotspot (hàm thuần, có test: tests/hotspot)
// Mọi thứ thiết bị khách gửi lên (tên, MAC) là dữ liệu KHÔNG tin được: kiểm định dạng trước khi dùng.

/// MAC về dạng chuẩn "0a:1b:2c:3d:4e:5f": bootpd, arp, ifconfig bỏ số 0 đầu ("a:1b:..."), người dùng có thể gõ "-" / chữ hoa
func normMAC(_ s: String) -> String? {
    let parts = s.lowercased().split(separator: s.contains("-") ? "-" : ":", omittingEmptySubsequences: false)
    guard parts.count == 6 else { return nil }
    var out: [String] = []
    for p in parts {
        guard (1...2).contains(p.count), p.allSatisfy({ $0.isASCII && $0.isHexDigit }) else { return nil }
        out.append(p.count == 1 ? "0\(p)" : String(p))
    }
    return out.joined(separator: ":")
}

/// MAC tự sinh (bit "locally administered"): iPhone/Android dùng địa chỉ riêng tư cho từng mạng, có thể đổi theo thời gian
func isPrivateMAC(_ mac: String) -> Bool { (UInt8(mac.prefix(2), radix: 16) ?? 0) & 2 != 0 }

/// IPv4 dạng số (thứ tự byte của máy) — nil nếu không hợp lệ
func ipv4(_ s: String) -> UInt32? {
    var a = in_addr()
    return inet_pton(AF_INET, s, &a) == 1 ? UInt32(bigEndian: a.s_addr) : nil
}

/// Tên thiết bị do chính thiết bị khai qua DHCP: bỏ ký tự điều khiển / đảo chiều chữ (giả dòng khác trong tin), cắt ngắn
func cleanDeviceName(_ s: String) -> String {
    let bad = CharacterSet.controlCharacters.union(.illegalCharacters).union(.newlines)   // gồm cả ký tự định dạng (Cf)
    let t = String(String.UnicodeScalarView(s.unicodeScalars.filter { !bad.contains($0) }))
    return String(t.trimmingCharacters(in: .whitespaces).prefix(40))
}

struct Lease: Equatable { let mac: String, ip: String, name: String, expires: Int }

/// /var/db/dhcpd_leases: các khối { name=… ip_address=… hw_address=1,<mac> lease=0x<giờ hết hạn> }, thứ tự trường không cố định.
/// Cùng một MAC có nhiều khối → giữ khối hết hạn muộn nhất.
func parseLeases(_ text: String) -> [String: Lease] {
    var out: [String: Lease] = [:]
    var f: [String: String] = [:]
    for raw in text.split(whereSeparator: \.isNewline) {
        let l = raw.trimmingCharacters(in: .whitespaces)
        if l == "{" { f = [:]; continue }
        if l == "}" {
            if let hw = f["hw_address"], hw.hasPrefix("1,"), let mac = normMAC(String(hw.dropFirst(2))),
               let ip = f["ip_address"], ipv4(ip) != nil,
               let exp = f["lease"].flatMap({ $0.hasPrefix("0x") ? Int($0.dropFirst(2), radix: 16) : nil }),
               exp >= out[mac]?.expires ?? 0 {
                out[mac] = Lease(mac: mac, ip: ip, name: cleanDeviceName(f["name"] ?? ""), expires: exp)
            }
            f = [:]
            continue
        }
        guard let eq = l.firstIndex(of: "=") else { continue }
        f[String(l[..<eq])] = String(l[l.index(after: eq)...])
    }
    return out
}

/// `ifconfig bridgeN`: các cổng thành viên và MAC thấy sau từng cổng ("Address cache", giữ 20 phút sau gói tin cuối)
func parseBridge(_ text: String) -> (members: [String], macs: [String: String]) {
    var members: [String] = [], macs: [String: String] = [:]
    for l in text.split(separator: "\n") {
        let c = l.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
        if c.count >= 2, c[0] == "member:" { members.append(c[1]) }
        if c.count >= 4, c[1].hasPrefix("Vlan"), let mac = normMAC(c[0]) { macs[mac] = c[2] }
    }
    return (members, macs)
}

/// `arp -an`: "? (192.168.2.41) at a:5d:… on bridge100 …" — bỏ mục chưa phân giải và địa chỉ broadcast
func parseARP(_ text: String) -> [(ip: UInt32, mac: String)] {
    text.split(separator: "\n").compactMap { l in
        let c = l.split(separator: " ").map(String.init)
        guard c.count >= 4, c[2] == "at", let ip = ipv4(c[1].trimmingCharacters(in: ["(", ")"])),
              let mac = normMAC(c[3]), mac != "ff:ff:ff:ff:ff:ff" else { return nil }
        return (ip, mac)
    }
}

/// Bridge của Internet Sharing có cổng thật (ap1 = Wi-Fi, enX = cáp/USB); bridge của máy ảo chỉ có vmenetX
func sharingMembers(_ members: [String]) -> [String] { members.filter { !$0.hasPrefix("vmenet") } }

/// /etc/macsentry.devices: mỗi dòng "MAC tên gợi nhớ"
func parseDevices(_ text: String) -> [String: String] {
    var out: [String: String] = [:]
    for raw in text.split(whereSeparator: \.isNewline) {
        let l = raw.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false).first ?? ""
        let c = l.split(maxSplits: 1, whereSeparator: { $0 == " " || $0 == "\t" })
        guard let mac = c.first.flatMap({ normMAC(String($0)) }) else { continue }
        out[mac] = c.count > 1 ? c[1].trimmingCharacters(in: .whitespaces) : ""
    }
    return out
}
