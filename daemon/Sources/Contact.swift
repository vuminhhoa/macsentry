import Foundation
import IOKit

// MARK: - Các đường tiếp xúc với máy ngoài truy cập từ xa thông thường:
// bàn phím lạ, Thunderbolt, Bluetooth, máy khác kết nối vào cổng bất kỳ / dò cổng / AirPlay, AirDrop, cài đặt Continuity

// MARK: Đọc IORegistry

func ioServices(_ cls: String, _ body: (io_service_t) -> Void) {
    var it: io_iterator_t = 0
    guard IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching(cls), &it) == KERN_SUCCESS else { return }
    defer { IOObjectRelease(it) }
    while case let s = IOIteratorNext(it), s != 0 { body(s); IOObjectRelease(s) }
}
func ioProp(_ s: io_service_t, _ key: String) -> Any? {
    IORegistryEntryCreateCFProperty(s, key as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue()
}

// MARK: Bàn phím — thiết bị giả bàn phím (BadUSB, Rubber Ducky) tự gõ lệnh, tên và mã đều đặt giả được

/// Thiết bị gõ phím được, trừ bàn phím gắn trong máy: USB, Bluetooth, và bàn phím ảo do phần mềm tạo
func keyboards() -> [String] {
    var out = Set<String>()
    ioServices("IOHIDDevice") { s in
        guard (ioProp(s, "Built-In") as? Bool) != true else { return }
        let pairs = ioProp(s, "DeviceUsagePairs") as? [[String: Any]] ?? []
        guard pairs.contains(where: { $0["DeviceUsagePage"] as? Int == 1 && $0["DeviceUsage"] as? Int == 6 }) else { return }
        let id = deviceID(name: ioProp(s, "Product") as? String ?? "", vendor: ioProp(s, "VendorID") as? Int,
                          product: ioProp(s, "ProductID") as? Int, serial: ioProp(s, "SerialNumber") as? String)
        out.insert("\(id) qua \(cleanDeviceName(ioProp(s, "Transport") as? String ?? "phần mềm (bàn phím ảo)"))")
    }
    return out.sorted()
}
func checkKeyboards() {
    knownDiff("keyboards", "keyboards_known", keyboards(), gone: { log("⌨️ Đã ngắt bàn phím: \($0)") }, back: { log("⌨️ Bàn phím quen: \($0)") }) { id, _ in
        alert("🚨 Có BÀN PHÍM MỚI (chưa từng thấy)\n\(id)\nLúc: \(nowStr())\n(chuột, tai nghe hay USB mà hiện ở đây là đáng ngờ: thiết bị giả bàn phím có thể tự gõ lệnh → rút ra ngay nếu không phải của bạn)")
    }
}

// MARK: Thunderbolt — thiết bị nối trong chuỗi có Depth > 0 (0 là cổng của chính máy)

func thunderboltDevices() -> [String] {
    var out = Set<String>()
    ioServices("IOThunderboltSwitch") { s in
        guard let depth = ioProp(s, "Depth") as? Int, depth > 0 else { return }
        let name = [ioProp(s, "Device Vendor Name"), ioProp(s, "Device Model Name")].compactMap { $0 as? String }.joined(separator: " ")
        out.insert(deviceID(name: name, vendor: ioProp(s, "Vendor ID") as? Int, product: ioProp(s, "Device Model ID") as? Int,
                            serial: (ioProp(s, "UID") as? NSNumber).map { String($0.uint64Value, radix: 16) }))
    }
    return out.sorted()
}
func checkThunderbolt() {
    knownDiff("thunderbolt", "thunderbolt_known", thunderboltDevices(), gone: { info("🔌 Đã rút thiết bị Thunderbolt: \($0)") },
              back: { info("🔌 Cắm lại thiết bị Thunderbolt quen: \($0)") }) { id, _ in
        alert("🆕 Vừa cắm thiết bị Thunderbolt MỚI (chưa từng thấy)\n\(id)")
    }
}

// MARK: Bluetooth — `system_profiler` (~0,1 giây): API IOBluetooth đòi quyền riêng tư mà daemon không xin được

private var btConnected: Set<String>?
/// Hàng đợi riêng: slowQ có lúc bận hàng chục giây (sfltool)
private let btQ = DispatchQueue(label: "macsentryd.bt", qos: .utility)
func checkBluetooth() {
    btQ.async {
        let text = run("/usr/sbin/system_profiler", ["SPBluetoothDataType", "-json"], timeout: 15)
        q.async { onBluetooth(parseBluetooth(Data(text.utf8))) }
    }
}
private func onBluetooth(_ r: (on: Bool, discoverable: Bool, devices: [BTDevice])?) {
    guard let r else {
        // Không im lặng khi mất nguồn dữ liệu
        if throttle("bt_unreadable", 86400) { log("Không đọc được danh sách Bluetooth (system_profiler không trả bộ điều khiển) — chưa giám sát được Bluetooth") }
        return
    }
    for v in diffState("bt_state", [r.on ? "BẬT" : "TẮT"]).added { info("🦷 Bluetooth đã \(v)") }
    for v in diffState("bt_discoverable", [r.discoverable ? "CÓ" : "KHÔNG"]).added where v == "CÓ" {
        info("🦷 Máy đang cho thiết bị Bluetooth khác nhìn thấy (đang mở phần cài đặt Bluetooth?)")
    }
    // Tắt Bluetooth: danh sách có thể rỗng → không coi là đã bỏ ghép đôi
    guard r.on else { btConnected = nil; return }
    let byMAC = Dictionary(r.devices.map { ($0.mac, $0) }, uniquingKeysWith: { a, b in a.connected ? a : b })
    func text(_ mac: String) -> String { byMAC[mac].map { "\($0.name.isEmpty ? "không tên" : $0.name)\($0.type.isEmpty ? "" : " (\($0.type))") — \(mac)" } ?? mac }
    let d = diffState("bt_paired", Array(byMAC.keys))
    for m in d.added { alert("🆕 Thiết bị Bluetooth MỚI được ghép đôi / kết nối\n\(text(m))\nLúc: \(nowStr())\n(không phải bạn → bỏ ghép đôi trong Cài đặt hệ thống → Bluetooth)") }
    for m in d.removed { info("🦷 Đã bỏ ghép đôi thiết bị Bluetooth: \(m)") }
    let now = Set(byMAC.values.filter(\.connected).map(\.mac))
    if let old = btConnected {
        for m in now.subtracting(old).sorted() where !d.added.contains(m) { log("🦷 Bluetooth đã kết nối: \(text(m))") }
        for m in old.subtracting(now).sorted() { log("🦷 Bluetooth đã ngắt: \(text(m))") }
    }
    btConnected = now
}

// MARK: Máy khác kết nối vào cổng của máy này (ngoài SSH/VNC/SMB… đã có checkRemote), dò cổng, AirPlay
// Chỉ thấy kết nối hoàn tất bắt tay TCP vào cổng ĐANG MỞ. Gói tin tới cổng đóng, UDP: kernel không giữ lại nên không thấy.

private let airPlayPort = 7000
/// Dịch vụ Continuity của Apple: iPhone/iPad cùng tài khoản tự nối vào liên tục, địa chỉ IPv6 đổi thường xuyên → chỉ ghi log
private let continuityPrograms: Set<String> = ["rapportd", "sharingd", "identityservicesd"]
private var scan = ScanDetector()
private var inboundOpen: [Inbound: Date] = [:]
private let inboundBudget = Budget(perHour: 10)

func localAddresses() -> Set<String> {
    var out = Set<String>(), head: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&head) == 0 else { return [] }
    defer { freeifaddrs(head) }
    var p = head
    while let i = p {
        p = i.pointee.ifa_next
        guard let a = i.pointee.ifa_addr, [AF_INET, AF_INET6].contains(Int32(a.pointee.sa_family)) else { continue }
        var buf = [CChar](repeating: 0, count: 64)
        guard getnameinfo(a, socklen_t(a.pointee.sa_len), &buf, 64, nil, 0, NI_NUMERICHOST) == 0 else { continue }
        out.insert(String(String(cString: buf).prefix { $0 != "%" }))
    }
    return out
}

/// Gộp netstat (thấy cả kết nối vừa đóng) và libproc (netstat có thể rỗng: macOS ẩn socket với binary không phải của Apple)
func inboundNow(_ ns: [NetstatRow], _ socks: [Sock]) -> [Inbound: Bool] {
    inboundConnections(ns.map { ($0.state, $0.lPort, $0.remote) }
        + socks.filter { $0.listen || $0.established }.map { ($0.listen ? "LISTEN" : "ESTABLISHED", $0.lPort, "\($0.rAddr).\($0.rPort)") },
                       local: localAddresses())
}

func checkInbound(_ ns: [NetstatRow], _ socks: [Sock]) {
    let cur = inboundNow(ns, socks)
    let now = Date(), seenPath = sp("inbound_seen"), first = !exists(seenPath)
    for (c, _) in cur where inboundOpen[c] == nil {
        if let ports = scan.touch(c, at: now.timeIntervalSince1970), throttle("scan_\(c.ip)", 3600) {
            let msg = "🚨 Nghi DÒ CỔNG: \(c.ip) chạm \(ports.count) cổng của máy trong một phút\nCổng: \(ports.map(String.init).joined(separator: ", "))"
            inboundBudget.take() ? alertWithIP(msg, c.ip) : log(msg)
        }
    }
    // Phiên AirPlay kéo dài: iPhone/iPad trong mạng hay chạm cổng 7000 chỉ để hỏi thông tin rồi đóng ngay → chờ 10 giây
    for (c, open) in cur where c.port == airPlayPort && open {
        if let t = inboundOpen[c], now.timeIntervalSince(t) >= 10, throttle("airplay_\(c.ip)", 3600) {
            alert("🚨 Có thiết bị giữ kết nối AIRPLAY tới máy (có thể đang chiếu màn hình / phát âm thanh lên máy)\nIP: \(c.ip)\nTừ: \(timeFmt.string(from: t))\n(giới hạn người được dùng: Cài đặt hệ thống → Cài đặt chung → AirDrop & Handoff → Bộ thu AirPlay)")
        }
    }
    let new = cur.keys.filter { inboundOpen[$0] == nil && remotePorts[$0.port] == nil }.sorted { ($0.ip, $0.port) < ($1.ip, $1.port) }
    inboundOpen = Dictionary(uniqueKeysWithValues: cur.keys.map { ($0, inboundOpen[$0] ?? now) })
    if first { writeText(seenPath, new.map { "\($0.ip)|\($0.port)\n" }.joined()); return }
    guard !new.isEmpty else { return }

    var seen = lines(readText(seenPath))
    let programs = Dictionary(socks.filter(\.listen).map { ($0.lPort, $0.name) }, uniquingKeysWith: { a, _ in a })
    for c in new {
        let prog = programs[c.port] ?? "không rõ"
        let text = "\(c.ip) → cổng \(c.port) (\(c.port == airPlayPort ? "AirPlay" : prog))"
        let key = "\(c.ip)|\(c.port)"
        if seen.contains(key) || continuityPrograms.contains(prog) || c.port == airPlayPort {
            if throttle("inbound_\(key)", 3600) { log("🔗 Kết nối vào máy: \(text)") }
            continue
        }
        seen.append(key)
        let msg = "🆕 Lần đầu có máy kết nối vào cổng này\nTừ: \(text)\nLúc: \(nowStr())"
        if !inboundBudget.take() { log(msg) }
        else if isPrivateIP(c.ip) { info(msg + "\n(trong mạng nội bộ)") }
        else { alertWithIP(msg + "\n⚠️ Địa chỉ từ INTERNET: cổng này đang lộ ra ngoài", c.ip) }
    }
    writeText(seenPath, seen.suffix(2000).map { $0 + "\n" }.joined())
}

// MARK: AirDrop — file nhận về nằm ở ~/Downloads, macOS gắn quarantine với chương trình "sharingd"

/// Đọc thuộc tính mở rộng mà không mở file (FIFO, symlink của user không làm treo hay đánh lừa được)
func xattr(_ path: String, _ name: String) -> Data? {
    let n = getxattr(path, name, nil, 0, 0, XATTR_NOFOLLOW)
    guard n > 0, n < 65536 else { return nil }
    var d = [UInt8](repeating: 0, count: n)
    let got = getxattr(path, name, &d, n, 0, XATTR_NOFOLLOW)
    return got > 0 ? Data(d.prefix(got)) : nil
}
/// /Users/<tên>/Downloads/<file> (chỉ cấp đầu: thư mục nhận qua AirDrop báo một lần, không báo từng file bên trong)
func isDownload(_ p: String) -> Bool {
    let c = p.split(separator: "/")
    return c.count == 4 && c[0] == "Users" && c[2] == "Downloads" && !c[3].hasPrefix(".")
}
func checkAirDrop(_ path: String) {
    guard let raw = xattr(path, "com.apple.quarantine"), let qr = parseQuarantine(String(decoding: raw, as: UTF8.self)),
          isAirDropAgent(qr.agent), abs(Int(Date().timeIntervalSince1970) - qr.time) < 600,   // file cũ bị đổi tên / sửa → không báo
          throttle("airdrop_\(sha(path + "\(qr.time)"))", 86400) else { return }
    let from = xattr(path, "com.apple.metadata:kMDItemWhereFroms")
        .flatMap { try? PropertyListSerialization.propertyList(from: $0, format: nil) as? [String] }?
        .map(cleanDeviceName).filter { !$0.isEmpty }.joined(separator: ", ") ?? ""
    info("📥 Nhận file qua AIRDROP\nFile: \(cleanDeviceName(base(path)))\nNgười nhận: \(path.split(separator: "/")[1])\(from.isEmpty ? "" : "\nNguồn (tự khai): \(from)")\nLúc: \(nowStr())")
}

// MARK: Cài đặt AirDrop / AirPlay / Handoff / Universal Control của từng user, và app Continuity đang chạy
// macOS không có sự kiện công khai cho phiên Universal Control / iPhone Mirroring / Handoff (đều đòi cùng Apple Account)
// → theo dõi được: cài đặt bị đổi và chương trình của chúng bắt đầu chạy.

func continuitySettings(_ home: String) -> [String] {
    let user = base(home), prefs = "\(home)/Library/Preferences"
    var out: [String] = []
    func add(_ label: String, _ v: Any?) { if let v { out.append("\(user): \(label) = \(cleanDeviceName("\(v)"))") } }
    add("AirDrop nhận từ", plist("\(prefs)/com.apple.sharingd.plist")?["DiscoverableMode"])
    for (file, want) in [("com.apple.coreservices.useractivityd", { (k: String) in k.hasPrefix("Activity") && k.hasSuffix("Allowed") }),
                         ("com.apple.universalcontrol", { $0.hasPrefix("Disable") }),
                         ("com.apple.controlcenter", { $0.lowercased().hasPrefix("airplayrec") })] {
        for f in glob(["\(prefs)/ByHost/\(file).*.plist"]) {
            for (k, v) in plist(f) ?? [:] where want(k) && (v is NSNumber || v is String) { add(k, v) }
        }
    }
    return out
}
func checkContinuity(_ procs: [Proc]) {
    for v in diffState("continuity_settings", userHomes().flatMap(continuitySettings)).added {
        v.hasSuffix("AirDrop nhận từ = Everyone") ? alert("📥 AirDrop vừa mở cho MỌI NGƯỜI ở gần gửi file tới\n\(v)") : info("🔄 Cài đặt Continuity thay đổi\n\(v)")
    }
    let apps = Set(procs.map(\.name)).intersection(["UniversalControl", "iPhone Mirroring"])
    for a in diffState("continuity_apps", Array(apps)).added {
        info(a == "UniversalControl" ? "🔄 Universal Control vừa chạy (Mac/iPad cùng Apple Account có thể điều khiển chuột, bàn phím máy này)" : "🔄 iPhone Mirroring vừa mở (máy này điều khiển iPhone của bạn)")
    }
}
