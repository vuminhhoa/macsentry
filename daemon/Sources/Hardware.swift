import DiskArbitration
import Foundation
import IOKit
import IOKit.ps
import IOKit.pwr_mgt
import SystemConfiguration

// MARK: - Phần cứng & mạng: USB, ổ đĩa ngoài, nguồn điện, mạng, proxy, DNS, ổ đầy.
// Mỗi nhóm có một hàm "đọc trạng thái → so với lần trước"; hàm được gọi ngay khi có sự kiện (IOKit, DiskArbitration,
// SCDynamicStore — xem Events.swift) và quét dự phòng thưa.

/// Các thiết bị USB đang cắm: "tên [vid:pid serial]" (bỏ hub / bộ điều khiển gốc).
/// Hub: xét cả lớp thiết bị (bDeviceClass 9), không chỉ tên — thiết bị khác tự đặt tên "USB2.0 Hub" không trốn được.
func usbDevices() -> [String] {
    let hub = try! NSRegularExpression(pattern: #"^(Root|AppleT[0-9]+USBXHCI|USB[0-9.]* (Gen[0-9]+ )?Hub)$"#)
    var out: [String] = []
    ioServices("IOUSBHostDevice") { s in
        var buf = [CChar](repeating: 0, count: 128)
        guard IORegistryEntryGetName(s, &buf) == KERN_SUCCESS else { return }
        let n = String(cString: buf), cls = ioProp(s, "bDeviceClass") as? Int ?? 9
        if cls == 9, hub.firstMatch(in: n, range: NSRange(n.startIndex..., in: n)) != nil { return }
        out.append(deviceID(name: n, vendor: ioProp(s, "idVendor") as? Int, product: ioProp(s, "idProduct") as? Int,
                            serial: ioProp(s, "USB Serial Number") as? String))
    }
    return out
}

/// Danh sách "đã từng thấy" + so trạng thái: thiết bị quen → `back`, lần đầu thấy → `new` (kèm danh sách quen trước đó)
func knownDiff(_ name: String, _ known: String, _ cur: [String], gone: (String) -> Void, back: (String) -> Void, new: (String, [String]) -> Void) {
    if !exists(sp(known)) { writeText(sp(known), cur.map { $0 + "\n" }.joined()) }
    let d = diffState(name, cur)
    for n in d.removed { gone(n) }
    var k = Set(lines(readText(sp(known))))
    for n in d.added {
        if k.contains(n) { back(n) } else { new(n, k.sorted()); k.insert(n) }
    }
    if !d.added.isEmpty { writeText(sp(known), k.sorted().map { $0 + "\n" }.joined()) }
}

// Trạng thái ở file mới (usb_ids*): bản trước chỉ lưu tên, nên lần chạy đầu của bản này lấy mốc lại
func checkUSB() {
    knownDiff("usb_ids", "usb_ids_known", usbDevices(), gone: { info("🔌 Đã rút thiết bị USB: \($0)") },
              back: { info("🔌 Cắm lại thiết bị USB quen: \($0)") }) { id, known in
        let twin = sameNameOther(id, in: known).map { "\n⚠️ TRÙNG TÊN nhưng khác mã/serial với thiết bị quen: \($0)\n(một chiếc khác cùng loại, hoặc thiết bị giả mạo)" } ?? ""
        alert("🆕 Vừa cắm thiết bị USB MỚI (chưa từng thấy): \(id)\(twin)")
    }
}

func checkVolumes() {
    let vols = ((try? FileManager.default.contentsOfDirectory(atPath: "/Volumes")) ?? [])
        .filter { !["Macintosh HD", "Recovery", "Preboot", "VM", "Data"].contains($0) && !$0.hasPrefix(".") }
    knownDiff("volumes", "volumes_known", vols, gone: { info("💾 Đã tháo ổ đĩa: \($0)") },
              back: { info("💾 Gắn lại ổ đĩa quen: \($0)") }) { v, _ in alert("💾 Vừa gắn ổ đĩa MỚI (chưa từng thấy): \(v)") }
}

/// Nguồn điện / pin (máy không có pin như Mac mini: không có nguồn pin → bỏ qua)
func checkPower() {
    guard let snap = IOPSCopyPowerSourcesInfo()?.takeRetainedValue(),
          let list = IOPSCopyPowerSourcesList(snap)?.takeRetainedValue() as? [CFTypeRef] else { return }
    let batt = list.compactMap { IOPSGetPowerSourceDescription(snap, $0)?.takeUnretainedValue() as? [String: Any] }
        .first { $0[kIOPSTypeKey] as? String == kIOPSInternalBatteryType }
    guard let batt else { return }
    let src = (IOPSGetProvidingPowerSourceType(snap)?.takeUnretainedValue() as String?) ?? ""
    let pct = batt[kIOPSCurrentCapacityKey] as? Int ?? 100
    for v in diffState("power", [src], nonempty: true).added {
        v == kIOPSBatteryPowerValue ? alert("🔋 Vừa RÚT SẠC (đang chạy pin \(pct)%)") : info("🔌 Đã cắm sạc (\(pct)%)")
    }
    if pct <= 15, src == kIOPSBatteryPowerValue, throttle("battlow", 3600) { alert("🪫 Pin yếu: \(pct)%") }
}

// MARK: Mạng, proxy, DNS — đọc từ SCDynamicStore (cấu hình mạng của hệ thống)

let dynStore = SCDynamicStoreCreate(nil, "macsentryd" as CFString, { _, keys, _ in
    q.asyncAfter(deadline: .now() + 1) { checkNetwork(); checkHotspot() }   // gộp các thay đổi liên tiếp khi đổi mạng
}, nil)

func storeDict(_ key: String) -> [String: Any]? { dynStore.flatMap { SCDynamicStoreCopyValue($0, key as CFString) as? [String: Any] } }
func hasDefaultRoute() -> Bool { storeDict("State:/Network/Global/IPv4")?["PrimaryInterface"] != nil }

func checkNetwork() {
    // Mạng: interface mặc định + IP + tên Wi-Fi
    let iface = storeDict("State:/Network/Global/IPv4")?["PrimaryInterface"] as? String
    var ip = "", ssid = ""
    if let iface {
        ip = ((storeDict("State:/Network/Interface/\(iface)/IPv4")?["Addresses"] as? [String]) ?? []).first ?? ""
        let netKey = "\(iface) \(ip)"
        // SSID chỉ đọc qua `ipconfig` (cần quyền vị trí với API) → chỉ chạy khi interface/IP đổi
        if readText(sp("network_key")) != netKey {
            writeText(sp("network_key"), netKey)
            ssid = lines(run("/usr/sbin/ipconfig", ["getsummary", iface])).first { $0.contains(" SSID : ") }
                .map { $0.components(separatedBy: " SSID : ").last ?? "" } ?? ""
            writeText(sp("network_ssid"), ssid)
        } else { ssid = readText(sp("network_ssid")) ?? "" }
    }
    let net = "\(iface ?? "không có mạng") \(ip)\(ssid.isEmpty ? "" : " Wi-Fi: \(ssid)")"
    for v in diffState("network", [net]).added { info("🌐 Mạng thay đổi: \(v)") }

    // Proxy lạ có thể dùng để nghe lén traffic
    var proxy: [String] = []
    if let p = dynStore.flatMap({ SCDynamicStoreCopyProxies($0) }) as? [String: Any] {
        for (k, v) in p.sorted(by: { $0.key < $1.key }) {
            if k.hasSuffix("Enable"), (v as? Int) == 1 { proxy.append("\(k) : 1") }
            if k.hasSuffix("Proxy") || k.hasSuffix("Port") || k.hasSuffix("URLString") { proxy.append("\(k) : \(v)") }
        }
    }
    for v in diffState("proxy", proxy).added { alert("🕸 Cấu hình PROXY thay đổi: \(v)\n(proxy lạ có thể dùng để nghe lén traffic)") }

    // DNS server của mọi dịch vụ mạng (cả VPN)
    var dns = Set<String>()
    if let s = dynStore, let keys = SCDynamicStoreCopyKeyList(s, "State:/Network/(Global|Service/[^/]+)/DNS" as CFString) as? [String] {
        for k in keys { for a in (storeDict(k)?["ServerAddresses"] as? [String]) ?? [] { dns.insert(a) } }
    }
    for v in diffState("dns", Array(dns)).added { info("🧭 DNS server mới: \(v)") }
}

/// Ổ đĩa hệ thống sắp đầy
func checkDisk() {
    var s = statfs()
    guard statfs("/System/Volumes/Data", &s) == 0 else { return }
    let used = Double(s.f_blocks - s.f_bfree), avail = Double(s.f_bavail)
    let pct = Int((used / max(used + avail, 1) * 100).rounded(.up))
    if pct >= 90, throttle("diskfull", 21600) { alert("💽 Ổ đĩa sắp đầy: đã dùng \(pct)%") }
}
