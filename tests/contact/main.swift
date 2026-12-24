import Foundation

// Test phần đọc dữ liệu các đường tiếp xúc (daemon/Sources/ContactParse.swift). Dữ liệu bịa. Chạy: tests/run.sh

var failures = 0
func check(_ ok: Bool, _ what: String) { if !ok { failures += 1; print("FAIL: \(what)") } }

// 1) Thiết bị cắm: trùng tên khác mã / serial không phải là một
let kb = deviceID(name: "Gaming Keyboard", vendor: 9610, product: 268, serial: nil)
check(kb == "Gaming Keyboard [258a:010c]", "mã thiết bị: \(kb)")
let fake = deviceID(name: "Gaming Keyboard", vendor: 0x2341, product: 0x8036, serial: "X1")
check(sameNameOther(fake, in: ["Mouse [0001:0002]", kb]) == kb && sameNameOther(kb, in: [kb]) == nil, "trùng tên khác mã")
check(deviceID(name: "a\n🚨 b [1:2]", vendor: nil, product: nil, serial: "s]\n") == "a🚨 b (1:2] [?:? s]", "tên có ký tự lạ: \(deviceID(name: "a\n🚨 b [1:2]", vendor: nil, product: nil, serial: "s]\n"))")

// 2) Bluetooth
let bt = parseBluetooth(Data(#"""
{"SPBluetoothDataType":[{"controller_properties":{"controller_state":"attrib_on","controller_discoverable":"attrib_off"},
"device_connected":[{"Keys":{"device_address":"AA:BB:CC:00:11:22","device_minorType":"Keyboard"}}],
"device_not_connected":[{"Buds":{"device_address":"0A:BB:CC:00:11:23"}},{"bad":{"device_address":"zz"}}]}]}
"""#.utf8))
check(bt?.on == true && bt?.discoverable == false, "trạng thái Bluetooth")
check(bt?.devices == [BTDevice(mac: "0a:bb:cc:00:11:23", name: "Buds", type: "", connected: false),
                      BTDevice(mac: "aa:bb:cc:00:11:22", name: "Keys", type: "Keyboard", connected: true)], "thiết bị Bluetooth")
check(parseBluetooth(Data()) == nil && parseBluetooth(Data(#"{"SPBluetoothDataType":[{}]}"#.utf8)) == nil, "Bluetooth không đọc được")

// 3) Kết nối vào: chỉ cổng đang lắng nghe, bỏ kết nối đi ra / từ chính máy, tính cả TIME_WAIT
let inb = inboundConnections([("LISTEN", 7000, "*.*"), ("LISTEN", 8080, "*.*"),
    ("ESTABLISHED", 7000, "192.168.1.9.50327"), ("TIME_WAIT", 7000, "192.168.1.9.50328"), ("TIME_WAIT", 8080, "fe80::1%en0.6000"),
    ("ESTABLISHED", 8080, "127.0.0.1.5000"), ("ESTABLISHED", 8080, "192.168.1.2.5000"),
    ("ESTABLISHED", 51000, "1.1.1.1.443"), ("SYN_SENT", 8080, "1.1.1.1.443")], local: ["192.168.1.2"])
check(inb == [Inbound(ip: "192.168.1.9", port: 7000): true, Inbound(ip: "fe80::1", port: 8080): false], "kết nối vào: \(inb)")
check(remoteIP("::ffff:10.0.0.1.22") == "10.0.0.1" && remoteIP("*.*") == nil, "địa chỉ netstat")

// 4) Mạng nội bộ
for ip in ["10.1.2.3", "172.16.0.1", "172.31.255.1", "192.168.0.1", "169.254.1.1", "100.64.0.1", "100.127.1.1", "fe80::1", "fd00::1"] { check(isPrivateIP(ip), "nội bộ: \(ip)") }
for ip in ["8.8.8.8", "172.32.0.1", "172.15.0.1", "100.63.0.1", "100.128.0.1", "192.169.0.1", "2001:db8::1"] { check(!isPrivateIP(ip), "Internet: \(ip)") }

// 5) Dò cổng: 4 cổng khác nhau trong 60 giây; lặp một cổng hoặc trải dài thì không
var s1 = ScanDetector()
check((1...3).allSatisfy { s1.touch(Inbound(ip: "a", port: $0), at: Double($0)) == nil }, "3 cổng chưa phải dò")
check(s1.touch(Inbound(ip: "b", port: 4), at: 4) == nil, "địa chỉ khác không cộng dồn")
check(s1.touch(Inbound(ip: "a", port: 4), at: 4) == [1, 2, 3, 4], "4 cổng là dò")
var s2 = ScanDetector()
check((1...10).allSatisfy { s2.touch(Inbound(ip: "a", port: 80), at: Double($0)) == nil }, "một cổng lặp lại")
check((1...10).allSatisfy { s2.touch(Inbound(ip: "c", port: $0), at: Double($0) * 30) == nil }, "trải dài")

// 6) Quarantine
check(parseQuarantine("0083;6b2ca7dc;sharingd;ABC").map { isAirDropAgent($0.agent) && $0.time == 0x6b2c_a7dc } == true, "AirDrop")
check(parseQuarantine("0083;6b2ca7dc;Chrome;ABC").map { isAirDropAgent($0.agent) } == false && parseQuarantine("x") == nil, "không phải AirDrop")

if failures > 0 { print("\(failures) lỗi"); exit(1) }
print("contact: OK")
