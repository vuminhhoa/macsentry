import Foundation

// Test phần đọc dữ liệu của hotspot (daemon/Sources/HotspotParse.swift). MAC / tên trong test là dữ liệu bịa.
// Chạy: tests/run.sh

var failures = 0
func check(_ ok: Bool, _ what: String) { if !ok { failures += 1; print("FAIL: \(what)") } }

// 1) MAC: các cách viết của bootpd / arp / người dùng về cùng một dạng, chuỗi hỏng bị loại
check(normMAC("a:3:c3:76:26:6e") == "0a:03:c3:76:26:6e", "MAC bỏ số 0 đầu")
check(normMAC("0A-03-C3-76-26-6E") == "0a:03:c3:76:26:6e", "MAC chữ hoa, dấu -")
for bad in ["", "a:b:c", "a:b:c:d:e:f:1", "g:0:0:0:0:0", "123:0:0:0:0:0", ":0:0:0:0:0", "a::0:0:0:0"] { check(normMAC(bad) == nil, "MAC hỏng: \(bad)") }
check(isPrivateMAC("0a:03:c3:76:26:6e") && !isPrivateMAC("a8:41:f4:00:00:01"), "MAC riêng tư")
check(ipv4("192.168.2.1") == 0xC0A8_0201 && ipv4("192.168.2") == nil && ipv4("x") == nil, "ipv4")

// 2) File lease: thứ tự trường thay đổi, thiếu tên, khối trùng MAC, khối hỏng
let leases = parseLeases("""
{
\tname=Phone-A
\tip_address=192.168.2.41
\thw_address=1,a:5d:8b:72:f5:e2
\tidentifier=1,a:5d:8b:72:f5:e2
\tlease=0x6b2ca7dc
}
{
\tip_address=192.168.2.21
\thw_address=1,32:c3:ca:78:84:1c
\tlease=0x68ff555c
\tname=Mac=1
}
{
\tip_address=192.168.2.45
\thw_address=1,2e:f5:41:ab:c0:19
\tlease=0x6b2ca7ca
}
{
\tname=old
\tip_address=192.168.2.9
\thw_address=1,a:5d:8b:72:f5:e2
\tlease=0x6b000000
}
{
\tip_address=not-an-ip
\thw_address=1,2:2:2:2:2:2
\tlease=0x6b2ca7ca
}
{
\tip_address=192.168.2.50
\thw_address=ff,1:2:3
\tlease=0x6b2ca7ca
}
{
\tip_address=192.168.2.51
""")
check(leases.count == 3, "số lease: \(leases.count)")
check(leases["0a:5d:8b:72:f5:e2"] == Lease(mac: "0a:5d:8b:72:f5:e2", ip: "192.168.2.41", name: "Phone-A", expires: 0x6b2c_a7dc), "giữ lease mới nhất")
check(leases["32:c3:ca:78:84:1c"]?.name == "Mac=1", "tên đứng cuối khối, có dấu =")
check(leases["2e:f5:41:ab:c0:19"]?.name == "", "không có tên")

// 3) Tên do thiết bị tự khai: không chèn được dòng giả, ký tự đảo chiều, tên quá dài
check(cleanDeviceName("a\u{202E}b\n🚨 x\u{7}\u{2028}") == "ab🚨 x", "bỏ ký tự điều khiển: \(cleanDeviceName("a\u{202E}b\n🚨 x\u{7}\u{2028}"))")
check(cleanDeviceName(String(repeating: "x", count: 500)).count == 40, "cắt ngắn tên")

// 4) ifconfig bridge: thành viên + bảng MAC; bridge của máy ảo không phải hotspot
let br = parseBridge("""
bridge100: flags=8a63<UP,BROADCAST,SMART,RUNNING,ALLMULTI,SIMPLEX,MULTICAST> mtu 1500
\tether 36:15:cd:a7:d6:64
\tmember: ap1 flags=3<LEARNING,DISCOVER>
\t        ifmaxaddr 0 port 14 priority 0 path cost 0
\tAddress cache:
\t\ta:5d:8b:72:f5:e2 Vlan1 ap1 1195 flags=0<>
\t\t2e:f5:41:ab:c0:19 Vlan1 ap1 80 flags=0<>
\tmedia: autoselect
""")
check(br.members == ["ap1"], "thành viên bridge")
check(br.macs == ["0a:5d:8b:72:f5:e2": "ap1", "2e:f5:41:ab:c0:19": "ap1"], "bảng MAC: \(br.macs)")
check(sharingMembers(["vmenet0"]).isEmpty && sharingMembers(["vmenet0", "ap1"]) == ["ap1"], "bridge máy ảo")

// 5) arp -an
let arp = parseARP("""
? (192.168.2.41) at a:5d:8b:72:f5:e2 on bridge100 ifscope [bridge]
? (192.168.2.60) at (incomplete) on bridge100 ifscope [bridge]
? (192.168.2.255) at ff:ff:ff:ff:ff:ff on bridge100 ifscope [bridge]
""")
check(arp.count == 1 && arp.first?.ip == 0xC0A8_0229 && arp.first?.mac == "0a:5d:8b:72:f5:e2", "bảng ARP: \(arp)")

// 6) Danh sách thiết bị quen
check(parseDevices("# chú thích\n0A:5D:8B:72:F5:E2  iPhone của tôi # test\n2e:f5:41:ab:c0:19\nrác\n")
      == ["0a:5d:8b:72:f5:e2": "iPhone của tôi", "2e:f5:41:ab:c0:19": ""], "macsentry.devices")

if failures > 0 { print("\(failures) lỗi"); exit(1) }
print("hotspot: OK")
