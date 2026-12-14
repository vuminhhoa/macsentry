import Foundation

// Test `signer` (daemon/Sources/Signature.swift): đường dẫn user kiểm soát (FIFO, symlink, bundle có FIFO, tráo file)
// phải trả "?" ngay, không treo và không rò luồng; binary có chữ ký vẫn được nhận ra, binary bị sửa thì không.
// Mọi chỗ trong daemon kiểm chữ ký đều qua `signer` (tests/run.sh kiểm mã nguồn). Chạy: tests/run.sh

var failures = 0
func check(_ ok: Bool, _ what: String) {
    if !ok { failures += 1; print("FAIL: \(what)") }
}
/// Gọi `body`, trả kết quả và thời gian chạy
func timed(_ body: () -> String) -> (String, TimeInterval) {
    let t = Date()
    let r = body()
    return (r, Date().timeIntervalSince(t))
}
/// `signer(path)` phải xong trong `limit` giây và thoả `ok`
func expect(_ path: String, _ what: String, limit: TimeInterval = 1, _ ok: (String) -> Bool) {
    let (r, dt) = timed { signer(path) }
    check(ok(r) && dt < limit, "\(what): \(r) (\(String(format: "%.2f", dt)) s)")
    check(signerInFlight() == 0, "\(what): còn \(signerInFlight()) luồng kiểm tra")
}
func waitIdle(_ seconds: TimeInterval) -> Bool {
    let end = Date().addingTimeInterval(seconds)
    while signerInFlight() > 0 && Date() < end { usleep(50_000) }
    return signerInFlight() == 0
}
func sh(_ path: String, _ args: [String]) {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: path)
    p.arguments = args
    try! p.run()
    p.waitUntilExit()
    precondition(p.terminationStatus == 0, "\(path) \(args)")
}
let unverified = { (s: String) in s.hasPrefix("?") }
let apple = { (s: String) in s == "✅ Apple (thành phần hệ thống)" }

let fm = FileManager.default
let tmp = NSTemporaryDirectory() + "macsentry-signer-\(getpid())"
try? fm.removeItem(atPath: tmp)
try! fm.createDirectory(atPath: tmp, withIntermediateDirectories: true)
defer { try? fm.removeItem(atPath: tmp) }

// 1) Binary hệ thống; bản sao trong thư mục của user (kiểm qua /dev/fd); bản sao bị sửa một byte
expect("/usr/bin/ssh", "ssh của hệ thống", apple)
let copy = tmp + "/ssh"
let archs = Process()
archs.executableURL = URL(fileURLWithPath: "/usr/bin/lipo")
archs.arguments = ["-archs", "/usr/bin/ssh"]
let pipe = Pipe()
archs.standardOutput = pipe
try! archs.run()
archs.waitUntilExit()
let firstArch = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    .split(whereSeparator: \.isWhitespace).first.map(String.init) ?? "arm64e"
sh("/usr/bin/lipo", ["-thin", firstArch, "/usr/bin/ssh", "-output", copy])
expect(copy, "bản sao ssh (\(firstArch))", apple)
let tampered = tmp + "/ssh-tampered"
try! fm.copyItem(atPath: copy, toPath: tampered)
let h = FileHandle(forWritingAtPath: tampered)!
try! h.seek(toOffset: 40000)
h.write(Data([0xde, 0xad, 0xbe, 0xef]))
try! h.close()
expect(tampered, "ssh bị sửa (khối chữ ký Apple vẫn nguyên)") { $0.hasPrefix("⚠️ chữ ký KHÔNG hợp lệ") }

// 2) FIFO, symlink tới FIFO, symlink bị tráo từ binary hợp lệ sang FIFO
let fifo = tmp + "/fifo"
check(mkfifo(fifo, 0o644) == 0, "mkfifo")
expect(fifo, "FIFO", unverified)
let link = tmp + "/link"
try! fm.createSymbolicLink(atPath: link, withDestinationPath: fifo)
expect(link, "symlink tới FIFO", unverified)
try! fm.removeItem(atPath: link)
try! fm.createSymbolicLink(atPath: link, withDestinationPath: copy)
expect(link, "symlink tới binary hợp lệ", apple)
try! fm.removeItem(atPath: link)
try! fm.createSymbolicLink(atPath: link, withDestinationPath: fifo)
expect(link, "symlink bị tráo sang FIFO", unverified)
expect("/dev/null", "thiết bị", unverified)
expect(tmp + "/khong-co", "không tồn tại", unverified)

// 3) Bundle: app thật, file chạy chính của nó (cần Info.plist của bundle), file chạy bị thay bằng FIFO / symlink tới FIFO
let src = "/System/Applications/Calculator.app"
let exeName = (NSDictionary(contentsOfFile: src + "/Contents/Info.plist")?["CFBundleExecutable"] as? String) ?? "Calculator"
func makeApp(_ name: String) -> (app: String, exe: String) {
    let app = tmp + "/\(name).app"
    sh("/bin/cp", ["-R", src, app])
    return (app, app + "/Contents/MacOS/" + exeName)
}
let good = makeApp("Good")
expect(good.app, "bundle hợp lệ", limit: 5, apple)
expect(good.exe, "file chạy chính của bundle", limit: 5, apple)
let fifoApp = makeApp("FifoExe")
try! fm.removeItem(atPath: fifoApp.exe)
check(mkfifo(fifoApp.exe, 0o644) == 0, "mkfifo exe")
expect(fifoApp.app, "bundle có file chạy là FIFO", unverified)
let linkApp = makeApp("LinkExe")
try! fm.removeItem(atPath: linkApp.exe)
try! fm.createSymbolicLink(atPath: linkApp.exe, withDestinationPath: fifo)
expect(linkApp.app, "bundle có file chạy là symlink tới FIFO", unverified)

// 4) Bị tráo SAU lúc quét (giả lập bằng cách gọi thẳng phần chạy có giới hạn): hết giờ thì trả "?", và luồng đang
//    chờ trong open() của FIFO được giải phóng (không rò luồng)
let (r, dt) = timed { signerBounded(fifoApp.app, root: fifoApp.app, timeout: 1) }
check(r == signerTimedOut && dt < 2, "tráo sau lúc quét: \(r) (\(dt) s)")
check(waitIdle(3), "luồng kiểm tra bị treo không được giải phóng")

// 5) Giới hạn số luồng: FIFO không ghi được (user thường không "chọc" được) giữ luồng lại; quá giới hạn thì trả ngay
if getuid() != 0 {
    var stuck: [String] = []
    for i in 0..<signerMaxInFlight {
        let a = makeApp("Stuck\(i)")
        try! fm.removeItem(atPath: a.exe)
        check(mkfifo(a.exe, 0o444) == 0, "mkfifo 0444")
        _ = signerBounded(a.app, root: a.app, timeout: 0.2)
        stuck.append(a.exe)
    }
    check(signerInFlight() == signerMaxInFlight, "đang treo \(signerInFlight()), mong \(signerMaxInFlight)")
    let (busy, bdt) = timed { signerBounded(fifoApp.app, root: fifoApp.app, timeout: 5) }
    check(busy == signerBusy && bdt < 0.5, "quá giới hạn luồng: \(busy) (\(bdt) s)")
    for f in stuck {
        chmod(f, 0o644)
        let fd = open(f, O_WRONLY | O_NONBLOCK)
        if fd >= 0 { close(fd) }
    }
    check(waitIdle(3), "luồng không kết thúc sau khi FIFO được mở")
}

if failures > 0 { print("\(failures) lỗi"); exit(1) }
print("signer: OK")
