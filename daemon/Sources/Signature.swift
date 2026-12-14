import Foundation
import Security

// MARK: - Chữ ký số (Security framework, không fork `codesign`)
//
// `signer` là lối DUY NHẤT tới Security framework trong daemon; mọi hàm khác ở đây là private. Đường dẫn đưa vào
// thường do user kiểm soát (Program của plist, app trong ~/Applications, file chạy của tiến trình bất kỳ), còn
// SecStaticCodeCreateWithPath tự mở lại đường dẫn bằng open() chặn: gặp FIFO là treo đến khi có ai mở đầu bên kia,
// và user có thể tráo file thường thành FIFO / symlink sau khi ta đã kiểm tra. Cách xử lý:
// 1. stat trước khi mở, rồi mở O_NONBLOCK (mở FIFO để đọc không chờ) và fstat chính descriptor đó:
//    chỉ file thường hoặc thư mục (bundle) mới đi tiếp, FIFO / thiết bị / socket trả về ngay, không tạo luồng nào.
// 2. File thường: đưa cho framework "/dev/fd/N". Mở /dev/fd/N là nhân bản descriptor đã kiểm tra (fdesc), không
//    phân giải lại đường dẫn → không còn khe để tráo, không thể treo.
// 3. Bundle (thư mục, hoặc file chạy cần Info.plist của bundle): framework phải đọc theo đường dẫn. Quét các thư mục
//    framework sẽ đọc trước, có FIFO / thiết bị (kể cả qua symlink) thì bỏ qua ngay. Khe tráo sau lúc quét vẫn còn, nên kiểm tra chạy
//    trên luồng riêng, tối đa `maxInFlight` luồng cùng lúc, quá hạn thì trả "?" và "chọc" các FIFO trong bundle
//    (mở để ghi rồi đóng: luồng đang chờ đọc nhận EOF và kết thúc) → không rò luồng.
// Chữ ký được kiểm bằng SecStaticCodeCheckValidity: chỉ đọc thông tin chữ ký thì không xác thực gì cả, chép khối chữ
// ký của Apple vào một binary đã sửa vẫn hiện "Apple". kSecCSDoNotValidateResources: kiểm file chạy và Info.plist,
// không băm toàn bộ tài nguyên của bundle (app lớn có thể mất hàng phút).

private let notFound = "? (không tìm thấy file)"
private let notRegular = "? (không phải file thường)"
let signerTimedOut = "? (hết thời gian kiểm tra chữ ký)"
let signerBusy = "? (bỏ qua: còn kiểm tra chữ ký chưa xong)"
/// Số kiểm tra bundle đang chạy trên luồng riêng tối đa: chặn trên số luồng có thể bị treo
let signerMaxInFlight = 4

/// Chữ ký số của file thực thi / app, an toàn với đường dẫn user kiểm soát. Không bao giờ chặn quá `timeout`.
func signer(_ path: String?, timeout: TimeInterval = 10) -> String {
    guard let path, !path.isEmpty else { return notFound }
    // stat trước: không mở thiết bị (mở có thể có tác dụng phụ); fstat sau mới là kiểm tra quyết định
    var st = stat()
    guard stat(path, &st) == 0 else { return notFound }
    guard isFileOrDir(st) else { return notRegular }
    let fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
    guard fd >= 0 else { return "? (không mở được file)" }
    defer { close(fd) }
    guard fstat(fd, &st) == 0, isFileOrDir(st) else { return notRegular }
    guard let real = descriptorPath(fd) else { return "?" }
    if (st.st_mode & S_IFMT) == S_IFREG {
        // File chạy của bundle (cần Info.plist bên cạnh) không kiểm được qua descriptor → đi đường bundle bên dưới
        if let r = codeSignature(URL(fileURLWithPath: "/dev/fd/\(fd)"), standalone: true) { return r }
    }
    let root = bundleRoot(real, isDir: (st.st_mode & S_IFMT) == S_IFDIR)
    // Chỉ quét những thư mục framework đọc khi không kiểm tài nguyên (quét cả app lớn mất cả giây); phần còn lại
    // do giới hạn thời gian lo
    let dirs = [root, root + "/Contents", root + "/Contents/MacOS", root + "/Contents/_CodeSignature"]
    if dirs.contains(where: { !specialFiles(in: $0).isEmpty }) { return "? (bundle chứa FIFO / thiết bị, bỏ qua)" }
    return signerBounded(real, root: root, timeout: timeout)
}

/// Số kiểm tra bundle đang chạy (cho test)
func signerInFlight() -> Int { sigState.lock.withLock { sigState.inFlight } }

private final class SigState: @unchecked Sendable { let lock = NSLock(); var inFlight = 0 }
private let sigState = SigState()

/// Kiểm tra theo đường dẫn trên luồng riêng, quá `timeout` thì bỏ. Chỉ gọi trực tiếp từ test; daemon dùng `signer`.
func signerBounded(_ path: String, root: String, timeout: TimeInterval) -> String {
    let admitted = sigState.lock.withLock {
        guard sigState.inFlight < signerMaxInFlight else { return false }
        sigState.inFlight += 1
        return true
    }
    guard admitted else { return signerBusy }
    final class Box: @unchecked Sendable { let lock = NSLock(); var value: String? }
    let box = Box(), done = DispatchSemaphore(value: 0)
    DispatchQueue.global(qos: .utility).async {
        let s = codeSignature(URL(fileURLWithPath: path), standalone: false) ?? "?"
        box.lock.withLock { box.value = s }
        sigState.lock.withLock { sigState.inFlight -= 1 }
        done.signal()
    }
    guard done.wait(timeout: .now() + timeout) == .success else {
        // Luồng đang chờ trong open() của một FIFO: mở đầu ghi rồi đóng để nó nhận EOF và kết thúc
        for f in specialFiles(under: root) + [specialFile(path)].compactMap({ $0 }) { poke(f) }
        return signerTimedOut
    }
    return box.lock.withLock { box.value } ?? "?"
}

private func isFileOrDir(_ st: stat) -> Bool { (st.st_mode & S_IFMT) == S_IFREG || (st.st_mode & S_IFMT) == S_IFDIR }

/// Đường dẫn thật của file đã mở (đã giải symlink) — đúng thứ ta vừa kiểm tra
private func descriptorPath(_ fd: Int32) -> String? {
    var buf = [CChar](repeating: 0, count: Int(MAXPATHLEN))
    guard fcntl(fd, F_GETPATH, &buf) != -1 else { return nil }
    return String(cString: buf)
}

/// Gốc bundle chứa `path` (…/X.app của …/X.app/Contents/MacOS/X); không trong bundle thì thư mục chứa file
private func bundleRoot(_ path: String, isDir: Bool) -> String {
    if isDir { return path }
    if let r = path.range(of: "/Contents/", options: .backwards) { return String(path[..<r.lowerBound]) }
    return (path as NSString).deletingLastPathComponent
}

/// FIFO / thiết bị / socket là `dir` hoặc ngay trong `dir` (kể cả đích của symlink), không mở file nào
private func specialFiles(in dir: String) -> [String] {
    if let s = specialFile(dir) { return [s] }
    let items = (try? FileManager.default.contentsOfDirectory(atPath: dir)) ?? []
    return items.prefix(20000).compactMap { specialFile(dir + "/" + $0) }
}

/// Như trên nhưng quét cả cây dưới `root`; giới hạn số mục để không quét vô hạn
private func specialFiles(under root: String, limit: Int = 20000) -> [String] {
    var found: [String] = []
    if let s = specialFile(root) { return [s] }
    var isDir: ObjCBool = false
    guard FileManager.default.fileExists(atPath: root, isDirectory: &isDir), isDir.boolValue,
          let e = FileManager.default.enumerator(atPath: root) else { return [] }
    var n = 0
    while let rel = e.nextObject() as? String, n < limit {
        n += 1
        if let s = specialFile(root + "/" + rel) { found.append(s) }
    }
    return found
}

/// `p` (hoặc đích symlink của nó) là FIFO / thiết bị / socket → đường dẫn thật của nó. Chỉ stat, không mở.
private func specialFile(_ p: String) -> String? {
    var st = stat()
    guard lstat(p, &st) == 0 else { return nil }
    if (st.st_mode & S_IFMT) == S_IFLNK {
        guard stat(p, &st) == 0, !isFileOrDir(st), let r = realpath(p, nil) else { return nil }
        defer { free(r) }
        return String(cString: r)
    }
    return isFileOrDir(st) ? nil : p
}

/// Mở FIFO của user để ghi rồi đóng ngay: luồng đang chờ đọc nhận EOF. O_NONBLOCK: không có ai đọc thì lỗi ENXIO
/// thay vì chờ; O_NOFOLLOW: chỉ đúng file đã thấy. Bỏ qua FIFO của root (có thể là kênh thật của dịch vụ khác).
private func poke(_ path: String) {
    var st = stat()
    guard lstat(path, &st) == 0, (st.st_mode & S_IFMT) == S_IFIFO, st.st_uid != 0 else { return }
    let fd = open(path, O_WRONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)
    if fd >= 0 { close(fd) }
}

/// Đọc và xác thực chữ ký. `standalone`: url là /dev/fd/N; trả nil nếu chữ ký gắn với Info.plist của bundle (phải
/// kiểm theo đường dẫn).
private func codeSignature(_ url: URL, standalone: Bool) -> String? {
    var code: SecStaticCode?
    guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code else { return "?" }
    let status = SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSDoNotValidateResources), nil)
    if status == errSecCSUnsigned { return "⚠️ KHÔNG có chữ ký số" }
    if status == errSecCSInfoPlistFailed && standalone { return nil }
    if status != errSecSuccess { return "⚠️ chữ ký KHÔNG hợp lệ (lỗi \(status))" }
    var info: CFDictionary?
    guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
          let d = info as? [String: Any] else { return "?" }
    guard d[kSecCodeInfoIdentifier as String] != nil else { return "⚠️ KHÔNG có chữ ký số" }
    let team = d[kSecCodeInfoTeamIdentifier as String] as? String
    guard let leaf = (d[kSecCodeInfoCertificates as String] as? [SecCertificate])?.first,
          let auth = SecCertificateCopySubjectSummary(leaf) as String? else { return "⚠️ ký ad-hoc (không rõ nhà phát hành)" }
    if auth == "Software Signing" || auth == "macOS Software Signing" { return "✅ Apple (thành phần hệ thống)" }
    if let team, !auth.contains("(\(team))") { return "\(auth) (Team \(team))" }
    return auth
}
