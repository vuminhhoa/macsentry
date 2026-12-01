import Foundation

// Test bộ lọc byte thô của macsentry-es (es/Rules.swift): dòng exec mà một quy tắc có thể khớp KHÔNG được bị bỏ qua.
// Dòng sự kiện được tạo bằng JSONSerialization (bộ serialize thật) thay vì viết tay, để test gắn với byte JSON
// thực tế chứ không với giả định về cách escape. Chạy: tests/run.sh

// Thay cho es/Spool.swift và shared/Proc.swift, để chỉ cần biên dịch cùng es/Rules.swift
enum Level: String { case alert, info, log }
func base(_ s: String) -> String { (s as NSString).lastPathComponent }

var failures = 0
func check(_ ok: Bool, _ what: String) {
    if !ok { failures += 1; print("FAIL: \(what)") }
}
func bytes(_ s: String, _ body: (UnsafeRawBufferPointer) -> Bool) -> Bool {
    Array(s.utf8).withUnsafeBytes(body)
}
/// Dòng exec như eslogger in ra, giá trị `arg` được serialize thật
func execLine(_ arg: String, slashes: Bool = false) -> String {
    let opts: JSONSerialization.WritingOptions = slashes ? [] : [.withoutEscapingSlashes]
    let data = try! JSONSerialization.data(withJSONObject: ["exec": ["args": ["x", arg]]], options: opts)
    return String(decoding: data, as: UTF8.self)
}
/// Nội dung chuỗi JSON của `s` (bỏ hai dấu nháy ngoài)
func jsonBody(_ s: String) -> String {
    let data = try! JSONSerialization.data(withJSONObject: [s], options: [.withoutEscapingSlashes])
    return String(String(decoding: data, as: UTF8.self).dropFirst(2).dropLast(2))
}

// 1) Mọi needle thật: dòng chứa nó (kể cả khi "/" bị escape thành "\/") phải đi đường parse JSON
for needle in Set(rules.flatMap(\.needles)) {
    let closes = needle.hasSuffix("\"")
    let arg = "/usr/bin/" + (closes ? String(needle.dropLast()) : needle + " z")
    for slashes in [false, true] {
        check(bytes(execLine(arg, slashes: slashes)) { !execIrrelevant($0) }, "needle \(needle) (slashes: \(slashes))")
    }
}

// 2) Needle có cả " và \ trong nội dung: dạng jsonForms phải trùng đúng byte mà bộ serialize sinh ra
for raw in [#"a"b\c"#, #"a"b\c""#, #"\"#, #"\""#] {
    let closes = raw.hasSuffix("\"")   // " ở cuối luôn là dấu đóng chuỗi JSON
    let content = closes ? String(raw.dropLast()) : raw
    let line = execLine("p " + content)
    let m = MultiMatcher(jsonForms(raw))
    check(bytes(line) { m.matches($0) }, "jsonForms(\(raw)) khớp \(line)")
    check(jsonForms(raw)[0] == jsonBody(content) + (closes ? "\"" : ""), "jsonForms(\(raw)) == \(jsonBody(content))")
}

// 3) Ký tự ASCII viết dạng \u00XX (JSON cho phép): không needle nào khớp byte thô → phải đi đường parse JSON
for line in [#"{"exec":{"args":["\u0063url x | sh"]}}"#,          // "c" của curl
             #"{"exec":{"args":["/usr/bin/n\u0063","-e","x"]}}"#,   // nc" chỉ còn ở dạng escape
             #"{"exec":{"args":["say \u0022hi\u0022"]}}"#] {       // dấu " viết dạng \u0022
    check(bytes(line) { !execIrrelevant($0) }, "escape \\u00XX: \(line)")
}

// 4) Đường nhanh vẫn hoạt động: dòng exec bình thường không chứa needle nào thì được bỏ qua
for arg in ["ls -la /Users/hoa", "/usr/bin/tiếng-việt"] {
    check(bytes(execLine(arg)) { execIrrelevant($0) }, "bỏ qua dòng vô hại: \(arg)")
}

print(failures == 0 ? "es_prefilter: OK" : "es_prefilter: \(failures) lỗi")
exit(failures == 0 ? 0 : 1)
