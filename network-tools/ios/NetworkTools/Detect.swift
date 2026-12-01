// كشف البروتوكول من أول البيانات (ومن المنفذ إذا ما عرف). نفس منطق نسخة الويندوز.
import Foundation

enum Detect {
    static let httpMethods = ["GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE ",
                              "DESCRIBE ", "SETUP ", "PLAY ", "M-SEARCH ", "NOTIFY ", "SUBSCRIBE "]

    static func isHTTPStart(_ b: [UInt8]) -> Bool {
        let s = String(decoding: b.prefix(12), as: UTF8.self)
        return httpMethods.contains { s.hasPrefix($0) } || s.hasPrefix("HTTP/1.")
    }

    static func couldBeHTTP(_ b: [UInt8]) -> Bool {
        let s = String(decoding: b, as: UTF8.self)
        return !s.isEmpty && httpMethods.contains { $0.hasPrefix(s) }
    }

    static func header(_ s: String, _ name: String) -> String {
        for l in s.components(separatedBy: "\n") {
            guard let c = l.firstIndex(of: ":") else { continue }
            if l[..<c].trimmingCharacters(in: .whitespaces).lowercased() == name.lowercased() {
                return l[l.index(after: c)...].trimmingCharacters(in: .whitespacesAndNewlines)
            }
        }
        return ""
    }

    static func trim(_ s: String, _ n: Int) -> String { s.count > n ? String(s.prefix(n)) + "…" : s }

    static func detect(_ b: [UInt8], port: Int, udp: Bool) -> (String, String) {
        guard !b.isEmpty else { return ("", "") }
        let s = String(decoding: b.prefix(2048), as: UTF8.self)
        var first = s
        if let i = first.firstIndex(where: { $0 == "\r" || $0 == "\n" }) { first = String(first[..<i]) }
        first = first.trimmingCharacters(in: .whitespaces)
        let upper = first.uppercased()

        if isHTTPStart(b) {
            var info = trim(first, 160)
            let host = header(s, "Host")
            if !host.isEmpty { info += "  (Host: \(host))" }
            if first.contains(" RTSP/") { return ("RTSP", info) }
            if first.contains(" SIP/") { return ("SIP", info) }
            if header(s, "Upgrade").lowercased() == "websocket" { return ("WebSocket", info) }
            if upper.hasPrefix("M-SEARCH") || upper.hasPrefix("NOTIFY * HTTP") { return ("SSDP", info) }
            return ("HTTP", info)
        }
        if upper.hasPrefix("INVITE SIP:") || upper.hasPrefix("REGISTER SIP:") || first.hasPrefix("SIP/2.0") { return ("SIP", trim(first, 160)) }
        if b.count >= 6, b[0] == 0x16, b[1] == 0x03, b[5] == 0x01 {
            let (sni, ver) = tlsHello(b)
            return ("TLS", "ClientHello \(ver)" + (sni.isEmpty ? "" : "  SNI=\(sni)"))
        }
        if b.count >= 3, (0x14...0x17).contains(b[0]), b[1] == 0x03, b[2] <= 0x04 { return ("TLS", "سجل TLS (مشفر)") }
        if s.hasPrefix("SSH-") { return ("SSH", trim(first, 120)) }
        if b.count >= 4, b[0] == 0x50, b[1] == 0x50, b[2] == 0x82, b[3] == 0x7d { return ("ZKTeco", "بروتوكول أجهزة البصمة الثنائي (TCP)") }
        if b.count >= 2, b[0] == 0x10, String(decoding: b.prefix(40), as: UTF8.self).contains("MQTT") || String(decoding: b.prefix(40), as: UTF8.self).contains("MQIsdp") {
            return ("MQTT", "CONNECT")
        }
        if b.count >= 4, b[0] == UInt8(ascii: "*"), s.prefix(64).contains("\r\n$") { return ("Redis", trim(s.replacingOccurrences(of: "\r\n", with: " "), 120)) }
        if isModbus(b) { return ("Modbus TCP", "unit=\(b[6]) function=\(b[7])") }
        if ["EHLO", "HELO", "MAIL FROM", "RCPT TO", "STARTTLS"].contains(where: { upper.hasPrefix($0) }) { return ("SMTP", trim(first, 120)) }
        if ["USER ", "PASS ", "SYST", "PASV", "EPSV", "LIST", "RETR ", "STOR ", "AUTH TLS", "FEAT"].contains(where: { upper.hasPrefix($0) }) {
            return ("FTP", upper.hasPrefix("PASS ") ? "PASS ****" : trim(first, 120))
        }
        if udp, let q = dnsQuery(b) { return (port == 5353 ? "mDNS" : "DNS", "سؤال عن \(q)") }
        if udp, b.count == 48, (b[0] & 7 == 3 || b[0] & 7 == 4) { return ("NTP", "طلب وقت") }
        let t = s.trimmingCharacters(in: .whitespacesAndNewlines)
        if (t.hasPrefix("{") || t.hasPrefix("[")) && mostlyText(b) { return ("JSON", trim(t.replacingOccurrences(of: "\n", with: " "), 120)) }
        if let k = wellKnown(port, udp: udp) { return (k + "?", mostlyText(b) ? trim(first, 120) : "بيانات ثنائية") }
        if mostlyText(b) { return ("Text", trim(first, 120)) }
        return ("Binary", "\(b.count) بايت أولها " + b.prefix(8).map { String(format: "%02x", $0) }.joined())
    }

    static func tlsHello(_ b: [UInt8]) -> (String, String) {
        var ver = ["", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"][Int(min(b[2], 4))]
        var sni = ""
        func u16(_ i: Int) -> Int { Int(b[i]) << 8 | Int(b[i + 1]) }
        var p = 5 + 4 + 2 + 32
        guard b.count > p else { return (sni, ver) }
        p += 1 + Int(b[p])
        guard b.count >= p + 2 else { return (sni, ver) }
        p += 2 + u16(p)
        guard b.count > p else { return (sni, ver) }
        p += 1 + Int(b[p])
        guard b.count >= p + 2 else { return (sni, ver) }
        let end = p + 2 + u16(p)
        p += 2
        while p + 4 <= b.count && p + 4 <= end {
            let typ = u16(p), l = u16(p + 2)
            p += 4
            if p + l > b.count { break }
            if typ == 0, l >= 5 {
                let n = u16(p + 3)
                if p + 5 + n <= b.count { sni = String(decoding: b[(p + 5)..<(p + 5 + n)], as: UTF8.self) }
            }
            if typ == 43, l >= 3 {
                let ext = Array(b[p..<(p + l)])
                for i in 0..<(ext.count - 1) where ext[i] == 3 && ext[i + 1] == 4 { ver = "TLS 1.3" }
            }
            p += l
        }
        return (sni, ver)
    }

    static func isModbus(_ b: [UInt8]) -> Bool {
        guard b.count >= 8, b[2] == 0, b[3] == 0 else { return false }
        let l = Int(b[4]) << 8 | Int(b[5])
        return l >= 2 && l <= 256 && l + 6 == b.count && b[7] >= 1 && b[7] <= 43
    }

    static func dnsQuery(_ b: [UInt8]) -> String? {
        guard b.count >= 17, b[2] & 0x80 == 0, (Int(b[4]) << 8 | Int(b[5])) > 0 else { return nil }
        var parts: [String] = []
        var p = 12
        while p < b.count {
            let l = Int(b[p])
            if l == 0 { return parts.isEmpty ? nil : parts.joined(separator: ".") }
            guard l <= 63, p + 1 + l <= b.count else { return nil }
            let label = b[(p + 1)..<(p + 1 + l)]
            guard label.allSatisfy({ $0 > 32 && $0 < 127 }) else { return nil }
            parts.append(String(decoding: label, as: UTF8.self))
            p += 1 + l
        }
        return nil
    }

    static func wellKnown(_ port: Int, udp: Bool) -> String? {
        if udp {
            return [53: "DNS", 67: "DHCP", 69: "TFTP", 123: "NTP", 161: "SNMP", 514: "Syslog", 1900: "SSDP", 5353: "mDNS", 5060: "SIP", 4370: "ZKTeco"][port]
        }
        return [21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB", 502: "Modbus",
                554: "RTSP", 587: "SMTP", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1883: "MQTT", 3306: "MySQL", 3389: "RDP", 4370: "ZKTeco",
                5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP", 8443: "HTTPS", 8883: "MQTT/TLS", 9100: "Printer"][port]
    }

    static func mostlyText(_ b: [UInt8]) -> Bool {
        if b.isEmpty { return true }
        guard String(bytes: b, encoding: .utf8) != nil else { return false }
        let bad = b.filter { $0 < 32 && $0 != 9 && $0 != 10 && $0 != 13 }.count
        return bad * 20 < b.count
    }

    // النص كما هو، والبايتات الغريبة بصيغة \xNN
    static func printable(_ d: [UInt8], limit: Int = 64 * 1024) -> String {
        let bytes = Array(d.prefix(limit))
        var out = ""
        var k = 0
        while k < bytes.count {
            let b = bytes[k]
            var len = 0
            if b < 0x80 { len = 1 } else if b >> 5 == 0x6 { len = 2 } else if b >> 4 == 0xE { len = 3 } else if b >> 3 == 0x1E { len = 4 }
            if len > 0, k + len <= bytes.count, let s = String(bytes: bytes[k..<k + len], encoding: .utf8) {
                if len == 1 && ((b < 32 && b != 9 && b != 10 && b != 13) || b == 0x7f) { out += String(format: "\\x%02x", b) } else { out += s }
                k += len
            } else {
                out += String(format: "\\x%02x", b)
                k += 1
            }
        }
        return out
    }

    static func hex(_ d: [UInt8]) -> String {
        let b = Array(d.prefix(4096))
        var lines: [String] = []
        for i in stride(from: 0, to: b.count, by: 16) {
            let row = b[i..<min(i + 16, b.count)]
            let h = row.map { String(format: "%02x", $0) }.joined(separator: " ")
            let a = String(row.map { $0 >= 32 && $0 < 127 ? Character(UnicodeScalar($0)) : "." })
            lines.append(String(format: "%04x  ", i) + h.padding(toLength: 48, withPad: " ", startingAt: 0) + "  " + a)
        }
        if d.count > 4096 { lines.append("... (\(d.count - 4096) بايت زيادة)") }
        return lines.joined(separator: "\n")
    }

    // \r \n \t \0 \\ \xNN بالنص المكتوب
    static func unescape(_ s: String) -> [UInt8] {
        let c = Array(s.utf8)
        var out: [UInt8] = []
        var i = 0
        while i < c.count {
            if c[i] != UInt8(ascii: "\\") || i + 1 >= c.count { out.append(c[i]); i += 1; continue }
            let n = c[i + 1]
            switch n {
            case UInt8(ascii: "r"): out.append(13); i += 2
            case UInt8(ascii: "n"): out.append(10); i += 2
            case UInt8(ascii: "t"): out.append(9); i += 2
            case UInt8(ascii: "0"): out.append(0); i += 2
            case UInt8(ascii: "\\"): out.append(92); i += 2
            case UInt8(ascii: "x"):
                if i + 3 < c.count, let v = UInt8(String(decoding: c[(i + 2)...(i + 3)], as: UTF8.self), radix: 16) {
                    out.append(v); i += 4
                } else { out.append(92); i += 1 }
            default: out.append(92); i += 1
            }
        }
        return out
    }

    // "8081" أو "80,443,8000-8100" (والأرقام العربية)
    static func parsePorts(_ text: String, max: Int = 300) -> [UInt16]? {
        let digits = "٠١٢٣٤٥٦٧٨٩"
        let western = String(text.map { c -> Character in
            if let v = digits.firstIndex(of: c) { return Character(String(digits.distance(from: digits.startIndex, to: v))) }
            return c == "،" ? "," : c
        })
        var out: [UInt16] = []
        var seen = Set<UInt16>()
        for part in western.split(whereSeparator: { $0 == "," || $0 == " " }) {
            let r = part.split(separator: "-").map { $0.trimmingCharacters(in: .whitespaces) }
            guard let a = r.first.flatMap({ UInt16($0) }), a > 0 else { return nil }
            let b = r.count > 1 ? (UInt16(r[1]) ?? 0) : a
            guard b >= a else { return nil }
            for p in a...b where !seen.contains(p) {
                seen.insert(p)
                out.append(p)
                if out.count > max { return nil }
            }
        }
        return out.isEmpty ? nil : out
    }

    static func localIPs() -> [(name: String, ip: String)] {
        var out: [(name: String, ip: String)] = []
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return out }
        defer { freeifaddrs(ifaddr) }
        for p in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let a = p.pointee
            guard let sa = a.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET) else { continue }
            let name = String(cString: a.ifa_name)
            if name == "lo0" { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(sa, socklen_t(sa.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                let ip = String(cString: host)
                if !ip.hasPrefix("169.254") { out.append((name: name, ip: ip)) }
            }
        }
        return out.sorted { ($0.name == "en0" ? 0 : 1) < ($1.name == "en0" ? 0 : 1) }
    }
}
