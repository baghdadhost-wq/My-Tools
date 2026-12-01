// المستقبِل: يفتح منفذ TCP ويسجّل كل اتصال يوصله حرفياً (الطلب كامل ويا الجسم)، بالشاشة وبملف بمجلد التطبيق.
// يرد على الجهاز رد بسيط حتى يكمل ويرسل بياناته. ما يرسل أي شي لبرّة الآيفون.
import Foundation
import Network
import UIKit

struct LogEntry: Identifiable {
    let id: Int
    let time: Date
    let title: String
    let text: String
    let important: Bool
}

enum ReplyMode: String, CaseIterable, Identifiable {
    case new, old, silent
    var id: String { rawValue }
    var label: String {
        switch self {
        case .new: return "عادي"
        case .old: return "قديم"
        case .silent: return "تسجيل بس (يرد OK)"
        }
    }
}

final class Sniffer: ObservableObject {
    @Published var running = false
    @Published var entries: [LogEntry] = []
    @Published var status = "مطفي"
    @Published var sources: [String: Int] = [:]
    @Published var logURL: URL?

    private var listeners: [NWListener] = []
    private let queue = DispatchQueue(label: "sniffer")
    private var seq = 0
    private var fileHandle: FileHandle?
    private var connections: [ObjectIdentifier: NWConnection] = [:]
    var mode: ReplyMode = .new
    private var silentTimer: Timer?
    private var lastActivity = Date()
    private var readyTCP = 0, readyUDP = 0, failed: [String] = []
    static let maxPorts = 300

    // "8081" أو "80,4370,8000-8100" → قائمة منافذ (بدون تكرار، لحد 300)
    static func parsePorts(_ text: String) -> [UInt16]? {
        let western = text.map { c -> Character in
            if let v = "٠١٢٣٤٥٦٧٨٩".firstIndex(of: c) { return Character(String("٠١٢٣٤٥٦٧٨٩".distance(from: "٠١٢٣٤٥٦٧٨٩".startIndex, to: v))) }
            return c == "،" ? "," : c
        }
        var out: [UInt16] = []
        var seen = Set<UInt16>()
        for part in String(western).split(whereSeparator: { $0 == "," || $0 == " " }) {
            let r = part.split(separator: "-").map { $0.trimmingCharacters(in: .whitespaces) }
            guard let a = r.first.flatMap({ UInt16($0) }), a > 0 else { return nil }
            let b = r.count > 1 ? (UInt16(r[1]) ?? 0) : a
            guard b >= a else { return nil }
            for p in a...b where !seen.contains(p) {
                seen.insert(p)
                out.append(p)
                if out.count > maxPorts { return nil }
            }
        }
        return out.isEmpty ? nil : out
    }

    func start(ports: [UInt16], udp: Bool, mode: ReplyMode) {
        stop()
        self.mode = mode
        readyTCP = 0
        readyUDP = 0
        failed = []
        openLogFile()
        note("بدأ الاستماع: \(ports.count) منفذ TCP\(udp ? " و UDP" : "") (\(Sniffer.portsText(ports))) — الرد: \(mode.label). عناوين الآيفون: \(Sniffer.localIPs().joined(separator: "، "))", important: true)
        for p in ports {
            open(port: p, udp: false)
            if udp { open(port: p, udp: true) }
        }
        running = true
        status = "جارِ فتح المنافذ..."
        UIApplication.shared.isIdleTimerDisabled = true
        lastActivity = Date()
        silentTimer?.invalidate()
        silentTimer = Timer.scheduledTimer(withTimeInterval: 60, repeats: true) { [weak self] _ in
            guard let self, self.running else { return }
            if Date().timeIntervalSince(self.lastActivity) >= 59 {
                self.note("... ما وصل شي بالدقيقة الأخيرة", important: false)
            }
        }
    }

    static func portsText(_ ps: [UInt16]) -> String {
        guard ps.count > 6 else { return ps.map(String.init).joined(separator: "، ") }
        return "\(ps.first!)…\(ps.last!)"
    }

    private func open(port: UInt16, udp: Bool) {
        let proto = udp ? "UDP" : "TCP"
        let params: NWParameters = udp ? .udp : .tcp
        params.allowLocalEndpointReuse = true
        guard let nwPort = NWEndpoint.Port(rawValue: port), let l = try? NWListener(using: params, on: nwPort) else {
            failed.append("\(proto) \(port)")
            updateStatus()
            return
        }
        listeners.append(l)
        l.stateUpdateHandler = { [weak self] st in
            DispatchQueue.main.async {
                guard let self else { return }
                switch st {
                case .ready:
                    if udp { self.readyUDP += 1 } else { self.readyTCP += 1 }
                    self.updateStatus()
                case .failed(let e):
                    self.failed.append("\(proto) \(port)")
                    self.note("ما انفتح \(proto) \(port): \(e.localizedDescription)", important: true)
                    self.updateStatus()
                default: break
                }
            }
        }
        l.newConnectionHandler = { [weak self] c in self?.accept(c, port: port, udp: udp) }
        l.start(queue: queue)
    }

    private func updateStatus() {
        guard running else { return }
        var s = "يستمع على \(readyTCP) منفذ TCP"
        if readyUDP > 0 { s += " و \(readyUDP) UDP" }
        if !failed.isEmpty { s += " — ما انفتح: \(failed.prefix(8).joined(separator: "، "))\(failed.count > 8 ? "…" : "")" }
        status = s
    }

    func stop() {
        silentTimer?.invalidate()
        silentTimer = nil
        listeners.forEach { $0.cancel() }
        listeners.removeAll()
        queue.async { [weak self] in
            self?.connections.values.forEach { $0.cancel() }
            self?.connections.removeAll()
        }
        if running { note("توقف الاستماع", important: true) }
        running = false
        status = "مطفي"
        UIApplication.shared.isIdleTimerDisabled = false
        try? fileHandle?.close()
        fileHandle = nil
    }

    func clear() {
        entries.removeAll()
        sources.removeAll()
    }

    var allText: String {
        entries.map { Sniffer.format($0) }.joined(separator: "\n")
    }

    // MARK: - الملف

    private func openLogFile() {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd_HH-mm-ss"
        let url = docs.appendingPathComponent("push-log-\(f.string(from: Date())).txt")
        FileManager.default.createFile(atPath: url.path, contents: nil)
        fileHandle = try? FileHandle(forWritingTo: url)
        logURL = url
    }

    static func format(_ e: LogEntry) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd HH:mm:ss"
        var s = f.string(from: e.time) + "  " + e.title + "\n"
        if !e.text.isEmpty { s += "----- begin -----\n" + e.text + "\n----- end -----\n" }
        return s
    }

    private func add(_ title: String, _ text: String, important: Bool) {
        DispatchQueue.main.async {
            self.seq += 1
            let e = LogEntry(id: self.seq, time: Date(), title: title, text: text, important: important)
            self.entries.append(e)
            if self.entries.count > 2000 { self.entries.removeFirst(self.entries.count - 2000) }
            if let d = (Sniffer.format(e) + "\n").replacingOccurrences(of: "\n", with: "\r\n").data(using: .utf8) {
                try? self.fileHandle?.write(contentsOf: d)
            }
        }
    }

    private func note(_ s: String, important: Bool) { add(s, "", important: important) }

    // MARK: - الاتصالات

    private func accept(_ c: NWConnection, port: UInt16, udp: Bool) {
        let id = ObjectIdentifier(c)
        connections[id] = c
        var from = "?"
        if case let .hostPort(host, p) = c.endpoint {
            var h = "\(host)"
            if let pct = h.firstIndex(of: "%") { h = String(h[..<pct]) }
            from = "\(h):\(p)"
            let hostOnly = h
            DispatchQueue.main.async {
                self.lastActivity = Date()
                let first = self.sources[hostOnly] == nil
                self.sources[hostOnly, default: 0] += 1
                if first { self.note("*** مصدر جديد: \(hostOnly) اتصل أول مرة (\(udp ? "UDP" : "TCP") \(port))", important: true) }
            }
        }
        let tag = "\(from) → \(udp ? "UDP" : "TCP") \(port)"
        c.stateUpdateHandler = { [weak self] st in
            switch st {
            case .failed, .cancelled:
                self?.queue.async { self?.connections.removeValue(forKey: id) }
            default: break
            }
        }
        c.start(queue: queue)
        if udp {
            receiveUDP(c, tag: tag)
        } else {
            add("اتصال من \(tag)", "", important: false)
            receive(c, from: tag, buffer: Data(), got: 0)
        }
    }

    private func receiveUDP(_ c: NWConnection, tag: String) {
        c.receiveMessage { [weak self] data, _, _, err in
            guard let self else { return }
            if let data, !data.isEmpty {
                self.add("من \(tag): رسالة UDP (\(data.count) بايت)", Sniffer.printable(data) + "\n\n[hex]\n" + Sniffer.hex(data), important: true)
                DispatchQueue.main.async { self.lastActivity = Date() }
            }
            if err == nil { self.receiveUDP(c, tag: tag) } else { c.cancel() }
        }
    }

    private func receive(_ c: NWConnection, from: String, buffer: Data, got: Int) {
        c.receive(minimumIncompleteLength: 1, maximumLength: 256 * 1024) { [weak self] data, _, done, err in
            guard let self else { return }
            var buf = buffer
            let total = got + (data?.count ?? 0)
            if let data { buf.append(data) }
            buf = self.process(c, from: from, buf)
            if done || err != nil {
                if !buf.isEmpty {
                    self.add("من \(from): بيانات مو HTTP أو ناقصة (\(buf.count) بايت)", Sniffer.printable(buf) + "\n\n[hex]\n" + Sniffer.hex(buf), important: true)
                } else if total == 0 {
                    self.add("من \(from): انفتح الاتصال وانسد بدون ما يرسل شي", "", important: true)
                }
                c.cancel()
                return
            }
            if buf.count > 8 * 1024 * 1024 { // حماية
                self.add("من \(from): بيانات كبيرة جداً، انقطع الاتصال", Sniffer.printable(buf.prefix(4096)), important: true)
                c.cancel()
                return
            }
            self.receive(c, from: from, buffer: buf, got: total)
        }
    }

    // يفك كل طلب كامل بالمخزن، يسجله ويرد عليه، ويرجّع الباقي
    private func process(_ c: NWConnection, from: String, _ input: Data) -> Data {
        var buf = input
        while true {
            guard let headEnd = buf.range(of: Data("\r\n\r\n".utf8)) ?? buf.range(of: Data("\n\n".utf8)) else {
                // أول سطر مو HTTP: نسجل الخام ونفرّغ
                if buf.count >= 8, !Sniffer.looksHTTP(buf) {
                    add("من \(from): بيانات مو HTTP (\(buf.count) بايت)", Sniffer.printable(buf) + "\n\n[hex]\n" + Sniffer.hex(buf), important: true)
                    return Data()
                }
                return buf
            }
            let head = buf[buf.startIndex..<headEnd.upperBound]
            let headText = String(decoding: head, as: UTF8.self)
            let lines = headText.components(separatedBy: "\n").map { $0.trimmingCharacters(in: CharacterSet(charactersIn: "\r")) }
            let req = lines.first?.split(separator: " ").map(String.init) ?? []
            var clen = 0, chunked = false, keep = true
            for l in lines.dropFirst() {
                guard let colon = l.firstIndex(of: ":") else { continue }
                let k = l[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                let v = l[l.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                if k == "content-length" { clen = Int(v) ?? 0 }
                if k == "transfer-encoding" && v.lowercased().contains("chunked") { chunked = true }
                if k == "connection" && v.lowercased() == "close" { keep = false }
            }
            var rest = buf[headEnd.upperBound...]
            var body = Data()
            if chunked {
                guard let r = Sniffer.dechunk(Data(rest)) else { return buf } // ننتظر الباقي
                body = r.0
                rest = r.1
            } else if clen > 0 {
                if rest.count < clen { return buf } // ننتظر الباقي
                body = Data(rest.prefix(clen))
                rest = rest.dropFirst(clen)
            }
            buf = Data(rest)
            let method = req.first ?? "?"
            let target = req.count > 1 ? req[1] : ""
            let comps = URLComponents(string: target)
            let path = comps?.path ?? target
            let sn = comps?.queryItems?.first(where: { $0.name == "SN" })?.value ?? ""
            var title = "من \(from)  \(method) \(path)"
            if !sn.isEmpty { title += "  SN=\(sn)" }
            var text = headText.trimmingCharacters(in: .newlines)
            if !body.isEmpty { text += "\n\n[الجسم \(body.count) بايت]\n" + Sniffer.printable(body) }
            let replyText = reply(method: method, path: path, sn: sn, body: body)
            text += "\n\n[الرد]\n" + replyText
            add(title, text, important: path.lowercased().hasSuffix("/cdata") && method == "POST")
            DispatchQueue.main.async { self.lastActivity = Date() }
            var resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: \(replyText.utf8.count)\r\n"
            if !keep { resp += "Connection: close\r\n" }
            resp += "\r\n" + replyText
            c.send(content: Data(resp.utf8), completion: .contentProcessed { _ in
                if !keep { c.cancel() }
            })
            if !keep { return Data() }
        }
    }

    private func reply(method: String, path: String, sn: String, body: Data) -> String {
        let p = path.lowercased()
        if mode == .silent { return "OK" }
        if p.hasSuffix("/cdata") && method == "GET" {
            let tz = TimeZone.current.secondsFromGMT() / 3600
            var lines = ["GET OPTION FROM: \(sn)", "ATTLOGStamp=None", "OPERLOGStamp=None", "ATTPHOTOStamp=None",
                         "ErrorDelay=30", "Delay=10", "TransTimes=00:00;14:05", "TransInterval=1",
                         "TransFlag=" + (mode == .old ? "1101100000" : "TransData AttLog\tOpLog\tEnrollUser\tChgUser"),
                         "TimeZone=\(tz)", "Realtime=1", "Encrypt=None"]
            if mode == .old { lines += ["Stamp=None", "OpStamp=None"] }
            return lines.joined(separator: "\n") + "\n"
        }
        if p.hasSuffix("/cdata") && method == "POST" {
            let n = String(decoding: body, as: UTF8.self).split(whereSeparator: \.isNewline).filter { !$0.trimmingCharacters(in: .whitespaces).isEmpty }.count
            return "OK: \(n)"
        }
        return "OK"
    }

    // MARK: - مساعدات

    static func looksHTTP(_ d: Data) -> Bool {
        let s = String(decoding: d.prefix(8), as: UTF8.self)
        return ["GET ", "POST ", "PUT ", "HEAD ", "OPTIONS", "DELETE "].contains { s.hasPrefix($0) || $0.hasPrefix(s) }
    }

    static func dechunk(_ d: Data) -> (Data, Data)? {
        var out = Data()
        var i = d.startIndex
        while true {
            guard let lineEnd = d[i...].range(of: Data("\r\n".utf8)) else { return nil }
            let sizeText = String(decoding: d[i..<lineEnd.lowerBound], as: UTF8.self).split(separator: ";").first ?? ""
            guard let size = Int(sizeText.trimmingCharacters(in: .whitespaces), radix: 16) else { return (out, Data(d[i...])) }
            let start = lineEnd.upperBound
            if size == 0 {
                let end = d.index(start, offsetBy: 2, limitedBy: d.endIndex) ?? d.endIndex
                return (out, Data(d[end...]))
            }
            guard d.distance(from: start, to: d.endIndex) >= size + 2 else { return nil }
            let stop = d.index(start, offsetBy: size)
            out.append(d[start..<stop])
            i = d.index(stop, offsetBy: 2)
        }
    }

    // النص كما هو، والبايتات الغريبة بصيغة \xNN
    static func printable(_ d: Data) -> String {
        var out = ""
        let bytes = [UInt8](d)
        var k = 0
        while k < bytes.count {
            let b = bytes[k]
            var len = 0
            if b < 0x80 { len = 1 } else if b >> 5 == 0x6 { len = 2 } else if b >> 4 == 0xE { len = 3 } else if b >> 3 == 0x1E { len = 4 }
            if len > 0, k + len <= bytes.count, let s = String(bytes: bytes[k..<k + len], encoding: .utf8) {
                if len == 1 && b < 32 && b != 9 && b != 10 && b != 13 {
                    out += String(format: "\\x%02x", b)
                } else {
                    out += s
                }
                k += len
            } else {
                out += String(format: "\\x%02x", b)
                k += 1
            }
        }
        return out
    }

    static func hex(_ d: Data) -> String {
        let b = [UInt8](d.prefix(4096))
        var lines: [String] = []
        for i in stride(from: 0, to: b.count, by: 16) {
            let row = b[i..<min(i + 16, b.count)]
            lines.append(String(format: "%04x  ", i) + row.map { String(format: "%02x", $0) }.joined(separator: " "))
        }
        if d.count > 4096 { lines.append("... (\(d.count - 4096) بايت زيادة)") }
        return lines.joined(separator: "\n")
    }

    static func localIPs() -> [String] {
        var out: [String] = []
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
                if !ip.hasPrefix("169.254") { out.append("\(ip) (\(name))") }
            }
        }
        return out
    }
}
