// المستمع: يفتح منافذ TCP و UDP، ويسجّل كل شي يوصل حرفياً (بالشاشة وبملف بمجلد التطبيق)، ويكشف البروتوكول، ويرد حسب النمط.
// ما يرسل أي شي لبرّة الآيفون غير الردود على اللي اتصل بيه.
import Foundation
import Network
import UIKit

struct LogEntry: Identifiable {
    let id: Int
    let time: Date
    let event: String // connect data reply close udp note error
    let proto: String
    let src: String
    let port: Int
    let conn: Int
    let kind: String
    let info: String
    let bytes: Int
    let text: String
    let hex: String
    let strong: Bool
}

struct SourceInfo: Identifiable {
    var id: String { ip }
    let ip: String
    var first: Date
    var last: Date
    var conns = 0
    var msgs = 0
    var bytes = 0
    var ports = Set<String>()
    var kinds = Set<String>()
    var serial = ""
}

enum ReplyMode: String, CaseIterable, Identifiable {
    case smart, none, http, echo, custom, close, zkteco, zktecoOld
    var id: String { rawValue }
    var label: String {
        switch self {
        case .smart: return "ذكي: يقلد خادم بسيط"
        case .none: return "بدون رد"
        case .http: return "HTTP 200 بنص تختاره"
        case .echo: return "يرجع نفس الكلام"
        case .custom: return "نص ثابت"
        case .close: return "يسد الاتصال"
        case .zkteco: return "ملف تعريف: بصمة ZKTeco"
        case .zktecoOld: return "ملف تعريف: بصمة ZKTeco (قديم)"
        }
    }
    var needsText: Bool { self == .custom || self == .http }
}

final class Listener: ObservableObject {
    @Published var running = false
    @Published var entries: [LogEntry] = []
    @Published var sources: [String: SourceInfo] = [:]
    @Published var status = "مطفي"
    @Published var logURL: URL?
    @Published var lastSeen: Date?

    private var listeners: [NWListener] = []
    private let queue = DispatchQueue(label: "listener")
    private var connections: [ObjectIdentifier: NWConnection] = [:]
    private var fileHandle: FileHandle?
    private var seq = 0
    private var connSeq = 0
    private var readyTCP = 0, readyUDP = 0, failed: [String] = []
    private var silentTimer: Timer?
    var mode: ReplyMode = .smart
    var customText = ""
    var banner = ""

    // MARK: - تشغيل وإيقاف

    func start(ports: [UInt16], tcp: Bool, udp: Bool, mode: ReplyMode, custom: String, banner: String) {
        stop()
        self.mode = mode
        customText = custom
        self.banner = banner
        readyTCP = 0; readyUDP = 0; failed = []
        openLogFile()
        let ips = Detect.localIPs().map { "\($0.ip) (\($0.name))" }.joined(separator: "، ")
        note("بدأ الاستماع على \(ports.count) منفذ\(tcp ? " TCP" : "")\(udp ? " UDP" : "") — الرد: \(mode.label). عناوين الآيفون: \(ips)", strong: true)
        for p in ports {
            if tcp || !udp { open(port: p, udp: false) }
            if udp { open(port: p, udp: true) }
        }
        running = true
        status = "جارِ فتح المنافذ..."
        UIApplication.shared.isIdleTimerDisabled = true
        silentTimer?.invalidate()
        silentTimer = Timer.scheduledTimer(withTimeInterval: 60, repeats: true) { [weak self] _ in
            guard let self, self.running else { return }
            if Date().timeIntervalSince(self.lastSeen ?? .distantPast) >= 59 { self.note("... ما وصل شي بالدقيقة الأخيرة", strong: false) }
        }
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
        if running { note("توقف الاستماع", strong: true) }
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
                    self.note("ما انفتح \(proto) \(port): \(e.localizedDescription)", strong: true, event: "error")
                    self.updateStatus()
                default: break
                }
            }
        }
        l.newConnectionHandler = { [weak self] c in self?.accept(c, port: Int(port), udp: udp) }
        l.start(queue: queue)
    }

    private func updateStatus() {
        guard running else { return }
        var s = "يستمع على \(readyTCP) TCP"
        if readyUDP > 0 { s += " و \(readyUDP) UDP" }
        if !failed.isEmpty { s += " — ما انفتح: \(failed.prefix(6).joined(separator: "، "))\(failed.count > 6 ? "…" : "")" }
        status = s
    }

    var allText: String { entries.map(Listener.format).joined(separator: "\n") }

    // MARK: - السجل

    private func openLogFile() {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd_HH-mm-ss"
        let url = docs.appendingPathComponent("net-log-\(f.string(from: Date())).txt")
        FileManager.default.createFile(atPath: url.path, contents: nil)
        fileHandle = try? FileHandle(forWritingTo: url)
        logURL = url
    }

    static func format(_ e: LogEntry) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd HH:mm:ss.SSS"
        var s = "\(f.string(from: e.time))  [\(e.event)]"
        if !e.proto.isEmpty { s += " \(e.proto) \(e.port)" }
        if !e.src.isEmpty { s += " from \(e.src)" }
        if e.conn > 0 { s += " #\(e.conn)" }
        if !e.kind.isEmpty { s += "  {\(e.kind)}" }
        if !e.info.isEmpty { s += "  \(e.info)" }
        if e.bytes > 0 { s += "  (\(e.bytes) bytes)" }
        s += "\n"
        if !e.text.isEmpty { s += "----- text -----\n\(e.text)\n" }
        if !e.hex.isEmpty { s += "----- hex -----\n\(e.hex)\n" }
        if !e.text.isEmpty || !e.hex.isEmpty { s += "----- end -----\n" }
        return s
    }

    private func add(event: String, proto: String = "", src: String = "", ip: String = "", port: Int = 0, conn: Int = 0, kind: String = "",
                     info: String = "", bytes: Int = 0, text: String = "", hex: String = "", strong: Bool = false) {
        DispatchQueue.main.async {
            self.seq += 1
            let e = LogEntry(id: self.seq, time: Date(), event: event, proto: proto, src: src, port: port, conn: conn, kind: kind,
                             info: info, bytes: bytes, text: text, hex: hex, strong: strong)
            self.entries.append(e)
            if self.entries.count > 3000 { self.entries.removeFirst(self.entries.count - 3000) }
            if !ip.isEmpty {
                var s = self.sources[ip] ?? SourceInfo(ip: ip, first: e.time, last: e.time)
                s.last = e.time
                if port > 0 { s.ports.insert("\(proto) \(port)") }
                switch event {
                case "connect": s.conns += 1
                case "data", "udp":
                    s.msgs += 1; s.bytes += bytes
                    if !kind.isEmpty { s.kinds.insert(kind) }
                default: break
                }
                if let r = (info + " " + text).range(of: "SN=") {
                    let rest = (info + " " + text)[r.upperBound...]
                    let sn = rest.prefix { !"& \r\n\t".contains($0) }
                    if !sn.isEmpty { s.serial = String(sn.prefix(40)) }
                }
                self.sources[ip] = s
                self.lastSeen = e.time
            }
            if let d = Listener.format(e).replacingOccurrences(of: "\n", with: "\r\n").data(using: .utf8) {
                try? self.fileHandle?.write(contentsOf: d)
            }
        }
    }

    private func note(_ s: String, strong: Bool, event: String = "note") { add(event: event, info: s, strong: strong) }

    // MARK: - الاتصالات

    private func accept(_ c: NWConnection, port: Int, udp: Bool) {
        let id = ObjectIdentifier(c)
        connections[id] = c
        var src = "?", ip = "?"
        if case let .hostPort(host, p) = c.endpoint {
            var h = "\(host)"
            if let pct = h.firstIndex(of: "%") { h = String(h[..<pct]) }
            if h.hasPrefix("::ffff:") { h = String(h.dropFirst(7)) }
            src = "\(h):\(p)"; ip = h
        }
        c.stateUpdateHandler = { [weak self] st in
            switch st {
            case .failed, .cancelled: self?.queue.async { self?.connections.removeValue(forKey: id) }
            default: break
            }
        }
        c.start(queue: queue)
        if udp {
            receiveUDP(c, src: src, ip: ip, port: port)
            return
        }
        connSeq += 1
        let n = connSeq
        let known = DispatchQueue.main.sync { sources[ip] != nil }
        add(event: "connect", proto: "TCP", src: src, ip: ip, port: port, conn: n, info: known ? "اتصال" : "مصدر جديد: اتصل أول مرة", strong: !known)
        let ctx = Ctx(c: c, src: src, ip: ip, port: port, conn: n, start: Date())
        if !banner.isEmpty {
            send(ctx, Detect.unescape(banner), why: "ترحيب")
        } else if mode == .smart, let g = Listener.greeting(port) {
            send(ctx, Array(g.utf8), why: "ترحيب")
        }
        receiveTCP(ctx, buffer: [])
    }

    final class Ctx {
        let c: NWConnection, src: String, ip: String, port: Int, conn: Int, start: Date
        var total = 0
        var kind = ""
        var closed = false
        init(c: NWConnection, src: String, ip: String, port: Int, conn: Int, start: Date) {
            self.c = c; self.src = src; self.ip = ip; self.port = port; self.conn = conn; self.start = start
        }
    }

    private func send(_ x: Ctx, _ b: [UInt8], why: String, thenClose: Bool = false) {
        guard !b.isEmpty else { if thenClose { finish(x) }; return }
        x.c.send(content: Data(b), completion: .contentProcessed { [weak self] _ in if thenClose { self?.finish(x) } })
        add(event: "reply", proto: "TCP", src: x.src, port: x.port, conn: x.conn, info: why, bytes: b.count, text: Detect.printable(b))
    }

    private func finish(_ x: Ctx) {
        guard !x.closed else { return }
        x.closed = true
        let ms = String(format: "%.0f ms", Date().timeIntervalSince(x.start) * 1000)
        let info = x.total == 0 ? "انفتح الاتصال وانسد بدون ما يرسل شي (بعد \(ms))" : "انسد بعد \(ms)، وصل \(x.total) بايت"
        add(event: "close", proto: "TCP", src: x.src, ip: x.ip, port: x.port, conn: x.conn, info: info, strong: x.total == 0)
        x.c.cancel()
    }

    private func receiveTCP(_ x: Ctx, buffer: [UInt8]) {
        x.c.receive(minimumIncompleteLength: 1, maximumLength: 256 * 1024) { [weak self] data, _, done, err in
            guard let self else { return }
            var buf = buffer
            if let data { buf += [UInt8](data); x.total += data.count }
            buf = self.process(x, buf, isFinal: done || err != nil)
            if done || err != nil || x.closed {
                self.finish(x)
                return
            }
            if buf.count > 16 * 1024 * 1024 { self.finish(x); return }
            self.receiveTCP(x, buffer: buf)
        }
    }

    // يسجل ويرد على كل اللي اكتمل بالمخزن، ويرجع الباقي (طلب HTTP ناقص)
    private func process(_ x: Ctx, _ input: [UInt8], isFinal: Bool) -> [UInt8] {
        var buf = input
        while !buf.isEmpty && !x.closed {
            let httpLike = Detect.isHTTPStart(buf) || (buf.count < 12 && Detect.couldBeHTTP(buf) && !isFinal)
            if !httpLike {
                // بيانات عادية: تنسجل كما وصلت
                let (k, info) = Detect.detect(buf, port: x.port, udp: false)
                if x.kind.isEmpty || (k != "Text" && k != "Binary") { x.kind = k }
                add(event: "data", proto: "TCP", src: x.src, ip: x.ip, port: x.port, conn: x.conn, kind: x.kind, info: info, bytes: buf.count,
                    text: Detect.printable(buf), hex: Detect.mostlyText(buf) ? "" : Detect.hex(buf), strong: true)
                switch mode {
                case .echo: send(x, buf, why: "رجّع نفس الكلام")
                case .custom: send(x, Detect.unescape(customText), why: "نص ثابت")
                case .close: finish(x)
                case .smart: if let r = Listener.smartReply(x.kind, buf) { send(x, r, why: "رد ذكي \(x.kind)") }
                default: break
                }
                return []
            }
            guard let req = Listener.takeHTTP(&buf) else {
                if isFinal { // ناقص والاتصال انسد: نسجل اللي وصل
                    add(event: "data", proto: "TCP", src: x.src, ip: x.ip, port: x.port, conn: x.conn, kind: "HTTP", info: "طلب HTTP ناقص",
                        bytes: buf.count, text: Detect.printable(buf), strong: true)
                    return []
                }
                return buf
            }
            let (k, info) = Detect.detect(req.bytes, port: x.port, udp: false)
            x.kind = k
            add(event: "data", proto: "TCP", src: x.src, ip: x.ip, port: x.port, conn: x.conn, kind: k, info: info, bytes: req.bytes.count,
                text: Detect.printable(req.bytes), strong: true)
            let (rep, close) = replyHTTP(req)
            if close || !req.keepAlive {
                if rep.isEmpty { finish(x) } else { send(x, rep, why: "رد \(mode.label)", thenClose: true) }
                return []
            }
            send(x, rep, why: "رد \(mode.label)")
        }
        return buf
    }

    struct HTTPReq { let bytes: [UInt8]; let method: String; let target: String; let keepAlive: Bool }

    // يقطع طلب HTTP كامل من أول المخزن (الرأس والجسم)، أو nil إذا بعده ناقص
    static func takeHTTP(_ buf: inout [UInt8]) -> HTTPReq? {
        let crlf: [UInt8] = [13, 10, 13, 10]
        var headEnd: Int?
        if buf.count >= 4 {
            for i in 0...(buf.count - 4) where buf[i] == 13 && Array(buf[i..<(i + 4)]) == crlf { headEnd = i + 4; break }
        }
        guard let he = headEnd else { return nil }
        let head = String(decoding: buf[0..<he], as: UTF8.self)
        let first = head.components(separatedBy: "\r\n").first ?? ""
        let parts = first.split(separator: " ").map(String.init)
        var keep = Detect.header(head, "Connection").lowercased() != "close" && !first.contains("HTTP/1.0")
        var body: [UInt8] = []
        var used = he
        if Detect.header(head, "Transfer-Encoding").lowercased().contains("chunked") {
            var p = he
            while true {
                guard let le = indexOfCRLF(buf, from: p) else { return nil }
                let sizeText = String(decoding: buf[p..<le], as: UTF8.self).split(separator: ";").first ?? ""
                guard let size = Int(sizeText.trimmingCharacters(in: .whitespaces), radix: 16) else { keep = false; used = buf.count; break }
                let start = le + 2
                if size == 0 { used = min(buf.count, start + 2); break }
                guard buf.count >= start + size + 2 else { return nil }
                body += buf[start..<(start + size)]
                p = start + size + 2
            }
        } else if let n = Int(Detect.header(head, "Content-Length")), n > 0 {
            guard buf.count >= he + n else { return nil }
            body = Array(buf[he..<(he + n)])
            used = he + n
        }
        let bytes = Array(buf[0..<he]) + body
        buf.removeFirst(used)
        return HTTPReq(bytes: bytes, method: parts.first ?? "", target: parts.count > 1 ? parts[1] : "", keepAlive: keep)
    }

    static func indexOfCRLF(_ b: [UInt8], from: Int) -> Int? {
        var i = from
        while i + 1 < b.count { if b[i] == 13 && b[i + 1] == 10 { return i }; i += 1 }
        return nil
    }

    private func replyHTTP(_ r: HTTPReq) -> ([UInt8], Bool) {
        var body = ""
        switch mode {
        case .none: return ([], false)
        case .close: return ([], true)
        case .echo: return (Array("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: \(r.bytes.count)\r\n\r\n".utf8) + r.bytes, false)
        case .custom: return (Detect.unescape(customText), false)
        case .http:
            body = String(decoding: Detect.unescape(customText), as: UTF8.self)
            if body.isEmpty { body = "OK" }
        case .zkteco, .zktecoOld: body = Listener.zkteco(old: mode == .zktecoOld, r)
        case .smart:
            let first = String(decoding: r.bytes.prefix(200), as: UTF8.self).components(separatedBy: "\r\n").first ?? ""
            if first.contains(" RTSP/") {
                let cseq = Detect.header(String(decoding: r.bytes, as: UTF8.self), "CSeq")
                return (Array("RTSP/1.0 200 OK\r\nCSeq: \(cseq)\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY\r\n\r\n".utf8), false)
            }
            body = "OK"
        }
        let t = body.trimmingCharacters(in: .whitespaces)
        let ct = t.hasPrefix("{") || t.hasPrefix("[") ? "application/json" : "text/plain; charset=utf-8"
        return (Array("HTTP/1.1 200 OK\r\nContent-Type: \(ct)\r\nContent-Length: \(body.utf8.count)\r\nServer: NetTools\r\n\r\n\(body)".utf8), false)
    }

    static func zkteco(old: Bool, _ r: HTTPReq) -> String {
        let comps = URLComponents(string: r.target)
        let path = (comps?.path ?? r.target).lowercased()
        let sn = comps?.queryItems?.first(where: { $0.name == "SN" })?.value ?? ""
        if path.hasSuffix("/cdata") && r.method == "GET" {
            let tz = TimeZone.current.secondsFromGMT() / 3600
            var lines = ["GET OPTION FROM: \(sn)", "ATTLOGStamp=None", "OPERLOGStamp=None", "ATTPHOTOStamp=None", "ErrorDelay=30", "Delay=10",
                         "TransTimes=00:00;14:05", "TransInterval=1", "TransFlag=" + (old ? "1101100000" : "TransData AttLog\tOpLog\tEnrollUser\tChgUser"),
                         "TimeZone=\(tz)", "Realtime=1", "Encrypt=None"]
            if old { lines += ["Stamp=None", "OpStamp=None"] }
            return lines.joined(separator: "\n") + "\n"
        }
        if path.hasSuffix("/cdata") && r.method == "POST" {
            var body = r.bytes
            if let he = (0..<max(0, body.count - 3)).first(where: { body[$0] == 13 && body[$0 + 1] == 10 && body[$0 + 2] == 13 && body[$0 + 3] == 10 }) {
                body = Array(body[(he + 4)...])
            }
            let n = String(decoding: body, as: UTF8.self).split(whereSeparator: \.isNewline).filter { !$0.trimmingCharacters(in: .whitespaces).isEmpty }.count
            return "OK: \(n)"
        }
        return "OK"
    }

    static func greeting(_ port: Int) -> String? {
        switch port {
        case 21: return "220 NetTools FTP ready\r\n"
        case 25, 587, 2525: return "220 nettools.local ESMTP ready\r\n"
        case 110: return "+OK NetTools POP3 ready\r\n"
        case 143: return "* OK NetTools IMAP ready\r\n"
        case 22, 2222: return "SSH-2.0-NetTools_1.0\r\n"
        default: return nil
        }
    }

    static func smartReply(_ kind: String, _ b: [UInt8]) -> [UInt8]? {
        let up = String(decoding: b, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        switch kind {
        case "FTP":
            if up.hasPrefix("USER") { return Array("331 Password required\r\n".utf8) }
            if up.hasPrefix("PASS") { return Array("230 Logged in\r\n".utf8) }
            if up.hasPrefix("QUIT") { return Array("221 Bye\r\n".utf8) }
            return Array("200 OK\r\n".utf8)
        case "SMTP":
            if up.hasPrefix("EHLO") || up.hasPrefix("HELO") { return Array("250-nettools.local\r\n250 OK\r\n".utf8) }
            if up.hasPrefix("DATA") { return Array("354 End data with <CR><LF>.<CR><LF>\r\n".utf8) }
            if up.hasPrefix("QUIT") { return Array("221 Bye\r\n".utf8) }
            return Array("250 OK\r\n".utf8)
        case "MQTT":
            if b.first == 0x10 { return [0x20, 0x02, 0x00, 0x00] }
        case "Redis":
            return Array((up.contains("PING") ? "+PONG\r\n" : "+OK\r\n").utf8)
        default: break
        }
        return nil
    }

    // MARK: - UDP

    private func receiveUDP(_ c: NWConnection, src: String, ip: String, port: Int) {
        c.receiveMessage { [weak self] data, _, _, err in
            guard let self else { return }
            if let data, !data.isEmpty {
                let b = [UInt8](data)
                let known = DispatchQueue.main.sync { self.sources[ip] != nil }
                let (k, i0) = Detect.detect(b, port: port, udp: true)
                let info = known ? i0 : "مصدر جديد — " + i0
                self.add(event: "udp", proto: "UDP", src: src, ip: ip, port: port, kind: k, info: info, bytes: b.count,
                         text: Detect.printable(b), hex: Detect.mostlyText(b) ? "" : Detect.hex(b), strong: true)
                var rep: [UInt8] = []
                switch self.mode {
                case .echo: rep = b
                case .custom: rep = Detect.unescape(self.customText)
                default: break
                }
                if !rep.isEmpty {
                    c.send(content: Data(rep), completion: .contentProcessed { _ in })
                    self.add(event: "reply", proto: "UDP", src: src, port: port, info: "رد \(self.mode.label)", bytes: rep.count, text: Detect.printable(rep))
                }
            }
            if err == nil { self.receiveUDP(c, src: src, ip: ip, port: port) } else { c.cancel() }
        }
    }
}
