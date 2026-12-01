// البروكسي على الآيفون: ثلاث طرق
//   forward: بروكسي HTTP (تضبطه بإعدادات الجهاز الثاني). HTTPS يمر كنفق (الموقع والحجم بس، بدون فك).
//   reverse: وسيط HTTP: الجهاز يرسل للآيفون بدل الخادم، والآيفون يوصل الطلب للخادم الحقيقي ويرجّع رده.
//   relay:   تمرير TCP لأي بروتوكول، والمحادثة تنسجل بالاتجاهين.
import Foundation
import Network
import UIKit

enum ProxyMode: String, CaseIterable, Identifiable {
    case forward, reverse, relay
    var id: String { rawValue }
    var label: String {
        switch self {
        case .forward: return "بروكسي HTTP"
        case .reverse: return "وسيط HTTP"
        case .relay: return "تمرير TCP"
        }
    }
}

struct PChunk: Identifiable {
    let id: Int
    let up: Bool
    let time: Date
    let text: String
    let hex: String
    let n: Int
}

final class PFlow: Identifiable, ObservableObject {
    let id: Int
    let time = Date()
    let kind: String // http | https | tunnel | relay
    let client: String
    @Published var method = ""
    @Published var url = ""
    @Published var host = ""
    @Published var path = ""
    @Published var status = 0
    @Published var reqHeaders: [(String, String)] = []
    @Published var reqBody = ""
    @Published var reqHex = ""
    @Published var resHeaders: [(String, String)] = []
    @Published var resBody = ""
    @Published var resHex = ""
    @Published var reqSize = 0
    @Published var resSize = 0
    @Published var ms = 0
    @Published var error = ""
    @Published var proto = ""
    @Published var chunks: [PChunk] = []
    @Published var done = false
    init(id: Int, kind: String, client: String) { self.id = id; self.kind = kind; self.client = client }
}

final class ProxyServer: NSObject, ObservableObject, URLSessionTaskDelegate {
    @Published var running = false
    @Published var status = "مطفي"
    @Published var flows: [PFlow] = []
    private var listener: NWListener?
    private let q = DispatchQueue(label: "proxy")
    private var conns: [ObjectIdentifier: NWConnection] = [:]
    private var seq = 0
    private var mode: ProxyMode = .forward
    private var target = ""
    private var insecure = false
    private lazy var session: URLSession = {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [:]
        cfg.timeoutIntervalForRequest = 60
        return URLSession(configuration: cfg, delegate: self, delegateQueue: nil)
    }()

    func start(mode: ProxyMode, port: UInt16, target: String, insecure: Bool) -> String? {
        stop()
        var t = target.trimmingCharacters(in: .whitespaces)
        switch mode {
        case .reverse:
            guard let u = URL(string: t), let s = u.scheme, s == "http" || s == "https", u.host != nil else { return "اكتب الخادم الحقيقي مثل http://192.168.1.10:8081" }
            while t.hasSuffix("/") { t.removeLast() }
        case .relay:
            guard ProxyServer.hostPort(t) != nil else { return "اكتب الخادم الحقيقي مثل 192.168.1.10:4370" }
        case .forward: break
        }
        guard let p = NWEndpoint.Port(rawValue: port), port > 0 else { return "المنفذ غلط" }
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        guard let l = try? NWListener(using: params, on: p) else { return "ما انفتح المنفذ \(port)" }
        self.mode = mode; self.target = t; self.insecure = insecure
        listener = l
        l.stateUpdateHandler = { [weak self] st in
            DispatchQueue.main.async {
                switch st {
                case .ready: self?.status = "شغال على المنفذ \(port) — \(mode.label)"
                case .failed(let e): self?.status = "توقف: \(e.localizedDescription)"; self?.running = false
                default: break
                }
            }
        }
        l.newConnectionHandler = { [weak self] c in self?.accept(c) }
        l.start(queue: q)
        running = true
        status = "جارِ التشغيل..."
        UIApplication.shared.isIdleTimerDisabled = true
        return nil
    }

    func stop() {
        listener?.cancel()
        listener = nil
        q.async { [weak self] in
            self?.conns.values.forEach { $0.cancel() }
            self?.conns.removeAll()
        }
        running = false
        status = "مطفي"
        UIApplication.shared.isIdleTimerDisabled = false
    }

    func clear() { flows.removeAll() }

    static func hostPort(_ s: String) -> (String, UInt16)? {
        guard let i = s.lastIndex(of: ":"), let p = UInt16(s[s.index(after: i)...]), p > 0 else { return nil }
        let h = String(s[..<i]).trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        return h.isEmpty ? nil : (h, p)
    }

    private func newFlow(_ kind: String, _ client: String) -> PFlow {
        let f = DispatchQueue.main.sync { () -> PFlow in
            seq += 1
            let f = PFlow(id: seq, kind: kind, client: client)
            flows.append(f)
            if flows.count > 1000 { flows.removeFirst(flows.count - 1000) }
            return f
        }
        return f
    }

    private func ui(_ fn: @escaping () -> Void) { DispatchQueue.main.async(execute: fn) }

    private func track(_ c: NWConnection) {
        let id = ObjectIdentifier(c)
        conns[id] = c
        c.stateUpdateHandler = { [weak self] st in
            switch st {
            case .failed, .cancelled: self?.q.async { self?.conns.removeValue(forKey: id) }
            default: break
            }
        }
    }

    private func accept(_ c: NWConnection) {
        track(c)
        var client = "?"
        if case let .hostPort(h, p) = c.endpoint {
            var s = "\(h)"
            if let pct = s.firstIndex(of: "%") { s = String(s[..<pct]) }
            if s.hasPrefix("::ffff:") { s = String(s.dropFirst(7)) }
            client = "\(s):\(p)"
        }
        c.start(queue: q)
        if mode == .relay {
            relay(c, client: client)
        } else {
            readRequest(c, client: client, buffer: [])
        }
    }

    // MARK: - HTTP (forward و reverse)

    private func readRequest(_ c: NWConnection, client: String, buffer: [UInt8]) {
        var buf = buffer
        if let req = Listener.takeHTTP(&buf) {
            handle(req, c: c, client: client, rest: buf)
            return
        }
        c.receive(minimumIncompleteLength: 1, maximumLength: 256 * 1024) { [weak self] d, _, done, err in
            guard let self else { return }
            self.q.async {
                var b = buffer
                if let d { b += [UInt8](d) }
                if b.count > 32 * 1024 * 1024 { c.cancel(); return }
                if done || err != nil {
                    var t = b
                    if let req = Listener.takeHTTP(&t) { self.handle(req, c: c, client: client, rest: t) } else { c.cancel() }
                    return
                }
                self.readRequest(c, client: client, buffer: b)
            }
        }
    }

    private func handle(_ req: Listener.HTTPReq, c: NWConnection, client: String, rest: [UInt8]) {
        let headText = String(decoding: req.bytes, as: UTF8.self)
        guard let he = headText.range(of: "\r\n\r\n") else { c.cancel(); return }
        let lines = headText[..<he.lowerBound].components(separatedBy: "\r\n")
        var headers: [(String, String)] = []
        for l in lines.dropFirst() {
            if let i = l.firstIndex(of: ":") { headers.append((l[..<i].trimmingCharacters(in: .whitespaces), l[l.index(after: i)...].trimmingCharacters(in: .whitespaces))) }
        }
        let headLen = headText[..<he.upperBound].utf8.count
        let body = Array(req.bytes.dropFirst(headLen))
        if req.method == "CONNECT" {
            tunnel(c, client: client, hostPort: req.target, rest: rest)
            return
        }
        var urlString = req.target
        if !(req.target.hasPrefix("http://") || req.target.hasPrefix("https://")) {
            if mode == .reverse {
                urlString = target + (req.target.hasPrefix("/") ? req.target : "/" + req.target)
            } else if req.target == "/" || req.target.isEmpty {
                respond(c, status: 400, reason: "Bad Request", headers: [("Content-Type", "text/plain; charset=utf-8")],
                        body: Array("هذا بروكسي أدوات الشبكة: اضبط الجهاز يستخدمه كبروكسي، أو اختار «وسيط HTTP».".utf8), keepAlive: false)
                return
            } else {
                let host = headers.first { $0.0.lowercased() == "host" }?.1 ?? ""
                urlString = "http://\(host)\(req.target)"
            }
        }
        guard let url = URL(string: urlString) else { c.cancel(); return }
        let f = newFlow(url.scheme == "https" ? "https" : "http", client)
        let hostShown = url.host.map { h in url.port.map { "\(h):\($0)" } ?? h } ?? ""
        let reqText = Detect.mostlyText(body) ? Detect.printable(body) : "(\(body.count) بايت بيانات ثنائية)"
        let reqHex = Detect.mostlyText(body) ? "" : Detect.hex(body)
        ui {
            f.method = req.method; f.url = urlString; f.host = hostShown
            f.path = url.path.isEmpty ? "/" : url.path + (url.query.map { "?" + $0 } ?? "")
            f.reqHeaders = headers; f.reqBody = body.isEmpty ? "" : reqText; f.reqHex = reqHex; f.reqSize = body.count
        }
        var r = URLRequest(url: url)
        r.httpMethod = req.method
        let hop = Set(["connection", "proxy-connection", "keep-alive", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", "host", "content-length", "accept-encoding"])
        for (k, v) in headers where !hop.contains(k.lowercased()) { r.addValue(v, forHTTPHeaderField: k) }
        if !body.isEmpty { r.httpBody = Data(body) }
        let t0 = Date()
        session.dataTask(with: r) { [weak self] data, resp, err in
            guard let self else { return }
            let ms = Int(Date().timeIntervalSince(t0) * 1000)
            if let err {
                var msg = err.localizedDescription
                if (err as NSError).code == NSURLErrorServerCertificateUntrusted { msg += " (فعّل «اقبل شهادة الخادم غير الموثوقة» إذا تعرفه)" }
                self.ui { f.error = msg; f.ms = ms; f.done = true }
                self.q.async { self.respond(c, status: 502, reason: "Bad Gateway", headers: [("Content-Type", "text/plain; charset=utf-8")], body: Array("proxy: \(msg)".utf8), keepAlive: false) }
                return
            }
            guard let h = resp as? HTTPURLResponse else { c.cancel(); return }
            let b = [UInt8](data ?? Data())
            // URLSession يفك الضغط، فنشيل Content-Encoding ونحط الطول الصحيح
            let drop = Set(["content-encoding", "content-length", "transfer-encoding", "connection", "keep-alive"])
            var out: [(String, String)] = h.allHeaderFields.compactMap { k, v in
                let ks = "\(k)"
                return drop.contains(ks.lowercased()) ? nil : (ks, "\(v)")
            }
            out.sort { $0.0 < $1.0 }
            let shown: [(String, String)] = h.allHeaderFields.map { ("\($0.key)", "\($0.value)") }.sorted { $0.0 < $1.0 }
            self.ui {
                f.status = h.statusCode; f.resHeaders = shown; f.resSize = b.count; f.ms = ms; f.done = true
                f.resBody = Detect.mostlyText(b) ? Detect.printable(Array(b.prefix(1 << 20))) : "(\(b.count) بايت بيانات ثنائية)"
                f.resHex = Detect.mostlyText(b) ? "" : Detect.hex(b)
            }
            self.q.async {
                self.respond(c, status: h.statusCode, reason: HTTPURLResponse.localizedString(forStatusCode: h.statusCode).capitalized, headers: out, body: b, keepAlive: req.keepAlive)
                if req.keepAlive { self.readRequest(c, client: client, buffer: rest) }
            }
        }.resume()
    }

    private func respond(_ c: NWConnection, status: Int, reason: String, headers: [(String, String)], body: [UInt8], keepAlive: Bool) {
        var s = "HTTP/1.1 \(status) \(reason)\r\n"
        for (k, v) in headers { s += "\(k): \(v)\r\n" }
        s += "Content-Length: \(body.count)\r\n"
        if !keepAlive { s += "Connection: close\r\n" }
        s += "\r\n"
        c.send(content: Data(Array(s.utf8) + body), completion: .contentProcessed { _ in if !keepAlive { c.cancel() } })
    }

    // لا يتبع التحويلات: الجهاز ياخذ نفس الرد
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) { completionHandler(nil) }

    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        if insecure, challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust, let t = challenge.protectionSpace.serverTrust {
            completionHandler(.useCredential, URLCredential(trust: t))
        } else {
            completionHandler(.performDefaultHandling, nil)
        }
    }

    // MARK: - النفق (CONNECT)

    private func tunnel(_ c: NWConnection, client: String, hostPort: String, rest: [UInt8]) {
        let f = newFlow("tunnel", client)
        ui { f.method = "CONNECT"; f.host = hostPort }
        guard let hp = ProxyServer.hostPort(hostPort) else {
            ui { f.error = "عنوان غلط"; f.done = true }
            c.cancel()
            return
        }
        let (h, p) = hp
        pipe(c, to: h, port: p, flow: f, keepChunks: false, first: rest) { up in
            c.send(content: Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8), completion: .contentProcessed { _ in })
            _ = up
        }
    }

    // MARK: - التمرير

    private func relay(_ c: NWConnection, client: String) {
        let f = newFlow("relay", client)
        guard let hp = ProxyServer.hostPort(target) else { c.cancel(); return }
        let (h, p) = hp
        ui { f.host = self.target }
        pipe(c, to: h, port: p, flow: f, keepChunks: true, first: []) { _ in }
    }

    // يوصل العميل بالخادم ويمرر بالاتجاهين، ويعد البايتات (ويحفظ المحادثة بالتمرير)
    private func pipe(_ c: NWConnection, to host: String, port: UInt16, flow f: PFlow, keepChunks: Bool, first: [UInt8], onReady: @escaping (NWConnection) -> Void) {
        let tcp = NWProtocolTCP.Options()
        tcp.connectionTimeout = 10
        let up = NWConnection(host: NWEndpoint.Host(host), port: NWEndpoint.Port(rawValue: port)!, using: NWParameters(tls: nil, tcp: tcp))
        track(up)
        let t0 = Date()
        var closed = 0
        var chunkID = 0
        let finish = { [weak self] in
            closed += 1
            if closed == 2 {
                c.cancel(); up.cancel()
                self?.ui { f.ms = Int(Date().timeIntervalSince(t0) * 1000); f.done = true }
            }
        }
        func record(_ d: [UInt8], up isUp: Bool) {
            chunkID += 1
            let id = chunkID
            let kind = isUp && f.proto.isEmpty ? Detect.detect(d, port: Int(port), udp: false).0 : ""
            let text = Detect.printable(Array(d.prefix(16 * 1024)))
            let hex = Detect.mostlyText(d) ? "" : Detect.hex(d)
            ui {
                if isUp { f.reqSize += d.count } else { f.resSize += d.count }
                if !kind.isEmpty && f.proto.isEmpty { f.proto = kind }
                if keepChunks && f.chunks.count < 500 { f.chunks.append(PChunk(id: id, up: isUp, time: Date(), text: text, hex: hex, n: d.count)) }
            }
        }
        func copy(from: NWConnection, to: NWConnection, isUp: Bool) {
            from.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { d, _, done, err in
                self.q.async {
                    if let d, !d.isEmpty {
                        to.send(content: d, completion: .contentProcessed { _ in })
                        record([UInt8](d), up: isUp)
                    }
                    if done || err != nil {
                        to.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in })
                        finish()
                        return
                    }
                    copy(from: from, to: to, isUp: isUp)
                }
            }
        }
        up.stateUpdateHandler = { [weak self] st in
            switch st {
            case .ready:
                self?.q.async {
                    onReady(up)
                    if !first.isEmpty { up.send(content: Data(first), completion: .contentProcessed { _ in }); record(first, up: true) }
                    copy(from: c, to: up, isUp: true)
                    copy(from: up, to: c, isUp: false)
                }
            case .waiting(let e), .failed(let e):
                self?.ui { f.error = "ما وصلت للخادم الحقيقي: \(e.localizedDescription)"; f.done = true }
                up.cancel(); c.cancel()
            default: break
            }
        }
        up.start(queue: q)
    }
}
