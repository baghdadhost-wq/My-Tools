// المرسل: TCP / UDP / TLS (نص أو hex) ويقرا الرد، أو طلب HTTP/HTTPS ويا التوقيت والرؤوس والشهادة.
import Foundation
import Network
import Security

enum SendProto: String, CaseIterable, Identifiable {
    case tcp, udp, tls, http
    var id: String { rawValue }
    var label: String { ["tcp": "TCP", "udp": "UDP", "tls": "TLS", "http": "HTTP"][rawValue]! }
}

struct SendResult {
    var ok = false
    var error = ""
    var steps: [String] = []
    var status = ""
    var headers: [(String, String)] = []
    var kind = ""
    var got = 0
    var text = ""
    var hex = ""
    var cert: [(String, String)] = []
}

final class Sender: NSObject, ObservableObject, URLSessionTaskDelegate {
    @Published var busy = false
    @Published var result: SendResult?
    private var insecure = false
    private var certLines: [(String, String)] = []
    private var metricsSteps: [String] = []

    static func ms(_ t: TimeInterval) -> String { String(format: "%.1f ms", t * 1000) }

    static func payload(_ text: String, hex: Bool) -> [UInt8]? {
        guard hex else { return Detect.unescape(text) }
        var h = text.replacingOccurrences(of: "0x", with: "")
        h.removeAll { " \n\r\t:".contains($0) }
        guard h.count % 2 == 0 else { return nil }
        var out: [UInt8] = []
        var i = h.startIndex
        while i < h.endIndex {
            let j = h.index(i, offsetBy: 2)
            guard let v = UInt8(h[i..<j], radix: 16) else { return nil }
            out.append(v)
            i = j
        }
        return out
    }

    func sendRaw(proto: SendProto, host: String, port: UInt16, text: String, hex: Bool, wait: Double) {
        guard let data = Sender.payload(text, hex: hex) else { result = SendResult(error: "الـ hex غلط"); return }
        guard let p = NWEndpoint.Port(rawValue: port), port > 0 else { result = SendResult(error: "المنفذ غلط"); return }
        busy = true
        var r = SendResult()
        let params: NWParameters
        switch proto {
        case .udp: params = .udp
        case .tls:
            let tlsOpts = NWProtocolTLS.Options()
            sec_protocol_options_set_verify_block(tlsOpts.securityProtocolOptions, { _, trust, done in
                let t = sec_trust_copy_ref(trust).takeRetainedValue()
                var err: CFError?
                let trusted = SecTrustEvaluateWithError(t, &err)
                var lines: [(String, String)] = [("موثوقة", trusted ? "نعم" : "لا — " + (err.map { CFErrorCopyDescription($0) as String } ?? ""))]
                if let chain = SecTrustCopyCertificateChain(t) as? [SecCertificate] {
                    for (i, c) in chain.enumerated() {
                        lines.append((i == 0 ? "الشهادة" : "الجهة المصدرة \(i)", SecCertificateCopySubjectSummary(c) as String? ?? "?"))
                    }
                }
                DispatchQueue.main.async { self.certLines = lines }
                done(true) // نكمل حتى لو مو موثوقة: الهدف نقرا الشهادة
            }, DispatchQueue.global())
            let tcp = NWProtocolTCP.Options()
            tcp.connectionTimeout = 5
            params = NWParameters(tls: tlsOpts, tcp: tcp)
        default:
            let tcp = NWProtocolTCP.Options()
            tcp.connectionTimeout = 5
            params = NWParameters(tls: nil, tcp: tcp)
        }
        certLines = []
        let c = NWConnection(host: NWEndpoint.Host(host.trimmingCharacters(in: .whitespaces)), port: p, using: params)
        let q = DispatchQueue(label: "send")
        let t0 = Date()
        var finished = false
        var received: [UInt8] = []
        func finish() {
            if finished { return }
            finished = true
            c.cancel()
            let got = received
            DispatchQueue.main.async {
                r.got = got.count
                if got.isEmpty {
                    r.steps.append(proto == .udp ? "ما وصل رد خلال \(Int(wait)) ثانية (UDP ما يأكد الوصول)" : "ما وصل رد خلال \(Int(wait)) ثانية")
                } else {
                    r.steps.append("وصل رد \(got.count) بايت")
                    r.text = Detect.printable(got)
                    r.hex = Detect.mostlyText(got) ? "" : Detect.hex(got)
                    r.kind = String(decoding: got.prefix(5), as: UTF8.self) == "HTTP/" ? "HTTP" : Detect.detect(got, port: Int(port), udp: proto == .udp).0
                }
                r.cert = self.certLines
                if r.error.isEmpty { r.ok = true }
                self.result = r
                self.busy = false
            }
        }
        func readMore(deadline: Date) {
            c.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { d, _, done, err in
                q.async {
                    if let d, !d.isEmpty {
                        received += [UInt8](d)
                        if received.count > 1 << 20 { finish(); return }
                    }
                    if done || err != nil { finish(); return }
                    readMore(deadline: deadline)
                }
            }
        }
        c.stateUpdateHandler = { st in
            switch st {
            case .ready:
                q.async {
                    r.steps.append("انفتح الاتصال بـ \(Sender.ms(Date().timeIntervalSince(t0)))" + (proto == .tls ? " (ويا مصافحة TLS)" : ""))
                    if !data.isEmpty {
                        c.send(content: Data(data), completion: .contentProcessed { e in
                            q.async { r.steps.append(e == nil ? "انرسل \(data.count) بايت" : "الإرسال فشل: \(e!.localizedDescription)") }
                        })
                    }
                    readMore(deadline: Date().addingTimeInterval(wait))
                    q.asyncAfter(deadline: .now() + wait) { finish() }
                }
            case .waiting(let e), .failed(let e):
                q.async {
                    if case let .posix(code) = e, code == .ECONNREFUSED {
                        r.error = "الجهاز موجود بس رفض الاتصال (المنفذ مسدود أو ما أكو برنامج يستمع عليه)"
                    } else {
                        r.error = "الاتصال فشل: \(e.localizedDescription)"
                    }
                    finish()
                }
            default: break
            }
        }
        c.start(queue: q)
        q.asyncAfter(deadline: .now() + wait + 6) { finish() }
    }

    func sendHTTP(method: String, url: String, headers: String, body: String, insecure: Bool, wait: Double) {
        var u = url.trimmingCharacters(in: .whitespaces)
        if !u.contains("://") { u = "http://" + u }
        guard let target = URL(string: u) else { result = SendResult(error: "الرابط غلط"); return }
        busy = true
        self.insecure = insecure
        certLines = []
        metricsSteps = []
        var req = URLRequest(url: target, timeoutInterval: max(wait, 10))
        req.httpMethod = method
        for l in headers.components(separatedBy: "\n") {
            if let c = l.firstIndex(of: ":") {
                let k = l[..<c].trimmingCharacters(in: .whitespaces), v = l[l.index(after: c)...].trimmingCharacters(in: .whitespaces)
                if !k.isEmpty { req.setValue(v, forHTTPHeaderField: k) }
            }
        }
        if !body.isEmpty { req.httpBody = Data(body.utf8) }
        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [:]
        let session = URLSession(configuration: cfg, delegate: self, delegateQueue: nil)
        session.dataTask(with: req) { data, resp, err in
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) { // نخلي التوقيت يوصل أول
                var r = SendResult()
                r.steps = self.metricsSteps
                r.cert = self.certLines
                if let err {
                    r.error = err.localizedDescription
                    if (err as NSError).code == NSURLErrorServerCertificateUntrusted || (err as NSError).code == NSURLErrorSecureConnectionFailed {
                        r.error += " — فعّل «اقبل الشهادات غير الموثوقة» إذا تريد تكمل"
                    }
                } else if let h = resp as? HTTPURLResponse {
                    r.ok = true
                    r.status = "\(h.statusCode) \(HTTPURLResponse.localizedString(forStatusCode: h.statusCode))"
                    r.headers = h.allHeaderFields.map { ("\($0.key)", "\($0.value)") }.sorted { $0.0 < $1.0 }
                    let b = [UInt8]((data ?? Data()).prefix(2 << 20))
                    r.got = b.count
                    r.text = Detect.printable(b)
                    r.hex = Detect.mostlyText(b) ? "" : Detect.hex(b)
                    r.kind = "HTTP"
                }
                self.result = r
                self.busy = false
            }
            session.finishTasksAndInvalidate()
        }.resume()
    }

    // الشهادة: نقراها دائماً، ونقبل غير الموثوقة بس إذا المستخدم اختار
    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust, let t = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        var err: CFError?
        let trusted = SecTrustEvaluateWithError(t, &err)
        var lines: [(String, String)] = [("موثوقة", trusted ? "نعم" : "لا — " + (err.map { CFErrorCopyDescription($0) as String } ?? ""))]
        if let chain = SecTrustCopyCertificateChain(t) as? [SecCertificate] {
            for (i, c) in chain.enumerated() {
                lines.append((i == 0 ? "الشهادة" : "الجهة المصدرة \(i)", SecCertificateCopySubjectSummary(c) as String? ?? "?"))
            }
        }
        DispatchQueue.main.async { self.certLines = lines }
        if trusted || insecure {
            completionHandler(.useCredential, URLCredential(trust: t))
        } else {
            completionHandler(.performDefaultHandling, nil)
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics) {
        guard let m = metrics.transactionMetrics.last else { return }
        var s: [String] = []
        func span(_ name: String, _ a: Date?, _ b: Date?) {
            if let a, let b { s.append("\(name) \(Sender.ms(b.timeIntervalSince(a)))") }
        }
        span("DNS:", m.domainLookupStartDate, m.domainLookupEndDate)
        span("الاتصال:", m.connectStartDate, m.secureConnectionStartDate ?? m.connectEndDate)
        span("TLS:", m.secureConnectionStartDate, m.secureConnectionEndDate)
        span("أول بايت من الرد:", m.requestStartDate, m.responseStartDate)
        span("المجموع:", m.fetchStartDate, m.responseEndDate)
        if let v = m.negotiatedTLSProtocolVersion {
            s.append("إصدار TLS: " + (v == .TLSv13 ? "1.3" : v == .TLSv12 ? "1.2" : "\(v.rawValue)"))
        }
        DispatchQueue.main.async { self.metricsSteps = s }
    }
}
