// فحص المنافذ واكتشاف الأجهزة: اتصال TCP كامل لكل منفذ. «مرفوض» يعني الجهاز موجود والمنفذ مسدود.
import Foundation
import Network

struct ScanRow: Identifiable {
    var id: String { "\(host):\(port)" }
    let host: String
    let port: Int
    var service: String
    var banner: String
    var ms: Int
    var ports: [Int] = []
}

enum ProbeResult { case reachable(Int, NWConnection), refused(Int), silent }

final class Scanner: ObservableObject {
    @Published var running = false
    @Published var done = 0
    @Published var total = 0
    @Published var rows: [ScanRow] = []
    @Published var status = ""
    private var cancelled = false
    private let q = DispatchQueue(label: "scan", attributes: .concurrent)

    static let common: [UInt16] = [21, 22, 23, 25, 53, 80, 81, 110, 135, 139, 143, 443, 445, 502, 554, 587, 993, 995, 1433, 1883, 3306, 3389, 4370,
                                   5000, 5432, 5900, 6379, 7788, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 9090, 9100]
    static let discoverPorts: [UInt16] = [80, 443, 22, 445, 139, 135, 3389, 8080, 554, 4370, 8081, 9100, 23, 53, 5000, 62078]

    func cancel() { cancelled = true }

    // يحاول يتصل، ويرجع مفتوح / مرفوض / ما رد
    static func probe(host: String, port: UInt16, timeout: Double, queue: DispatchQueue, done: @escaping (ProbeResult) -> Void) {
        guard let p = NWEndpoint.Port(rawValue: port) else { done(.silent); return }
        let params = NWParameters.tcp
        if let tcp = params.defaultProtocolStack.transportProtocol as? NWProtocolTCP.Options {
            tcp.connectionTimeout = max(1, Int(timeout.rounded(.up)))
            tcp.noDelay = true
        }
        let c = NWConnection(host: NWEndpoint.Host(host), port: p, using: params)
        let t0 = Date()
        var finished = false
        let lock = NSLock()
        func end(_ r: ProbeResult) {
            lock.lock(); defer { lock.unlock() }
            if finished { return }
            finished = true
            if case .reachable = r {} else { c.cancel() }
            done(r)
        }
        c.stateUpdateHandler = { st in
            let ms = Int(Date().timeIntervalSince(t0) * 1000)
            switch st {
            case .ready: end(.reachable(ms, c))
            case .waiting(let e), .failed(let e):
                if case let .posix(code) = e, code == .ECONNREFUSED { end(.refused(ms)) } else { end(.silent) }
            default: break
            }
        }
        c.start(queue: queue)
        queue.asyncAfter(deadline: .now() + timeout) { end(.silent) }
    }

    // يقرا ترحيب الخدمة، وإذا سكتت يسأل بطلب HTTP بسيط
    static func grabBanner(_ c: NWConnection, host: String, port: Int, queue: DispatchQueue, done: @escaping (String, String) -> Void) {
        var finished = false
        let lock = NSLock()
        func end(_ data: Data?) {
            lock.lock()
            if finished { lock.unlock(); return }
            finished = true
            lock.unlock()
            c.cancel()
            guard let d = data, !d.isEmpty else { done(Detect.wellKnown(port, udp: false) ?? "", ""); return }
            let b = [UInt8](d)
            var (k, _) = Detect.detect(b, port: port, udp: false)
            let text = String(decoding: b, as: UTF8.self)
            var banner = Detect.trim(Detect.printable(b).trimmingCharacters(in: .whitespacesAndNewlines), 120)
            if text.hasPrefix("HTTP/") {
                k = "HTTP"
                let server = Detect.header(text, "Server")
                banner = server.isEmpty ? Detect.trim(text.components(separatedBy: "\r\n").first ?? "", 80) : "Server: \(server)"
            }
            if k == "Text" || k == "Binary" || k.hasSuffix("?") { k = Detect.wellKnown(port, udp: false) ?? k }
            done(k, banner)
        }
        c.receive(minimumIncompleteLength: 1, maximumLength: 1024) { d, _, _, _ in
            if let d, !d.isEmpty { end(d) }
        }
        queue.asyncAfter(deadline: .now() + 1.2) {
            lock.lock(); let f = finished; lock.unlock()
            if f { return }
            c.send(content: Data("HEAD / HTTP/1.0\r\nHost: \(host)\r\n\r\n".utf8), completion: .contentProcessed { _ in })
            queue.asyncAfter(deadline: .now() + 1.5) { end(nil) }
        }
    }

    func scanPorts(host: String, ports: [UInt16], timeout: Double, banner: Bool) {
        start(total: ports.count)
        let h = host.trimmingCharacters(in: .whitespaces)
        let sem = DispatchSemaphore(value: 64)
        DispatchQueue.global().async {
            let group = DispatchGroup()
            for p in ports {
                if self.cancelled { break }
                sem.wait()
                group.enter()
                Scanner.probe(host: h, port: p, timeout: timeout, queue: self.q) { r in
                    let finish = { (row: ScanRow?) in
                        DispatchQueue.main.async {
                            self.done += 1
                            if let row { self.rows.append(row); self.rows.sort { $0.port < $1.port } }
                        }
                        sem.signal()
                        group.leave()
                    }
                    if case let .reachable(ms, c) = r {
                        if banner {
                            Scanner.grabBanner(c, host: h, port: Int(p), queue: self.q) { k, b in finish(ScanRow(host: h, port: Int(p), service: k, banner: b, ms: ms)) }
                        } else {
                            c.cancel()
                            finish(ScanRow(host: h, port: Int(p), service: Detect.wellKnown(Int(p), udp: false) ?? "", banner: "", ms: ms))
                        }
                    } else { finish(nil) }
                }
            }
            group.notify(queue: .main) { self.end("\(self.rows.count) منفذ مفتوح") }
        }
    }

    func discover(net: String, timeout: Double) {
        guard let hosts = Scanner.hosts(of: net) else { status = "اكتب الشبكة مثل 192.168.1.0/24 (لحد /22)"; return }
        start(total: hosts.count)
        let sem = DispatchSemaphore(value: 24)
        DispatchQueue.global().async {
            let group = DispatchGroup()
            for h in hosts {
                if self.cancelled { break }
                sem.wait()
                group.enter()
                let inner = DispatchGroup()
                let lock = NSLock()
                var alive = false, openPorts: [Int] = [], best = 0
                for p in Scanner.discoverPorts {
                    inner.enter()
                    Scanner.probe(host: h, port: p, timeout: timeout, queue: self.q) { r in
                        lock.lock()
                        switch r {
                        case .reachable(let ms, let c): alive = true; openPorts.append(Int(p)); best = best == 0 ? ms : min(best, ms); c.cancel()
                        case .refused(let ms): alive = true; best = best == 0 ? ms : min(best, ms)
                        case .silent: break
                        }
                        lock.unlock()
                        inner.leave()
                    }
                }
                inner.notify(queue: self.q) {
                    let row: ScanRow? = alive ? ScanRow(host: h, port: 0, service: "", banner: "", ms: best, ports: openPorts.sorted()) : nil
                    DispatchQueue.main.async {
                        self.done += 1
                        if let row { self.rows.append(row); self.rows.sort { Scanner.ipLess($0.host, $1.host) } }
                    }
                    sem.signal()
                    group.leave()
                }
            }
            group.notify(queue: .main) { self.end("\(self.rows.count) جهاز") }
        }
    }

    private func start(total: Int) {
        cancelled = false
        rows = []; done = 0; self.total = total
        running = true
        status = ""
    }

    private func end(_ s: String) {
        running = false
        status = (cancelled ? "انوقف: " : "خلص: ") + s
    }

    static func hosts(of text: String) -> [String]? {
        var t = text.trimmingCharacters(in: .whitespaces)
        if !t.contains("/") { t += "/24" }
        let parts = t.split(separator: "/")
        guard parts.count == 2, let bits = Int(parts[1]), bits >= 22, bits <= 32 else { return nil }
        let o = parts[0].split(separator: ".").compactMap { UInt32($0) }
        guard o.count == 4, o.allSatisfy({ $0 < 256 }) else { return nil }
        let ip = o[0] << 24 | o[1] << 16 | o[2] << 8 | o[3]
        let mask: UInt32 = bits == 0 ? 0 : ~UInt32(0) << UInt32(32 - bits)
        let base = ip & mask
        let size = 1 << (32 - bits)
        let range = size <= 2 ? 0..<size : 1..<(size - 1)
        return range.map { i in
            let v = base + UInt32(i)
            return "\(v >> 24).\(v >> 16 & 255).\(v >> 8 & 255).\(v & 255)"
        }
    }

    static func ipLess(_ a: String, _ b: String) -> Bool {
        let x = a.split(separator: ".").compactMap { Int($0) }, y = b.split(separator: ".").compactMap { Int($0) }
        return x.lexicographicallyPrecedes(y)
    }

    static func localNet() -> String {
        guard let ip = Detect.localIPs().first?.ip else { return "" }
        let o = ip.split(separator: ".")
        return o.count == 4 ? "\(o[0]).\(o[1]).\(o[2]).0/24" : ""
    }
}
