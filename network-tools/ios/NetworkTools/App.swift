import SwiftUI
import UIKit

@main
struct NetworkToolsApp: App {
    @StateObject private var listener = Listener()
    @StateObject private var scanner = Scanner()
    @StateObject private var discoverer = Scanner()
    @StateObject private var sender = Sender()
    @StateObject private var proxy = ProxyServer()

    var body: some Scene {
        WindowGroup {
            TabView {
                ListenerView().tabItem { Label("المستمع", systemImage: "antenna.radiowaves.left.and.right") }
                ScanView().tabItem { Label("المنافذ", systemImage: "door.left.hand.open") }
                DiscoverView().tabItem { Label("الأجهزة", systemImage: "network") }
                SendView().tabItem { Label("المرسل", systemImage: "paperplane") }
                ProxyView().tabItem { Label("البروكسي", systemImage: "arrow.left.arrow.right") }
            }
            .environmentObject(listener)
            .environmentObject(sender)
            .environmentObject(proxy)
            .environmentObject(ScanHolder(ports: scanner, discover: discoverer))
            .environment(\.layoutDirection, .rightToLeft)
            .onAppear {
                // للاختبار بالمحاكي: يبدي الاستماع وحده
                let args = ProcessInfo.processInfo.arguments
                if let i = args.firstIndex(of: "-autostart"), i + 1 < args.count, let ps = Detect.parsePorts(args[i + 1]) {
                    listener.start(ports: ps, tcp: true, udp: args.contains("-udp"), mode: .smart, custom: "", banner: "")
                }
                if let i = args.firstIndex(of: "-autoproxy"), i + 2 < args.count, let m = ProxyMode(rawValue: args[i + 1]), let port = UInt16(args[i + 2]) {
                    let target = i + 3 < args.count && !args[i + 3].hasPrefix("-") ? args[i + 3] : ""
                    _ = proxy.start(mode: m, port: port, target: target, insecure: false)
                    var ticks = 0
                    Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { t in // يكتب الحالة كل ثانيتين (للاختبار)
                        ticks += 1
                        if ticks > 90 { t.invalidate() }
                        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
                        let text = proxy.flows.map { "flow \($0.kind) \($0.method) \($0.url.isEmpty ? $0.host : $0.url) status=\($0.status) req=\($0.reqSize) res=\($0.resSize) done=\($0.done) proto=\($0.proto) err=\($0.error) body=\($0.reqBody.prefix(60)) resbody=\($0.resBody.prefix(60))" }.joined(separator: "\n") + "\n"
                        try? text.write(to: docs.appendingPathComponent("proxy-flows.txt"), atomically: true, encoding: .utf8)
                    }
                }
                if let i = args.firstIndex(of: "-autoscan"), i + 2 < args.count, let ps = Detect.parsePorts(args[i + 2]) {
                    scanner.scanPorts(host: args[i + 1], ports: ps, timeout: 1, banner: true)
                    DispatchQueue.main.asyncAfter(deadline: .now() + 8) {
                        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
                        let text = scanner.rows.map { "open \($0.port) \($0.service) \($0.banner)" }.joined(separator: "\n") + "\nstatus: \(scanner.status)\n"
                        try? text.write(to: docs.appendingPathComponent("scan-result.txt"), atomically: true, encoding: .utf8)
                    }
                }
            }
        }
    }
}

final class ScanHolder: ObservableObject {
    let ports: Scanner
    let discover: Scanner
    init(ports: Scanner, discover: Scanner) { self.ports = ports; self.discover = discover }
}

// MARK: - مكونات مشتركة

struct Mono: View {
    let text: String
    var body: some View {
        Text(text)
            .font(.system(.caption, design: .monospaced))
            .textSelection(.enabled)
            .environment(\.layoutDirection, .leftToRight)
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct LTRField: View {
    let title: String
    @Binding var text: String
    var keyboard: UIKeyboardType = .default
    var body: some View {
        TextField(title, text: $text)
            .keyboardType(keyboard)
            .textInputAutocapitalization(.never)
            .disableAutocorrection(true)
            .font(.system(.body, design: .monospaced))
            .environment(\.layoutDirection, .leftToRight)
    }
}

struct ShareSheet: UIViewControllerRepresentable {
    let items: [Any]
    func makeUIViewController(context: Context) -> UIActivityViewController { UIActivityViewController(activityItems: items, applicationActivities: nil) }
    func updateUIViewController(_ vc: UIActivityViewController, context: Context) {}
}

func hideKeyboard() {
    UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil)
}

func timeText(_ d: Date) -> String {
    let f = DateFormatter()
    f.locale = Locale(identifier: "en_US_POSIX")
    f.dateFormat = "HH:mm:ss"
    return f.string(from: d)
}

let eventNames = ["connect": "اتصال", "data": "بيانات", "reply": "رد", "close": "انسد", "udp": "UDP", "note": "ملاحظة", "error": "خطأ"]

// MARK: - المستمع

struct ListenerView: View {
    @EnvironmentObject var L: Listener
    @AppStorage("ports") private var portsText = "8081"
    @AppStorage("tcp") private var tcp = true
    @AppStorage("udp") private var udp = false
    @AppStorage("mode") private var modeRaw = ReplyMode.smart.rawValue
    @AppStorage("custom") private var custom = ""
    @AppStorage("banner") private var banner = ""
    @State private var portError = false
    @State private var filter = ""
    @State private var onlyImportant = false
    @State private var sharing: [Any]?
    @State private var copied = false

    var mode: ReplyMode { ReplyMode(rawValue: modeRaw) ?? .smart }

    var body: some View {
        NavigationView {
            List {
                Section {
                    LTRField(title: "8081 أو 80,443,8000-8100", text: $portsText, keyboard: .numbersAndPunctuation).disabled(L.running)
                    HStack {
                        Toggle("TCP", isOn: $tcp).fixedSize()
                        Spacer()
                        Toggle("UDP", isOn: $udp).fixedSize()
                    }.disabled(L.running)
                    Picker("الرد", selection: $modeRaw) {
                        ForEach(ReplyMode.allCases) { Text($0.label).tag($0.rawValue) }
                    }.disabled(L.running)
                    if mode.needsText { LTRField(title: "النص (يقبل \\r \\n \\xNN)", text: $custom).disabled(L.running) }
                    DisclosureGroup("خيارات متقدمة") {
                        LTRField(title: "ترحيب أول الاتصال (اختياري)", text: $banner).disabled(L.running)
                    }
                    Menu("أمثلة للمنافذ") {
                        Button("8081") { portsText = "8081" }
                        Button("ويب: 80,443,8080,8081,8443") { portsText = "80,443,8080,8081,8443" }
                        Button("شائعة") { portsText = "21,22,23,25,53,80,443,502,554,1883,4370,5000,7788,8000,8080,8081,8088,8443,9000,9100" }
                        Button("8000 إلى 8100") { portsText = "8000-8100" }
                    }.disabled(L.running)
                    Button(L.running ? "إيقاف" : "ابدأ الاستماع") {
                        if L.running { L.stop(); return }
                        guard let ps = Detect.parsePorts(portsText) else { portError = true; return }
                        portError = false
                        hideKeyboard()
                        L.start(ports: ps, tcp: tcp, udp: udp, mode: mode, custom: custom, banner: banner)
                    }
                    .font(.headline)
                    .foregroundColor(L.running ? .red : .accentColor)
                    if portError { Text("اكتب منافذ صحيحة (لحد 300)").foregroundColor(.red).font(.footnote) }
                } footer: {
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 6) {
                            Circle().fill(L.running ? Color.green : Color.gray).frame(width: 8, height: 8)
                            Text(L.status)
                        }
                        Text("عنوان الآيفون: " + (Detect.localIPs().map { $0.ip }.joined(separator: "  ").isEmpty ? "—" : Detect.localIPs().map { $0.ip }.joined(separator: "  ")) +
                             ". خلي التطبيق مفتوح والشاشة شغالة.")
                    }
                }

                if !L.sources.isEmpty {
                    Section("المصادر") {
                        ForEach(L.sources.values.sorted { $0.last > $1.last }) { s in
                            VStack(alignment: .leading, spacing: 3) {
                                HStack {
                                    Mono(text: s.ip).font(.headline)
                                    Spacer()
                                    Text(timeText(s.last)).font(.caption).foregroundColor(.secondary)
                                }
                                Text("اتصالات \(s.conns) · رسائل \(s.msgs) · \(s.bytes) بايت").font(.caption)
                                Text((s.ports.sorted() + s.kinds.sorted()).joined(separator: "  ")).font(.caption2).foregroundColor(.secondary)
                                if !s.serial.isEmpty { Text("SN \(s.serial)").font(.caption2).foregroundColor(.secondary) }
                            }
                            .onTapGesture { filter = s.ip }
                        }
                    }
                }

                Section {
                    TextField("بحث: عنوان، منفذ، بروتوكول، أو كلمة", text: $filter)
                    Toggle("المهم بس", isOn: $onlyImportant)
                    let list = filtered
                    if list.isEmpty {
                        Text(L.entries.isEmpty ? "ما وصل شي بعد." : "ما أكو شي يطابق البحث.").foregroundColor(.secondary)
                    }
                    ForEach(list.suffix(400).reversed()) { e in EntryRow(e: e) }
                } header: {
                    Text("السجل (\(L.entries.count))")
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("المستمع")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItemGroup(placement: .navigationBarTrailing) {
                    Button { UIPasteboard.general.string = L.allText; copied = true; DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { copied = false } }
                        label: { Image(systemName: copied ? "checkmark" : "doc.on.doc") }.accessibilityLabel("نسخ الكل")
                    Button { sharing = L.logURL.map { [$0] } ?? [L.allText] } label: { Image(systemName: "square.and.arrow.up") }.accessibilityLabel("مشاركة السجل")
                    Button(role: .destructive) { L.clear() } label: { Image(systemName: "trash") }.accessibilityLabel("مسح الشاشة")
                }
            }
            .sheet(isPresented: Binding(get: { sharing != nil }, set: { if !$0 { sharing = nil } })) { ShareSheet(items: sharing ?? []) }
        }
        .navigationViewStyle(.stack)
    }

    var filtered: [LogEntry] {
        let q = filter.trimmingCharacters(in: .whitespaces).lowercased()
        return L.entries.filter { e in
            (!onlyImportant || e.strong) && (q.isEmpty || [e.src, e.proto, "\(e.port)", e.kind, e.info, e.text, e.event].joined(separator: " ").lowercased().contains(q))
        }
    }
}

struct EntryRow: View {
    let e: LogEntry
    @State private var showHex = false
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 6) {
                Text(timeText(e.time)).font(.caption.monospacedDigit()).foregroundColor(.secondary)
                Text(eventNames[e.event] ?? e.event).font(.caption.bold()).foregroundColor(color)
                if !e.proto.isEmpty { Text("\(e.proto) \(e.port)").font(.caption).foregroundColor(.secondary) }
                if !e.kind.isEmpty { Text(e.kind).font(.caption.bold()).foregroundColor(.accentColor) }
                if e.bytes > 0 { Text("\(e.bytes) بايت").font(.caption2).foregroundColor(.secondary) }
            }
            if !e.src.isEmpty { Mono(text: e.src + (e.conn > 0 ? "  #\(e.conn)" : "")) }
            if !e.info.isEmpty { Text(e.info).font(.footnote).fontWeight(e.strong ? .semibold : .regular) }
            if !e.text.isEmpty { Mono(text: e.text).padding(6).background(Color(.secondarySystemBackground)).cornerRadius(4) }
            if !e.hex.isEmpty {
                Button(showHex ? "إخفاء hex" : "عرض hex") { showHex.toggle() }.font(.caption)
                if showHex { Mono(text: e.hex).padding(6).background(Color(.secondarySystemBackground)).cornerRadius(4) }
            }
        }
        .padding(.vertical, 2)
    }
    var color: Color {
        switch e.event {
        case "data", "udp": return .green
        case "connect": return .blue
        case "reply": return .purple
        case "error": return .red
        case "note": return .orange
        default: return .secondary
        }
    }
}

// MARK: - فحص المنافذ

struct ScanView: View {
    @EnvironmentObject var holder: ScanHolder
    var body: some View { ScanBody(S: holder.ports) }
}

struct ScanBody: View {
    @ObservedObject var S: Scanner
    @AppStorage("scanHost") private var host = ""
    @AppStorage("scanPorts") private var ports = ""
    @State private var timeout = 0.8
    @State private var banner = true
    @State private var err = ""

    var body: some View {
        NavigationView {
            List {
                Section {
                    LTRField(title: "العنوان (192.168.1.10)", text: $host, keyboard: .numbersAndPunctuation)
                    LTRField(title: "المنافذ (فارغ = الشائعة)", text: $ports, keyboard: .numbersAndPunctuation)
                    HStack {
                        Button("الشائعة") { ports = "" }.buttonStyle(.bordered)
                        Button("1–1024") { ports = "1-1024" }.buttonStyle(.bordered)
                        Button("1–10000") { ports = "1-10000" }.buttonStyle(.bordered)
                    }
                    Stepper("المهلة: \(Int(timeout * 1000)) ملي ثانية", value: $timeout, in: 0.2...5, step: 0.2)
                    Toggle("اقرا ترحيب الخدمة", isOn: $banner)
                    Button(S.running ? "إيقاف" : "افحص") {
                        if S.running { S.cancel(); return }
                        hideKeyboard()
                        let list: [UInt16]? = ports.trimmingCharacters(in: .whitespaces).isEmpty ? Scanner.common : Detect.parsePorts(ports, max: 10000)
                        guard let l = list, !host.trimmingCharacters(in: .whitespaces).isEmpty else { err = "اكتب العنوان والمنافذ (لحد 10000)"; return }
                        err = ""
                        S.scanPorts(host: host, ports: l, timeout: timeout, banner: banner)
                    }.font(.headline).foregroundColor(S.running ? .red : .accentColor)
                    if !err.isEmpty { Text(err).foregroundColor(.red).font(.footnote) }
                } footer: {
                    VStack(alignment: .leading) {
                        if S.total > 0 { ProgressView(value: Double(S.done), total: Double(S.total)) }
                        Text(S.running ? "جارِ الفحص: \(S.done) من \(S.total)" : S.status)
                    }
                }
                Section("المنافذ المفتوحة") {
                    if S.rows.isEmpty { Text(S.running ? "ينتظر..." : "ما أكو نتائج بعد.").foregroundColor(.secondary) }
                    ForEach(S.rows) { r in
                        VStack(alignment: .leading, spacing: 3) {
                            HStack {
                                Mono(text: "\(r.port)").font(.headline)
                                Text(r.service.isEmpty ? "—" : r.service).font(.subheadline.bold()).foregroundColor(.accentColor)
                                Spacer()
                                Text(r.ms > 0 ? "\(r.ms) ms" : "<1 ms").font(.caption).foregroundColor(.secondary)
                            }
                            if !r.banner.isEmpty { Mono(text: r.banner) }
                        }
                    }
                }
            }
            .navigationTitle("فحص المنافذ")
            .navigationBarTitleDisplayMode(.inline)
        }
        .navigationViewStyle(.stack)
    }
}

// MARK: - اكتشاف الأجهزة

struct DiscoverView: View {
    @EnvironmentObject var holder: ScanHolder
    var body: some View { DiscoverBody(S: holder.discover) }
}

struct DiscoverBody: View {
    @ObservedObject var S: Scanner
    @AppStorage("discoverNet") private var net = ""
    @State private var timeout = 0.6
    @State private var err = ""

    var body: some View {
        NavigationView {
            List {
                Section {
                    LTRField(title: "الشبكة (192.168.1.0/24)", text: $net, keyboard: .numbersAndPunctuation)
                    Button("شبكة الآيفون: \(Scanner.localNet())") { net = Scanner.localNet() }.disabled(Scanner.localNet().isEmpty)
                    Stepper("المهلة: \(Int(timeout * 1000)) ملي ثانية", value: $timeout, in: 0.2...3, step: 0.2)
                    Button(S.running ? "إيقاف" : "اكتشف") {
                        if S.running { S.cancel(); return }
                        hideKeyboard()
                        if net.isEmpty { net = Scanner.localNet() }
                        S.discover(net: net, timeout: timeout)
                    }.font(.headline).foregroundColor(S.running ? .red : .accentColor)
                } footer: {
                    VStack(alignment: .leading) {
                        if S.total > 0 { ProgressView(value: Double(S.done), total: Double(S.total)) }
                        Text(S.running ? "جارِ الفحص: \(S.done) من \(S.total)" : (S.status.isEmpty ? "يجرب كل عنوان على منافذ شائعة. الجهاز ينحسب موجود إذا قبل الاتصال أو رفضه. اللي يسكت تماماً ما يطلع." : S.status))
                    }
                }
                Section("الأجهزة") {
                    if S.rows.isEmpty { Text(S.running ? "ينتظر..." : "ما أكو نتائج بعد.").foregroundColor(.secondary) }
                    ForEach(S.rows) { r in
                        VStack(alignment: .leading, spacing: 3) {
                            HStack {
                                Mono(text: r.host).font(.headline)
                                Spacer()
                                Text("\(r.ms) ms").font(.caption).foregroundColor(.secondary)
                            }
                            Text(r.ports.isEmpty ? "ما أكو منافذ مفتوحة من الشائعة (بس الجهاز موجود)" : "مفتوح: " + r.ports.map(String.init).joined(separator: ", "))
                                .font(.caption).foregroundColor(.secondary)
                        }
                        .contextMenu { Button("انسخ العنوان") { UIPasteboard.general.string = r.host } }
                    }
                }
            }
            .navigationTitle("اكتشاف الأجهزة")
            .navigationBarTitleDisplayMode(.inline)
        }
        .navigationViewStyle(.stack)
    }
}

// MARK: - المرسل

struct SendView: View {
    @EnvironmentObject var X: Sender
    @AppStorage("sendProto") private var protoRaw = SendProto.tcp.rawValue
    @AppStorage("sendHost") private var host = ""
    @AppStorage("sendPort") private var port = "80"
    @AppStorage("sendPayload") private var payload = ""
    @AppStorage("sendURL") private var url = ""
    @AppStorage("sendMethod") private var method = "GET"
    @AppStorage("sendHeaders") private var headers = ""
    @State private var body_ = ""
    @State private var hex = false
    @State private var insecure = false
    @State private var wait = 3.0

    var proto: SendProto { SendProto(rawValue: protoRaw) ?? .tcp }

    var body: some View {
        NavigationView {
            List {
                Section {
                    Picker("النوع", selection: $protoRaw) { ForEach(SendProto.allCases) { Text($0.label).tag($0.rawValue) } }.pickerStyle(.segmented)
                    if proto == .http {
                        Picker("الطريقة", selection: $method) { ForEach(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"], id: \.self) { Text($0) } }
                        LTRField(title: "http://192.168.1.10:8081/path", text: $url, keyboard: .URL)
                        VStack(alignment: .leading) { Text("الرؤوس (كل سطر Key: Value)").font(.caption); TextEditor(text: $headers).font(.system(.caption, design: .monospaced)).frame(minHeight: 60).environment(\.layoutDirection, .leftToRight) }
                        VStack(alignment: .leading) { Text("الجسم").font(.caption); TextEditor(text: $body_).font(.system(.caption, design: .monospaced)).frame(minHeight: 60).environment(\.layoutDirection, .leftToRight) }
                        Toggle("اقبل الشهادات غير الموثوقة", isOn: $insecure)
                    } else {
                        LTRField(title: "العنوان", text: $host, keyboard: .URL)
                        LTRField(title: "المنفذ", text: $port, keyboard: .numberPad)
                        VStack(alignment: .leading) { Text("البيانات (\\r \\n \\xNN)").font(.caption); TextEditor(text: $payload).font(.system(.caption, design: .monospaced)).frame(minHeight: 70).environment(\.layoutDirection, .leftToRight) }
                        Toggle("مكتوبة hex", isOn: $hex)
                    }
                    Stepper("انتظار الرد: \(Int(wait)) ثانية", value: $wait, in: 1...30)
                    Button(X.busy ? "جارِ الإرسال..." : "أرسل") {
                        hideKeyboard()
                        if proto == .http {
                            X.sendHTTP(method: method, url: url, headers: headers, body: body_, insecure: insecure, wait: wait)
                        } else {
                            X.sendRaw(proto: proto, host: host, port: UInt16(port) ?? 0, text: payload, hex: hex, wait: wait)
                        }
                    }.font(.headline).disabled(X.busy)
                }
                if let r = X.result {
                    if !r.error.isEmpty { Section { Text(r.error).foregroundColor(.red) } }
                    if !r.steps.isEmpty { Section("المراحل") { ForEach(Array(r.steps.enumerated()), id: \.offset) { Text($0.element).font(.footnote) } } }
                    if !r.status.isEmpty { Section("الحالة") { Mono(text: r.status).font(.headline) } }
                    if !r.cert.isEmpty {
                        Section("الشهادة") { ForEach(Array(r.cert.enumerated()), id: \.offset) { item in VStack(alignment: .leading) { Text(item.element.0).font(.caption).foregroundColor(.secondary); Text(item.element.1).font(.footnote) } } }
                    }
                    if !r.headers.isEmpty {
                        Section("رؤوس الرد") { ForEach(Array(r.headers.enumerated()), id: \.offset) { h in Mono(text: "\(h.element.0): \(h.element.1)") } }
                    }
                    if r.got > 0 {
                        Section("الرد \(r.kind) — \(r.got) بايت") {
                            Mono(text: r.text)
                            if !r.hex.isEmpty { DisclosureGroup("hex") { Mono(text: r.hex) } }
                        }
                    }
                }
            }
            .navigationTitle("المرسل")
            .navigationBarTitleDisplayMode(.inline)
        }
        .navigationViewStyle(.stack)
    }
}

// MARK: - البروكسي

struct ProxyView: View {
    @EnvironmentObject var P: ProxyServer
    @AppStorage("pxMode") private var modeRaw = ProxyMode.forward.rawValue
    @AppStorage("pxPort") private var port = "8888"
    @AppStorage("pxTarget") private var target = ""
    @State private var insecure = false
    @State private var err = ""
    @State private var filter = ""

    var mode: ProxyMode { ProxyMode(rawValue: modeRaw) ?? .forward }
    var ip: String { Detect.localIPs().first?.ip ?? "عنوان الآيفون" }

    var body: some View {
        NavigationView {
            List {
                Section {
                    Picker("النوع", selection: $modeRaw) { ForEach(ProxyMode.allCases) { Text($0.label).tag($0.rawValue) } }
                        .pickerStyle(.segmented).disabled(P.running)
                    LTRField(title: "منفذ الآيفون", text: $port, keyboard: .numberPad).disabled(P.running)
                    if mode != .forward {
                        LTRField(title: mode == .reverse ? "http://192.168.1.10:8081" : "192.168.1.10:4370", text: $target, keyboard: .URL).disabled(P.running)
                    }
                    if mode != .relay { Toggle("اقبل شهادة الخادم غير الموثوقة", isOn: $insecure).disabled(P.running) }
                    Button(P.running ? "إيقاف" : "شغّل البروكسي") {
                        if P.running { P.stop(); return }
                        hideKeyboard()
                        err = P.start(mode: mode, port: UInt16(port) ?? 0, target: target, insecure: insecure) ?? ""
                    }.font(.headline).foregroundColor(P.running ? .red : .accentColor)
                    if !err.isEmpty { Text(err).foregroundColor(.red).font(.footnote) }
                } footer: {
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 6) { Circle().fill(P.running ? Color.green : Color.gray).frame(width: 8, height: 8); Text(P.status) }
                        Text(help)
                    }
                }
                Section {
                    TextField("بحث: موقع، مسار، حالة", text: $filter)
                    let list = P.flows.filter { f in
                        let q = filter.trimmingCharacters(in: .whitespaces).lowercased()
                        return q.isEmpty || [f.host, f.path, f.method, "\(f.status)", f.client, f.kind, f.error].joined(separator: " ").lowercased().contains(q)
                    }
                    if list.isEmpty { Text(P.flows.isEmpty ? "الطلبات اللي تمر من البروكسي تطلع هنا." : "ما أكو شي يطابق البحث.").foregroundColor(.secondary) }
                    ForEach(list.suffix(300).reversed()) { f in
                        NavigationLink(destination: FlowDetail(f: f)) { FlowRow(f: f) }
                    }
                } header: {
                    HStack {
                        Text("الطلبات (\(P.flows.count))")
                        Spacer()
                        Button("مسح") { P.clear() }.font(.caption)
                    }
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("البروكسي")
            .navigationBarTitleDisplayMode(.inline)
        }
        .navigationViewStyle(.stack)
    }

    var help: String {
        switch mode {
        case .forward: return "بالجهاز الثاني: إعدادات الشبكة ← البروكسي ← يدوي، العنوان \(ip) والمنفذ \(port). طلبات HTTP تنسجل كاملة، و HTTPS يمر كنفق (الموقع والحجم بس). خلي التطبيق مفتوح والشاشة شغالة."
        case .reverse: return "بالجهاز اكتب \(ip) والمنفذ \(port) بدل عنوان الخادم. الآيفون يوصل كل طلب للخادم الحقيقي ويرجّع رده، ويسجّل الاتجاهين."
        case .relay: return "بالجهاز اكتب \(ip) والمنفذ \(port) بدل الخادم. كل بايت يروح للخادم الحقيقي ويرجع، وينسجل بالاتجاهين (لأي بروتوكول)."
        }
    }
}

struct FlowRow: View {
    @ObservedObject var f: PFlow
    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 6) {
                Text(timeText(f.time)).font(.caption.monospacedDigit()).foregroundColor(.secondary)
                Text(["http": "HTTP", "https": "HTTPS", "tunnel": "نفق", "relay": "تمرير"][f.kind] ?? f.kind).font(.caption.bold()).foregroundColor(.accentColor)
                if !f.proto.isEmpty { Text(f.proto).font(.caption).foregroundColor(.secondary) }
                Spacer()
                if !f.error.isEmpty { Text("خطأ").font(.caption.bold()).foregroundColor(.red) }
                else if !f.done { ProgressView().scaleEffect(0.6) }
                else if f.status > 0 { Text("\(f.status)").font(.caption.bold()).foregroundColor(f.status >= 400 ? .red : .green) }
            }
            Mono(text: (f.method.isEmpty ? "" : f.method + " ") + f.host + f.path).lineLimit(2)
            Text("↑\(f.reqSize) ↓\(f.resSize) بايت" + (f.done ? " · \(f.ms) ms" : "")).font(.caption2).foregroundColor(.secondary)
        }
    }
}

struct FlowDetail: View {
    @ObservedObject var f: PFlow
    var body: some View {
        List {
            Section {
                Mono(text: (f.method.isEmpty ? "" : f.method + " ") + (f.url.isEmpty ? f.host : f.url))
                Text("من \(f.client)").font(.footnote)
                if f.status > 0 { Text("الحالة \(f.status)").font(.footnote.bold()) }
                Text("↑ \(f.reqSize)  ↓ \(f.resSize) بايت · \(f.ms) ms").font(.footnote)
                if !f.error.isEmpty { Text(f.error).foregroundColor(.red).font(.footnote) }
            }
            if f.kind == "relay" {
                Section("المحادثة") {
                    if f.chunks.isEmpty { Text("ما انرسل شي.").foregroundColor(.secondary) }
                    ForEach(f.chunks) { c in
                        VStack(alignment: .leading, spacing: 3) {
                            Text((c.up ? "الجهاز ← الخادم" : "الخادم ← الجهاز") + " · \(c.n) بايت · " + timeText(c.time)).font(.caption.bold()).foregroundColor(c.up ? .blue : .green)
                            Mono(text: c.text)
                            if !c.hex.isEmpty { DisclosureGroup("hex") { Mono(text: c.hex) } }
                        }
                    }
                }
            } else {
                Section("رؤوس الطلب") { ForEach(Array(f.reqHeaders.enumerated()), id: \.offset) { h in Mono(text: "\(h.element.0): \(h.element.1)") } }
                if !f.reqBody.isEmpty { Section("جسم الطلب") { Mono(text: f.reqBody); if !f.reqHex.isEmpty { DisclosureGroup("hex") { Mono(text: f.reqHex) } } } }
                if !f.resHeaders.isEmpty { Section("رؤوس الرد") { ForEach(Array(f.resHeaders.enumerated()), id: \.offset) { h in Mono(text: "\(h.element.0): \(h.element.1)") } } }
                if !f.resBody.isEmpty { Section("جسم الرد") { Mono(text: f.resBody); if !f.resHex.isEmpty { DisclosureGroup("hex") { Mono(text: f.resHex) } } } }
            }
        }
        .navigationTitle(f.host)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            Button { UIPasteboard.general.string = summary } label: { Image(systemName: "doc.on.doc") }.accessibilityLabel("نسخ")
        }
    }
    var summary: String {
        var s = "\(f.method) \(f.url.isEmpty ? f.host : f.url)\n" + f.reqHeaders.map { "\($0.0): \($0.1)" }.joined(separator: "\n")
        if !f.reqBody.isEmpty { s += "\n\n" + f.reqBody }
        s += "\n\n--- \(f.status)\n" + f.resHeaders.map { "\($0.0): \($0.1)" }.joined(separator: "\n")
        if !f.resBody.isEmpty { s += "\n\n" + f.resBody }
        for c in f.chunks { s += "\n\n[\(c.up ? "up" : "down") \(c.n)]\n" + c.text }
        return s
    }
}
