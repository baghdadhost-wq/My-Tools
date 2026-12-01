import SwiftUI
import UIKit

@main
struct PushSniffApp: App {
    @StateObject private var sniffer = Sniffer()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(sniffer)
                .environment(\.layoutDirection, .rightToLeft)
                .onAppear {
                    // للاختبار بالمحاكي: يبدي الاستماع وحده
                    let args = ProcessInfo.processInfo.arguments
                    if let i = args.firstIndex(of: "-autostart"), i + 1 < args.count, let ps = Sniffer.parsePorts(args[i + 1]) {
                        sniffer.start(ports: ps, udp: args.contains("-udp"), mode: .new)
                    }
                }
        }
    }
}

struct ContentView: View {
    @EnvironmentObject var sniffer: Sniffer
    @AppStorage("port") private var portText = "8081"
    @AppStorage("udp") private var udp = true
    @State private var portError = false
    @AppStorage("mode") private var modeRaw = ReplyMode.new.rawValue
    @State private var sharing: [Any]?
    @State private var onlyImportant = false
    @State private var copied = false

    var body: some View {
        NavigationView {
            VStack(spacing: 0) {
                controls
                Divider()
                logList
            }
            .navigationTitle("التقاط إشارة PUSH")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItemGroup(placement: .navigationBarTrailing) {
                    Button {
                        UIPasteboard.general.string = sniffer.allText
                        copied = true
                        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { copied = false }
                    } label: { Image(systemName: copied ? "checkmark" : "doc.on.doc") }
                        .accessibilityLabel("نسخ الكل")
                    Button {
                        if let u = sniffer.logURL { sharing = [u] } else { sharing = [sniffer.allText] }
                    } label: { Image(systemName: "square.and.arrow.up") }
                        .accessibilityLabel("مشاركة الملف")
                    Button(role: .destructive) { sniffer.clear() } label: { Image(systemName: "trash") }
                        .accessibilityLabel("مسح الشاشة")
                }
            }
            .sheet(isPresented: Binding(get: { sharing != nil }, set: { if !$0 { sharing = nil } })) {
                ShareSheet(items: sharing ?? [])
            }
        }
        .navigationViewStyle(.stack)
    }

    private var controls: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                Text("المنافذ")
                TextField("8081", text: $portText)
                    .keyboardType(.numbersAndPunctuation)
                    .textFieldStyle(.roundedBorder)
                    .disabled(sniffer.running)
                    .environment(\.layoutDirection, .leftToRight)
                Button(sniffer.running ? "إيقاف" : "ابدأ الاستماع") {
                    if sniffer.running {
                        sniffer.stop()
                    } else if let ps = Sniffer.parsePorts(portText) {
                        portError = false
                        hideKeyboard()
                        sniffer.start(ports: ps, udp: udp, mode: ReplyMode(rawValue: modeRaw) ?? .new)
                    } else {
                        portError = true
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(sniffer.running ? .red : .blue)
            }
            if portError {
                Text("اكتب منافذ صحيحة، مثل 8081 أو 80,4370,8000-8100 (لحد \(Sniffer.maxPorts) منفذ)").font(.footnote).foregroundColor(.red)
            }
            HStack(spacing: 14) {
                Toggle("UDP هم", isOn: $udp).fixedSize().disabled(sniffer.running)
                Picker("الرد", selection: $modeRaw) {
                    ForEach(ReplyMode.allCases) { Text($0.label).tag($0.rawValue) }
                }
                .pickerStyle(.menu)
                .disabled(sniffer.running)
                Spacer()
                Menu("أمثلة") {
                    Button("8081 فقط") { portText = "8081" }
                    Button("منافذ البصمة الشائعة") { portText = "80,443,4370,5005,7005,7788,8000,8080,8081,8088,8443,9090" }
                    Button("8000 إلى 8100") { portText = "8000-8100" }
                }
                .disabled(sniffer.running)
            }
            HStack(spacing: 6) {
                Circle().fill(sniffer.running ? Color.green : Color.gray).frame(width: 9, height: 9)
                Text(sniffer.status).font(.subheadline)
            }
            Text("اكتب بجهاز البصمة (اعدادات سيرفر السحابية): العنوان \(Sniffer.localIPs().first.map { String($0.split(separator: " ")[0]) } ?? "—") وواحد من المنافذ. يسجّل أي اتصال يوصل لهذي المنافذ حرفياً، حتى اللي ينفتح وما يرسل شي. خلي التطبيق مفتوح والشاشة شغالة.")
                .font(.footnote).foregroundColor(.secondary)
            if !sniffer.sources.isEmpty {
                Text("وصل من: " + sniffer.sources.sorted { $0.key < $1.key }.map { "\($0.key) (\($0.value))" }.joined(separator: "، "))
                    .font(.footnote.bold()).foregroundColor(.green)
            }
            Toggle("المهم بس (المصادر الجديدة والبصمات)", isOn: $onlyImportant).font(.footnote)
        }
        .padding()
    }

    private var logList: some View {
        let list = onlyImportant ? sniffer.entries.filter(\.important) : sniffer.entries
        return ScrollViewReader { proxy in
            List {
                if list.isEmpty {
                    Text(sniffer.running ? "ينتظر... أعد تشغيل جهاز البصمة وابصم مرة." : "اضغط «ابدأ الاستماع».")
                        .foregroundColor(.secondary)
                }
                ForEach(list) { e in
                    VStack(alignment: .leading, spacing: 4) {
                        Text(timeText(e.time) + "  " + e.title)
                            .font(.footnote.bold())
                            .foregroundColor(e.important ? .accentColor : .primary)
                        if !e.text.isEmpty {
                            Text(e.text)
                                .font(.system(.caption, design: .monospaced))
                                .textSelection(.enabled)
                                .environment(\.layoutDirection, .leftToRight)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                    .id(e.id)
                }
            }
            .listStyle(.plain)
            .onChange(of: sniffer.entries.count) { _ in
                if let last = list.last { withAnimation { proxy.scrollTo(last.id, anchor: .bottom) } }
            }
        }
    }

    private func timeText(_ d: Date) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "HH:mm:ss"
        return f.string(from: d)
    }

    private func hideKeyboard() {
        UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil)
    }
}

struct ShareSheet: UIViewControllerRepresentable {
    let items: [Any]
    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: items, applicationActivities: nil)
    }
    func updateUIViewController(_ vc: UIActivityViewController, context: Context) {}
}
