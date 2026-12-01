// Network Tools: أدوات شبكة بواجهة عربية بالمتصفح (على هذي الحاسبة بس).
//
//	المستمع: يستقبل على أي منافذ TCP و UDP ويسجّل كل شي يوصل حرفياً، ويكشف البروتوكول، ويرد حسب النمط.
//	فحص المنافذ، اكتشاف الأجهزة بالشبكة، والمرسل (TCP / UDP / TLS / HTTP مع التوقيت والشهادة).
//
// ما يرسل أي شي لبرّة الحاسبة غير اللي تطلبه أنت.
package main

import (
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

//go:embed index.html
var indexHTML []byte

const version = "2.1.0"

func main() {
	uiPort := flag.Int("ui", 7070, "منفذ الواجهة (على هذي الحاسبة بس)")
	noBrowser := flag.Bool("no-browser", false, "لا تفتح المتصفح")
	listen := flag.String("listen", "", "يبدي الاستماع وحده على هذي المنافذ (مثل 8081 أو 80,8000-8100)")
	udp := flag.Bool("udp", false, "مع -listen: UDP هم")
	mode := flag.String("mode", ModeSmart, "مع -listen: نمط الرد")
	flag.Parse()

	exe, _ := os.Executable()
	logDir := filepath.Join(filepath.Dir(exe), "logs")
	openLog(logDir)
	proxyDir(filepath.Join(filepath.Dir(exe), "ca"))

	if *listen != "" {
		ps, err := parsePorts(*listen)
		if err == nil {
			err = startListening(ListenCfg{Ports: ps, TCP: true, UDP: *udp, Mode: *mode})
		}
		if err != nil {
			fmt.Println("listen:", err)
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(indexHTML)
	})
	api(mux, "/api/state", func(r *http.Request) (any, error) {
		L.Lock()
		defer L.Unlock()
		store.Lock()
		path := store.path
		store.Unlock()
		last := ""
		if !L.lastSeen.IsZero() {
			last = L.lastSeen.Format("15:04:05")
		}
		PX.Lock()
		px := map[string]any{"running": PX.running, "cfg": PX.cfg, "hasCA": PX.ca != nil}
		PX.Unlock()
		return map[string]any{"running": L.running, "cfg": L.cfg, "okTCP": L.okTCP, "okUDP": L.okUDP, "failed": L.failed,
			"ips": localNets(), "log": path, "last": last, "version": version, "proxy": px}, nil
	})
	api(mux, "/api/listen", func(r *http.Request) (any, error) {
		var req struct {
			Ports  string `json:"ports"`
			TCP    bool   `json:"tcp"`
			UDP    bool   `json:"udp"`
			Mode   string `json:"mode"`
			Custom string `json:"custom"`
			Banner string `json:"banner"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			return nil, err
		}
		ps, err := parsePorts(req.Ports)
		if err != nil {
			return nil, err
		}
		return nil, startListening(ListenCfg{Ports: ps, TCP: req.TCP, UDP: req.UDP, Mode: req.Mode, Custom: req.Custom, Banner: req.Banner})
	})
	api(mux, "/api/stop", func(r *http.Request) (any, error) { stopListening(); return nil, nil })
	api(mux, "/api/clear", func(r *http.Request) (any, error) { clearStore(); return nil, nil })
	api(mux, "/api/entries", func(r *http.Request) (any, error) {
		since, _ := strconv.Atoi(r.URL.Query().Get("since"))
		return map[string]any{"entries": entriesSince(since, 1500), "sources": sourcesList()}, nil
	})
	api(mux, "/api/scan", func(r *http.Request) (any, error) {
		var req struct {
			Host    string `json:"host"`
			Ports   string `json:"ports"`
			Timeout int    `json:"timeout"`
			Banner  bool   `json:"banner"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			return nil, err
		}
		ports := commonPorts
		if strings.TrimSpace(req.Ports) != "" {
			var err error
			if ports, err = parsePortsMax(req.Ports, 65535); err != nil {
				return nil, err
			}
		}
		j, err := startPortScan(req.Host, ports, timeoutOf(req.Timeout, 800), req.Banner)
		if err != nil {
			return nil, err
		}
		return j.snapshot(), nil
	})
	api(mux, "/api/discover", func(r *http.Request) (any, error) {
		var req struct {
			Net     string `json:"net"`
			Timeout int    `json:"timeout"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			return nil, err
		}
		j, err := startDiscover(req.Net, nil, timeoutOf(req.Timeout, 600))
		if err != nil {
			return nil, err
		}
		return j.snapshot(), nil
	})
	api(mux, "/api/job", func(r *http.Request) (any, error) {
		id, _ := strconv.Atoi(r.URL.Query().Get("id"))
		j := getJob(id)
		if j == nil {
			return nil, fmt.Errorf("المهمة مو موجودة")
		}
		if r.URL.Query().Get("cancel") == "1" {
			j.cancel()
		}
		return j.snapshot(), nil
	})
	api(mux, "/api/send", func(r *http.Request) (any, error) {
		var req SendReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			return nil, err
		}
		return doSend(req), nil
	})
	api(mux, "/api/proxy/start", func(r *http.Request) (any, error) {
		var c ProxyCfg
		if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
			return nil, err
		}
		return nil, startProxy(c)
	})
	api(mux, "/api/proxy/stop", func(r *http.Request) (any, error) { stopProxy(); return nil, nil })
	api(mux, "/api/proxy/clear", func(r *http.Request) (any, error) { clearFlows(); return nil, nil })
	api(mux, "/api/proxy/flows", func(r *http.Request) (any, error) {
		since, _ := strconv.Atoi(r.URL.Query().Get("since"))
		return map[string]any{"flows": flowsSince(since)}, nil
	})
	api(mux, "/api/proxy/flow", func(r *http.Request) (any, error) {
		id, _ := strconv.Atoi(r.URL.Query().Get("id"))
		f := flowByID(id)
		if f == nil {
			return nil, fmt.Errorf("الطلب مو موجود")
		}
		return f, nil
	})
	mux.HandleFunc("/api/proxy/ca", func(w http.ResponseWriter, r *http.Request) {
		if err := loadCA(); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		crt, _ := caPaths()
		b, err := os.ReadFile(crt)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Header().Set("Content-Disposition", "attachment; filename=NetworkTools-CA.crt")
		w.Write(b)
	})
	mux.HandleFunc("/api/proxy/har", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", "attachment; filename=network-tools-"+time.Now().Format("2006-01-02_15-04-05")+".har")
		w.Write(harExport())
	})
	mux.HandleFunc("/api/export", func(w http.ResponseWriter, r *http.Request) {
		es := entriesSince(0, 0)
		stamp := time.Now().Format("2006-01-02_15-04-05")
		if r.URL.Query().Get("f") == "json" {
			w.Header().Set("Content-Disposition", "attachment; filename=net-log-"+stamp+".json")
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"entries": es, "sources": sourcesList()})
			return
		}
		w.Header().Set("Content-Disposition", "attachment; filename=net-log-"+stamp+".txt")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		for _, e := range es {
			w.Write([]byte(strings.ReplaceAll(formatEntry(e), "\n", "\r\n")))
		}
	})
	mux.HandleFunc("/api/openlogs", func(w http.ResponseWriter, r *http.Request) {
		openPath(logDir)
		w.Write([]byte("{}"))
	})

	ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(*uiPort))
	if err != nil {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			fmt.Println("cannot start UI:", err)
			time.Sleep(10 * time.Second)
			os.Exit(1)
		}
	}
	url := "http://" + ln.Addr().String() + "/"
	fmt.Println("Network Tools " + version)
	fmt.Println("Open: " + url)
	fmt.Println("Logs: " + logDir)
	fmt.Println("Keep this window open. Close it to stop.")
	if !*noBrowser {
		openPath(url)
	}
	srv := &http.Server{Handler: localOnly(mux), ReadHeaderTimeout: 10 * time.Second}
	srv.Serve(ln)
}

// localOnly: الواجهة للحاسبة نفسها بس، ونمنع المواقع الثانية تسوي طلبات عليها
func localOnly(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		if host != "127.0.0.1" && host != "localhost" {
			http.Error(w, "forbidden", 403)
			return
		}
		if o := r.Header.Get("Origin"); o != "" && !strings.HasPrefix(o, "http://127.0.0.1:") && !strings.HasPrefix(o, "http://localhost:") {
			http.Error(w, "forbidden", 403)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func api(mux *http.ServeMux, path string, fn func(*http.Request) (any, error)) {
	mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		if path != "/api/state" && path != "/api/entries" && path != "/api/job" && path != "/api/proxy/flows" && path != "/api/proxy/flow" && r.Method != http.MethodPost {
			http.Error(w, "POST only", 405)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		out, err := fn(r)
		if err != nil {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		if out == nil {
			out = map[string]bool{"ok": true}
		}
		json.NewEncoder(w).Encode(out)
	})
}

func timeoutOf(ms, def int) time.Duration {
	if ms <= 0 || ms > 10000 {
		ms = def
	}
	return time.Duration(ms) * time.Millisecond
}

func parsePortsMax(s string, max int) ([]int, error) {
	if strings.TrimSpace(s) == "all" || strings.TrimSpace(s) == "1-65535" {
		out := make([]int, 65535)
		for i := range out {
			out[i] = i + 1
		}
		return out, nil
	}
	// نفس parsePorts بدون حد الألف
	s = strings.NewReplacer("،", ",").Replace(s)
	var out []int
	seen := map[int]bool{}
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		ps, err := parsePorts(part)
		if err != nil && !strings.Contains(err.Error(), "1000") {
			return nil, err
		}
		if err != nil { // مدى كبير
			a, b, _ := strings.Cut(part, "-")
			lo, _ := strconv.Atoi(strings.TrimSpace(a))
			hi, _ := strconv.Atoi(strings.TrimSpace(b))
			ps = nil
			for p := lo; p <= hi && p <= 65535; p++ {
				ps = append(ps, p)
			}
		}
		for _, p := range ps {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	if len(out) == 0 || len(out) > max {
		return nil, fmt.Errorf("المنافذ غلط")
	}
	return out, nil
}

func openPath(p string) {
	switch runtime.GOOS {
	case "windows":
		exec.Command("rundll32", "url.dll,FileProtocolHandler", p).Start()
	case "darwin":
		exec.Command("open", p).Start()
	default:
		exec.Command("xdg-open", p).Start()
	}
}

func x509Pool(st tls.ConnectionState) *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range st.PeerCertificates[1:] {
		p.AddCert(c)
	}
	return p
}

func x509Opts(host string, inter *x509.CertPool) x509.VerifyOptions {
	if net.ParseIP(host) != nil {
		return x509.VerifyOptions{Intermediates: inter}
	}
	return x509.VerifyOptions{DNSName: host, Intermediates: inter}
}
