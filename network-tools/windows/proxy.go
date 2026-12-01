package main

// البروكسي: ثلاث طرق
//   forward: بروكسي HTTP/HTTPS عادي (تضبطه بإعدادات الجهاز أو المتصفح). HTTPS يمر كنفق، أو ينفك إذا فعّلت فك HTTPS
//            (الأداة تصدر شهادة لكل موقع موقّعة من شهادة CA خاصة بيها، تنصّبها أنت على أجهزتك).
//   reverse: وسيط HTTP: الجهاز يرسل للأداة كأنها الخادم، والأداة توصل الطلب للخادم الحقيقي (Target) وترجع رده.
//   relay:   تمرير TCP لأي بروتوكول: كل اللي يوصل يروح لـ Target، والكلام بالاتجاهين ينسجل.

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ProxyCfg struct {
	Mode     string `json:"mode"` // forward | reverse | relay
	Port     int    `json:"port"`
	Target   string `json:"target"`   // reverse: http://host:port ، relay: host:port
	MITM     bool   `json:"mitm"`     // forward: فك HTTPS
	Insecure bool   `json:"insecure"` // يقبل شهادة غير موثوقة من الخادم الحقيقي
}

type Chunk struct {
	Dir  string `json:"dir"` // up (من العميل للخادم) | down
	T    string `json:"t"`
	N    int    `json:"n"`
	Text string `json:"text"`
	Hex  string `json:"hex,omitempty"`
}

type Flow struct {
	ID         int               `json:"id"`
	T          string            `json:"t"`
	Kind       string            `json:"kind"` // http | https | tunnel | relay
	Client     string            `json:"client"`
	Method     string            `json:"method,omitempty"`
	URL        string            `json:"url,omitempty"`
	Host       string            `json:"host"`
	Path       string            `json:"path,omitempty"`
	Status     int               `json:"status,omitempty"`
	StatusText string            `json:"statusText,omitempty"`
	ReqHeaders map[string]string `json:"reqHeaders,omitempty"`
	ReqBody    string            `json:"reqBody,omitempty"`
	ReqHex     string            `json:"reqHex,omitempty"`
	ReqSize    int               `json:"reqSize"`
	ResHeaders map[string]string `json:"resHeaders,omitempty"`
	ResBody    string            `json:"resBody,omitempty"`
	ResHex     string            `json:"resHex,omitempty"`
	ResSize    int               `json:"resSize"`
	Ms         int               `json:"ms"`
	Error      string            `json:"error,omitempty"`
	Kinds      string            `json:"proto,omitempty"` // البروتوكول المكتشف (للتمرير)
	Chunks     []Chunk           `json:"chunks,omitempty"`
	Done       bool              `json:"done"`
	reqHdrList [][2]string
	resHdrList [][2]string
	started    time.Time
}

const bodyCap = 1 << 20 // نسجل لحد 1MB من كل جسم

var PX = struct {
	sync.Mutex
	cfg     ProxyCfg
	running bool
	ln      net.Listener
	srv     *http.Server
	seq     int
	flows   []*Flow
	ca      *tls.Certificate
	caCert  *x509.Certificate
	certs   map[string]*tls.Certificate
	dir     string
	lastErr string
	conns   map[net.Conn]bool // الاتصالات المسحوبة (أنفاق، فك HTTPS، تمرير) حتى تنسد ويا الإيقاف
}{certs: map[string]*tls.Certificate{}, conns: map[net.Conn]bool{}}

func track(c net.Conn) {
	PX.Lock()
	PX.conns[c] = true
	PX.Unlock()
}

func untrack(c net.Conn) {
	PX.Lock()
	delete(PX.conns, c)
	PX.Unlock()
}

func proxyDir(d string) { PX.Lock(); PX.dir = d; PX.Unlock() }

func newFlow(kind, client string) *Flow {
	PX.Lock()
	defer PX.Unlock()
	PX.seq++
	f := &Flow{ID: PX.seq, T: now(), Kind: kind, Client: client, started: time.Now()}
	PX.flows = append(PX.flows, f)
	if len(PX.flows) > 2000 {
		PX.flows = PX.flows[len(PX.flows)-2000:]
	}
	return f
}

// كل التعديل على Flow يصير تحت قفل PX
func updFlow(f *Flow, fn func(f *Flow)) {
	PX.Lock()
	fn(f)
	PX.Unlock()
}

func flowSummary(f *Flow) map[string]any {
	return map[string]any{"id": f.ID, "t": f.T, "kind": f.Kind, "client": f.Client, "method": f.Method, "host": f.Host, "path": f.Path,
		"status": f.Status, "reqSize": f.ReqSize, "resSize": f.ResSize, "ms": f.Ms, "error": f.Error, "done": f.Done, "proto": f.Kinds}
}

func flowsSince(id int) []map[string]any {
	PX.Lock()
	defer PX.Unlock()
	var out []map[string]any
	for _, f := range PX.flows {
		if f.ID > id || !f.Done {
			out = append(out, flowSummary(f))
		}
	}
	return out
}

func flowByID(id int) *Flow {
	PX.Lock()
	defer PX.Unlock()
	for _, f := range PX.flows {
		if f.ID == id {
			c := *f
			c.Chunks = append([]Chunk(nil), f.Chunks...)
			return &c
		}
	}
	return nil
}

func clearFlows() {
	PX.Lock()
	PX.flows = nil
	PX.Unlock()
}

// ---------- تشغيل وإيقاف ----------

func startProxy(c ProxyCfg) error {
	stopProxy()
	switch c.Mode {
	case "forward":
	case "reverse":
		u, err := url.Parse(strings.TrimSpace(c.Target))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("اكتب الخادم الحقيقي مثل http://192.168.1.10:8081")
		}
		c.Target = strings.TrimRight(u.String(), "/")
	case "relay":
		h, p, err := net.SplitHostPort(strings.TrimSpace(c.Target))
		if err != nil || h == "" || p == "" {
			return errors.New("اكتب الخادم الحقيقي مثل 192.168.1.10:4370")
		}
		c.Target = net.JoinHostPort(h, p)
	default:
		return errors.New("اختار نوع البروكسي")
	}
	if c.Port < 1 || c.Port > 65535 {
		return errors.New("المنفذ غلط")
	}
	if c.MITM && c.Mode == "forward" {
		if err := loadCA(); err != nil {
			return fmt.Errorf("شهادة CA: %v", err)
		}
	}
	ln, err := net.Listen("tcp", ":"+strconv.Itoa(c.Port))
	if err != nil {
		return fmt.Errorf("ما انفتح المنفذ %d: %s", c.Port, shortErr(err))
	}
	PX.Lock()
	PX.cfg, PX.running, PX.ln, PX.lastErr = c, true, ln, ""
	PX.Unlock()
	if c.Mode == "relay" {
		go relayLoop(ln, c)
	} else {
		srv := &http.Server{Handler: http.HandlerFunc(proxyHandler), ReadHeaderTimeout: 30 * time.Second,
			ErrorLog: nil, ConnContext: func(ctx context.Context, cn net.Conn) context.Context { return ctx }}
		PX.Lock()
		PX.srv = srv
		PX.Unlock()
		go srv.Serve(ln)
	}
	return nil
}

func stopProxy() {
	PX.Lock()
	defer PX.Unlock()
	if PX.srv != nil {
		PX.srv.Close()
		PX.srv = nil
	}
	if PX.ln != nil {
		PX.ln.Close()
		PX.ln = nil
	}
	for c := range PX.conns {
		c.Close()
	}
	PX.conns = map[net.Conn]bool{}
	PX.running = false
}

// ---------- HTTP (forward و reverse) ----------

var hopHeaders = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

func upstreamTransport(insecure bool) *http.Transport {
	return &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{InsecureSkipVerify: insecure}, DisableCompression: true,
		MaxIdleConnsPerHost: 8, IdleConnTimeout: 60 * time.Second, ResponseHeaderTimeout: 60 * time.Second,
		DialContext: (&net.Dialer{Timeout: 10 * time.Second}).DialContext}
}

var transports = struct {
	sync.Mutex
	m map[bool]*http.Transport
}{m: map[bool]*http.Transport{}}

func transportFor(insecure bool) *http.Transport {
	transports.Lock()
	defer transports.Unlock()
	t := transports.m[insecure]
	if t == nil {
		t = upstreamTransport(insecure)
		transports.m[insecure] = t
	}
	return t
}

func proxyHandler(w http.ResponseWriter, r *http.Request) {
	PX.Lock()
	cfg := PX.cfg
	PX.Unlock()
	if r.Method == http.MethodConnect {
		if cfg.Mode != "forward" {
			http.Error(w, "CONNECT is only for forward proxy mode", http.StatusMethodNotAllowed)
			return
		}
		handleConnect(w, r, cfg)
		return
	}
	var target *url.URL
	switch {
	case r.URL.IsAbs(): // بروكسي عادي: الرابط كامل
		target = r.URL
	case cfg.Mode == "reverse":
		base, _ := url.Parse(cfg.Target)
		target = &url.URL{Scheme: base.Scheme, Host: base.Host, Path: singleSlash(base.Path, r.URL.Path), RawQuery: r.URL.RawQuery}
	case r.URL.Path == "/ca.crt" || r.URL.Path == "/ca":
		// الجهاز اللي تريد تفك HTTPS مالته يفتح http://عنوان-الحاسبة:المنفذ/ca.crt وينصّب الشهادة
		if err := loadCA(); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		crt, _ := caPaths()
		b, _ := os.ReadFile(crt)
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Header().Set("Content-Disposition", "attachment; filename=NetworkTools-CA.crt")
		w.Write(b)
		return
	default:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(`<!doctype html><html dir="rtl" lang="ar"><meta charset="utf-8"><meta name="viewport" content="width=device-width">` +
			`<body style="font:17px system-ui;padding:24px;line-height:1.7"><h2>هذا بروكسي أدوات الشبكة</h2>` +
			`<p>اضبط الجهاز يستخدمه كبروكسي (هذا العنوان والمنفذ)، أو اختار نوع «وسيط HTTP» بالأداة.</p>` +
			`<p>حتى تفك HTTPS: <a href="/ca.crt">نزّل شهادة الأداة</a> ونصّبها على هذا الجهاز.</p></body></html>`))
		return
	}
	kind := "http"
	if target.Scheme == "https" {
		kind = "https"
	}
	forwardHTTP(w, r, target, kind, cfg.Insecure)
}

func singleSlash(a, b string) string {
	switch {
	case strings.HasSuffix(a, "/") && strings.HasPrefix(b, "/"):
		return a + b[1:]
	case !strings.HasSuffix(a, "/") && !strings.HasPrefix(b, "/"):
		return a + "/" + b
	}
	return a + b
}

func headerMap(h http.Header) (map[string]string, [][2]string) {
	m := map[string]string{}
	var l [][2]string
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		m[k] = strings.Join(h[k], ", ")
		for _, v := range h[k] {
			l = append(l, [2]string{k, v})
		}
	}
	return m, l
}

func bodyView(b []byte) (string, string) {
	if len(b) == 0 {
		return "", ""
	}
	if isMostlyText(b) {
		return printable(b), ""
	}
	return fmt.Sprintf("(%d بايت بيانات ثنائية)", len(b)), hexDump(b)
}

// capBuf يحفظ أول bodyCap بايت ويعد الكل
type capBuf struct {
	buf bytes.Buffer
	n   int
}

func (c *capBuf) Write(p []byte) (int, error) {
	c.n += len(p)
	if room := bodyCap - c.buf.Len(); room > 0 {
		c.buf.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

func forwardHTTP(w http.ResponseWriter, r *http.Request, target *url.URL, kind string, insecure bool) {
	f := newFlow(kind, r.RemoteAddr)
	reqCap := &capBuf{}
	var body io.Reader = http.NoBody
	if r.Body != nil {
		body = io.TeeReader(r.Body, reqCap)
	}
	out, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), body)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	out.Header = r.Header.Clone()
	for _, h := range hopHeaders {
		out.Header.Del(h)
	}
	out.ContentLength = r.ContentLength
	out.Host = target.Host
	rh, rl := headerMap(r.Header)
	updFlow(f, func(f *Flow) {
		f.Method, f.URL, f.Host, f.Path, f.ReqHeaders, f.reqHdrList = r.Method, target.String(), target.Host, target.RequestURI(), rh, rl
	})
	t0 := time.Now()
	resp, err := transportFor(insecure).RoundTrip(out)
	if err != nil {
		msg := err.Error()
		if strings.Contains(msg, "certificate") {
			msg += " (فعّل «اقبل شهادة الخادم غير الموثوقة» إذا تعرفه)"
		}
		updFlow(f, func(f *Flow) {
			f.Error, f.Done, f.Ms, f.ReqSize = msg, true, int(time.Since(t0).Milliseconds()), reqCap.n
			f.ReqBody, f.ReqHex = bodyView(reqCap.buf.Bytes())
		})
		http.Error(w, "proxy: "+msg, http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for _, h := range hopHeaders {
		resp.Header.Del(h)
	}
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	sh, sl := headerMap(resp.Header)
	updFlow(f, func(f *Flow) {
		f.Status, f.StatusText, f.ResHeaders, f.resHdrList = resp.StatusCode, http.StatusText(resp.StatusCode), sh, sl
		f.ReqSize = reqCap.n
		f.ReqBody, f.ReqHex = bodyView(reqCap.buf.Bytes())
	})
	w.WriteHeader(resp.StatusCode)
	resCap := &capBuf{}
	fl, _ := w.(http.Flusher)
	buf := make([]byte, 32<<10)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			resCap.Write(buf[:n])
			if _, werr := w.Write(buf[:n]); werr != nil {
				break
			}
			if fl != nil {
				fl.Flush()
			}
		}
		if rerr != nil {
			break
		}
	}
	updFlow(f, func(f *Flow) {
		f.ResSize, f.Ms, f.Done = resCap.n, int(time.Since(t0).Milliseconds()), true
		f.ResBody, f.ResHex = bodyView(decodeForView(resCap.buf.Bytes(), resp.Header.Get("Content-Encoding")))
	})
}

// ---------- CONNECT (نفق HTTPS أو فكه) ----------

func handleConnect(w http.ResponseWriter, r *http.Request, cfg ProxyCfg) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "no hijack", 500)
		return
	}
	host := r.Host
	if cfg.MITM {
		client, _, err := hj.Hijack()
		if err != nil {
			return
		}
		track(client)
		defer untrack(client)
		client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		hostOnly, _, _ := net.SplitHostPort(host)
		tc := tls.Server(client, &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := h.ServerName
			if name == "" {
				name = hostOnly
			}
			return leafCert(name)
		}, NextProtos: []string{"http/1.1"}})
		if err := tc.Handshake(); err != nil {
			f := newFlow("https", r.RemoteAddr)
			updFlow(f, func(f *Flow) {
				f.Method, f.Host, f.Done = "CONNECT", host, true
				f.Error = "الجهاز رفض شهادة الأداة (نصّب شهادة CA عليه، أو التطبيق يتحقق من شهادة معينة): " + err.Error()
			})
			client.Close()
			return
		}
		// نخدم طلبات HTTP داخل الاتصال المفكوك، وكل طلب يروح للموقع الحقيقي
		one := &oneConnListener{c: tc, done: make(chan struct{})}
		srv := &http.Server{Handler: http.HandlerFunc(func(w2 http.ResponseWriter, r2 *http.Request) {
			t := &url.URL{Scheme: "https", Host: host, Path: r2.URL.Path, RawQuery: r2.URL.RawQuery}
			if strings.HasSuffix(t.Host, ":443") {
				t.Host = strings.TrimSuffix(t.Host, ":443")
			}
			r2.RemoteAddr = r.RemoteAddr
			forwardHTTP(w2, r2, t, "https", cfg.Insecure)
		}), ReadHeaderTimeout: 60 * time.Second}
		srv.SetKeepAlivesEnabled(true)
		go func() { <-one.done; srv.Close() }()
		srv.Serve(one)
		return
	}
	// نفق: نوصل الاتجاهين ونعد البايتات (المحتوى مشفر)
	f := newFlow("tunnel", r.RemoteAddr)
	updFlow(f, func(f *Flow) { f.Method, f.Host = "CONNECT", host })
	up, err := net.DialTimeout("tcp", host, 10*time.Second)
	if err != nil {
		updFlow(f, func(f *Flow) { f.Error, f.Done = dialErr(err), true })
		http.Error(w, dialErr(err), http.StatusBadGateway)
		return
	}
	client, buf, err := hj.Hijack()
	if err != nil {
		up.Close()
		return
	}
	track(client)
	track(up)
	defer untrack(client)
	defer untrack(up)
	client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	t0 := time.Now()
	var upN, downN int64
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if buf != nil && buf.Reader.Buffered() > 0 {
			b, _ := buf.Reader.Peek(buf.Reader.Buffered())
			up.Write(b)
			upN += int64(len(b))
		}
		n, _ := io.Copy(up, client)
		upN += n
		if t, ok := up.(*net.TCPConn); ok {
			t.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		n, _ := io.Copy(client, up)
		downN = n
		if t, ok := client.(*net.TCPConn); ok {
			t.CloseWrite()
		}
	}()
	wg.Wait()
	client.Close()
	up.Close()
	updFlow(f, func(f *Flow) {
		f.ReqSize, f.ResSize, f.Ms, f.Done = int(upN), int(downN), int(time.Since(t0).Milliseconds()), true
		f.ResBody = "نفق مشفر: المحتوى ما ينقرا. فعّل «فك HTTPS» حتى تشوف الطلبات."
	})
}

type oneConnListener struct {
	c    net.Conn
	once sync.Once
	used bool
	mu   sync.Mutex
	done chan struct{}
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.used {
		<-l.done
		return nil, net.ErrClosed
	}
	l.used = true
	return &notifyConn{Conn: l.c, onClose: func() { l.once.Do(func() { close(l.done) }) }}, nil
}
func (l *oneConnListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *oneConnListener) Addr() net.Addr { return l.c.LocalAddr() }

type notifyConn struct {
	net.Conn
	onClose func()
}

func (c *notifyConn) Close() error { c.onClose(); return c.Conn.Close() }

// ---------- التمرير (TCP relay) ----------

func relayLoop(ln net.Listener, cfg ProxyCfg) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go relayConn(c, cfg)
	}
}

func relayConn(client net.Conn, cfg ProxyCfg) {
	f := newFlow("relay", client.RemoteAddr().String())
	_, portS, _ := net.SplitHostPort(cfg.Target)
	port, _ := strconv.Atoi(portS)
	updFlow(f, func(f *Flow) { f.Host = cfg.Target })
	t0 := time.Now()
	up, err := net.DialTimeout("tcp", cfg.Target, 10*time.Second)
	if err != nil {
		updFlow(f, func(f *Flow) { f.Error, f.Done = "ما وصلت للخادم الحقيقي: "+dialErr(err), true })
		client.Close()
		return
	}
	track(client)
	track(up)
	defer untrack(client)
	defer untrack(up)
	var wg sync.WaitGroup
	pipe := func(dst, src net.Conn, dir string) {
		defer wg.Done()
		buf := make([]byte, 32<<10)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				b := append([]byte(nil), buf[:n]...)
				dst.Write(b)
				updFlow(f, func(f *Flow) {
					if dir == "up" {
						f.ReqSize += n
						if f.Kinds == "" {
							f.Kinds, _ = detect(b, port, false)
						}
					} else {
						f.ResSize += n
					}
					if len(f.Chunks) < 500 {
						c := Chunk{Dir: dir, T: now(), N: n, Text: printable(b[:min(n, 16<<10)])}
						if !isMostlyText(b) {
							c.Hex = hexDump(b)
						}
						f.Chunks = append(f.Chunks, c)
					}
				})
			}
			if err != nil {
				if t, ok := dst.(*net.TCPConn); ok {
					t.CloseWrite()
				}
				return
			}
		}
	}
	wg.Add(2)
	go pipe(up, client, "up")
	go pipe(client, up, "down")
	wg.Wait()
	client.Close()
	up.Close()
	updFlow(f, func(f *Flow) { f.Ms, f.Done = int(time.Since(t0).Milliseconds()), true })
}

// ---------- شهادة CA ----------

func caPaths() (string, string) {
	PX.Lock()
	d := PX.dir
	PX.Unlock()
	return filepath.Join(d, "NetworkTools-CA.crt"), filepath.Join(d, "NetworkTools-CA.key")
}

// loadCA يقرا شهادة CA أو يسويها أول مرة (تنحفظ جنب البرنامج، والمفتاح ما يطلع منها)
func loadCA() error {
	PX.Lock()
	if PX.ca != nil {
		PX.Unlock()
		return nil
	}
	PX.Unlock()
	crtPath, keyPath := caPaths()
	if c, err := tls.LoadX509KeyPair(crtPath, keyPath); err == nil {
		leaf, err := x509.ParseCertificate(c.Certificate[0])
		if err == nil && time.Now().Before(leaf.NotAfter) {
			PX.Lock()
			PX.ca, PX.caCert = &c, leaf
			PX.Unlock()
			return nil
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	host, _ := os.Hostname()
	tpl := &x509.Certificate{SerialNumber: serial,
		Subject:   pkix.Name{CommonName: "NetworkTools Local CA (" + host + ")", Organization: []string{"NetworkTools"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(5, 0, 0),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature, BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	os.MkdirAll(filepath.Dir(crtPath), 0o700)
	if err := os.WriteFile(crtPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return err
	}
	c, err := tls.LoadX509KeyPair(crtPath, keyPath)
	if err != nil {
		return err
	}
	leaf, _ := x509.ParseCertificate(c.Certificate[0])
	PX.Lock()
	PX.ca, PX.caCert, PX.certs = &c, leaf, map[string]*tls.Certificate{}
	PX.Unlock()
	return nil
}

func leafCert(name string) (*tls.Certificate, error) {
	PX.Lock()
	defer PX.Unlock()
	if c := PX.certs[name]; c != nil {
		return c, nil
	}
	if PX.ca == nil {
		return nil, errors.New("no CA")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(0, 0, 397),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if ip := net.ParseIP(name); ip != nil {
		tpl.IPAddresses = []net.IP{ip}
	} else {
		tpl.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, PX.caCert, &key.PublicKey, PX.ca.PrivateKey)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der, PX.ca.Certificate[0]}, PrivateKey: key}
	PX.certs[name] = c
	return c, nil
}

// ---------- تصدير HAR ----------

func harExport() []byte {
	PX.Lock()
	defer PX.Unlock()
	type nv struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	conv := func(l [][2]string) []nv {
		out := []nv{}
		for _, h := range l {
			out = append(out, nv{h[0], h[1]})
		}
		return out
	}
	var entries []map[string]any
	for _, f := range PX.flows {
		if f.Kind != "http" && f.Kind != "https" || f.Method == "CONNECT" || !f.Done {
			continue
		}
		u, _ := url.Parse(f.URL)
		var qs []nv
		if u != nil {
			for k, vs := range u.Query() {
				for _, v := range vs {
					qs = append(qs, nv{k, v})
				}
			}
		}
		if qs == nil {
			qs = []nv{}
		}
		req := map[string]any{"method": f.Method, "url": f.URL, "httpVersion": "HTTP/1.1", "headers": conv(f.reqHdrList), "queryString": qs,
			"cookies": []any{}, "headersSize": -1, "bodySize": f.ReqSize}
		if f.ReqBody != "" {
			req["postData"] = map[string]any{"mimeType": f.ReqHeaders["Content-Type"], "text": f.ReqBody}
		}
		res := map[string]any{"status": f.Status, "statusText": f.StatusText, "httpVersion": "HTTP/1.1", "headers": conv(f.resHdrList), "cookies": []any{},
			"content": map[string]any{"size": f.ResSize, "mimeType": f.ResHeaders["Content-Type"], "text": f.ResBody}, "redirectURL": f.ResHeaders["Location"],
			"headersSize": -1, "bodySize": f.ResSize}
		t, _ := time.ParseInLocation("2006-01-02 15:04:05.000", f.T, time.Local)
		entries = append(entries, map[string]any{"startedDateTime": t.Format(time.RFC3339Nano), "time": f.Ms, "request": req, "response": res,
			"cache": map[string]any{}, "timings": map[string]any{"send": 0, "wait": f.Ms, "receive": 0}, "comment": f.Error})
	}
	if entries == nil {
		entries = []map[string]any{}
	}
	b, _ := json.MarshalIndent(map[string]any{"log": map[string]any{"version": "1.2", "creator": map[string]string{"name": "NetworkTools", "version": version},
		"entries": entries}}, "", "  ")
	return b
}

// decodeForView: نفك gzip و deflate حتى المحتوى ينقرا بالسجل (الجهاز ياخذه مثل ما هو)
func decodeForView(b []byte, enc string) []byte {
	if len(b) == 0 || enc == "" {
		return b
	}
	out, err := decompress(b, strings.ToLower(strings.TrimSpace(enc)))
	if err != nil {
		return b
	}
	return out
}

func decompress(b []byte, enc string) ([]byte, error) {
	var r io.Reader
	switch enc {
	case "gzip", "x-gzip":
		z, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return nil, err
		}
		r = z
	case "deflate":
		r = flate.NewReader(bytes.NewReader(b))
	default:
		return nil, errors.New("unsupported")
	}
	return io.ReadAll(io.LimitReader(r, 4*bodyCap))
}
