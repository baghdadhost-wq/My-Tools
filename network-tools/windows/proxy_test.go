package main

import (
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func lastFlow(t *testing.T, pred func(*Flow) bool) *Flow {
	t.Helper()
	var got *Flow
	waitFor(t, "flow", func() bool {
		PX.Lock()
		defer PX.Unlock()
		for i := len(PX.flows) - 1; i >= 0; i-- {
			if PX.flows[i].Done && pred(PX.flows[i]) {
				c := *PX.flows[i]
				got = &c
				return true
			}
		}
		return false
	})
	return got
}

func TestProxy(t *testing.T) {
	proxyDir(t.TempDir())
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/gz" {
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			z.Write([]byte("compressed-hello"))
			z.Close()
			return
		}
		w.Header().Set("X-Backend", "yes")
		w.Write([]byte("backend " + r.Method + " " + r.URL.RequestURI() + " body=" + string(b)))
	}))
	defer backend.Close()
	tlsBackend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("secret " + r.URL.Path))
	}))
	defer tlsBackend.Close()

	// ---------- بروكسي عادي ----------
	port := freePort(t)
	if err := startProxy(ProxyCfg{Mode: "forward", Port: port}); err != nil {
		t.Fatal(err)
	}
	pu, _ := url.Parse("http://127.0.0.1:" + strconv.Itoa(port))
	cl := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, Timeout: 10 * time.Second}
	resp, err := cl.Post(backend.URL+"/api/x?a=1", "application/json", strings.NewReader(`{"k":"v"}`))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != `backend POST /api/x?a=1 body={"k":"v"}` || resp.Header.Get("X-Backend") != "yes" {
		t.Fatalf("forward: %q", b)
	}
	f := lastFlow(t, func(f *Flow) bool { return f.Path == "/api/x?a=1" })
	if f.Kind != "http" || f.Status != 200 || f.ReqBody != `{"k":"v"}` || !strings.Contains(f.ResBody, "backend POST") || f.ResHeaders["X-Backend"] != "yes" || f.ReqHeaders["Content-Type"] != "application/json" {
		t.Errorf("flow %+v", f)
	}
	// gzip ينفك للعرض بس
	resp, _ = cl.Get(backend.URL + "/gz")
	io.ReadAll(resp.Body)
	resp.Body.Close()
	if f := lastFlow(t, func(f *Flow) bool { return f.Path == "/gz" }); f.ResBody != "compressed-hello" {
		t.Errorf("gzip view %q", f.ResBody)
	}
	// HTTPS بدون فك: نفق
	resp, err = cl.Get(tlsBackend.URL + "/t1")
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "secret /t1" {
		t.Errorf("tunnel %q", b)
	}
	cl.CloseIdleConnections()
	tf := lastFlow(t, func(f *Flow) bool { return f.Kind == "tunnel" })
	if tf.Method != "CONNECT" || tf.ReqSize == 0 || tf.ResSize == 0 || strings.Contains(tf.ResBody, "secret") {
		t.Errorf("tunnel flow %+v", tf)
	}
	// الشهادة تنزل من البروكسي نفسه
	resp, err = http.Get("http://127.0.0.1:" + strconv.Itoa(port) + "/ca.crt")
	if err != nil {
		t.Fatal(err)
	}
	cb, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(cb), "BEGIN CERTIFICATE") {
		t.Error("ca download")
	}
	// خادم ما موجود
	resp, _ = cl.Get("http://127.0.0.1:" + strconv.Itoa(freePort(t)) + "/none")
	if resp == nil || resp.StatusCode != 502 {
		t.Error("dead upstream must be 502")
	}
	stopProxy()

	// ---------- فك HTTPS ----------
	if err := startProxy(ProxyCfg{Mode: "forward", Port: port, MITM: true, Insecure: true}); err != nil {
		t.Fatal(err)
	}
	crt, _ := caPaths()
	pemBytes, err := os.ReadFile(crt)
	if err != nil {
		t.Fatal("CA not saved", err)
	}
	blk, _ := pem.Decode(pemBytes)
	caCert, _ := x509.ParseCertificate(blk.Bytes)
	if !caCert.IsCA {
		t.Fatal("not a CA")
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	// العميل يثق بشهادة الأداة بس (مو بشهادة الخادم الحقيقي)
	mcl := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: pool}}, Timeout: 10 * time.Second}
	resp, err = mcl.Get(tlsBackend.URL + "/inside?q=1")
	if err != nil {
		t.Fatal("mitm:", err)
	}
	b, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "secret /inside" {
		t.Errorf("mitm body %q", b)
	}
	mf := lastFlow(t, func(f *Flow) bool { return f.Path == "/inside?q=1" })
	if mf.Kind != "https" || mf.Status != 200 || mf.ResBody != "secret /inside" {
		t.Errorf("mitm flow %+v", mf)
	}
	// عميل ما يثق بالأداة: يرفض، وينسجل السبب
	bad := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}, Timeout: 5 * time.Second}
	if _, err := bad.Get(tlsBackend.URL + "/x"); err == nil {
		t.Error("untrusting client accepted the tool certificate")
	}
	lastFlow(t, func(f *Flow) bool { return strings.Contains(f.Error, "رفض شهادة الأداة") })
	stopProxy()
	// بدون «اقبل غير الموثوقة»: الخادم بشهادة ذاتية يرفض
	startProxy(ProxyCfg{Mode: "forward", Port: port, MITM: true})
	resp, err = mcl.Get(tlsBackend.URL + "/strict")
	if err == nil {
		io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 502 {
			t.Error("untrusted upstream must fail without insecure")
		}
	}
	mcl.CloseIdleConnections()
	stopProxy()

	// ---------- وسيط HTTP ----------
	if err := startProxy(ProxyCfg{Mode: "reverse", Port: port, Target: backend.URL + "/base"}); err != nil {
		t.Fatal(err)
	}
	resp, err = http.Post("http://127.0.0.1:"+strconv.Itoa(port)+"/iclock/cdata?SN=Z9", "text/plain", strings.NewReader("1\t2026-12-01 08:00:00"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.HasPrefix(string(b), "backend POST /base/iclock/cdata?SN=Z9 body=1\t2026") {
		t.Errorf("reverse %q", b)
	}
	rf := lastFlow(t, func(f *Flow) bool { return strings.Contains(f.Path, "SN=Z9") })
	if !strings.Contains(rf.ReqBody, "2026-12-01 08:00:00") || rf.Status != 200 {
		t.Errorf("reverse flow %+v", rf)
	}
	if err := startProxy(ProxyCfg{Mode: "reverse", Port: port, Target: "nonsense"}); err == nil {
		t.Error("bad reverse target accepted")
	}
	stopProxy()

	// ---------- تمرير TCP ----------
	echo, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				buf := make([]byte, 100)
				n, _ := c.Read(buf)
				c.Write(append([]byte("echo:"), buf[:n]...))
				c.Close()
			}(c)
		}
	}()
	defer echo.Close()
	if err := startProxy(ProxyCfg{Mode: "relay", Port: port, Target: echo.Addr().String()}); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte{0x50, 0x50, 0x82, 0x7d, 1})
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	got, _ := io.ReadAll(c)
	c.Close()
	if !bytes.Equal(got, append([]byte("echo:"), 0x50, 0x50, 0x82, 0x7d, 1)) {
		t.Errorf("relay %q", got)
	}
	lf := lastFlow(t, func(f *Flow) bool { return f.Kind == "relay" })
	if lf.Kinds != "ZKTeco" || lf.ReqSize != 5 || lf.ResSize != 10 || len(lf.Chunks) != 2 || lf.Chunks[0].Dir != "up" || !strings.Contains(lf.Chunks[0].Hex, "50 50 82 7d") || lf.Chunks[1].Dir != "down" {
		t.Errorf("relay flow %+v", lf)
	}
	stopProxy()
	// خادم حقيقي مطفي
	startProxy(ProxyCfg{Mode: "relay", Port: port, Target: "127.0.0.1:" + strconv.Itoa(freePort(t))})
	c, _ = net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	io.ReadAll(c)
	c.Close()
	lastFlow(t, func(f *Flow) bool { return strings.Contains(f.Error, "ما وصلت للخادم الحقيقي") })
	stopProxy()

	// ---------- HAR ----------
	var har struct {
		Log struct {
			Entries []struct {
				Request struct {
					Method string `json:"method"`
					URL    string `json:"url"`
				} `json:"request"`
				Response struct {
					Status int `json:"status"`
				} `json:"response"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(harExport(), &har); err != nil || len(har.Log.Entries) < 3 {
		t.Fatalf("har %v %d", err, len(har.Log.Entries))
	}
	found := false
	for _, e := range har.Log.Entries {
		if e.Request.Method == "POST" && strings.Contains(e.Request.URL, "/api/x?a=1") && e.Response.Status == 200 {
			found = true
		}
	}
	if !found {
		t.Error("har missing the POST")
	}
}
