package main

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	openLog(os.TempDir())
	os.Exit(m.Run())
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; i < 60; i++ {
		if ok() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func findEntry(pred func(Entry) bool) *Entry {
	for _, e := range entriesSince(0, 0) {
		if pred(e) {
			e := e
			return &e
		}
	}
	return nil
}

func TestDetect(t *testing.T) {
	// TLS ClientHello حقيقي من مكتبة Go
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	got := make(chan []byte, 1)
	go func() {
		c, _ := l.Accept()
		b := make([]byte, 4096)
		n, _ := c.Read(b)
		got <- b[:n]
		c.Close()
	}()
	tls.Dial("tcp", l.Addr().String(), &tls.Config{ServerName: "device.example.com", InsecureSkipVerify: true})
	hello := <-got
	l.Close()
	cases := []struct {
		b      []byte
		port   int
		udp    bool
		kind   string
		inInfo string
	}{
		{[]byte("GET /iclock/cdata?SN=A1 HTTP/1.1\r\nHost: x:8081\r\n\r\n"), 8081, false, "HTTP", "Host: x:8081"},
		{[]byte("GET /chat HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n\r\n"), 80, false, "WebSocket", "/chat"},
		{[]byte("OPTIONS rtsp://cam/stream RTSP/1.0\r\nCSeq: 1\r\n\r\n"), 554, false, "RTSP", "rtsp://"},
		{hello, 443, false, "TLS", "SNI=device.example.com"},
		{[]byte("SSH-2.0-OpenSSH_9.0\r\n"), 22, false, "SSH", "OpenSSH"},
		{[]byte{0x50, 0x50, 0x82, 0x7d, 8, 0, 0, 0, 0xe8, 3}, 4370, false, "ZKTeco", ""},
		{append([]byte{0x10, 0x14, 0, 4}, append([]byte("MQTT"), 4, 2, 0, 60, 0, 4, 'd', 'e', 'v', '1')...), 1883, false, "MQTT", "client=dev1"},
		{[]byte{0, 1, 0, 0, 0, 6, 1, 3, 0, 0, 0, 2}, 502, false, "Modbus TCP", "function=3"},
		{[]byte("EHLO me\r\n"), 25, false, "SMTP", "EHLO"},
		{[]byte("PASS secret\r\n"), 21, false, "FTP", "PASS ****"},
		{[]byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}, 53, true, "DNS", "example.com"},
		{[]byte(`{"a":1}`), 9000, false, "JSON", `"a"`},
		{[]byte("hello there\n"), 9999, false, "Text", "hello"},
		{[]byte{0xde, 0xad, 0xbe, 0xef, 0, 1}, 9999, false, "Binary", "deadbeef"},
	}
	for _, c := range cases {
		k, info := detect(c.b, c.port, c.udp)
		if k != c.kind || !strings.Contains(info, c.inInfo) {
			t.Errorf("%s: got %q %q", c.kind, k, info)
		}
	}
}

func TestParsePorts(t *testing.T) {
	ps, err := parsePorts("8081, ٨٠،8000-8002 8081")
	if err != nil || len(ps) != 5 || ps[0] != 8081 || ps[1] != 80 || ps[4] != 8002 {
		t.Fatal(ps, err)
	}
	for _, bad := range []string{"", "0", "70000", "9-3", "x"} {
		if _, err := parsePorts(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := parsePorts("1-2000"); err == nil {
		t.Error("over 1000 accepted")
	}
	if ps, _ := parsePortsMax("1-65535", 65535); len(ps) != 65535 {
		t.Error("all ports")
	}
	if b := unescape(`OK\r\n\x00\x7f\t\\`); string(b) != "OK\r\n\x00\x7f\t\\" {
		t.Errorf("unescape %q", b)
	}
}

func TestListenerModes(t *testing.T) {
	clearStore()
	p1, p2 := freePort(t), freePort(t)
	if err := startListening(ListenCfg{Ports: []int{p1, p2}, TCP: true, UDP: true, Mode: ModeSmart}); err != nil {
		t.Fatal(err)
	}
	defer stopListening()
	base := "http://127.0.0.1:" + strconv.Itoa(p1)
	// HTTP كامل ويا الجسم (chunked)، والرد الذكي 200
	req, _ := http.NewRequest("POST", base+"/iclock/cdata?SN=XYZ9&table=ATTLOG", io.NopCloser(strings.NewReader("1\t2026-12-01 14:00:00\t0\t1\n")))
	req.TransferEncoding = []string{"chunked"}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(b) != "OK" {
		t.Fatalf("smart http reply %d %q", resp.StatusCode, b)
	}
	waitFor(t, "http entry", func() bool {
		return findEntry(func(e Entry) bool {
			return e.Event == "data" && e.Kind == "HTTP" && strings.Contains(e.Text, "2026-12-01 14:00:00") && strings.Contains(e.Info, "/iclock/cdata")
		}) != nil
	})
	if s := sourcesList(); len(s) != 1 || s[0].Serial != "XYZ9" || s[0].Conns < 1 {
		t.Errorf("sources %+v", s)
	}
	// اتصال فارغ
	c, _ := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(p2))
	c.Close()
	waitFor(t, "empty conn", func() bool {
		return findEntry(func(e Entry) bool {
			return e.Event == "close" && e.Port == p2 && strings.Contains(e.Info, "بدون ما يرسل")
		}) != nil
	})
	// بيانات ثنائية: تنسجل ويا hex
	c, _ = net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(p2))
	c.Write([]byte{0x50, 0x50, 0x82, 0x7d, 0, 1, 2})
	waitFor(t, "binary", func() bool {
		return findEntry(func(e Entry) bool { return e.Kind == "ZKTeco" && strings.Contains(e.Hex, "50 50 82 7d") }) != nil
	})
	c.Close()
	// UDP
	u, _ := net.Dial("udp", "127.0.0.1:"+strconv.Itoa(p1))
	u.Write([]byte("udp-hello"))
	waitFor(t, "udp", func() bool {
		return findEntry(func(e Entry) bool { return e.Event == "udp" && e.Text == "udp-hello" }) != nil
	})
	u.Close()
	stopListening()

	// echo (TCP و UDP)
	if err := startListening(ListenCfg{Ports: []int{p1}, TCP: true, UDP: true, Mode: ModeEcho}); err != nil {
		t.Fatal(err)
	}
	c, _ = net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(p1))
	c.Write([]byte("ping-123"))
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 100)
	n, _ := c.Read(buf)
	c.Close()
	if string(buf[:n]) != "ping-123" {
		t.Errorf("echo tcp %q", buf[:n])
	}
	u, _ = net.Dial("udp", "127.0.0.1:"+strconv.Itoa(p1))
	u.Write([]byte("u-echo"))
	u.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _ = u.Read(buf)
	u.Close()
	if string(buf[:n]) != "u-echo" {
		t.Errorf("echo udp %q", buf[:n])
	}
	stopListening()

	// ZKTeco: المصافحة
	startListening(ListenCfg{Ports: []int{p1}, TCP: true, Mode: ModeZKTeco})
	resp, err = http.Get(base + "/iclock/cdata?SN=Z1&options=all")
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(b), "GET OPTION FROM: Z1") || !strings.Contains(string(b), "TransFlag=TransData") {
		t.Errorf("zkteco %q", b)
	}
	stopListening()

	// الترحيب الذكي بمنفذ FTP: نجرب على منفذ عشوائي بترحيب مكتوب، والردود حسب الأوامر
	startListening(ListenCfg{Ports: []int{p2}, TCP: true, Mode: ModeSmart, Banner: `220 hi\r\n`})
	c, _ = net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(p2))
	r := bufio.NewReader(c)
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	l1, _ := r.ReadString('\n')
	c.Write([]byte("USER bob\r\n"))
	l2, _ := r.ReadString('\n')
	c.Close()
	if l1 != "220 hi\r\n" || !strings.HasPrefix(l2, "331") {
		t.Errorf("banner/ftp %q %q", l1, l2)
	}
	stopListening()

	// custom
	startListening(ListenCfg{Ports: []int{p2}, TCP: true, Mode: ModeCustom, Custom: `\x01\x02OK`})
	c, _ = net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(p2))
	c.Write([]byte("x"))
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _ = c.Read(buf)
	c.Close()
	if string(buf[:n]) != "\x01\x02OK" {
		t.Errorf("custom %q", buf[:n])
	}
	stopListening()

	// close
	startListening(ListenCfg{Ports: []int{p2}, TCP: true, Mode: ModeClose})
	c, _ = net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(p2))
	c.Write([]byte("bye"))
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = c.Read(buf)
	c.Close()
	if err == nil {
		t.Error("close mode kept the connection")
	}
	stopListening()

	// منفذ محجوز: خطأ واضح
	hold, _ := net.Listen("tcp", ":"+strconv.Itoa(p2))
	err = startListening(ListenCfg{Ports: []int{p2}, TCP: true, Mode: ModeNone})
	hold.Close()
	if err == nil {
		t.Error("busy port accepted")
	}
}

func TestScanAndSend(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "test-srv")
		w.Write([]byte("hello " + r.Method))
	}))
	defer srv.Close()
	tsrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("secure")) }))
	defer tsrv.Close()
	hp := srv.Listener.Addr().(*net.TCPAddr).Port
	closed := freePort(t)

	j, err := startPortScan("127.0.0.1", []int{hp, closed}, 500*time.Millisecond, true)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "scan", func() bool { return !j.snapshot()["running"].(bool) })
	res := j.snapshot()["results"].([]ScanResult)
	if len(res) != 1 || res[0].Port != hp || res[0].Service != "HTTP" || !strings.Contains(res[0].Banner, "test-srv") {
		t.Errorf("scan %+v", res)
	}
	if hs, _ := hostsOf("10.1.2.0/24"); len(hs) != 254 || hs[0] != "10.1.2.1" || hs[253] != "10.1.2.254" {
		t.Errorf("hosts %d", len(hs))
	}
	if _, err := hostsOf("10.0.0.0/16"); err == nil {
		t.Error("/16 accepted")
	}
	if r := probeHost(t.Context(), "127.0.0.1", []int{closed}, 500*time.Millisecond); r.State != "alive" {
		t.Error("refused port should mark host alive", r)
	}

	r := doSend(SendReq{Proto: "tcp", Host: "127.0.0.1", Port: hp, Payload: `GET / HTTP/1.0\r\n\r\n`, Wait: 2})
	if !r.OK || r.Kind != "HTTP" || !strings.Contains(r.Text, "hello GET") {
		t.Errorf("send tcp %+v", r)
	}
	r = doSend(SendReq{Proto: "tcp", Host: "127.0.0.1", Port: closed, Payload: "x"})
	if r.OK || !strings.Contains(r.Error, "رفض") {
		t.Errorf("send refused %+v", r)
	}
	r = doSend(SendReq{Proto: "http", Method: "POST", URL: srv.URL + "/x", Headers: "X-A: 1", Body: "b"})
	if !r.OK || r.Status != "200 OK" || r.Headers["Server"] != "test-srv" || r.Text != "hello POST" {
		t.Errorf("send http %+v", r)
	}
	r = doSend(SendReq{Proto: "http", URL: tsrv.URL})
	if r.OK || !strings.Contains(r.Error, "certificate") {
		t.Errorf("untrusted cert must fail by default %+v", r)
	}
	r = doSend(SendReq{Proto: "http", URL: tsrv.URL, Insecure: true})
	if !r.OK || r.Cert == nil || r.Cert.Trusted || r.Text != "secure" {
		t.Errorf("insecure https %+v", r)
	}
	tp := tsrv.Listener.Addr().(*net.TCPAddr).Port
	r = doSend(SendReq{Proto: "tls", Host: "127.0.0.1", Port: tp})
	if !r.OK || r.Cert == nil || r.Cert.Version == "" {
		t.Errorf("tls %+v", r)
	}
	r = doSend(SendReq{Proto: "tcp", Host: "127.0.0.1", Port: hp, Payload: "47 45 54 20 2f 20 48 54 54 50 2f 31 2e 30 0d 0a 0d 0a", Hex: true, Wait: 2})
	if !strings.Contains(r.Text, "hello GET") {
		t.Errorf("hex payload %+v", r)
	}
}
