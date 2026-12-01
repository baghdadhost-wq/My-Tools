package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// أنماط الرد
const (
	ModeNone   = "none"   // يسمع بس وما يرد
	ModeSmart  = "smart"  // يقلد خادم بسيط حسب البروتوكول (HTTP 200، FTP/SMTP/POP3/SSH ترحيب، MQTT CONNACK...)
	ModeHTTP   = "http"   // أي طلب HTTP ياخذ 200 OK بالنص اللي تختاره
	ModeEcho   = "echo"   // يرجع نفس اللي وصله
	ModeCustom = "custom" // يرسل نص ثابت تكتبه
	ModeClose  = "close"  // يسد الاتصال أول ما توصل بيانات
	ModeZKTeco = "zkteco" // ملف تعريف: أجهزة بصمة ZKTeco (ADMS / PUSH)
	ModeZKOld  = "zkteco-old"
)

type ListenCfg struct {
	Ports  []int  `json:"ports"`
	UDP    bool   `json:"udp"`
	TCP    bool   `json:"tcp"`
	Mode   string `json:"mode"`
	Custom string `json:"custom"` // للنمط custom والنمط http (جسم الرد). يقبل \r \n \t \xNN
	Banner string `json:"banner"` // اختياري: يرسله أول ما ينفتح اتصال TCP
}

type listenState struct {
	sync.Mutex
	cfg      ListenCfg
	running  bool
	tcp      []net.Listener
	udp      []net.PacketConn
	conns    map[net.Conn]bool
	failed   []string
	okTCP    int
	okUDP    int
	connSeq  int
	started  time.Time
	lastSeen time.Time
}

var L = &listenState{conns: map[net.Conn]bool{}}

func startListening(c ListenCfg) error {
	stopListening()
	if !c.TCP && !c.UDP {
		c.TCP = true
	}
	if c.Mode == "" {
		c.Mode = ModeSmart
	}
	L.Lock()
	L.cfg, L.failed, L.okTCP, L.okUDP, L.running, L.started = c, nil, 0, 0, true, time.Now()
	L.Unlock()
	for _, p := range c.Ports {
		if c.TCP {
			ln, err := net.Listen("tcp", ":"+strconv.Itoa(p))
			L.Lock()
			if err != nil {
				L.failed = append(L.failed, fmt.Sprintf("TCP %d: %s", p, shortErr(err)))
			} else {
				L.tcp = append(L.tcp, ln)
				L.okTCP++
				go acceptLoop(ln, p)
			}
			L.Unlock()
		}
		if c.UDP {
			pc, err := net.ListenPacket("udp", ":"+strconv.Itoa(p))
			L.Lock()
			if err != nil {
				L.failed = append(L.failed, fmt.Sprintf("UDP %d: %s", p, shortErr(err)))
			} else {
				L.udp = append(L.udp, pc)
				L.okUDP++
				go udpLoop(pc, p)
			}
			L.Unlock()
		}
	}
	L.Lock()
	ok, failed := L.okTCP+L.okUDP, append([]string(nil), L.failed...)
	L.Unlock()
	msg := fmt.Sprintf("بدأ الاستماع: %d منفذ TCP و %d UDP (%s) — الرد: %s", L.okTCP, L.okUDP, portsText(c.Ports), modeName(c.Mode))
	addEntry(Entry{Event: "note", Info: msg, Strong: true})
	if len(failed) > 0 {
		addEntry(Entry{Event: "error", Info: "ما انفتح: " + strings.Join(failed, "، "), Strong: true})
	}
	if ok == 0 {
		stopListening()
		return errors.New("ما انفتح ولا منفذ. ممكن برنامج ثاني ماسكه، أو يحتاج صلاحية مدير")
	}
	return nil
}

func stopListening() {
	L.Lock()
	was := L.running
	for _, l := range L.tcp {
		l.Close()
	}
	for _, p := range L.udp {
		p.Close()
	}
	for c := range L.conns {
		c.Close()
	}
	L.tcp, L.udp, L.conns, L.running = nil, nil, map[net.Conn]bool{}, false
	L.Unlock()
	if was {
		addEntry(Entry{Event: "note", Info: "توقف الاستماع", Strong: true})
	}
}

func shortErr(err error) string {
	s := err.Error()
	switch {
	case strings.Contains(s, "address already in use"), strings.Contains(s, "Only one usage"):
		return "محجوز ببرنامج ثاني"
	case strings.Contains(s, "permission denied"), strings.Contains(s, "access permissions"):
		return "يحتاج صلاحية"
	}
	return s
}

func portsText(ps []int) string {
	if len(ps) <= 8 {
		var s []string
		for _, p := range ps {
			s = append(s, strconv.Itoa(p))
		}
		return strings.Join(s, "، ")
	}
	return fmt.Sprintf("%d…%d، %d منفذ", ps[0], ps[len(ps)-1], len(ps))
}

func modeName(m string) string {
	return map[string]string{ModeNone: "بدون رد", ModeSmart: "ذكي (يقلد خادم بسيط)", ModeHTTP: "HTTP 200", ModeEcho: "يرجع نفس الكلام",
		ModeCustom: "نص ثابت", ModeClose: "يسد الاتصال", ModeZKTeco: "ملف تعريف ZKTeco ADMS", ModeZKOld: "ملف تعريف ZKTeco ADMS (قديم)"}[m]
}

func srcOf(a net.Addr) (string, string) {
	s := a.String()
	h, _, err := net.SplitHostPort(s)
	if err != nil {
		return s, s
	}
	return s, h
}

func acceptLoop(ln net.Listener, port int) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go handleTCP(c, port)
	}
}

func handleTCP(c net.Conn, port int) {
	L.Lock()
	L.connSeq++
	id := L.connSeq
	L.conns[c] = true
	cfg := L.cfg
	L.lastSeen = time.Now()
	L.Unlock()
	src, ip := srcOf(c.RemoteAddr())
	newSrc := !knownSource(ip)
	addEntry(Entry{Event: "connect", Proto: "TCP", Src: src, SrcIP: ip, Port: port, Conn: id, Strong: newSrc,
		Info: map[bool]string{true: "مصدر جديد: اتصل أول مرة", false: "اتصال"}[newSrc]})
	start := time.Now()
	total := 0
	defer func() {
		c.Close()
		L.Lock()
		delete(L.conns, c)
		L.Unlock()
		info := fmt.Sprintf("انسد بعد %s، وصل %d بايت", ms(time.Since(start)), total)
		if total == 0 {
			info = fmt.Sprintf("انفتح الاتصال وانسد بدون ما يرسل شي (بعد %s)", ms(time.Since(start)))
		}
		addEntry(Entry{Event: "close", Proto: "TCP", Src: src, SrcIP: ip, Port: port, Conn: id, Info: info, Strong: total == 0})
	}()
	send := func(b []byte, why string) {
		if len(b) == 0 {
			return
		}
		c.Write(b)
		addEntry(Entry{Event: "reply", Proto: "TCP", Src: src, Port: port, Conn: id, Info: why, Bytes: len(b), Text: printable(b)})
	}
	// ترحيب أول الاتصال: المكتوب، أو حسب المنفذ بالنمط الذكي
	if cfg.Banner != "" {
		send(unescape(cfg.Banner), "ترحيب")
	} else if cfg.Mode == ModeSmart {
		if g := greeting(port); g != "" {
			send([]byte(g), "ترحيب "+wellKnown(port, false))
		}
	}
	r := bufio.NewReaderSize(c, 64<<10)
	var kind string
	for {
		c.SetReadDeadline(time.Now().Add(2 * time.Minute))
		// HTTP: نقرا الطلب كامل (الرأس والجسم) حتى نسجله ونرد عليه مرة وحدة
		peek, _ := r.Peek(1)
		if len(peek) > 0 {
			if pk, _ := r.Peek(min(r.Buffered(), 16)); isHTTPStart(pk) || (r.Buffered() < 16 && couldBeHTTP(pk)) {
				req, n, ok := readHTTP(r)
				if req != nil {
					total += n
					k, info := detect(req, port, false)
					kind = k
					addEntry(Entry{Event: "data", Proto: "TCP", Src: src, SrcIP: ip, Port: port, Conn: id, Kind: k, Info: info, Bytes: n, Text: printable(req), Strong: true})
					rep, closeAfter := replyHTTP(cfg, req)
					send(rep, "رد "+modeName(cfg.Mode))
					if closeAfter || !ok {
						return
					}
					continue
				}
				if !ok {
					return
				}
			}
		}
		buf := make([]byte, 64<<10)
		n, err := r.Read(buf)
		if n > 0 {
			b := buf[:n]
			total += n
			k, info := detect(b, port, false)
			if kind == "" || k != "Text" && k != "Binary" {
				kind = k
			}
			e := Entry{Event: "data", Proto: "TCP", Src: src, SrcIP: ip, Port: port, Conn: id, Kind: kind, Info: info, Bytes: n, Text: printable(b), Strong: true}
			if !isMostlyText(b) {
				e.Hex = hexDump(b)
			}
			addEntry(e)
			L.Lock()
			L.lastSeen = time.Now()
			L.Unlock()
			switch cfg.Mode {
			case ModeEcho:
				send(b, "رجّع نفس الكلام")
			case ModeCustom:
				send(unescape(cfg.Custom), "نص ثابت")
			case ModeClose:
				return
			case ModeSmart:
				if rep := smartReply(kind, b); rep != nil {
					send(rep, "رد ذكي "+kind)
				}
			}
		}
		if err != nil {
			return
		}
	}
}

func couldBeHTTP(b []byte) bool {
	for _, m := range httpMethods {
		if len(b) > 0 && strings.HasPrefix(m, string(b)) {
			return true
		}
	}
	return false
}

// readHTTP: طلب HTTP كامل (الرأس + الجسم). ok=false إذا الاتصال انقطع أو لازم ينسد
func readHTTP(r *bufio.Reader) ([]byte, int, bool) {
	var head []byte
	for len(head) < 64<<10 {
		line, err := r.ReadBytes('\n')
		head = append(head, line...)
		if err != nil {
			if len(head) == 0 {
				return nil, 0, false
			}
			return head, len(head), false
		}
		if bytes.Equal(line, []byte("\r\n")) || bytes.Equal(line, []byte("\n")) {
			break
		}
	}
	h := string(head)
	keep := !strings.EqualFold(headerValue(h, "Connection"), "close") && !strings.Contains(strings.SplitN(h, "\n", 2)[0], "HTTP/1.0")
	var body []byte
	var err error
	if strings.Contains(strings.ToLower(headerValue(h, "Transfer-Encoding")), "chunked") {
		body, err = readChunked(r)
	} else if n, _ := strconv.Atoi(headerValue(h, "Content-Length")); n > 0 {
		body = make([]byte, min(n, 16<<20))
		_, err = io.ReadFull(r, body)
	}
	req := append(head, body...)
	return req, len(req), err == nil && keep
}

func readChunked(r *bufio.Reader) ([]byte, error) {
	var out []byte
	for len(out) < 16<<20 {
		line, err := r.ReadString('\n')
		if err != nil {
			return out, err
		}
		size, err := strconv.ParseInt(strings.TrimSpace(strings.Split(line, ";")[0]), 16, 64)
		if err != nil {
			return out, err
		}
		if size == 0 {
			r.ReadString('\n')
			return out, nil
		}
		chunk := make([]byte, size)
		if _, err := io.ReadFull(r, chunk); err != nil {
			return out, err
		}
		out = append(out, chunk...)
		r.ReadString('\n')
	}
	return out, nil
}

// replyHTTP: الرد على طلب HTTP حسب النمط
func replyHTTP(cfg ListenCfg, req []byte) ([]byte, bool) {
	first := string(req[:max(0, bytes.IndexByte(req, '\n'))])
	parts := strings.Fields(first)
	method, target := "", ""
	if len(parts) >= 2 {
		method, target = parts[0], parts[1]
	}
	body := ""
	switch cfg.Mode {
	case ModeNone:
		return nil, false
	case ModeClose:
		return nil, true
	case ModeEcho:
		return append([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "+strconv.Itoa(len(req))+"\r\n\r\n"), req...), false
	case ModeCustom:
		return unescape(cfg.Custom), false
	case ModeHTTP:
		body = string(unescape(cfg.Custom))
		if body == "" {
			body = "OK"
		}
	case ModeZKTeco, ModeZKOld:
		body = zktecoReply(cfg.Mode == ModeZKOld, method, target, req)
	default: // smart
		if strings.Contains(first, " RTSP/") {
			return []byte("RTSP/1.0 200 OK\r\nCSeq: " + headerValue(string(req), "CSeq") + "\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY\r\n\r\n"), false
		}
		body = "OK"
	}
	ct := "text/plain; charset=utf-8"
	if t := strings.TrimSpace(body); strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
		ct = "application/json"
	}
	return []byte("HTTP/1.1 200 OK\r\nContent-Type: " + ct + "\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\nServer: NetTools\r\n\r\n" + body), false
}

// zktecoReply ملف تعريف أجهزة البصمة ZKTeco (ADMS / PUSH)
func zktecoReply(old bool, method, target string, req []byte) string {
	u, _ := url.Parse(target)
	path, sn := target, ""
	if u != nil {
		path, sn = strings.ToLower(u.Path), u.Query().Get("SN")
	}
	switch {
	case strings.HasSuffix(path, "/cdata") && method == "GET":
		_, off := time.Now().Zone()
		flag := "TransData AttLog\tOpLog\tEnrollUser\tChgUser"
		if old {
			flag = "1101100000"
		}
		lines := []string{"GET OPTION FROM: " + sn, "ATTLOGStamp=None", "OPERLOGStamp=None", "ATTPHOTOStamp=None",
			"ErrorDelay=30", "Delay=10", "TransTimes=00:00;14:05", "TransInterval=1", "TransFlag=" + flag,
			"TimeZone=" + strconv.Itoa(off/3600), "Realtime=1", "Encrypt=None"}
		if old {
			lines = append(lines, "Stamp=None", "OpStamp=None")
		}
		return strings.Join(lines, "\n") + "\n"
	case strings.HasSuffix(path, "/cdata") && method == "POST":
		i := bytes.Index(req, []byte("\r\n\r\n"))
		n := 0
		if i >= 0 {
			for _, l := range bytes.Split(req[i+4:], []byte("\n")) {
				if len(bytes.TrimSpace(l)) > 0 {
					n++
				}
			}
		}
		return "OK: " + strconv.Itoa(n)
	}
	return "OK"
}

// greeting: البروتوكولات اللي الخادم يحچي بيها أول
func greeting(port int) string {
	switch port {
	case 21:
		return "220 NetTools FTP ready\r\n"
	case 25, 587, 2525:
		return "220 nettools.local ESMTP ready\r\n"
	case 110:
		return "+OK NetTools POP3 ready\r\n"
	case 143:
		return "* OK NetTools IMAP ready\r\n"
	case 22, 2222:
		return "SSH-2.0-NetTools_1.0\r\n"
	}
	return ""
}

// smartReply: رد بسيط يخلي العميل يكمل ويكشف شنو يريد
func smartReply(kind string, b []byte) []byte {
	up := strings.ToUpper(strings.TrimSpace(string(b)))
	switch kind {
	case "FTP":
		switch {
		case strings.HasPrefix(up, "USER"):
			return []byte("331 Password required\r\n")
		case strings.HasPrefix(up, "PASS"):
			return []byte("230 Logged in\r\n")
		case strings.HasPrefix(up, "QUIT"):
			return []byte("221 Bye\r\n")
		}
		return []byte("200 OK\r\n")
	case "SMTP":
		switch {
		case strings.HasPrefix(up, "EHLO"), strings.HasPrefix(up, "HELO"):
			return []byte("250-nettools.local\r\n250 OK\r\n")
		case strings.HasPrefix(up, "DATA"):
			return []byte("354 End data with <CR><LF>.<CR><LF>\r\n")
		case strings.HasPrefix(up, "QUIT"):
			return []byte("221 Bye\r\n")
		}
		return []byte("250 OK\r\n")
	case "MQTT":
		if len(b) > 0 && b[0] == 0x10 {
			return []byte{0x20, 0x02, 0x00, 0x00} // CONNACK: مقبول
		}
	case "Redis":
		if strings.Contains(up, "PING") {
			return []byte("+PONG\r\n")
		}
		return []byte("+OK\r\n")
	}
	if strings.HasSuffix(kind, "?") && strings.HasPrefix(kind, "POP3") {
		return []byte("+OK\r\n")
	}
	return nil
}

func knownSource(ip string) bool {
	store.Lock()
	defer store.Unlock()
	_, ok := store.sources[ip]
	return ok
}

func udpLoop(pc net.PacketConn, port int) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		b := append([]byte(nil), buf[:n]...)
		src, ip := srcOf(addr)
		L.Lock()
		cfg := L.cfg
		L.lastSeen = time.Now()
		L.Unlock()
		newSrc := !knownSource(ip)
		k, info := detect(b, port, true)
		if newSrc {
			info = "مصدر جديد — " + info
		}
		e := Entry{Event: "udp", Proto: "UDP", Src: src, SrcIP: ip, Port: port, Kind: k, Info: info, Bytes: n, Text: printable(b), Strong: true}
		if !isMostlyText(b) {
			e.Hex = hexDump(b)
		}
		addEntry(e)
		var rep []byte
		switch cfg.Mode {
		case ModeEcho:
			rep = b
		case ModeCustom:
			rep = unescape(cfg.Custom)
		}
		if len(rep) > 0 {
			pc.WriteTo(rep, addr)
			addEntry(Entry{Event: "reply", Proto: "UDP", Src: src, Port: port, Info: "رد " + modeName(cfg.Mode), Bytes: len(rep), Text: printable(rep)})
		}
	}
}

// unescape: \r \n \t \\ \xNN بالنص المكتوب
func unescape(s string) []byte {
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			out = append(out, s[i])
			continue
		}
		i++
		switch s[i] {
		case 'r':
			out = append(out, '\r')
		case 'n':
			out = append(out, '\n')
		case 't':
			out = append(out, '\t')
		case '0':
			out = append(out, 0)
		case '\\':
			out = append(out, '\\')
		case 'x':
			if i+2 < len(s) {
				if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
					out = append(out, byte(v))
					i += 2
					continue
				}
			}
			out = append(out, '\\', 'x')
		default:
			out = append(out, '\\', s[i])
		}
	}
	return out
}

// parsePorts: "8081" أو "80,443,8000-8100" (لحد 1000 منفذ)
func parsePorts(s string) ([]int, error) {
	s = strings.NewReplacer("،", ",", "٠", "0", "١", "1", "٢", "2", "٣", "3", "٤", "4", "٥", "5", "٦", "6", "٧", "7", "٨", "8", "٩", "9").Replace(s)
	var out []int
	seen := map[int]bool{}
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		a, b, isRange := strings.Cut(part, "-")
		lo, err1 := strconv.Atoi(strings.TrimSpace(a))
		hi := lo
		var err2 error
		if isRange {
			hi, err2 = strconv.Atoi(strings.TrimSpace(b))
		}
		if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || hi < lo {
			return nil, fmt.Errorf("منفذ غلط: %s", part)
		}
		for p := lo; p <= hi; p++ {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
				if len(out) > 1000 {
					return nil, errors.New("المنافذ هواية (1000 بالكثير)")
				}
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("اكتب منفذ واحد على الأقل")
	}
	return out, nil
}
