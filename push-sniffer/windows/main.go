// pushsniff: أداة فحص تلتقط إشارات PUSH / ADMS من جهاز البصمة.
// تستمع على منفذ أو أكثر، وتسجّل كل اتصال يوصل (العنوان، الوقت، الطلب كامل حرفياً) بالشاشة وبملف،
// وترد على الجهاز رد بسيط حتى يكمل ويرسل بياناته. ما ترسل أي شي لبرّة الحاسبة.
//
//	pushsniff.exe                       يستمع على 8081
//	pushsniff.exe -ports 80,8080,8081   أكثر من منفذ سوه
//	pushsniff.exe -mode old             رد بالصيغة القديمة (TransFlag أرقام)
//	pushsniff.exe -mode silent          يسجّل بس ويرد OK (بدون إعدادات)
package main

import (
	"bufio"
	"bytes"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

var (
	mode    = flag.String("mode", "new", "رد الإعدادات: new | old | silent")
	ports   = flag.String("ports", "8081", "المنافذ، مفصولة بفاصلة")
	maxBody = 4 << 20

	logMu   sync.Mutex
	logFile *os.File
	seq     int
	seen    = map[string]int{} // عدد الاتصالات من كل عنوان
)

func main() {
	flag.Parse()
	exe, _ := os.Executable()
	dir := filepath.Dir(exe)
	name := filepath.Join(dir, "push-log-"+time.Now().Format("2006-01-02_15-04-05")+".txt")
	var err error
	if logFile, err = os.Create(name); err != nil {
		fmt.Println("cannot create log file:", err)
		logFile = nil
	}
	say("PUSH sniffer started. mode=%s  log=%s", *mode, name)
	say("Your computer addresses: %s", strings.Join(localIPs(), ", "))
	ok := 0
	for _, p := range strings.Split(*ports, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		ln, err := net.Listen("tcp", ":"+p)
		if err != nil {
			say("!! port %s: cannot listen (%v). Close the attendance program or any other program on this port.", p, err)
			continue
		}
		ok++
		say("Listening on port %s ...", p)
		go serve(ln, p)
	}
	if ok == 0 {
		say("No port is open. Exiting.")
		time.Sleep(10 * time.Second)
		os.Exit(1)
	}
	say("Waiting for the device. Restart the fingerprint device now, then punch once. Press Ctrl+C to stop.")
	go func() {
		for range time.Tick(60 * time.Second) {
			logMu.Lock()
			n := len(seen)
			logMu.Unlock()
			if n == 0 {
				say("... still nothing received (no device has connected yet)")
			}
		}
	}()
	select {}
}

func say(f string, a ...any) {
	line := time.Now().Format("15:04:05") + "  " + fmt.Sprintf(f, a...)
	logMu.Lock()
	defer logMu.Unlock()
	fmt.Println(line)
	if logFile != nil {
		logFile.WriteString(line + "\r\n")
	}
}

func dump(title, text string) {
	logMu.Lock()
	defer logMu.Unlock()
	block := "----- " + title + " -----\r\n" + strings.ReplaceAll(text, "\n", "\r\n") + "\r\n----- end -----\r\n"
	shown := text
	if len(shown) > 3000 {
		shown = shown[:3000] + fmt.Sprintf("\n... (%d bytes more, full text in the log file)", len(text)-3000)
	}
	fmt.Println("----- " + title + " -----\n" + shown + "\n----- end -----")
	if logFile != nil {
		logFile.WriteString(block)
		logFile.Sync()
	}
}

func serve(ln net.Listener, port string) {
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go handle(c, port)
	}
}

func handle(c net.Conn, port string) {
	defer c.Close()
	from := c.RemoteAddr().String()
	host, _, _ := net.SplitHostPort(from)
	logMu.Lock()
	seq++
	n := seq
	seen[host]++
	first := seen[host] == 1
	logMu.Unlock()
	if first {
		say("*** NEW SOURCE: %s connected for the first time (port %s)", host, port)
	}
	c.SetDeadline(time.Now().Add(30 * time.Second))
	r := bufio.NewReaderSize(c, 64<<10)
	for { // الجهاز ممكن يرسل أكثر من طلب على نفس الاتصال
		head, err := readHead(r)
		if err != nil {
			if len(head) > 0 {
				dump(fmt.Sprintf("#%d from %s port %s: NOT HTTP (raw %d bytes)", n, from, port, len(head)), printable(head))
			}
			return
		}
		lines := strings.Split(strings.TrimRight(string(head), "\r\n"), "\r\n")
		reqLine := lines[0]
		parts := strings.Fields(reqLine)
		if len(parts) < 2 {
			dump(fmt.Sprintf("#%d from %s port %s: BAD REQUEST LINE", n, from, port), printable(head))
			return
		}
		method, target := parts[0], parts[1]
		clen, chunked, keep := 0, false, true
		for _, l := range lines[1:] {
			k, v, _ := strings.Cut(l, ":")
			k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
			switch k {
			case "content-length":
				clen, _ = strconv.Atoi(v)
			case "transfer-encoding":
				chunked = strings.Contains(strings.ToLower(v), "chunked")
			case "connection":
				keep = !strings.EqualFold(v, "close")
			}
		}
		var body []byte
		switch {
		case chunked:
			body, err = readChunked(r)
		case clen > 0:
			if clen > maxBody {
				clen = maxBody
			}
			body = make([]byte, clen)
			_, err = io.ReadFull(r, body)
		}
		u, _ := url.Parse(target)
		q := url.Values{}
		path := target
		if u != nil {
			q, path = u.Query(), u.Path
		}
		sn := q.Get("SN")
		title := fmt.Sprintf("#%d from %s port %s  %s %s", n, from, port, method, path)
		if sn != "" {
			title += "  SN=" + sn
		}
		text := string(head)
		if len(body) > 0 {
			text += "\n[body " + strconv.Itoa(len(body)) + " bytes]\n" + printable(body)
		}
		dump(title, text)
		if err != nil {
			say("#%d body read error: %v", n, err)
		}
		reply := answer(method, path, q, body)
		say("#%d replied: %s", n, strings.ReplaceAll(firstLine(reply), "\n", " | "))
		resp := "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " + strconv.Itoa(len(reply)) + "\r\n"
		if !keep {
			resp += "Connection: close\r\n"
		}
		c.Write([]byte(resp + "\r\n" + reply))
		if !keep {
			return
		}
		c.SetDeadline(time.Now().Add(30 * time.Second))
	}
}

func answer(method, path string, q url.Values, body []byte) string {
	p := strings.ToLower(path)
	switch {
	case *mode == "silent":
		return "OK"
	case strings.HasSuffix(p, "/cdata") && method == "GET":
		sn := q.Get("SN")
		_, off := time.Now().Zone()
		flag := "TransData AttLog\tOpLog\tEnrollUser\tChgUser"
		if *mode == "old" {
			flag = "1101100000"
		}
		lines := []string{"GET OPTION FROM: " + sn, "ATTLOGStamp=None", "OPERLOGStamp=None", "ATTPHOTOStamp=None",
			"ErrorDelay=30", "Delay=10", "TransTimes=00:00;14:05", "TransInterval=1", "TransFlag=" + flag,
			"TimeZone=" + strconv.Itoa(off/3600), "Realtime=1", "Encrypt=None"}
		if *mode == "old" {
			lines = append(lines, "Stamp=None", "OpStamp=None")
		}
		return strings.Join(lines, "\n") + "\n"
	case strings.HasSuffix(p, "/cdata") && method == "POST":
		n := 0
		for _, l := range bytes.Split(body, []byte("\n")) {
			if len(bytes.TrimSpace(l)) > 0 {
				n++
			}
		}
		return "OK: " + strconv.Itoa(n)
	}
	return "OK"
}

func firstLine(s string) string {
	if len(s) > 120 {
		return s[:120] + "..."
	}
	return s
}

func readHead(r *bufio.Reader) ([]byte, error) {
	var buf []byte
	for len(buf) < 64<<10 {
		line, err := r.ReadBytes('\n')
		buf = append(buf, line...)
		if err != nil {
			return buf, err
		}
		if len(buf) == len(line) && !looksHTTP(line) { // أول سطر مو HTTP: نسجّل الخام
			more := make([]byte, 4096)
			n, _ := r.Read(more)
			return append(buf, more[:n]...), fmt.Errorf("not http")
		}
		if bytes.Equal(line, []byte("\r\n")) || bytes.Equal(line, []byte("\n")) {
			return buf, nil
		}
	}
	return buf, fmt.Errorf("head too big")
}

func looksHTTP(l []byte) bool {
	for _, m := range []string{"GET ", "POST ", "PUT ", "HEAD ", "OPTIONS ", "DELETE "} {
		if bytes.HasPrefix(l, []byte(m)) {
			return true
		}
	}
	return false
}

func readChunked(r *bufio.Reader) ([]byte, error) {
	var out []byte
	for len(out) < maxBody {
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

// printable: النص كما هو، والبايتات الغريبة بصيغة \xNN
func printable(b []byte) string {
	var sb strings.Builder
	for len(b) > 0 {
		c, n := utf8.DecodeRune(b)
		switch {
		case c == utf8.RuneError && n <= 1, c < 32 && c != '\t' && c != '\n' && c != '\r':
			sb.WriteString(fmt.Sprintf("\\x%02x", b[0]))
			n = 1
		default:
			sb.WriteRune(c)
		}
		b = b[n:]
	}
	return sb.String()
}

func localIPs() []string {
	var out []string
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
			out = append(out, n.IP.String())
		}
	}
	return out
}
