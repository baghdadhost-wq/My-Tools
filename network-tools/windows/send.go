package main

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"time"
)

type SendReq struct {
	Proto   string `json:"proto"` // tcp | udp | http | tls
	Host    string `json:"host"`
	Port    int    `json:"port"`
	Payload string `json:"payload"`
	Hex     bool   `json:"hex"`  // الحمولة مكتوبة hex
	Wait    int    `json:"wait"` // ثواني انتظار الرد
	// HTTP
	Method   string `json:"method"`
	URL      string `json:"url"`
	Headers  string `json:"headers"`
	Body     string `json:"body"`
	Insecure bool   `json:"insecure"` // يقبل شهادة غير موثوقة
}

type SendRes struct {
	OK      bool              `json:"ok"`
	Error   string            `json:"error,omitempty"`
	Steps   []string          `json:"steps"`
	Sent    int               `json:"sent"`
	Got     int               `json:"got"`
	Text    string            `json:"text,omitempty"`
	Hex     string            `json:"hex,omitempty"`
	Kind    string            `json:"kind,omitempty"`
	Status  string            `json:"status,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Cert    *CertInfo         `json:"cert,omitempty"`
}

type CertInfo struct {
	Subject   string   `json:"subject"`
	Issuer    string   `json:"issuer"`
	NotBefore string   `json:"notBefore"`
	NotAfter  string   `json:"notAfter"`
	DaysLeft  int      `json:"daysLeft"`
	Names     []string `json:"names"`
	Version   string   `json:"version"`
	Trusted   bool     `json:"trusted"`
	TrustErr  string   `json:"trustErr,omitempty"`
}

func payloadBytes(r SendReq) ([]byte, error) {
	if r.Hex {
		h := strings.NewReplacer(" ", "", "\n", "", "\r", "", "\t", "", ":", "", "0x", "").Replace(r.Payload)
		b, err := hex.DecodeString(h)
		if err != nil {
			return nil, fmt.Errorf("الـ hex غلط")
		}
		return b, nil
	}
	return unescape(r.Payload), nil
}

func ms(d time.Duration) string { return fmt.Sprintf("%.1f ms", float64(d.Microseconds())/1000) }

func doSend(r SendReq) SendRes {
	if r.Wait <= 0 || r.Wait > 60 {
		r.Wait = 3
	}
	switch r.Proto {
	case "http":
		return sendHTTP(r)
	case "udp":
		return sendUDP(r)
	case "tls":
		return sendTLS(r)
	}
	return sendTCP(r)
}

func readReply(c net.Conn, wait time.Duration) []byte {
	var out []byte
	deadline := time.Now().Add(wait)
	buf := make([]byte, 64<<10)
	for len(out) < 1<<20 {
		c.SetReadDeadline(deadline)
		n, err := c.Read(buf)
		out = append(out, buf[:n]...)
		if err != nil {
			break
		}
		// بعد أول رد ننتظر شوية بس لباقي الأجزاء
		deadline = time.Now().Add(min(wait, 700*time.Millisecond))
	}
	return out
}

func fill(res *SendRes, got []byte, port int, udp bool) {
	res.Got = len(got)
	if len(got) == 0 {
		return
	}
	res.Text = printable(got)
	if !isMostlyText(got) {
		res.Hex = hexDump(got)
	}
	res.Kind, _ = detect(got, port, udp)
	if bytes.HasPrefix(got, []byte("HTTP/")) {
		res.Kind = "HTTP"
	}
}

func sendTCP(r SendReq) SendRes {
	res := SendRes{}
	addr := net.JoinHostPort(strings.TrimSpace(r.Host), fmt.Sprint(r.Port))
	t0 := time.Now()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		res.Error = dialErr(err)
		res.Steps = append(res.Steps, "الاتصال فشل بعد "+ms(time.Since(t0)))
		return res
	}
	defer c.Close()
	res.Steps = append(res.Steps, "انفتح الاتصال بـ "+ms(time.Since(t0))+" (من "+c.LocalAddr().String()+")")
	b, err := payloadBytes(r)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	if len(b) > 0 {
		c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		n, err := c.Write(b)
		res.Sent = n
		if err != nil {
			res.Error = "الإرسال فشل: " + err.Error()
			return res
		}
		res.Steps = append(res.Steps, fmt.Sprintf("انرسل %d بايت", n))
	}
	t1 := time.Now()
	got := readReply(c, time.Duration(r.Wait)*time.Second)
	if len(got) > 0 {
		res.Steps = append(res.Steps, fmt.Sprintf("وصل رد %d بايت (أول رد بعد %s تقريباً)", len(got), ms(time.Since(t1))))
	} else {
		res.Steps = append(res.Steps, fmt.Sprintf("ما وصل رد خلال %d ثانية", r.Wait))
	}
	fill(&res, got, r.Port, false)
	res.OK = true
	return res
}

func sendUDP(r SendReq) SendRes {
	res := SendRes{}
	c, err := net.DialTimeout("udp", net.JoinHostPort(strings.TrimSpace(r.Host), fmt.Sprint(r.Port)), 5*time.Second)
	if err != nil {
		res.Error = dialErr(err)
		return res
	}
	defer c.Close()
	b, err := payloadBytes(r)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	n, err := c.Write(b)
	res.Sent = n
	if err != nil {
		res.Error = "الإرسال فشل: " + err.Error()
		return res
	}
	res.Steps = append(res.Steps, fmt.Sprintf("انرسلت رسالة UDP بـ %d بايت (من %s)", n, c.LocalAddr()))
	got := readReply(c, time.Duration(r.Wait)*time.Second)
	if len(got) == 0 {
		res.Steps = append(res.Steps, fmt.Sprintf("ما وصل رد خلال %d ثانية (UDP ما يأكد الوصول، فعدم الرد ما يعني إنها ما وصلت)", r.Wait))
	} else {
		res.Steps = append(res.Steps, fmt.Sprintf("وصل رد %d بايت", len(got)))
	}
	fill(&res, got, r.Port, true)
	res.OK = true
	return res
}

func sendTLS(r SendReq) SendRes {
	res := SendRes{}
	host := strings.TrimSpace(r.Host)
	addr := net.JoinHostPort(host, fmt.Sprint(r.Port))
	t0 := time.Now()
	raw, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		res.Error = dialErr(err)
		return res
	}
	defer raw.Close()
	res.Steps = append(res.Steps, "انفتح الاتصال بـ "+ms(time.Since(t0)))
	t1 := time.Now()
	c := tls.Client(raw, &tls.Config{ServerName: host, InsecureSkipVerify: true})
	c.SetDeadline(time.Now().Add(8 * time.Second))
	if err := c.Handshake(); err != nil {
		res.Error = "مصافحة TLS فشلت: " + err.Error()
		return res
	}
	res.Steps = append(res.Steps, "مصافحة TLS خلصت بـ "+ms(time.Since(t1)))
	st := c.ConnectionState()
	res.Cert = certInfo(st, host)
	b, err := payloadBytes(r)
	if err == nil && len(b) > 0 {
		n, _ := c.Write(b)
		res.Sent = n
		got := readReply(c, time.Duration(r.Wait)*time.Second)
		fill(&res, got, r.Port, false)
	}
	res.OK = true
	return res
}

func certInfo(st tls.ConnectionState, host string) *CertInfo {
	if len(st.PeerCertificates) == 0 {
		return nil
	}
	c := st.PeerCertificates[0]
	ci := &CertInfo{Subject: c.Subject.String(), Issuer: c.Issuer.String(), NotBefore: c.NotBefore.Format("2006-01-02"),
		NotAfter: c.NotAfter.Format("2006-01-02"), DaysLeft: int(time.Until(c.NotAfter).Hours() / 24), Names: c.DNSNames,
		Version: tls.VersionName(st.Version)}
	for _, ip := range c.IPAddresses {
		ci.Names = append(ci.Names, ip.String())
	}
	// هل الشهادة موثوقة فعلاً (بالنظام)؟
	inter := x509Pool(st)
	_, err := c.Verify(x509Opts(host, inter))
	ci.Trusted = err == nil
	if err != nil {
		ci.TrustErr = err.Error()
	}
	return ci
}

func sendHTTP(r SendReq) SendRes {
	res := SendRes{}
	method := strings.ToUpper(strings.TrimSpace(r.Method))
	if method == "" {
		method = "GET"
	}
	u := strings.TrimSpace(r.URL)
	if !strings.Contains(u, "://") {
		u = "http://" + u
	}
	var body io.Reader
	if r.Body != "" {
		body = strings.NewReader(r.Body)
	}
	req, err := http.NewRequest(method, u, body)
	if err != nil {
		res.Error = "الرابط غلط"
		return res
	}
	for _, l := range strings.Split(r.Headers, "\n") {
		if k, v, ok := strings.Cut(l, ":"); ok && strings.TrimSpace(k) != "" {
			req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
		}
	}
	var tDNS, tConn, tTLS, tFirst time.Time
	t0 := time.Now()
	trace := &httptrace.ClientTrace{
		DNSDone:              func(httptrace.DNSDoneInfo) { tDNS = time.Now() },
		ConnectDone:          func(string, string, error) { tConn = time.Now() },
		TLSHandshakeDone:     func(tls.ConnectionState, error) { tTLS = time.Now() },
		GotFirstResponseByte: func() { tFirst = time.Now() },
	}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	cl := &http.Client{Timeout: time.Duration(max(r.Wait, 10)) * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: r.Insecure}, DisableKeepAlives: true, Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Do(req)
	if err != nil {
		res.Error = err.Error()
		if strings.Contains(res.Error, "certificate") {
			res.Error += " — فعّل «اقبل الشهادات غير الموثوقة» إذا تريد تكمل"
		}
		return res
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	step := func(name string, t, from time.Time) {
		if !t.IsZero() {
			res.Steps = append(res.Steps, name+" "+ms(t.Sub(from)))
		}
	}
	step("DNS:", tDNS, t0)
	if !tDNS.IsZero() {
		step("الاتصال:", tConn, tDNS)
	} else {
		step("الاتصال:", tConn, t0)
	}
	step("TLS:", tTLS, tConn)
	if !tTLS.IsZero() {
		step("أول بايت من الرد:", tFirst, tTLS)
	} else {
		step("أول بايت من الرد:", tFirst, tConn)
	}
	res.Steps = append(res.Steps, "المجموع: "+ms(time.Since(t0)))
	res.Status = resp.Status
	res.Headers = map[string]string{}
	for k, v := range resp.Header {
		res.Headers[k] = strings.Join(v, ", ")
	}
	if resp.TLS != nil {
		res.Cert = certInfo(*resp.TLS, req.URL.Hostname())
	}
	fill(&res, data, 0, false)
	res.Kind = "HTTP"
	res.OK = true
	return res
}

func dialErr(err error) string {
	s := err.Error()
	switch {
	case isRefused(err):
		return "الجهاز موجود بس رفض الاتصال (المنفذ مسدود أو ما أكو برنامج يستمع عليه)"
	case strings.Contains(s, "timeout"), strings.Contains(s, "i/o timeout"):
		return "ما رد خلال 5 ثواني (الجهاز مطفي، أو جدار حماية يمنع، أو الشبكة ما توصل)"
	case strings.Contains(s, "no such host"):
		return "ما لگيت هذا الاسم"
	case strings.Contains(s, "unreachable"):
		return "الشبكة ما توصل لهذا العنوان"
	}
	return s
}
