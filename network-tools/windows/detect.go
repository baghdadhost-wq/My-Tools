package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
)

// detect: يخمّن البروتوكول من أول البيانات (ومن المنفذ إذا ما عرف)، ويرجع ملخص قصير
func detect(b []byte, port int, udp bool) (kind, info string) {
	if len(b) == 0 {
		return "", ""
	}
	s := string(b[:min(len(b), 2048)])
	first := s
	if i := strings.IndexAny(first, "\r\n"); i >= 0 {
		first = first[:i]
	}
	first = strings.TrimSpace(first)
	upper := strings.ToUpper(first)

	switch {
	case isHTTPStart(b):
		host := headerValue(s, "Host")
		info = trimTo(first, 160)
		if host != "" {
			info += "  (Host: " + host + ")"
		}
		switch {
		case strings.Contains(first, " RTSP/"):
			return "RTSP", info
		case strings.Contains(first, " SIP/"):
			return "SIP", info
		case strings.EqualFold(headerValue(s, "Upgrade"), "websocket"):
			return "WebSocket", info
		case strings.HasPrefix(upper, "M-SEARCH") || strings.HasPrefix(upper, "NOTIFY * HTTP"):
			return "SSDP", info
		}
		return "HTTP", info
	case strings.HasPrefix(upper, "INVITE SIP:") || strings.HasPrefix(upper, "REGISTER SIP:") || strings.HasPrefix(first, "SIP/2.0"):
		return "SIP", trimTo(first, 160)
	case len(b) >= 6 && b[0] == 0x16 && b[1] == 0x03 && b[5] == 0x01:
		sni, ver := tlsClientHello(b)
		info = "ClientHello " + ver
		if sni != "" {
			info += "  SNI=" + sni
		}
		return "TLS", info
	case len(b) >= 3 && b[0] >= 0x14 && b[0] <= 0x17 && b[1] == 0x03 && b[2] <= 0x04:
		return "TLS", "سجل TLS (مشفر)"
	case strings.HasPrefix(s, "SSH-"):
		return "SSH", trimTo(first, 120)
	case len(b) >= 4 && b[0] == 0x50 && b[1] == 0x50 && b[2] == 0x82 && b[3] == 0x7d:
		return "ZKTeco", "بروتوكول أجهزة البصمة الثنائي (TCP)"
	case len(b) >= 2 && b[0] == 0x10 && (bytes.Contains(b[:min(len(b), 40)], []byte("MQTT")) || bytes.Contains(b[:min(len(b), 40)], []byte("MQIsdp"))):
		return "MQTT", "CONNECT " + mqttClientID(b)
	case len(b) >= 4 && b[0] == '*' && bytes.Contains(b[:min(len(b), 64)], []byte("\r\n$")):
		return "Redis", trimTo(strings.ReplaceAll(s, "\r\n", " "), 120)
	case modbus(b):
		return "Modbus TCP", fmt.Sprintf("unit=%d function=%d", b[6], b[7])
	case hasCmd(upper, "EHLO", "HELO", "MAIL FROM", "RCPT TO", "STARTTLS"):
		return "SMTP", trimTo(first, 120)
	case hasCmd(upper, "USER ", "PASS ", "SYST", "PASV", "EPSV", "LIST", "RETR ", "STOR ", "AUTH TLS", "FEAT"):
		return "FTP", maskPass(trimTo(first, 120))
	case udp && dnsQuery(b) != "":
		k := "DNS"
		if port == 5353 {
			k = "mDNS"
		}
		return k, "سؤال عن " + dnsQuery(b)
	case udp && len(b) == 48 && (b[0]&0x07 == 3 || b[0]&0x07 == 4):
		return "NTP", "طلب وقت"
	case udp && len(b) > 2 && b[0] == 0x30 && (port == 161 || port == 162):
		return "SNMP", "رسالة SNMP"
	case udp && len(b) >= 240 && (port == 67 || port == 68) && b[236] == 99 && b[237] == 130:
		return "DHCP", "طلب DHCP"
	}
	t := bytes.TrimSpace(b)
	if len(t) > 0 && (t[0] == '{' || t[0] == '[') && isMostlyText(b) {
		return "JSON", trimTo(strings.ReplaceAll(string(t), "\n", " "), 120)
	}
	if k := wellKnown(port, udp); k != "" {
		if isMostlyText(b) {
			return k + "?", trimTo(first, 120)
		}
		return k + "?", "بيانات ثنائية"
	}
	if isMostlyText(b) {
		return "Text", trimTo(first, 120)
	}
	return "Binary", fmt.Sprintf("%d بايت أولها %x", len(b), b[:min(len(b), 8)])
}

var httpMethods = []string{"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE ", "DESCRIBE ", "SETUP ", "PLAY ", "M-SEARCH ", "NOTIFY ", "SUBSCRIBE "}

func isHTTPStart(b []byte) bool {
	for _, m := range httpMethods {
		if bytes.HasPrefix(b, []byte(m)) {
			return true
		}
	}
	return bytes.HasPrefix(b, []byte("HTTP/1."))
}

func headerValue(s, name string) string {
	for _, l := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(l, ":")
		if ok && strings.EqualFold(strings.TrimSpace(k), name) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func hasCmd(upper string, cmds ...string) bool {
	for _, c := range cmds {
		if strings.HasPrefix(upper, c) {
			return true
		}
	}
	return false
}

func maskPass(s string) string {
	if strings.HasPrefix(strings.ToUpper(s), "PASS ") {
		return "PASS ****"
	}
	return s
}

func trimTo(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// tlsClientHello يطلع اسم الموقع (SNI) والإصدار من أول رسالة TLS
func tlsClientHello(b []byte) (sni, ver string) {
	ver = map[byte]string{1: "TLS 1.0", 2: "TLS 1.1", 3: "TLS 1.2", 4: "TLS 1.3"}[b[2]]
	p := 5 + 4 + 2 + 32 // record + handshake header + version + random
	if len(b) < p+1 {
		return
	}
	p += 1 + int(b[p]) // session id
	if len(b) < p+2 {
		return
	}
	p += 2 + int(binary.BigEndian.Uint16(b[p:])) // cipher suites
	if len(b) < p+1 {
		return
	}
	p += 1 + int(b[p]) // compression
	if len(b) < p+2 {
		return
	}
	end := p + 2 + int(binary.BigEndian.Uint16(b[p:]))
	p += 2
	for p+4 <= len(b) && p+4 <= end {
		typ, l := binary.BigEndian.Uint16(b[p:]), int(binary.BigEndian.Uint16(b[p+2:]))
		p += 4
		if p+l > len(b) {
			return
		}
		switch typ {
		case 0: // server_name
			if l >= 5 {
				n := int(binary.BigEndian.Uint16(b[p+3:]))
				if p+5+n <= len(b) {
					sni = string(b[p+5 : p+5+n])
				}
			}
		case 43: // supported_versions
			if l >= 3 && bytes.Contains(b[p:p+l], []byte{3, 4}) {
				ver = "TLS 1.3"
			}
		}
		p += l
	}
	return
}

func mqttClientID(b []byte) string {
	i := bytes.Index(b, []byte("MQTT"))
	if i < 0 {
		return ""
	}
	p := i + 4 + 1 + 1 + 2 // name + level + flags + keepalive
	if len(b) < p+2 {
		return ""
	}
	n := int(binary.BigEndian.Uint16(b[p:]))
	if len(b) < p+2+n || n > 200 {
		return ""
	}
	return "client=" + string(b[p+2:p+2+n])
}

func modbus(b []byte) bool {
	if len(b) < 8 || b[2] != 0 || b[3] != 0 {
		return false
	}
	l := int(binary.BigEndian.Uint16(b[4:]))
	return l >= 2 && l <= 256 && l+6 == len(b) && b[7] >= 1 && b[7] <= 43
}

// dnsQuery: اسم السؤال إذا الرسالة سؤال DNS صالح
func dnsQuery(b []byte) string {
	if len(b) < 17 || b[2]&0x80 != 0 || binary.BigEndian.Uint16(b[4:]) == 0 {
		return ""
	}
	var parts []string
	p := 12
	for p < len(b) {
		l := int(b[p])
		if l == 0 {
			if len(parts) == 0 {
				return ""
			}
			return strings.Join(parts, ".")
		}
		if l > 63 || p+1+l > len(b) {
			return ""
		}
		for _, c := range b[p+1 : p+1+l] {
			if c < 33 || c > 126 {
				return ""
			}
		}
		parts = append(parts, string(b[p+1:p+1+l]))
		p += 1 + l
	}
	return ""
}

func wellKnown(port int, udp bool) string {
	if udp {
		return map[int]string{53: "DNS", 67: "DHCP", 69: "TFTP", 123: "NTP", 161: "SNMP", 514: "Syslog", 1900: "SSDP", 5353: "mDNS", 5060: "SIP", 4370: "ZKTeco"}[port]
	}
	return map[int]string{21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB", 502: "Modbus", 554: "RTSP",
		587: "SMTP", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1883: "MQTT", 3306: "MySQL", 3389: "RDP", 4370: "ZKTeco", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
		8080: "HTTP", 8443: "HTTPS", 8883: "MQTT/TLS", 9100: "Printer"}[port]
}
