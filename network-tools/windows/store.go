package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Entry سطر بالسجل: اتصال، بيانات، رد، أو ملاحظة
type Entry struct {
	ID     int    `json:"id"`
	T      string `json:"t"`
	Event  string `json:"event"` // connect | data | reply | close | udp | note | error
	Proto  string `json:"proto,omitempty"`
	Src    string `json:"src,omitempty"` // العنوان:المنفذ مال المرسل
	SrcIP  string `json:"srcIp,omitempty"`
	Port   int    `json:"port,omitempty"` // المنفذ المحلي اللي وصل عليه
	Conn   int    `json:"conn,omitempty"` // رقم الاتصال (TCP)
	Kind   string `json:"kind,omitempty"` // البروتوكول المكتشف
	Info   string `json:"info,omitempty"`
	Bytes  int    `json:"bytes,omitempty"`
	Text   string `json:"text,omitempty"`
	Hex    string `json:"hex,omitempty"`
	Strong bool   `json:"strong,omitempty"` // مهم (مصدر جديد، بيانات)
}

type Source struct {
	IP     string         `json:"ip"`
	First  string         `json:"first"`
	Last   string         `json:"last"`
	Conns  int            `json:"conns"`
	Msgs   int            `json:"msgs"`
	Bytes  int            `json:"bytes"`
	Ports  map[string]int `json:"ports"`
	Kinds  map[string]int `json:"kinds"`
	Serial string         `json:"serial,omitempty"`
}

const maxEntries = 5000
const maxText = 64 << 10

var store = struct {
	sync.Mutex
	seq     int
	entries []Entry
	sources map[string]*Source
	file    *os.File
	path    string
}{sources: map[string]*Source{}}

func now() string { return time.Now().Format("2006-01-02 15:04:05.000") }

func openLog(dir string) {
	store.Lock()
	defer store.Unlock()
	if store.file != nil {
		store.file.Close()
	}
	os.MkdirAll(dir, 0o755)
	store.path = filepath.Join(dir, "net-log-"+time.Now().Format("2006-01-02_15-04-05")+".txt")
	f, err := os.Create(store.path)
	if err == nil {
		store.file = f
	} else {
		store.file, store.path = nil, ""
	}
}

func addEntry(e Entry) Entry {
	store.Lock()
	defer store.Unlock()
	store.seq++
	e.ID = store.seq
	if e.T == "" {
		e.T = now()
	}
	store.entries = append(store.entries, e)
	if len(store.entries) > maxEntries {
		store.entries = store.entries[len(store.entries)-maxEntries:]
	}
	if e.SrcIP != "" {
		s := store.sources[e.SrcIP]
		if s == nil {
			s = &Source{IP: e.SrcIP, First: e.T, Ports: map[string]int{}, Kinds: map[string]int{}}
			store.sources[e.SrcIP] = s
		}
		s.Last = e.T
		if e.Port > 0 {
			s.Ports[fmt.Sprintf("%s %d", e.Proto, e.Port)]++
		}
		switch e.Event {
		case "connect":
			s.Conns++
		case "data", "udp":
			s.Msgs++
			s.Bytes += e.Bytes
			if e.Kind != "" {
				s.Kinds[e.Kind]++
			}
		}
		if sn := serialFrom(e.Info + " " + e.Text); sn != "" {
			s.Serial = sn
		}
	}
	if store.file != nil {
		store.file.WriteString(strings.ReplaceAll(formatEntry(e), "\n", "\r\n"))
	}
	return e
}

// serialFrom رقم تسلسلي إذا الجهاز كتبه بالطلب (SN=...)
func serialFrom(s string) string {
	i := strings.Index(s, "SN=")
	if i < 0 {
		return ""
	}
	s = s[i+3:]
	end := strings.IndexAny(s, "& \r\n\t")
	if end >= 0 {
		s = s[:end]
	}
	if len(s) > 40 {
		s = s[:40]
	}
	return s
}

func formatEntry(e Entry) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s  [%s]", e.T, e.Event)
	if e.Proto != "" {
		fmt.Fprintf(&b, " %s %d", e.Proto, e.Port)
	}
	if e.Src != "" {
		fmt.Fprintf(&b, " from %s", e.Src)
	}
	if e.Conn > 0 {
		fmt.Fprintf(&b, " #%d", e.Conn)
	}
	if e.Kind != "" {
		fmt.Fprintf(&b, "  {%s}", e.Kind)
	}
	if e.Info != "" {
		b.WriteString("  " + e.Info)
	}
	if e.Bytes > 0 {
		fmt.Fprintf(&b, "  (%d bytes)", e.Bytes)
	}
	b.WriteString("\n")
	if e.Text != "" {
		b.WriteString("----- text -----\n" + e.Text + "\n")
	}
	if e.Hex != "" {
		b.WriteString("----- hex -----\n" + e.Hex + "\n")
	}
	if e.Text != "" || e.Hex != "" {
		b.WriteString("----- end -----\n")
	}
	return b.String()
}

func entriesSince(id int, limit int) []Entry {
	store.Lock()
	defer store.Unlock()
	i := sort.Search(len(store.entries), func(i int) bool { return store.entries[i].ID > id })
	out := append([]Entry(nil), store.entries[i:]...)
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out
}

func sourcesList() []Source {
	store.Lock()
	defer store.Unlock()
	out := make([]Source, 0, len(store.sources))
	for _, s := range store.sources {
		c := *s
		c.Ports, c.Kinds = map[string]int{}, map[string]int{}
		for k, v := range s.Ports {
			c.Ports[k] = v
		}
		for k, v := range s.Kinds {
			c.Kinds[k] = v
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Last > out[j].Last })
	return out
}

func clearStore() {
	store.Lock()
	defer store.Unlock()
	store.entries = nil
	store.sources = map[string]*Source{}
}

// printable: النص كما هو، والبايتات الغريبة بصيغة \xNN
func printable(b []byte) string {
	if len(b) > maxText {
		b = b[:maxText]
	}
	var sb strings.Builder
	for len(b) > 0 {
		c, n := utf8.DecodeRune(b)
		switch {
		case c == utf8.RuneError && n <= 1, c < 32 && c != '\t' && c != '\n' && c != '\r', c == 0x7f:
			fmt.Fprintf(&sb, "\\x%02x", b[0])
			n = 1
		default:
			sb.WriteRune(c)
		}
		b = b[n:]
	}
	return sb.String()
}

func hexDump(b []byte) string {
	const lim = 4096
	more := 0
	if len(b) > lim {
		more = len(b) - lim
		b = b[:lim]
	}
	var sb strings.Builder
	for i := 0; i < len(b); i += 16 {
		end := min(i+16, len(b))
		fmt.Fprintf(&sb, "%04x  %-48s  ", i, spaced(hex.EncodeToString(b[i:end])))
		for _, c := range b[i:end] {
			if c >= 32 && c < 127 {
				sb.WriteByte(c)
			} else {
				sb.WriteByte('.')
			}
		}
		sb.WriteByte('\n')
	}
	if more > 0 {
		fmt.Fprintf(&sb, "... (%d bytes more)\n", more)
	}
	return strings.TrimRight(sb.String(), "\n")
}

func spaced(h string) string {
	var sb strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			sb.WriteByte(' ')
		}
		sb.WriteString(h[i : i+2])
	}
	return sb.String()
}

// isMostlyText: نص مقروء (حتى نقرر نعرض hex أو لا)
func isMostlyText(b []byte) bool {
	if len(b) == 0 {
		return true
	}
	if !utf8.Valid(b) {
		return false
	}
	bad := 0
	for _, c := range b {
		if c < 32 && c != '\t' && c != '\n' && c != '\r' {
			bad++
		}
	}
	return bad*20 < len(b)
}
