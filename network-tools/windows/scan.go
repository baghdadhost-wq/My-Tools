package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// مهمة فحص (منافذ أو أجهزة): تشتغل بالخلفية والواجهة تسأل عن تقدمها
type Job struct {
	sync.Mutex
	ID      int          `json:"id"`
	Kind    string       `json:"kind"` // ports | discover
	Target  string       `json:"target"`
	Total   int          `json:"total"`
	Done    int          `json:"done"`
	Running bool         `json:"running"`
	Error   string       `json:"error,omitempty"`
	Results []ScanResult `json:"results"`
	Started string       `json:"started"`
	Took    string       `json:"took,omitempty"`
	cancel  context.CancelFunc
}

type ScanResult struct {
	Host    string `json:"host"`
	Port    int    `json:"port,omitempty"`
	State   string `json:"state"` // open | closed | alive
	Service string `json:"service,omitempty"`
	Banner  string `json:"banner,omitempty"`
	Name    string `json:"name,omitempty"` // اسم الجهاز (DNS)
	MAC     string `json:"mac,omitempty"`
	Ports   []int  `json:"ports,omitempty"` // المنافذ المفتوحة (بالاكتشاف)
	MS      int    `json:"ms,omitempty"`
}

var jobs = struct {
	sync.Mutex
	seq int
	m   map[int]*Job
}{m: map[int]*Job{}}

func newJob(kind, target string, total int) (*Job, context.Context) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	jobs.Lock()
	jobs.seq++
	j := &Job{ID: jobs.seq, Kind: kind, Target: target, Total: total, Running: true, Started: now(), cancel: cancel}
	jobs.m[j.ID] = j
	for id := range jobs.m { // نخلي آخر 20 مهمة بس
		if id < jobs.seq-20 {
			delete(jobs.m, id)
		}
	}
	jobs.Unlock()
	return j, ctx
}

func getJob(id int) *Job {
	jobs.Lock()
	defer jobs.Unlock()
	return jobs.m[id]
}

func (j *Job) snapshot() map[string]any {
	j.Lock()
	defer j.Unlock()
	res := append([]ScanResult{}, j.Results...)
	return map[string]any{"id": j.ID, "kind": j.Kind, "target": j.Target, "total": j.Total, "done": j.Done, "running": j.Running,
		"error": j.Error, "results": res, "started": j.Started, "took": j.Took}
}

var commonPorts = []int{21, 22, 23, 25, 53, 80, 81, 110, 135, 139, 143, 443, 445, 502, 554, 587, 993, 995, 1433, 1883, 3306, 3389, 4370,
	5000, 5432, 5900, 6379, 7788, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 9090, 9100}

// startPortScan: فحص منافذ TCP لجهاز (بالاتصال الكامل، بدون صلاحيات خاصة)
func startPortScan(host string, ports []int, timeout time.Duration, banner bool) (*Job, error) {
	host = strings.TrimSpace(host)
	ips, err := net.LookupHost(host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("ما لگيت العنوان %s", host)
	}
	ip := ips[0]
	j, ctx := newJob("ports", host, len(ports))
	go func() {
		start := time.Now()
		sem := make(chan struct{}, 200)
		var wg sync.WaitGroup
		for _, p := range ports {
			if ctx.Err() != nil {
				break
			}
			sem <- struct{}{}
			wg.Add(1)
			go func(p int) {
				defer func() { <-sem; wg.Done() }()
				r := probePort(ctx, ip, p, timeout, banner)
				j.Lock()
				j.Done++
				if r.State == "open" {
					j.Results = append(j.Results, r)
					sort.Slice(j.Results, func(a, b int) bool { return j.Results[a].Port < j.Results[b].Port })
				}
				j.Unlock()
			}(p)
		}
		wg.Wait()
		finish(j, ctx, start)
	}()
	return j, nil
}

func finish(j *Job, ctx context.Context, start time.Time) {
	j.Lock()
	j.Running = false
	j.Took = time.Since(start).Round(100 * time.Millisecond).String()
	if errors.Is(ctx.Err(), context.Canceled) {
		j.Error = "انوقف"
	}
	j.Unlock()
	j.cancel()
}

func probePort(ctx context.Context, ip string, p int, timeout time.Duration, banner bool) ScanResult {
	r := ScanResult{Host: ip, Port: p, State: "closed"}
	d := net.Dialer{Timeout: timeout}
	t0 := time.Now()
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, fmt.Sprint(p)))
	if err != nil {
		if isRefused(err) {
			r.State = "refused"
		}
		return r
	}
	defer c.Close()
	r.State, r.MS = "open", int(time.Since(t0).Milliseconds())
	r.Service = wellKnown(p, false)
	if !banner {
		return r
	}
	// بعض الخدمات تحچي أول (SSH، FTP، SMTP...)، وإذا سكتت نسأل بطلب HTTP بسيط
	c.SetReadDeadline(time.Now().Add(1200 * time.Millisecond))
	buf := make([]byte, 1024)
	n, _ := c.Read(buf)
	if n == 0 {
		c.SetWriteDeadline(time.Now().Add(time.Second))
		c.Write([]byte("HEAD / HTTP/1.0\r\nHost: " + ip + "\r\n\r\n"))
		c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		n, _ = c.Read(buf)
	}
	if n > 0 {
		b := buf[:n]
		k, _ := detect(b, p, false)
		if strings.HasPrefix(string(b), "HTTP/") {
			k = "HTTP"
			if s := headerValue(string(b), "Server"); s != "" {
				r.Banner = "Server: " + s
			} else {
				r.Banner = trimTo(strings.SplitN(string(b), "\r\n", 2)[0], 80)
			}
		} else {
			r.Banner = trimTo(strings.TrimSpace(printable(b)), 120)
		}
		if k != "Text" && k != "Binary" && !strings.HasSuffix(k, "?") {
			r.Service = k
		}
	}
	return r
}

func isRefused(err error) bool {
	s := err.Error()
	return strings.Contains(s, "refused") || strings.Contains(s, "actively refused")
}

// startDiscover: يكتشف الأجهزة الشغالة بشبكة (CIDR لحد /22). الجهاز يعتبر موجود إذا قبل اتصال أو رفضه بنفسه.
func startDiscover(cidr string, ports []int, timeout time.Duration) (*Job, error) {
	hosts, err := hostsOf(cidr)
	if err != nil {
		return nil, err
	}
	if len(ports) == 0 {
		ports = []int{80, 443, 22, 445, 139, 135, 3389, 8080, 554, 4370, 8081, 9100, 23, 53, 5000, 62078}
	}
	j, ctx := newJob("discover", cidr, len(hosts))
	go func() {
		start := time.Now()
		sem := make(chan struct{}, 64)
		var wg sync.WaitGroup
		for _, h := range hosts {
			if ctx.Err() != nil {
				break
			}
			sem <- struct{}{}
			wg.Add(1)
			go func(h string) {
				defer func() { <-sem; wg.Done() }()
				r := probeHost(ctx, h, ports, timeout)
				j.Lock()
				j.Done++
				if r.State == "alive" {
					j.Results = append(j.Results, r)
				}
				j.Unlock()
			}(h)
		}
		wg.Wait()
		// عناوين MAC من جدول ARP مال النظام (يتعبى بعد ما نتصل)، وأسماء الأجهزة من DNS
		macs := arpTable()
		j.Lock()
		for i := range j.Results {
			j.Results[i].MAC = macs[j.Results[i].Host]
		}
		res := j.Results
		j.Unlock()
		var nwg sync.WaitGroup
		for i := range res {
			nwg.Add(1)
			go func(i int) {
				defer nwg.Done()
				rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
				defer cancel()
				if names, err := net.DefaultResolver.LookupAddr(rctx, res[i].Host); err == nil && len(names) > 0 {
					j.Lock()
					j.Results[i].Name = strings.TrimSuffix(names[0], ".")
					j.Unlock()
				}
			}(i)
		}
		nwg.Wait()
		// أجهزة بجدول ARP ما ردت على أي منفذ (موجودة بس مسكّرة)
		j.Lock()
		have := map[string]bool{}
		for _, r := range j.Results {
			have[r.Host] = true
		}
		_, ipnet, _ := net.ParseCIDR(cidr)
		for ip, mac := range macs {
			if !have[ip] && ipnet != nil && ipnet.Contains(net.ParseIP(ip)) {
				j.Results = append(j.Results, ScanResult{Host: ip, State: "alive", MAC: mac, Banner: "من جدول ARP (ما رد على المنافذ)"})
			}
		}
		sort.Slice(j.Results, func(a, b int) bool { return ipLess(j.Results[a].Host, j.Results[b].Host) })
		j.Unlock()
		finish(j, ctx, start)
	}()
	return j, nil
}

func probeHost(ctx context.Context, h string, ports []int, timeout time.Duration) ScanResult {
	r := ScanResult{Host: h, State: "dead"}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, p := range ports {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			d := net.Dialer{Timeout: timeout}
			t0 := time.Now()
			c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(h, fmt.Sprint(p)))
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				c.Close()
				r.State = "alive"
				r.Ports = append(r.Ports, p)
				if r.MS == 0 {
					r.MS = int(time.Since(t0).Milliseconds())
				}
			} else if isRefused(err) {
				r.State = "alive"
				if r.MS == 0 {
					r.MS = int(time.Since(t0).Milliseconds())
				}
			}
		}(p)
	}
	wg.Wait()
	sort.Ints(r.Ports)
	return r
}

func hostsOf(cidr string) ([]string, error) {
	cidr = strings.TrimSpace(cidr)
	if !strings.Contains(cidr, "/") {
		cidr += "/24"
	}
	ip, n, err := net.ParseCIDR(cidr)
	if err != nil || ip.To4() == nil {
		return nil, fmt.Errorf("اكتب الشبكة مثل 192.168.1.0/24")
	}
	ones, _ := n.Mask.Size()
	if ones < 22 {
		return nil, errors.New("الشبكة كبيرة (لحد /22 يعني 1024 عنوان)")
	}
	var out []string
	base := n.IP.To4()
	size := 1 << (32 - ones)
	for i := 1; i < size-1 || (size <= 2 && i < size); i++ {
		v := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
		v += uint32(i)
		out = append(out, fmt.Sprintf("%d.%d.%d.%d", v>>24, v>>16&255, v>>8&255, v&255))
	}
	return out, nil
}

func ipLess(a, b string) bool {
	pa, pb := net.ParseIP(a).To4(), net.ParseIP(b).To4()
	if pa == nil || pb == nil {
		return a < b
	}
	for i := 0; i < 4; i++ {
		if pa[i] != pb[i] {
			return pa[i] < pb[i]
		}
	}
	return false
}

var macRe = regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){3})\D+?((?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})`)

// arpTable: عنوان ← MAC من النظام (ويندوز: arp -a، لينكس: /proc/net/arp)
func arpTable() map[string]string {
	out := map[string]string{}
	var text string
	if runtime.GOOS == "linux" {
		if b, err := exec.Command("cat", "/proc/net/arp").Output(); err == nil {
			text = string(b)
		}
	} else if b, err := exec.Command("arp", "-a").Output(); err == nil {
		text = string(b)
	}
	for _, l := range strings.Split(text, "\n") {
		if m := macRe.FindStringSubmatch(l); m != nil {
			mac := strings.ToUpper(strings.ReplaceAll(m[2], "-", ":"))
			if mac != "FF:FF:FF:FF:FF:FF" && mac != "00:00:00:00:00:00" && !strings.HasPrefix(mac, "01:00:5E") {
				out[m[1]] = mac
			}
		}
	}
	return out
}

// localNets: شبكات الحاسبة (لاقتراح الاكتشاف)
func localNets() []map[string]string {
	var out []map[string]string
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok || n.IP.To4() == nil || n.IP.IsLinkLocalUnicast() {
				continue
			}
			ones, _ := n.Mask.Size()
			if ones < 22 {
				ones = 24
			}
			_, sub, _ := net.ParseCIDR(fmt.Sprintf("%s/%d", n.IP, ones))
			out = append(out, map[string]string{"name": i.Name, "ip": n.IP.String(), "net": sub.String()})
		}
	}
	return out
}
