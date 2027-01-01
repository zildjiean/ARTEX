//go:build linux

package server

import (
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// udpWatch sees every UDP packet of this network namespace, sent or received.
type udpWatch struct {
	mu   sync.Mutex
	seen map[string]int // "address:port" and for DNS the name
}

func watchUDP(t *testing.T) *udpWatch {
	t.Helper()
	all := int(binary.NativeEndian.Uint16(binary.BigEndian.AppendUint16(nil, syscall.ETH_P_ALL)))
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, all)
	if err != nil {
		t.Skipf("no packet socket: %v", err)
	}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Usec: 200_000})
	w := &udpWatch{seen: map[string]int{}}
	stop, done := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() { close(stop); <-done; _ = syscall.Close(fd) })
	go func() {
		defer close(done)
		buf := make([]byte, 65536)
		for {
			select {
			case <-stop:
				return
			default:
			}
			n, _, err := syscall.Recvfrom(fd, buf, 0)
			if err != nil {
				continue
			}
			if what := describeUDP(buf[:n]); what != "" {
				w.mu.Lock()
				w.seen[what]++
				w.mu.Unlock()
			}
		}
	}()
	return w
}

func describeUDP(p []byte) string {
	var to netip.Addr
	switch {
	case len(p) >= 20 && p[0]>>4 == 4 && p[9] == syscall.IPPROTO_UDP:
		to, _ = netip.AddrFromSlice(p[16:20])
		p = p[int(p[0]&15)*4:]
	case len(p) >= 40 && p[0]>>4 == 6 && p[6] == syscall.IPPROTO_UDP:
		to, _ = netip.AddrFromSlice(p[24:40])
		p = p[40:]
	default:
		return ""
	}
	if len(p) < 8 {
		return ""
	}
	what := netip.AddrPortFrom(to, binary.BigEndian.Uint16(p[2:])).String()
	var m dnsmessage.Parser
	if _, err := m.Start(p[8:]); err == nil {
		if q, err := m.Question(); err == nil {
			what += " " + q.Name.String()
		}
	}
	return what
}

func (w *udpWatch) list() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Sorted(maps.Keys(w.seen))
}

// Chromium sends no UDP of its own in the shared browser: no DNS query for a name of a
// page, no WebRTC, no QUIC, no mDNS.
func TestPoolChromiumNoDirectUDP(t *testing.T) {
	w := newPoolWorld(t)
	page := func(body string) func(http.ResponseWriter, *http.Request) {
		return func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "text/html; charset=utf-8")
			rw.Header().Set("X-DNS-Prefetch-Control", "on")
			rw.Header().Set("Alt-Svc", `h3=":443"; ma=3600`)
			rw.Header().Add("Link", `<http://early.example.org>; rel=preconnect`)
			_, _ = io.WriteString(rw, "<!doctype html><link rel=icon href='data:,'><title>shop</title><body>"+body)
		}
	}
	w.more = map[string]func(http.ResponseWriter, *http.Request){
		"/names": page(`<p id=o>nothing</p>
<link rel=dns-prefetch href="//dnsprefetch.example.org"><link rel=preconnect href="http://preconnect.example.org">
<link rel=prefetch href="http://prefetch.example.org/x"><link rel=preload as=script href="http://preload.example.org/x">
<link rel=prerender href="http://prerender.example.org/"><link rel=stylesheet href="http://style.example.org/x">
<script type=speculationrules>{"prefetch":[{"source":"list","urls":["http://speculation.example.org/"]}],"prerender":[{"source":"list","urls":["/next"]}]}</script>
<img src="http://image.example.org/x"><script async src="http://script.example.org/x"></script><iframe src="http://frame.example.org/"></iframe>
<a href="http://link.example.org/" ping="http://ping.example.org/">Link</a> <a href="http://bare-name/">Bare</a>
<button onclick="const c=new RTCPeerConnection({iceServers:[{urls:['stun:stun.example.org','stun:203.0.113.9:3478','turn:turn.example.org']
,username:'a',credential:'b'}]});
c.createDataChannel('x');c.onicegatheringstatechange=()=>c.iceGatheringState=='complete'&&(o.textContent+=' gathered;');
c.onicecandidate=e=>e.candidate&&e.candidate.candidate&&(o.textContent+=' candidate['+e.candidate.candidate+']');
c.createOffer().then(x=>c.setLocalDescription(x));fetch('http://fetch.example.org/').catch(()=>{});try{new WebSocket('ws://socket.example.org/')}catch(e){}">Go</button>`),
		"/next": page("<p>next</p>"),
	}
	watch := watchUDP(t)
	p, _ := w.pool(t, 2, nil)
	r := w.run(t, p, w.task(t, "shop", nil, "shop.example.com"), 1)
	r.open("http://shop.example.com/names")
	for _, step := range [][2]string{{"browser_hover", "a >> nth=0"}, {"browser_hover", "a >> nth=1"}, {"browser_click", "button"}} {
		if out, bad := r.call(step[0], map[string]any{"target": step[1]}); bad {
			t.Errorf("%v: %s", step, out)
		}
	}
	if out := r.reads("gathered;"); strings.Contains(out, "candidate[") {
		t.Errorf("the page learned an address of this machine: %s", out)
	}
	for _, f := range []string{"/proc/net/udp", "/proc/net/udp6"} {
		if b, _ := os.ReadFile(f); strings.Contains(string(b), ":14E9 ") { // 5353
			t.Errorf("a socket for mDNS is open: %s", b)
		}
	}
	if out, bad := r.call("browser_click", map[string]any{"target": "a >> nth=0"}); bad {
		t.Errorf("the link: %s", out)
	}
	_, _ = r.call("browser_navigate", map[string]any{"url": "http://shop.example.com/next"})
	time.Sleep(3 * time.Second)
	for _, h := range []string{"prefetch", "image", "frame", "link", "fetch"} {
		if w.reached(h+".example.org/") || w.reached(h+".example.org/x") {
			t.Errorf("%s was reached", h)
		}
	}
	if got := watch.list(); len(got) > 0 {
		t.Errorf("UDP of the browser:\n%s", strings.Join(got, "\n"))
	}
	// The watch itself works.
	c, err := (&net.Dialer{}).Dial("udp", "127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprint(c, "x")
	_ = c.Close()
	time.Sleep(300 * time.Millisecond)
	if got := watch.list(); !slices.Contains(got, "127.0.0.1:9") {
		t.Errorf("the watch saw nothing: %q", got)
	}
}
