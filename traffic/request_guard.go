package traffic

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/internal/proxyguard"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// requestGuard refuses requests the recording proxy does not forward, whether
// they reach it directly or inside an intercepted tunnel: TRACE and TRACK, and a
// request that names two hosts. RawHTTP opens its own connection and is not
// concerned.
type requestGuard struct {
	mproxy.BaseAddon
	t *Traffic
}

func (g *requestGuard) Requestheaders(f *mproxy.Flow) {
	if f.Request == nil || f.Request.Method == http.MethodConnect {
		return
	}
	switch {
	case proxyguard.EchoMethod(f.Request.Method):
		f.Response = refusal(http.StatusMethodNotAllowed, "the recording proxy does not forward "+f.Request.Method+"; send it with RawHTTP")
	case ambiguousHost(f.Request):
		f.Response = refusal(http.StatusMisdirectedRequest, "the request names two different hosts; send it with RawHTTP if that is the test")
	case !g.t.requestAllowed(f):
		f.Response = refusal(http.StatusForbidden, "this URL is blocked by the operator")
	default:
		// The sink removed Proxy-Authorization itself, after it read it.
		proxyguard.DropHeaders(f.Request.Header, "proxy-authorization", "proxy-connection")
		return
	}
	g.t.forgetFlowTask(f)
}

// RequestCheck decides on one request by the URL the client asked for. The error
// is for the caller's own log: the page that sent the request reads only that the
// URL is blocked, not by which rule.
type RequestCheck func(ctx context.Context, url string) error

type requestCheckKey struct{}

// WithRequestCheck makes a connection pinned with ctx (PinUpstream) ask check
// before each of its requests, also inside an intercepted tunnel. The dial of the
// pin sees hosts only; this sees the path. It does not see what the recording
// proxy does not read: tunnels of passthrough hosts and unencrypted WebSockets.
func WithRequestCheck(ctx context.Context, check RequestCheck) context.Context {
	return context.WithValue(ctx, requestCheckKey{}, check)
}

func (t *Traffic) requestAllowed(f *mproxy.Flow) bool {
	c := flowClientConn(f)
	if c == nil || f.Request.URL == nil {
		return true
	}
	r, ok := t.routes.Load(c.Id)
	if !ok || r.(*upstreamRoute).check == nil {
		return true
	}
	u := *f.Request.URL
	if strings.EqualFold(f.Request.Header.Get("Upgrade"), "websocket") {
		u.Scheme = map[string]string{"https": "wss", "http": "ws"}[u.Scheme] // as the page names it
	}
	ctx, cancel := context.WithTimeout(context.Background(), browserProxyDialTimeout)
	defer cancel()
	return r.(*upstreamRoute).check(ctx, u.String()) == nil
}

func refusal(status int, why string) *mproxy.Response {
	body := "[ARTEX-PROXY: " + why + "]"
	return &mproxy.Response{
		StatusCode: status,
		Header: http.Header{
			"Content-Type":   []string{"text/plain; charset=utf-8"},
			"Content-Length": []string{strconv.Itoa(len(body))},
		},
		Body: []byte(body),
	}
}

// ambiguousHost reports a Host field that disagrees with the authority of the
// request. net/http moves the only Host line of an HTTP/1 request out of the
// header and answers 400 to a second one; over HTTP/2 the field stays there
// beside :authority, and would be dropped without a word on the way out.
func ambiguousHost(r *mproxy.Request) bool {
	for name, values := range r.Header {
		if !strings.EqualFold(name, "Host") {
			continue
		}
		for _, v := range values {
			if r.URL == nil || !sameHost(hostOnly(v), r.URL.Hostname()) {
				return true
			}
			if urlPort, hdrPort := r.URL.Port(), portOnly(v); urlPort != "" && hdrPort != "" && urlPort != hdrPort {
				return true
			}
		}
	}
	return false
}

func portOnly(hostport string) string {
	if _, port, err := net.SplitHostPort(strings.TrimSpace(hostport)); err == nil {
		return port
	}
	return ""
}

// misdirected reports a request that names another host than the connection it
// is about to leave on: the target of its CONNECT, the name of its TLS
// handshake, or the authority of its URL when the Host is another one. Testing
// virtual hosts does that on purpose, so such a request is forwarded; only a
// credential a rewrite rule would add to it is not (applyRequestRewrites). Ports
// are not compared: a rule names none.
func misdirected(f *mproxy.Flow) bool {
	if host := hostOverride(f.Request.Raw()); host != "" {
		return !sameHost(hostOnly(host), f.Request.URL.Hostname())
	}
	if f.ConnContext == nil || f.ConnContext.ServerConn == nil || f.UseSeparateClient {
		return false // the connection will be opened for the host the request names
	}
	server, host := f.ConnContext.ServerConn, f.Request.URL.Hostname()
	if !sameHost(host, hostOnly(server.Address)) {
		return true
	}
	tls := server.TlsState()
	return tls != nil && tls.ServerName != "" && !sameHost(host, tls.ServerName)
}

// sameHost compares two host names without port: case, the final dot, the
// brackets and the spelling of an IP address do not matter.
func sameHost(a, b string) bool {
	return normalHost(a) == normalHost(b)
}

func normalHost(h string) string {
	h = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(h), "["), "]")
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.Unmap().String()
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

// credentialRefusal answers a misdirected request to which rule would add a
// credential.
func credentialRefusal(f *mproxy.Flow, rule int64) *mproxy.Response {
	host := f.Request.URL.Hostname()
	if override := hostOverride(f.Request.Raw()); override != "" {
		host = hostOnly(override)
	}
	slog.Warn("[traffic] request refused: a rewrite rule would send its credential to another host", "rule", rule)
	return refusal(http.StatusMisdirectedRequest, fmt.Sprintf(
		"rewrite rule %d adds a credential for %s, but this connection was opened to another host or TLS name; nothing was sent. Disable the rule to test this virtual host, or connect to %s itself", rule, host, host))
}
