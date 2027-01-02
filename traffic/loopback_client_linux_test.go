package traffic

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
)

func TestLoopbackClientIs(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	me := uint32(os.Getuid())
	client, server := s.RemoteAddr().String(), s.LocalAddr().String()
	if !LoopbackClientIs(client, server, me) {
		t.Error("the own connection is not recognized")
	}
	for name, got := range map[string]bool{
		"another user":           LoopbackClientIs(client, server, me+1),
		"the server end":         LoopbackClientIs(server, server, me),
		"no such connection":     LoopbackClientIs("127.0.0.1:1", server, me),
		"an address that is not": LoopbackClientIs("x", server, me),
		"IPv6":                   LoopbackClientIs("[::1]:5", server, me),
	} {
		if got {
			t.Errorf("%s was accepted", name)
		}
	}
	// A closed socket keeps its row for a while, with user 0 and no inode.
	row := "  1: 0100007F:1F90 0100007F:0050 06 00000000:00000000 03:00001770 00000000     0        0 0 3 0000000000000000\n"
	if _, ok := socketOwner(strings.NewReader(row), "0100007F:1F90", "0100007F:0050"); ok {
		t.Error("a closed socket has an owner")
	}
}

// The proxy of one browser answers only the user of this browser.
func TestBrowserProxyOnlyUser(t *testing.T) {
	t.Parallel()
	open := func(uid uint32) string {
		b, err := StartBrowserProxy(BrowserProxyConfig{TaskID: "7", AllowUnauthenticated: true, Dial: func(context.Context, string, string, DialFunc) (net.Conn, error) { return nil, errors.New("no") }})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = b.Close() })
		b.OnlyUser(uid)
		c, err := net.Dial("tcp", b.Addr())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, _ = c.Write([]byte("GET http://shop.example.com/ HTTP/1.1\r\nHost: shop.example.com\r\n\r\n"))
		buf := make([]byte, 64)
		n, _ := c.Read(buf)
		return string(buf[:n])
	}
	if got := open(uint32(os.Getuid()) + 1); got != "" {
		t.Errorf("another user got an answer: %q", got)
	}
	if os.Getuid() != 0 { // 0 accepts everybody
		if got := open(uint32(os.Getuid())); !strings.HasPrefix(got, "HTTP/1.1") {
			t.Errorf("the own user got %q", got)
		}
	}
}
