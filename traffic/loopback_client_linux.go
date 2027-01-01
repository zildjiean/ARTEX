package traffic

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// LoopbackClientIs reports whether the client end of a local IPv4 TCP connection
// belongs to the user uid. client and server are the two addresses as the server
// sees them. The kernel keeps the owner of every socket, so a client cannot lie
// about it. Any doubt is a no.
func LoopbackClientIs(client, server string, uid uint32) bool {
	c, err1 := netip.ParseAddrPort(client)
	s, err2 := netip.ParseAddrPort(server)
	if err1 != nil || err2 != nil || !c.Addr().Unmap().Is4() || !s.Addr().Unmap().Is4() {
		return false
	}
	f, err := os.Open("/proc/net/tcp")
	if err != nil {
		return false
	}
	defer f.Close()
	owner, ok := socketOwner(f, procAddr(c), procAddr(s))
	return ok && owner == uid
}

// procAddr writes an address as /proc/net/tcp does: the four bytes read as one
// number of this machine.
func procAddr(a netip.AddrPort) string {
	ip := a.Addr().Unmap().As4()
	return fmt.Sprintf("%08X:%04X", binary.NativeEndian.Uint32(ip[:]), a.Port())
}

func socketOwner(r io.Reader, local, remote string) (uint32, bool) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if !strings.Contains(line, local) {
			continue
		}
		// sl local rem st tx:rx tr:when retrnsmt uid timeout inode
		f := strings.Fields(line)
		if len(f) < 10 || f[1] != local || f[2] != remote || f[9] == "0" {
			continue // without an inode the socket is closed and has no owner any more
		}
		uid, err := strconv.ParseUint(f[7], 10, 32)
		return uint32(uid), err == nil
	}
	return 0, false
}
