package server

import (
	"hash/fnv"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// Each browser of the pool and its Playwright MCP process run as a user of their
// own. Tasks belong to different customers, and processes of one user can read each
// other's files, memory, environment and open pipes: with one user for all, a page
// that gets out of one Chromium would have the DevTools pipe of every other.

const (
	// The ids are not accounts. The range lies above those of people and packages and
	// below 65536, the end of a usual user namespace.
	browserUIDFirst = 30000
	browserUIDCount = 30000

	envMCPEndpoint = "PLAYWRIGHT_MCP_CDP_ENDPOINT"
	envMCPOutput   = "PLAYWRIGHT_MCP_OUTPUT_DIR"

	browserTempDir = "browser-tmp" // under the data directory
	// A socket path has at most 107 bytes. Playwright puts
	// /pw-7505d64a/browser/browser-123456.sock below the temp folder.
	browserTempMax = 107 - 48
)

// browserIdentity is what belongs to one browser only. Its methods accept nil, for
// a browser outside the pool.
type browserIdentity struct {
	Priv ExecPrivilege // zero: the server cannot start other users
	Home string        // home and downloads
	Temp string        // sockets of Chromium and Playwright, pictures and snapshots
	dir  string        // holds both, removed with the browser
}

// browserUsers gives each scope a user id that no other scope has while the panel runs.
type browserUsers struct {
	mu      sync.Mutex
	byScope map[string]uint32
	byUID   map[uint32]string
}

func (u *browserUsers) of(scope string) uint32 {
	u.mu.Lock()
	defer u.mu.Unlock()
	if uid, ok := u.byScope[scope]; ok {
		return uid
	}
	if u.byScope == nil {
		u.byScope, u.byUID = map[string]uint32{}, map[uint32]string{}
	}
	var n uint64
	if raw, ok := strings.CutPrefix(scope, "task-"); ok {
		n, _ = strconv.ParseUint(raw, 10, 64)
	}
	if n == 0 {
		h := fnv.New64a()
		_, _ = h.Write([]byte(scope))
		n = h.Sum64()
	}
	for i := uint64(0); i < browserUIDCount; i++ {
		uid := uint32(browserUIDFirst + (n+i)%browserUIDCount)
		if _, taken := u.byUID[uid]; taken || uidHasAccount(uid) {
			continue
		}
		u.byScope[scope], u.byUID[uid] = uid, scope
		return uid
	}
	return 0
}

// env are the variables of Chromium that point into the folders of this browser.
func (id *browserIdentity) env() []string {
	if id == nil {
		return nil
	}
	return []string{"HOME=" + id.Home, "XDG_CACHE_HOME=" + filepath.Join(id.Home, ".cache"), "TMPDIR=" + id.Temp}
}

// mcpEnv is the environment of the Playwright MCP process. The endpoint carries the
// access token: in the arguments every user of the system could read it.
func (id *browserIdentity) mcpEnv(configured map[string]string, endpoint string) map[string]string {
	env := maps.Clone(configured)
	if env == nil {
		env = map[string]string{}
	}
	env[envMCPEndpoint] = endpoint
	if id != nil {
		env["HOME"], env["TMPDIR"] = id.Home, id.Temp
		env[envExecHome] = id.Home // the drop shim sets HOME from it
		env[envMCPOutput] = filepath.Join(id.Temp, "out")
	}
	return env
}

// remove deletes the folders of a browser that is closed for good.
func (id *browserIdentity) remove() {
	if id != nil && id.dir != "" {
		_ = os.RemoveAll(id.dir)
	}
}

// makeBrowserDirs creates the home and temp folder of one browser below root.
func makeBrowserDirs(root string) (*browserIdentity, error) {
	// Below root: /b<up to 10 digits>/t
	if len(root)+14 > browserTempMax {
		root = os.TempDir() // the socket paths would be too long
		if len(root)+14 > browserTempMax {
			root = "/tmp"
		}
	} else if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(root, "b")
	if err != nil {
		return nil, err
	}
	id := &browserIdentity{dir: dir, Home: filepath.Join(dir, "h"), Temp: filepath.Join(dir, "t")}
	for _, d := range []string{id.Home, id.Temp} {
		if err := os.Mkdir(d, 0o700); err != nil {
			id.remove()
			return nil, err
		}
	}
	return id, nil
}

// priv is the user Chromium and its MCP process run as.
func (b *sharedBrowser) priv() ExecPrivilege {
	if p := b.ownUser(); p.Enabled {
		return p
	}
	return b.cfg.Priv
}

// ownUser is the user that only this browser has, disabled when there is none.
func (b *sharedBrowser) ownUser() ExecPrivilege {
	if b.id == nil {
		return ExecPrivilege{}
	}
	return b.id.Priv
}
