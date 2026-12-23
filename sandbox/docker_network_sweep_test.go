package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const poolsFullMessage = "all predefined address pools have been fully subnetted"

type engineNetwork struct {
	id, name string
	labels   map[string]string
}

type engineContainer struct {
	id, name, networkMode string
	labels                map[string]string
	networks              map[string]string // network name -> network ID, "" before the first start
}

// networkEngine is a Docker Engine fake that keeps networks and containers.
// Like the engine, it has a limited number of address ranges and refuses a
// container on a missing network. It records removals that would break a
// container; the real engine allows them when the container is stopped.
type networkEngine struct {
	mu         sync.Mutex
	limit      int
	seq        int
	networks   []*engineNetwork
	containers []*engineContainer
	creates    map[string]int // network name -> create requests
	deleted    []string       // network names
	broken     []string       // removals of a network in use
	listCode   int            // status of the container list, 0 means 200

	onContainerList  func() // called without the lock
	onNetworkCreated func(name string)
}

func newNetworkEngine(limit int) *networkEngine {
	e := &networkEngine{limit: limit, creates: map[string]int{}}
	e.addNetwork(DefaultEgressNet, map[string]string{LabelManagedBy: ManagedByRunner})
	return e
}

func (e *networkEngine) addNetwork(name string, labels map[string]string) *engineNetwork {
	e.seq++
	n := &engineNetwork{id: fmt.Sprintf("net-%d", e.seq), name: name, labels: labels}
	e.networks = append(e.networks, n)
	return n
}

func (e *networkEngine) addTaskNetwork(taskID string) *engineNetwork {
	return e.addNetwork(DefaultTaskNetPrefix+taskID, map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: taskID})
}

func (e *networkEngine) network(ref string) *engineNetwork {
	for _, n := range e.networks {
		if n.name == ref || n.id == ref {
			return n
		}
	}
	return nil
}

func (e *networkEngine) usedBy(n *engineNetwork) string {
	for _, c := range e.containers {
		if _, ok := c.networks[n.name]; ok || c.networkMode == n.name || c.networkMode == n.id {
			return c.name
		}
	}
	return ""
}

func (e *networkEngine) names() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []string
	for _, n := range e.networks {
		out = append(out, n.name)
	}
	return out
}

func (e *networkEngine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if r.Method == http.MethodGet && p == "/containers/json" && e.onContainerList != nil {
		e.onContainerList()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	fail := func(code int, msg string) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]string{"message": msg})
	}
	switch {
	case r.Method == http.MethodGet && p == "/networks":
		// The label filter is ignored on purpose: the sweep must check labels itself.
		out := []map[string]any{}
		for i, n := range e.networks {
			out = append(out, map[string]any{"Id": n.id, "Name": n.name, "Labels": n.labels, "Driver": "bridge",
				"IPAM": map[string]any{"Config": []map[string]string{{"Subnet": fmt.Sprintf("172.20.%d.0/24", i)}}}})
		}
		_ = json.NewEncoder(w).Encode(out)
	case r.Method == http.MethodPost && p == "/networks/create":
		var spec struct {
			Name   string
			Labels map[string]string
		}
		_ = json.NewDecoder(r.Body).Decode(&spec)
		e.creates[spec.Name]++
		if len(e.networks) >= e.limit {
			fail(http.StatusInternalServerError, poolsFullMessage)
			return
		}
		n := e.addNetwork(spec.Name, spec.Labels)
		if e.onNetworkCreated != nil {
			e.mu.Unlock()
			e.onNetworkCreated(spec.Name)
			e.mu.Lock()
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": n.id})
	case r.Method == http.MethodPost && strings.HasSuffix(p, "/connect"):
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
		n := e.network(strings.TrimPrefix(p, "/networks/"))
		if n == nil {
			fail(http.StatusNotFound, "no such network")
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"Id": n.id, "Internal": n.name != DefaultEgressNet, "Labels": n.labels})
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/networks/"):
		n := e.network(strings.TrimPrefix(p, "/networks/"))
		if n == nil {
			fail(http.StatusNotFound, "no such network")
			return
		}
		if by := e.usedBy(n); by != "" {
			e.broken = append(e.broken, n.name+" used by "+by)
		}
		e.deleted = append(e.deleted, n.name)
		e.networks = slices.DeleteFunc(e.networks, func(x *engineNetwork) bool { return x == n })
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet && p == "/containers/json":
		if e.listCode != 0 {
			fail(e.listCode, "synthetic failure")
			return
		}
		if r.URL.Query().Get("all") != "true" {
			fail(http.StatusBadRequest, "stopped containers left out")
			return
		}
		out := []map[string]any{}
		for _, c := range e.containers {
			nets := map[string]any{}
			for name, id := range c.networks {
				nets[name] = map[string]string{"NetworkID": id}
			}
			out = append(out, map[string]any{"Id": c.id, "Labels": c.labels, "State": "exited",
				"HostConfig": map[string]string{"NetworkMode": c.networkMode}, "NetworkSettings": map[string]any{"Networks": nets}})
		}
		_ = json.NewEncoder(w).Encode(out)
	case r.Method == http.MethodPost && p == "/containers/create":
		var spec struct {
			Labels     map[string]string
			HostConfig struct{ NetworkMode string }
		}
		_ = json.NewDecoder(r.Body).Decode(&spec)
		n := e.network(spec.HostConfig.NetworkMode)
		if n == nil {
			fail(http.StatusNotFound, "network "+spec.HostConfig.NetworkMode+" not found")
			return
		}
		e.seq++
		c := &engineContainer{id: fmt.Sprintf("ctr-%d", e.seq), name: r.URL.Query().Get("name"), labels: spec.Labels,
			networkMode: n.name, networks: map[string]string{n.name: n.id}}
		e.containers = append(e.containers, c)
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": c.id})
	case r.Method == http.MethodPost && strings.HasSuffix(p, "/start"):
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/start")
		for _, c := range e.containers {
			if c.id == id && e.network(c.networkMode) != nil {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		fail(http.StatusNotFound, "no such container or network")
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
		ref := strings.TrimPrefix(p, "/containers/")
		e.containers = slices.DeleteFunc(e.containers, func(c *engineContainer) bool { return c.id == ref || c.name == ref })
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

func newNetworkEngineBackend(t *testing.T, e *networkEngine) *DockerBackend {
	t.Helper()
	b := newFakeDockerBackend(t, e)
	b.cfg.WorkspaceRoot, b.cfg.HostWorkspaceRoot = t.TempDir(), t.TempDir()
	b.cfg.AuditRoot, b.cfg.HostAuditRoot = t.TempDir(), t.TempDir()
	return b
}

func (e *networkEngine) assertNothingBroken(t *testing.T) {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.broken) > 0 {
		t.Fatalf("removed networks in use: %v", e.broken)
	}
}

func TestNetworkSweepRemovesOnlyOrphanedTaskNetworks(t *testing.T) {
	e := newNetworkEngine(100)
	e.addTaskNetwork("1")
	keep := []string{DefaultEgressNet}
	add := func(name string, labels map[string]string) {
		e.addNetwork(name, labels)
		keep = append(keep, name)
	}
	add("artex-task-2", map[string]string{LabelManagedBy: "someone-else", LabelTask: "2"})
	add("artex-task-3", map[string]string{LabelTask: "3"})
	add("artex-task-4", map[string]string{LabelManagedBy: ManagedByRunner})
	add("artex-task-5", nil)
	add("artex-task-6", map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "7"})
	add("other-8", map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "8"})
	add("artex-task-../x", map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "../x"})

	// Attached containers: a stopped worker, one that never started (name only),
	// one created with the network's ID, and a foreign one joined by hand.
	use := func(taskID string, c engineContainer) {
		n := e.addTaskNetwork(taskID)
		keep = append(keep, n.name)
		c.id, c.name = "ctr-"+taskID, "ctr-"+taskID
		if c.networkMode == "ID" {
			c.networkMode = n.id
		}
		for k := range c.networks {
			c.networks[k] = n.id
		}
		e.containers = append(e.containers, &c)
	}
	use("20", engineContainer{networkMode: "artex-task-20", networks: map[string]string{"artex-task-20": ""}})
	use("21", engineContainer{networkMode: "artex-task-21"})
	use("22", engineContainer{networkMode: "ID"})
	use("23", engineContainer{networkMode: "bridge", networks: map[string]string{"artex-task-23": ""}})

	b := newNetworkEngineBackend(t, e)
	removed, err := b.sweepOrphanNetworks(t.Context())
	if err != nil || removed != 1 {
		t.Fatalf("sweep = %d, %v, want 1 removed", removed, err)
	}
	if got := e.names(); !slices.Equal(got, keep) {
		t.Fatalf("networks left = %v, want %v", got, keep)
	}
	if b.WorkerCount() != 0 || len(b.sweeping) != 0 {
		t.Fatalf("sweep left state behind: tasks=%d sweeping=%d", b.WorkerCount(), len(b.sweeping))
	}
}

func TestNetworkSweepKeepsNetworksWhenContainersAreUnknown(t *testing.T) {
	e := newNetworkEngine(100)
	e.addTaskNetwork("1")
	e.listCode = http.StatusInternalServerError
	b := newNetworkEngineBackend(t, e)
	if removed, err := b.sweepOrphanNetworks(t.Context()); err == nil || removed != 0 {
		t.Fatalf("sweep = %d, %v, want an error and nothing removed", removed, err)
	}
	if len(e.deleted) != 0 {
		t.Fatalf("deleted %v without knowing the containers", e.deleted)
	}
}

func TestRecoverSweepsOrphansAndAdoptsTheRest(t *testing.T) {
	e := newNetworkEngine(100)
	for i := range 12 {
		e.addTaskNetwork(fmt.Sprint(i + 1))
	}
	// A foreign container keeps this network; Delete must still know the task.
	kept := e.addTaskNetwork("50")
	e.containers = append(e.containers, &engineContainer{id: "x", name: "x", networkMode: "bridge", networks: map[string]string{kept.name: kept.id}})
	b := newNetworkEngineBackend(t, e)
	n, err := b.Recover(t.Context())
	if err != nil || n != 1 {
		t.Fatalf("Recover = %d, %v, want the one task whose network is left", n, err)
	}
	if got := e.names(); !slices.Equal(got, []string{DefaultEgressNet, kept.name}) {
		t.Fatalf("networks after Recover = %v", got)
	}
	e.containers = nil
	if err := b.Delete(t.Context(), "50"); err != nil {
		t.Fatalf("Delete of a task with only a network: %v", err)
	}
	if got := e.names(); !slices.Equal(got, []string{DefaultEgressNet}) {
		t.Fatalf("networks after Delete = %v", got)
	}
}

func TestPeriodicNetworkSweep(t *testing.T) {
	e := newNetworkEngine(100)
	e.addTaskNetwork("1")
	b := newNetworkEngineBackend(t, e)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); b.runNetworkSweep(ctx, 5*time.Millisecond) }()
	deadline := time.Now().Add(5 * time.Second)
	for len(e.names()) != 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if got := e.names(); len(got) != 1 {
		t.Fatalf("periodic sweep left %v", got)
	}
}

func TestFullPoolsSweepOnceAndRetry(t *testing.T) {
	e := newNetworkEngine(4)
	for _, id := range []string{"1", "2", "3"} {
		e.addTaskNetwork(id)
	}
	b := newNetworkEngineBackend(t, e)
	if _, err := b.ensureTask(t.Context(), "9", nil, nil); err != nil {
		t.Fatalf("ensureTask with only orphans in the pools: %v", err)
	}
	if e.creates["artex-task-9"] != 2 {
		t.Fatalf("create requests = %d, want 2", e.creates["artex-task-9"])
	}
	// The swept task gets its network back when it resumes.
	if _, err := b.ensureTask(t.Context(), "1", nil, nil); err != nil {
		t.Fatalf("resume of a swept task: %v", err)
	}
	if e.network("artex-task-1") == nil {
		t.Fatal("resume did not create the network again")
	}
	e.assertNothingBroken(t)
}

func TestFullPoolsWithoutOrphansReportTheCause(t *testing.T) {
	e := newNetworkEngine(2)
	e.addNetwork("someone-elses", nil)
	b := newNetworkEngineBackend(t, e)
	rs, err := NewRunnerServer("test-token", "test", b)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rs.Handler())
	t.Cleanup(srv.Close)
	_, err = NewClient(srv.URL, "test-token").Exec(t.Context(), "9", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000})
	if !errors.Is(err, ErrAddressPoolsExhausted) || !IsUnavailable(err) {
		t.Fatalf("client error = %v, want the address pool cause and a pause", err)
	}
	if e.creates["artex-task-9"] != 2 {
		t.Fatalf("create requests = %d, want exactly one retry", e.creates["artex-task-9"])
	}
	if len(e.deleted) != 0 {
		t.Fatalf("deleted %v", e.deleted)
	}
}

func TestOtherNetworkErrorsAreNotRetried(t *testing.T) {
	creates := 0
	b := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/networks/create" {
			creates++
			http.Error(w, "synthetic failure", http.StatusInternalServerError)
			return
		}
		http.NotFound(w, r)
	}))
	err := b.ensureNetwork(t.Context(), "artex-task-9", true, "9")
	if err == nil || errors.Is(err, ErrAddressPoolsExhausted) || creates != 1 {
		t.Fatalf("err=%v creates=%d, want one plain failure", err, creates)
	}
}

// A network that exists but has no container yet belongs to a task being set up.
func TestSweepSkipsNetworkBetweenCreateAndAttach(t *testing.T) {
	e := newNetworkEngine(100)
	b := newNetworkEngineBackend(t, e)
	var swept int
	var sweepErr error
	e.onNetworkCreated = func(string) { swept, sweepErr = b.sweepOrphanNetworks(context.Background()) }
	if _, err := b.ensureTask(t.Context(), "9", nil, nil); err != nil {
		t.Fatal(err)
	}
	if sweepErr != nil || swept != 0 || len(e.deleted) != 0 {
		t.Fatalf("sweep during setup removed %d (%v), err %v", swept, e.deleted, sweepErr)
	}
	e.assertNothingBroken(t)
}

// A resume that arrives between the sweep's container check and the removal
// waits, then creates the network again; with and without a record in memory.
func TestResumeDuringSweepWaitsAndRecreates(t *testing.T) {
	for _, tracked := range []bool{false, true} {
		t.Run(fmt.Sprintf("tracked=%v", tracked), func(t *testing.T) {
			e := newNetworkEngine(100)
			old := e.addTaskNetwork("1").id
			b := newNetworkEngineBackend(t, e)
			if tracked {
				seedTask(b, "1", "", "", "artex-task-1")
			}
			resumed := make(chan error, 1)
			var once sync.Once
			e.onContainerList = func() {
				once.Do(func() {
					go func() {
						_, err := b.ensureTask(context.Background(), "1", nil, nil)
						resumed <- err
					}()
					select {
					case err := <-resumed:
						resumed <- err
						t.Error("resume did not wait for the sweep")
					case <-time.After(100 * time.Millisecond):
					}
				})
			}
			if n, err := b.sweepOrphanNetworks(t.Context()); err != nil || n != 1 {
				t.Fatalf("sweep = %d, %v", n, err)
			}
			if err := <-resumed; err != nil {
				t.Fatalf("resume: %v", err)
			}
			if n := e.network("artex-task-1"); n == nil || n.id == old {
				t.Fatalf("network after resume = %+v, want a new one", n)
			}
			e.assertNothingBroken(t)
		})
	}
}

func TestResumeWaitingForSweepHonorsCancellation(t *testing.T) {
	b := newNetworkEngineBackend(t, newNetworkEngine(100))
	release, ok := b.holdIdleTask("1")
	if !ok {
		t.Fatal("idle task not held")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := b.ensureTask(ctx, "1", nil, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want the caller's deadline", err)
	}
	release()
	if _, err := b.ensureTask(t.Context(), "1", nil, nil); err != nil {
		t.Fatal(err)
	}
}

// Many tasks start, stop and resume while sweeps run and the pools are short:
// no network in use is removed and no start fails for a removed network.
func TestConcurrentSweepsAndTasks(t *testing.T) {
	const tasks = 8
	e := newNetworkEngine(tasks + 2)
	for i := range tasks + 1 {
		e.addTaskNetwork(fmt.Sprint(100 + i))
	}
	b := newNetworkEngineBackend(t, e)
	stop := make(chan struct{})
	var sweeps, wg sync.WaitGroup
	for range 3 {
		sweeps.Add(1)
		go func() {
			defer sweeps.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_, _ = b.sweepOrphanNetworks(context.Background())
				}
			}
		}()
	}
	for i := range tasks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id := fmt.Sprint(i + 1)
			for round := range 15 {
				if _, err := b.ensureTask(context.Background(), id, nil, nil); err != nil {
					t.Errorf("task %s round %d: %v", id, round, err)
					return
				}
				// Containers vanish behind the runner's back, as after a prune.
				e.mu.Lock()
				e.containers = slices.DeleteFunc(e.containers, func(c *engineContainer) bool { return c.labels[LabelTask] == id })
				e.mu.Unlock()
				if round%3 == 0 {
					if err := b.Delete(context.Background(), id); err != nil {
						t.Errorf("delete %s: %v", id, err)
					}
				}
			}
		}()
	}
	wg.Wait()
	close(stop)
	sweeps.Wait()
	e.assertNothingBroken(t)
}
