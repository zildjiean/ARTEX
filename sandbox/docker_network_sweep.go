package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// networkSweepInterval is slow on purpose: a full pool triggers its own
	// sweep, so the periodic one only keeps the pools from filling up.
	networkSweepInterval = 15 * time.Minute
	// networkSweepTimeout bounds one sweep; a task that needs a network may be
	// waiting for it.
	networkSweepTimeout = 30 * time.Second
)

// isAddressPoolsExhausted recognises the Docker Engine messages for "no free
// subnet left in the default address pools". The second is the wording of
// older engines.
func isAddressPoolsExhausted(msg string) bool {
	return strings.Contains(msg, "all predefined address pools have been fully subnetted") ||
		strings.Contains(msg, "could not find an available, non-overlapping IPv4 address pool")
}

// RunNetworkSweep removes orphaned task networks periodically until ctx ends.
// Recover does the sweep at startup.
func (b *DockerBackend) RunNetworkSweep(ctx context.Context) {
	b.runNetworkSweep(ctx, networkSweepInterval)
}

func (b *DockerBackend) runNetworkSweep(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := b.sweepOrphanNetworks(ctx); err != nil && ctx.Err() == nil {
				log.Printf("[runner] network sweep: %v", err)
			}
		}
	}
}

// sweepOrphanNetworks removes task networks no container is attached to and
// returns how many it removed. Delete cannot do this alone: it runs only for
// finished or deleted tasks, and only for tasks this process has a record of.
// The next command of such a task creates its network again.
//
// Sweeps run one at a time, so a task whose create failed waits for a sweep
// already under way before it retries. A sweep never waits for a task lock,
// hence a caller may hold its own task's cleanupMu.
func (b *DockerBackend) sweepOrphanNetworks(ctx context.Context) (int, error) {
	b.netSweepMu.Lock()
	defer b.netSweepMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, networkSweepTimeout)
	defer cancel()

	filters, _ := json.Marshal(map[string][]string{
		"label": {LabelManagedBy + "=" + ManagedByRunner, LabelTask},
	})
	resp, err := b.dockerDo(ctx, http.MethodGet, "/networks?filters="+url.QueryEscape(string(filters)), nil)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("list task networks: HTTP %d", resp.StatusCode)
	}
	var networks []struct {
		ID     string `json:"Id"`
		Name   string
		Labels map[string]string
	}
	if err := json.NewDecoder(resp.Body).Decode(&networks); err != nil {
		return 0, fmt.Errorf("list task networks: %w", err)
	}

	removed := 0
	var errs []error
	for _, n := range networks {
		// Do not rely on the engine's filter for what may be deleted.
		taskID := n.Labels[LabelTask]
		if n.ID == "" || n.Labels[LabelManagedBy] != ManagedByRunner ||
			ValidateTaskID(taskID) != nil || n.Name != b.cfg.TaskNetPrefix+taskID {
			continue
		}
		ok, err := b.sweepTaskNetwork(ctx, taskID, n.ID, n.Name)
		if err != nil {
			errs = append(errs, err)
		}
		if ok {
			removed++
			log.Printf("[runner] removed orphaned network %s (no container attached)", n.Name)
		}
	}
	return removed, errors.Join(errs...)
}

// sweepTaskNetwork removes one network by its ID, so never a newer network of
// the same name. The task is held from the container check to the removal:
// nothing can create or attach a container of the task in between.
func (b *DockerBackend) sweepTaskNetwork(ctx context.Context, taskID, id, name string) (bool, error) {
	release, ok := b.holdIdleTask(taskID)
	if !ok {
		return false, nil
	}
	defer release()
	attached, err := b.networkHasContainer(ctx, id, name)
	if err != nil || attached {
		return false, err
	}
	if err := b.removeNetwork(ctx, id); err != nil {
		return false, err
	}
	return true, nil
}

// holdIdleTask keeps every lifecycle operation of a task out until release is
// called. It reports false, without waiting, when one is running. A task
// without a record gets none: taskRecord waits for the release instead.
func (b *DockerBackend) holdIdleTask(taskID string) (release func(), ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if tc := b.tasks[taskID]; tc != nil {
		// TryLock never blocks, so taking it under b.mu cannot deadlock with
		// the usual order (cleanupMu, then b.mu).
		if !tc.cleanupMu.TryLock() {
			return nil, false
		}
		return tc.cleanupMu.Unlock, true
	}
	done := make(chan struct{})
	b.sweeping[taskID] = done
	return func() {
		b.mu.Lock()
		delete(b.sweeping, taskID)
		b.mu.Unlock()
		close(done)
	}, true
}

// taskRecord returns the task's record, creating it if needed, and its current
// MCP epoch. While a sweep holds a task without a record it waits, so that the
// caller cannot find a network that is about to be removed.
func (b *DockerBackend) taskRecord(ctx context.Context, taskID string) (*taskContainers, uint64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for {
		done := b.sweeping[taskID]
		if done == nil {
			break
		}
		b.mu.Unlock()
		select {
		case <-done:
		case <-ctx.Done():
		}
		b.mu.Lock()
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
	}
	tc := b.tasks[taskID]
	if tc == nil {
		tc = &taskContainers{taskID: taskID, netName: b.cfg.TaskNetPrefix + taskID}
		b.tasks[taskID] = tc
	}
	return tc, tc.mcpEpoch, nil
}

// networkHasContainer reports whether any container, running or not and
// whoever created it, uses the network. A network inspect lists only running
// containers, and a stopped one could not start again without its network. A
// container that never started may carry the network's name but not its ID.
func (b *DockerBackend) networkHasContainer(ctx context.Context, id, name string) (bool, error) {
	resp, err := b.dockerDo(ctx, http.MethodGet, "/containers/json?all=true", nil)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return false, fmt.Errorf("list containers of network %s: HTTP %d: %s", name, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var list []struct {
		HostConfig      struct{ NetworkMode string }
		NetworkSettings struct {
			Networks map[string]struct{ NetworkID string }
		}
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return false, fmt.Errorf("list containers of network %s: %w", name, err)
	}
	for _, c := range list {
		if c.HostConfig.NetworkMode == name || c.HostConfig.NetworkMode == id {
			return true, nil
		}
		for key, ep := range c.NetworkSettings.Networks {
			if key == name || key == id || ep.NetworkID == id {
				return true, nil
			}
		}
	}
	return false, nil
}
