package agent

import (
	"context"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// The blocks replacing one large digest commit together. When a run ends before
// all of them are compressed, the finished summaries are kept here, in memory
// only, so the next major run goes on with the missing ones instead of paying
// for all of them again.

// maxKeptSummaryBytes bounds the kept text of one compactor (one task). Once it
// is full, further summaries are not kept; the ones already there stay, so a
// batch still advances.
const maxKeptSummaryBytes = 4 << 20

type keptSummary struct {
	stamps string // the members' cold_since_round when the entry was made
	body   string // "" until the block has been compressed
}

// coldStampKey changes when a member was hot in between: revival clears its
// stamp, and cooling again sets a later round.
func coldStampKey(b block, stamps map[int64]*int64) string {
	var sb strings.Builder
	for _, m := range b.Members {
		if r := stamps[m]; r != nil {
			fmt.Fprintf(&sb, "%d", *r)
		}
		sb.WriteByte(';')
	}
	return sb.String()
}

// expectSummaries makes room for the blocks this major run has to compress and
// drops every other entry. The signature covers the member and anchor ids with
// their content versions, so a changed member never finds its old summary.
func (c *Compactor) expectSummaries(expID int64, blocks []block, cvers map[int64]int, stamps map[int64]*int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	old := c.kept[expID]
	next := make(map[string]*keptSummary, len(blocks))
	for _, b := range blocks {
		sig, key := blockSignature(b, cvers), coldStampKey(b, stamps)
		if e := old[sig]; e != nil && e.stamps == key {
			next[sig] = e
			delete(old, sig)
			continue
		}
		next[sig] = &keptSummary{stamps: key}
	}
	for _, e := range old {
		c.keptBytes -= len(e.body)
	}
	c.kept[expID] = next
	if len(next) == 0 {
		delete(c.kept, expID)
	}
}

// dropSummaries forgets blocks whose digests are now stored.
func (c *Compactor) dropSummaries(expID int64, blocks []block, cvers map[int64]int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entries := c.kept[expID]
	for _, b := range blocks {
		sig := blockSignature(b, cvers)
		if e := entries[sig]; e != nil {
			c.keptBytes -= len(e.body)
			delete(entries, sig)
		}
	}
	if len(entries) == 0 {
		delete(c.kept, expID)
	}
}

// prepareKeptBlock is prepareBlock with the summaries kept from earlier runs.
func (c *Compactor) prepareKeptBlock(ctx context.Context, ts *db.ExplorationStore, g *coldGraph, b block, nodeByID map[int64]*db.Node, cvers map[int64]int, generation int) (db.PreparedDigest, *compactionBlockFailure) {
	if ts == nil {
		return c.prepareBlock(ctx, ts, g, b, nodeByID, cvers, generation)
	}
	sig := blockSignature(b, cvers)
	c.mu.Lock()
	body := ""
	if e := c.kept[ts.ID()][sig]; e != nil {
		body = e.body
	}
	c.mu.Unlock()
	if body != "" {
		return db.PreparedDigest{Payload: digestPayload(body, b, nodeByID, generation, sig), MemberIDs: b.Members}, nil
	}
	p, failure := c.prepareBlock(ctx, ts, g, b, nodeByID, cvers, generation)
	if failure != nil {
		return p, failure
	}
	body, _ = p.Payload["body"].(string)
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.kept[ts.ID()][sig]; e != nil && e.body == "" && c.keptBytes+len(body) <= c.keptMax {
		e.body = body
		c.keptBytes += len(body)
	}
	return p, nil
}
