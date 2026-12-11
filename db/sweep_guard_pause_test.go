package db

import (
	"context"
	"strings"
	"testing"
	"time"
)

// An intent the value-sweep guard paused carries a mark with the pause time.
// Only marked intents are listed, an operator resume clears the mark and wins
// over a later close, and the close moves the intent to exhausted.
func TestSweepGuardPauseMarkAndClose(t *testing.T) {
	d, a, _ := openClaimInstances(t)
	at := time.Now().Add(-time.Hour).Truncate(time.Second)

	guarded := addClaimIntent(t, a)
	if err := a.SettleIntentClaimSweepPaused(guarded, claimIntentToken(t, a, guarded, "work#1"), at); err != nil {
		t.Fatal(err)
	}
	row := readClaimRow(t, d, guarded)
	if row.state != "paused" || !strings.HasPrefix(row.blockedReason.String, IntentPausedSweepGuard+" since ") || row.token.Valid {
		t.Fatalf("guard pause: %+v", row)
	}

	resumed := addClaimIntent(t, a)
	if err := a.SettleIntentClaimSweepPaused(resumed, claimIntentToken(t, a, resumed, "work#2"), at); err != nil {
		t.Fatal(err)
	}
	plain := addClaimIntent(t, a)
	if err := a.SettleIntentClaim(plain, claimIntentToken(t, a, plain, "work#3"), "paused"); err != nil {
		t.Fatal(err)
	}

	pauses, err := a.SweepGuardPausedIntents()
	if err != nil {
		t.Fatal(err)
	}
	if len(pauses) != 2 || pauses[0].ID != guarded || pauses[1].ID != resumed || !pauses[0].Since.Equal(at) {
		t.Fatalf("listed pauses = %+v, want %d and %d since %s (a plain pause is not listed)", pauses, guarded, resumed, at)
	}

	// The operator resumes one before the close runs: the mark is gone and the
	// close of the stale listing does nothing.
	if ok, err := a.CompareAndSetIntentState(resumed, "paused", "open"); err != nil || !ok {
		t.Fatalf("resume: ok=%v err=%v", ok, err)
	}
	if ok, err := a.CloseSweepGuardPause(pauses[1]); err != nil || ok {
		t.Fatalf("close after resume: ok=%v err=%v, want no change", ok, err)
	}
	if row := readClaimRow(t, d, resumed); row.state != "open" || row.blockedReason.Valid {
		t.Fatalf("resumed intent: %+v", row)
	}

	if ok, err := a.CloseSweepGuardPause(pauses[0]); err != nil || !ok {
		t.Fatalf("close: ok=%v err=%v", ok, err)
	}
	var state string
	var completed bool
	if err := d.QueryRow(`SELECT state, completed_at IS NOT NULL FROM exploration_nodes WHERE id=$1`, guarded).Scan(&state, &completed); err != nil {
		t.Fatal(err)
	}
	if state != "exhausted" || !completed {
		t.Fatalf("closed intent: state=%s completed=%v, want exhausted with completed_at", state, completed)
	}
	if ok, err := a.CloseSweepGuardPause(pauses[0]); err != nil || ok {
		t.Fatalf("second close: ok=%v err=%v, want no change", ok, err)
	}
	if pauses, err := a.SweepGuardPausedIntents(); err != nil || len(pauses) != 0 {
		t.Fatalf("pauses after close = %+v, %v, want none", pauses, err)
	}
	if row := readClaimRow(t, d, plain); row.state != "paused" {
		t.Fatalf("plain pause changed: %+v", row)
	}
}

// A paused ask_operator question is listed under its own mark, closes to
// blocked with the question, is not a planning wait, and reopens to paused.
func TestOperatorAskPauseCloseAndReopen(t *testing.T) {
	d, a, _ := openClaimInstances(t)
	at := time.Now().Add(-time.Hour).Truncate(time.Second)

	asked := addClaimIntent(t, a)
	if err := a.SettleIntentClaimMarkedPause(asked, claimIntentToken(t, a, asked, "work#1"), IntentPausedOperatorAsk, at); err != nil {
		t.Fatal(err)
	}
	guarded := addClaimIntent(t, a)
	if err := a.SettleIntentClaimSweepPaused(guarded, claimIntentToken(t, a, guarded, "work#2"), at); err != nil {
		t.Fatal(err)
	}
	asks, err := a.MarkedPausedIntents(IntentPausedOperatorAsk)
	if err != nil || len(asks) != 1 || asks[0].ID != asked {
		t.Fatalf("operator asks = %+v, %v, want only %d", asks, err, asked)
	}
	if ok, err := a.CloseOperatorAskPause(asks[0], "install nuclei?"); err != nil || !ok {
		t.Fatalf("close: ok=%v err=%v", ok, err)
	}
	if row := readClaimRow(t, d, asked); row.state != "blocked" || row.blockedReason.String != IntentBlockedOperatorUnanswered+": install nuclei?" {
		t.Fatalf("closed ask: %+v", row)
	}
	if _, err := a.ValidatePlanningWait(context.Background(), []int64{asked}, "wait for the operator", time.Now()); err == nil {
		t.Fatal("a closed unanswered question must not be a planning wait")
	}
	if ok, err := a.ReopenUnansweredOperatorAsk(guarded); err != nil || ok {
		t.Fatalf("reopen of a guard pause: ok=%v err=%v, want no change", ok, err)
	}
	if ok, err := a.ReopenUnansweredOperatorAsk(asked); err != nil || !ok {
		t.Fatalf("reopen: ok=%v err=%v", ok, err)
	}
	if row := readClaimRow(t, d, asked); row.state != "paused" || row.blockedReason.Valid {
		t.Fatalf("reopened ask: %+v", row)
	}
	if ok, err := a.ReopenUnansweredOperatorAsk(asked); err != nil || ok {
		t.Fatalf("second reopen: ok=%v err=%v, want no change", ok, err)
	}
}
