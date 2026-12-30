package llmpolicy

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
)

// logCodes are error codes of providers that say more than the HTTP status. The
// first one found goes into the log.
var logCodes = []string{
	"insufficient_quota", "quota_exceeded", "billing_not_active", "rate_limit", "overloaded",
	"context_length", "model_not_found", "invalid_api_key",
}

// LogReason names err for a log line by its HTTP status and kind. It never holds
// the text of the provider, which can quote the request and so the task: that is
// for the operator, in the task and on the LLM page.
func LogReason(err error) string {
	switch {
	case err == nil:
		return "no error"
	case IsContentPolicyRefusal(err):
		return "content refused by the provider"
	}
	reason := ErrKind(err)
	if code := HTTPStatus(err.Error()); code != 0 {
		reason = strings.TrimSpace(fmt.Sprintf("status %d %s", code, http.StatusText(code)))
	}
	text := strings.ToLower(err.Error())
	for _, code := range logCodes {
		if strings.Contains(text, code) {
			return reason + " (" + code + ")"
		}
	}
	return reason
}

// plainErrs are errors of the standard library whose fixed text says more than
// their type.
var plainErrs = []error{
	io.ErrUnexpectedEOF, io.EOF, io.ErrClosedPipe, bufio.ErrTooLong, net.ErrClosed,
	sql.ErrConnDone, sql.ErrTxDone, sql.ErrNoRows,
}

// ErrKind names an error for a log line without its text: a database or network
// error by its code, one of the standard library by its fixed text, any other by
// its Go type.
func ErrKind(err error) string {
	var (
		state interface{ SQLState() string }
		netw  net.Error
		errno syscall.Errno
	)
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.As(err, &state):
		return "database error " + state.SQLState()
	case errors.As(err, &errno):
		return "system error: " + errno.Error()
	case errors.As(err, &netw):
		if netw.Timeout() {
			return "network timeout"
		}
		return "network error"
	}
	for _, plain := range plainErrs {
		if errors.Is(err, plain) {
			return plain.Error()
		}
	}
	for {
		next := errors.Unwrap(err)
		if joined, ok := err.(interface{ Unwrap() []error }); ok { // the last one is the cause
			if all := joined.Unwrap(); len(all) > 0 {
				next = all[len(all)-1]
			}
		}
		if next == nil {
			break
		}
		err = next
	}
	return fmt.Sprintf("error type %T", err)
}
