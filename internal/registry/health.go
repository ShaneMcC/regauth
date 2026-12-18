package registry

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

// HealthState describes whether the registry can be trusted.
type HealthState string

const (
	// HealthStarting: no check has completed yet.
	HealthStarting HealthState = "starting"
	HealthOK       HealthState = "ok"
	// HealthUnreachable: the registry isn't answering.
	HealthUnreachable HealthState = "unreachable"
	// HealthFaulty: the registry answers, but what it reports doesn't match
	// what we know (e.g. an empty catalog), which usually means it's running
	// against the wrong storage. Writes and syncing are refused until it
	// recovers or an admin accepts the new state.
	HealthFaulty HealthState = "faulty"
)

// Health is the latest view of the registry's state, shared by the syncer,
// the token endpoint and the UI.
type Health struct {
	mu        sync.RWMutex
	state     HealthState
	reason    string
	since     time.Time
	checkedAt time.Time
}

type HealthStatus struct {
	State     HealthState
	Reason    string
	Since     time.Time
	CheckedAt time.Time
}

func (s HealthStatus) OK() bool { return s.State == HealthOK }

func NewHealth() *Health {
	return &Health{state: HealthStarting, since: time.Now()}
}

func (h *Health) Status() HealthStatus {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return HealthStatus{State: h.state, Reason: h.reason, Since: h.since, CheckedAt: h.checkedAt}
}

// Faulty reports whether writes to the registry should be refused.
func (h *Health) Faulty() (bool, string) {
	s := h.Status()
	return s.State == HealthFaulty, s.Reason
}

// Set records a state directly (the syncer's checks normally do this).
func (h *Health) Set(state HealthState, reason string) { h.set(state, reason) }

func (h *Health) set(state HealthState, reason string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	if state != h.state {
		if state == HealthOK {
			slog.Info("registry healthy again", "was", h.state, "reason_was", h.reason)
		} else {
			slog.Error("registry unhealthy", "state", state, "reason", reason)
		}
		h.since = now
	}
	h.state, h.reason, h.checkedAt = state, reason, now
}

// Ping checks the registry answers its API with a token we've issued.
func (c *Client) Ping(ctx context.Context) error {
	resp, err := c.do(ctx, http.MethodGet, "/v2/", nil, "")
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// Sanity limits. The registry is considered faulty if it reports no
// repositories while we know of some, or if most known repositories are
// missing from its catalog.
const (
	faultyMissingFraction = 0.5
	faultyMinKnown        = 10
)

// catalogProblem returns why a catalog looks wrong compared with the
// repositories we know of, or "" if it looks plausible.
func catalogProblem(known []string, catalog []string) string {
	if len(known) == 0 {
		return ""
	}
	if len(catalog) == 0 {
		return fmt.Sprintf("registry reports no repositories, but %d are known", len(known))
	}
	if len(known) < faultyMinKnown {
		return ""
	}
	have := make(map[string]bool, len(catalog))
	for _, r := range catalog {
		have[r] = true
	}
	missing := 0
	for _, r := range known {
		if !have[r] {
			missing++
		}
	}
	if float64(missing) > faultyMissingFraction*float64(len(known)) {
		return fmt.Sprintf("%d of %d known repositories are missing from the registry's catalog", missing, len(known))
	}
	return ""
}
