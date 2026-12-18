package hooks

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ShaneMcC/regauth/internal/store"
)

const maxResponseBody = 64 << 10

// Dispatcher delivers queued webhook deliveries.
type Dispatcher struct {
	Store   *store.Store
	Workers int
	Client  *http.Client
	// ForbiddenHosts are names or addresses webhooks may not connect to: the
	// registry, whose debug listener would answer, and whose responses a
	// namespace owner could then read on the delivery page. Names are
	// resolved on every connection, so a container's new address is caught.
	// Only applies to the default Client.
	ForbiddenHosts []string
	// Backoff returns the delay before retry number n (n >= 1).
	Backoff func(n int) time.Duration

	wake chan struct{}
	once sync.Once
}

func (d *Dispatcher) init() {
	d.once.Do(func() {
		d.wake = make(chan struct{}, 1)
		if d.Client == nil {
			transport := http.DefaultTransport.(*http.Transport).Clone()
			transport.DialContext = d.dial
			d.Client = &http.Client{
				Transport: transport,
				// Portus used a 60s timeout; keep it so slow deploy hooks behave the same.
				Timeout: 60 * time.Second,
				CheckRedirect: func(req *http.Request, via []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
		}
		if d.Workers < 1 {
			d.Workers = 1
		}
		if d.Backoff == nil {
			d.Backoff = func(n int) time.Duration {
				// 30s, 2m, 8m, 32m, ...
				return 30 * time.Second << (2 * (n - 1))
			}
		}
	})
}

// Wake prompts the dispatcher to look for due deliveries now.
func (d *Dispatcher) Wake() {
	d.init()
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// Run processes deliveries until ctx is cancelled.
func (d *Dispatcher) Run(ctx context.Context) {
	d.init()
	if n, err := d.Store.ResetStuckDeliveries(ctx); err != nil {
		slog.Error("resetting stuck deliveries", "err", err)
	} else if n > 0 {
		slog.Warn("re-queued deliveries interrupted by shutdown", "count", n)
	}

	jobs := make(chan *store.Delivery)
	var wg sync.WaitGroup
	for range d.Workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				d.deliver(context.WithoutCancel(ctx), job)
			}
		}()
	}

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		for {
			due, err := d.Store.ClaimDue(ctx, d.Workers)
			if err != nil {
				if ctx.Err() == nil {
					slog.Error("claiming deliveries", "err", err)
				}
				break
			}
			if len(due) == 0 {
				break
			}
			for _, job := range due {
				select {
				case jobs <- job:
				case <-ctx.Done():
				}
			}
		}
		select {
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			return
		case <-d.wake:
		case <-ticker.C:
		}
	}
}

func (d *Dispatcher) deliver(ctx context.Context, del *store.Delivery) {
	hook, err := d.Store.GetWebhook(ctx, del.WebhookID)
	if err != nil {
		slog.Error("loading webhook for delivery", "delivery", del.ID, "err", err)
		del.State = store.DeliveryFailed
		del.Error = "webhook not found: " + err.Error()
		_ = d.Store.FinishDelivery(ctx, del)
		return
	}

	retryable := d.send(ctx, hook, del)
	if err := d.Store.FinishDelivery(ctx, del); err != nil {
		slog.Error("recording delivery", "delivery", del.ID, "err", err)
	}
	slog.Info("webhook delivery", "delivery", del.ID, "webhook", hook.Name, "namespace_id", hook.NamespaceID, "url", del.RequestURL,
		"state", del.State, "status", del.ResponseStatus.Int64, "attempt", del.Attempt, "ms", del.DurationMS.Int64, "error", del.Error)

	if del.State == store.DeliveryFailed && retryable && del.Attempt < hook.MaxAttempts {
		next := &store.Delivery{
			WebhookID:    del.WebhookID,
			EventID:      del.EventID,
			Attempt:      del.Attempt + 1,
			RedeliveryOf: del.RedeliveryOf,
			RequestBody:  del.RequestBody,
			ScheduledAt:  store.Now().Add(d.Backoff(del.Attempt)),
		}
		if err := d.Store.QueueDelivery(ctx, next); err != nil {
			slog.Error("queueing retry", "delivery", del.ID, "err", err)
		}
	}
}

// send performs the HTTP request, filling in the request/response fields of
// del. It returns whether a failure is worth retrying.
func (d *Dispatcher) send(ctx context.Context, hook *store.Webhook, del *store.Delivery) (retryable bool) {
	url := hook.URL
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		url = "http://" + url
	}
	del.RequestURL = url
	del.RequestMethod = hook.Method

	req, err := http.NewRequestWithContext(ctx, hook.Method, url, strings.NewReader(del.RequestBody))
	if err != nil {
		del.State = store.DeliveryFailed
		del.Error = err.Error()
		return false
	}
	// Same headers Portus sent (Content-Type plus custom headers), and a few
	// extras that help receivers correlate.
	req.Header.Set("Content-Type", hook.ContentType)
	req.Header.Set("User-Agent", "regauth-webhook/1")
	req.Header.Set("X-Regauth-Delivery", fmt.Sprint(del.ID))
	for _, h := range hook.Headers {
		req.Header.Set(h.Name, h.Value)
	}
	if hook.Username != "" && hook.Password != "" {
		req.SetBasicAuth(hook.Username, hook.Password)
	}
	del.RequestHeaders = formatHeaders(req.Header, true)

	start := time.Now()
	resp, err := d.Client.Do(req)
	del.DurationMS = sql.NullInt64{Int64: time.Since(start).Milliseconds(), Valid: true}
	if err != nil {
		del.State = store.DeliveryFailed
		del.Error = err.Error()
		return true
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody+1))
	if len(body) > maxResponseBody {
		body = append(body[:maxResponseBody], []byte("\n… (truncated)")...)
	}
	del.ResponseStatus = sql.NullInt64{Int64: int64(resp.StatusCode), Valid: true}
	del.ResponseHeaders = formatHeaders(resp.Header, false)
	del.ResponseBody = string(body)
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		del.State = store.DeliverySuccess
		return false
	}
	del.State = store.DeliveryFailed
	del.Error = "HTTP " + resp.Status
	return resp.StatusCode >= 500 || resp.StatusCode == 408 || resp.StatusCode == 429
}

func formatHeaders(h http.Header, redact bool) string {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		for _, v := range h[k] {
			if redact && strings.EqualFold(k, "Authorization") {
				v = redactAuth(v)
			}
			fmt.Fprintf(&b, "%s: %s\n", k, v)
		}
	}
	return b.String()
}

func redactAuth(v string) string {
	if i := strings.IndexByte(v, ' '); i > 0 {
		return v[:i] + " [redacted]"
	}
	return "[redacted]"
}

// Redeliver queues a fresh delivery of an earlier delivery's payload using
// the webhook's current configuration.
func Redeliver(ctx context.Context, s *store.Store, orig *store.Delivery) (*store.Delivery, error) {
	root := orig.ID
	if orig.RedeliveryOf.Valid {
		root = orig.RedeliveryOf.Int64
	}
	d := &store.Delivery{
		WebhookID:    orig.WebhookID,
		EventID:      orig.EventID,
		RedeliveryOf: sql.NullInt64{Int64: root, Valid: true},
		RequestBody:  orig.RequestBody,
	}
	return d, s.QueueDelivery(ctx, d)
}

// TestPayload builds a synthetic push event for a webhook test delivery.
func TestPayload(registryHost, repo, actor string) string {
	ev := map[string]any{
		"id":        fmt.Sprintf("regauth-test-%d", time.Now().UnixNano()),
		"timestamp": time.Now().UTC().Format(time.RFC3339Nano),
		"action":    "push",
		"target": map[string]any{
			"mediaType":  "application/vnd.oci.image.manifest.v1+json",
			"size":       0,
			"digest":     "sha256:0000000000000000000000000000000000000000000000000000000000000000",
			"length":     0,
			"repository": repo,
			"url":        "https://" + registryHost + "/v2/" + repo + "/manifests/latest",
			"tag":        "latest",
		},
		"request": map[string]any{"host": registryHost, "method": "PUT", "useragent": "regauth-test"},
		"actor":   map[string]any{"name": actor},
		"source":  map[string]any{"addr": "regauth"},
	}
	b, _ := json.Marshal(ev)
	return string(b)
}
