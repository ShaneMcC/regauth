package hooks

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShaneMcC/regauth/internal/store"
)

func setup(t *testing.T) (*store.Store, *store.Namespace) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	team := &store.Team{Name: "t"}
	if err := st.CreateTeam(ctx, team); err != nil {
		t.Fatal(err)
	}
	ns := &store.Namespace{Name: "proj", TeamID: team.ID, Visibility: store.VisibilityPrivate}
	if err := st.CreateNamespace(ctx, ns); err != nil {
		t.Fatal(err)
	}
	return st, ns
}

func envelope(events ...string) []byte {
	return []byte(`{"events":[` + strings.Join(events, ",") + `]}`)
}

func event(id, action, mediaType, repo, tag string) string {
	b, _ := json.Marshal(map[string]any{
		"id": id, "timestamp": "2026-12-17T22:22:30.67591599Z", "action": action,
		"target": map[string]any{"mediaType": mediaType, "size": 2571, "digest": "sha256:" + id, "repository": repo, "tag": tag},
		"actor":  map[string]any{"name": "builder"},
	})
	return string(b)
}

const ociManifest = "application/vnd.oci.image.manifest.v1+json"

func TestProcessorFiltersAndQueues(t *testing.T) {
	st, ns := setup(t)
	ctx := context.Background()
	all := &store.Webhook{NamespaceID: ns.ID, Name: "all", URL: "http://x", Method: "POST", ContentType: "application/json", Enabled: true, MaxAttempts: 1}
	tagged := &store.Webhook{NamespaceID: ns.ID, Name: "tagged", URL: "http://x", Method: "POST", ContentType: "application/json", Enabled: true, TaggedOnly: true, MaxAttempts: 1}
	off := &store.Webhook{NamespaceID: ns.ID, Name: "off", URL: "http://x", Method: "POST", ContentType: "application/json", MaxAttempts: 1}
	for _, h := range []*store.Webhook{all, tagged, off} {
		if err := st.SaveWebhook(ctx, h); err != nil {
			t.Fatal(err)
		}
	}
	p := &Processor{Store: st, Dispatcher: &Dispatcher{Store: st}}

	n, err := p.HandleEnvelope(ctx, envelope(
		event("a", "push", ociManifest, "proj/app", "v1"),              // tagged: all + tagged
		event("b", "push", ociManifest, "proj/app", ""),                // untagged: all only
		event("c", "push", "application/octet-stream", "proj/app", ""), // blob: ignored
		event("d", "pull", ociManifest, "proj/app", "v1"),              // pull: ignored
		event("e", "push", ociManifest, "other/app", "v1"),             // unknown namespace: recorded, no hooks
		event("f", "push", "application/vnd.docker.distribution.manifest.list.v2+json", "proj/app", "v2"),
	))
	if err != nil {
		t.Fatal(err)
	}
	if n != 5 {
		t.Fatalf("queued %d deliveries, want 5", n)
	}
	// Redelivered envelopes are deduplicated.
	if n, _ := p.HandleEnvelope(ctx, envelope(event("a", "push", ociManifest, "proj/app", "v1"))); n != 0 {
		t.Fatalf("duplicate event queued %d deliveries", n)
	}

	repo, err := st.GetRepository(ctx, "proj/app")
	if err != nil {
		t.Fatal(err)
	}
	tags, _ := st.ListTags(ctx, repo.ID)
	if len(tags) != 2 {
		t.Fatalf("got %d tags, want 2", len(tags))
	}
	for _, tg := range tags {
		if tg.PushedBy != "builder" {
			t.Errorf("tag %s pushed_by = %q", tg.Name, tg.PushedBy)
		}
	}

	// The payload is the compact raw event, as Portus sent it.
	ds, _ := st.ListDeliveries(ctx, store.DeliveryFilter{WebhookID: all.ID})
	var body map[string]any
	if err := json.Unmarshal([]byte(ds[len(ds)-1].RequestBody), &body); err != nil || body["id"] != "a" || body["action"] != "push" {
		t.Fatalf("unexpected payload %q", ds[len(ds)-1].RequestBody)
	}

	// Delete by digest removes the tag.
	if _, err := p.HandleEnvelope(ctx, envelope(`{"id":"g","action":"delete","target":{"repository":"proj/app","digest":"sha256:a"}}`)); err != nil {
		t.Fatal(err)
	}
	tags, _ = st.ListTags(ctx, repo.ID)
	if len(tags) != 1 || tags[0].Name != "v2" {
		t.Fatalf("after delete, tags = %+v", tags)
	}
}

func TestProcessorSecret(t *testing.T) {
	st, _ := setup(t)
	p := &Processor{Store: st, Dispatcher: &Dispatcher{Store: st}, Secret: "s3cret"}
	for _, tc := range []struct {
		auth string
		want int
	}{{"", 401}, {"Bearer nope", 401}, {"Bearer s3cret", 200}} {
		req := httptest.NewRequest("POST", "/v2/webhooks/events", strings.NewReader(`{"events":[]}`))
		if tc.auth != "" {
			req.Header.Set("Authorization", tc.auth)
		}
		w := httptest.NewRecorder()
		p.ServeHTTP(w, req)
		if w.Code != tc.want {
			t.Errorf("auth %q: got %d, want %d", tc.auth, w.Code, tc.want)
		}
	}
}

func TestDispatcherDeliversAndRetries(t *testing.T) {
	st, ns := setup(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	var got []*http.Request
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, r)
		bodies = append(bodies, string(b))
		mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/fail") {
			w.WriteHeader(502)
			return
		}
		w.Write([]byte("ok"))
	}))
	defer srv.Close()

	good := &store.Webhook{NamespaceID: ns.ID, Name: "good", URL: srv.URL + "/ok", Method: "GET", ContentType: "application/json", Enabled: true, MaxAttempts: 3,
		Username: "u", Password: "p", Headers: []store.WebhookHeader{{Name: "X-Token", Value: "abc"}}}
	bad := &store.Webhook{NamespaceID: ns.ID, Name: "bad", URL: srv.URL + "/fail", Method: "POST", ContentType: "application/json", Enabled: true, MaxAttempts: 3}
	for _, h := range []*store.Webhook{good, bad} {
		if err := st.SaveWebhook(ctx, h); err != nil {
			t.Fatal(err)
		}
	}
	d := &Dispatcher{Store: st, Workers: 2, Backoff: func(int) time.Duration { return 10 * time.Millisecond }}
	p := &Processor{Store: st, Dispatcher: d}
	go d.Run(ctx)
	if _, err := p.HandleEnvelope(ctx, envelope(event("a", "push", ociManifest, "proj/app", "v1"))); err != nil {
		t.Fatal(err)
	}
	d.Wake()

	deadline := time.Now().Add(15 * time.Second)
	for {
		ds, _ := st.ListDeliveries(ctx, store.DeliveryFilter{WebhookID: bad.ID})
		if len(ds) == 3 && ds[0].State == store.DeliveryFailed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("bad webhook: %d attempts, want 3", len(ds))
		}
		d.Wake()
		time.Sleep(20 * time.Millisecond)
	}
	gd, _ := st.ListDeliveries(ctx, store.DeliveryFilter{WebhookID: good.ID})
	if len(gd) != 1 || gd[0].State != store.DeliverySuccess || gd[0].ResponseStatus.Int64 != 200 {
		t.Fatalf("good webhook deliveries: %+v", gd)
	}
	if strings.Contains(gd[0].RequestHeaders, "dTpw") || !strings.Contains(gd[0].RequestHeaders, "Authorization: Basic [redacted]") {
		t.Errorf("credentials not redacted in stored headers:\n%s", gd[0].RequestHeaders)
	}

	mu.Lock()
	defer mu.Unlock()
	var sawGood bool
	for i, r := range got {
		if r.URL.Path == "/ok" {
			sawGood = true
			if r.Method != "GET" || r.Header.Get("X-Token") != "abc" || r.Header.Get("Content-Type") != "application/json" || !strings.Contains(bodies[i], `"id":"a"`) {
				t.Errorf("unexpected request: %s %v %q", r.Method, r.Header, bodies[i])
			}
			if u, p, ok := r.BasicAuth(); !ok || u != "u" || p != "p" {
				t.Errorf("basic auth missing")
			}
		}
	}
	if !sawGood {
		t.Error("good webhook never called")
	}
}

func TestRedeliverCreatesNewRow(t *testing.T) {
	st, ns := setup(t)
	ctx := context.Background()
	h := &store.Webhook{NamespaceID: ns.ID, Name: "h", URL: "http://x", Method: "POST", ContentType: "application/json", Enabled: true, MaxAttempts: 1}
	if err := st.SaveWebhook(ctx, h); err != nil {
		t.Fatal(err)
	}
	orig := &store.Delivery{WebhookID: h.ID, RequestBody: `{"x":1}`}
	if err := st.QueueDelivery(ctx, orig); err != nil {
		t.Fatal(err)
	}
	first, err := Redeliver(ctx, st, orig)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Redeliver(ctx, st, first)
	if err != nil {
		t.Fatal(err)
	}
	if first.ID == orig.ID || second.RedeliveryOf.Int64 != orig.ID || second.RequestBody != orig.RequestBody {
		t.Fatalf("redeliveries: %+v %+v", first, second)
	}
	ds, _ := st.ListDeliveries(ctx, store.DeliveryFilter{WebhookID: h.ID})
	if len(ds) != 3 {
		t.Fatalf("got %d rows, want 3", len(ds))
	}
}

func TestDispatcherRefusesRegistry(t *testing.T) {
	ctx := context.Background()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))

	// The test server stands in for the registry, reached by name or address.
	d := &Dispatcher{ForbiddenHosts: []string{"127.0.0.1"}}
	d.init()
	for _, u := range []string{srv.URL, "http://localhost:" + port + "/x"} {
		del := &store.Delivery{}
		d.send(ctx, &store.Webhook{URL: u, Method: "POST", ContentType: "application/json"}, del)
		// localhost may also resolve to ::1, whose (refused) attempt can be the
		// error reported, so only the direct address is checked for ours.
		if del.State != store.DeliveryFailed || (u == srv.URL && !strings.Contains(del.Error, ErrForbiddenDestination.Error())) {
			t.Errorf("%s: state %s, error %q", u, del.State, del.Error)
		}
		if err := d.CheckURL(ctx, u); err == nil {
			t.Errorf("CheckURL(%s) allowed", u)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("forbidden destination received %d requests", n)
	}
	if err := d.CheckURL(ctx, "http://192.0.2.1/hook"); err != nil {
		t.Errorf("unrelated destination refused: %v", err)
	}

	// Anything else is delivered as normal.
	ok := &Dispatcher{ForbiddenHosts: []string{"192.0.2.1"}}
	ok.init()
	del := &store.Delivery{}
	ok.send(ctx, &store.Webhook{URL: srv.URL, Method: "POST", ContentType: "application/json"}, del)
	if del.State != store.DeliverySuccess {
		t.Errorf("allowed destination: state %s, error %q", del.State, del.Error)
	}
}
