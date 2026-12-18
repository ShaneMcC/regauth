package web

import (
	"database/sql"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/ShaneMcC/regauth/internal/hooks"
	"github.com/ShaneMcC/regauth/internal/store"
)

// loadManagedNamespace loads {ns} and requires manage access.
func (s *Server) loadManagedNamespace(w http.ResponseWriter, r *http.Request) (*store.Namespace, bool) {
	ns, access, ok := s.loadNamespace(w, r)
	if !ok {
		return nil, false
	}
	if !access.Manage {
		s.forbidden(w, r)
		return nil, false
	}
	return ns, true
}

// loadManagedHook loads the {id} webhook and requires manage access to its
// namespace.
func (s *Server) loadManagedHook(w http.ResponseWriter, r *http.Request, id int64) (*store.Webhook, *store.Namespace, bool) {
	h, err := s.Store.GetWebhook(r.Context(), id)
	if err != nil {
		s.handleErr(w, r, err)
		return nil, nil, false
	}
	ns, err := s.Store.GetNamespace(r.Context(), h.NamespaceID)
	if err != nil {
		s.serverError(w, r, err)
		return nil, nil, false
	}
	a, err := s.Policy.Namespace(r.Context(), currentUser(r), ns)
	if err != nil {
		s.serverError(w, r, err)
		return nil, nil, false
	}
	if !a.Manage {
		s.notFound(w, r)
		return nil, nil, false
	}
	return h, ns, true
}

func (s *Server) handleWebhooks(w http.ResponseWriter, r *http.Request) {
	ns, ok := s.loadManagedNamespace(w, r)
	if !ok {
		return
	}
	list, err := s.Store.ListWebhooks(r.Context(), ns.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	deliveries, err := s.Store.ListDeliveries(r.Context(), store.DeliveryFilter{NamespaceID: ns.ID, Limit: 25})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, "webhooks", "Webhooks · "+ns.DisplayName(), map[string]any{"NS": ns, "Webhooks": list, "Deliveries": deliveries})
}

func (s *Server) handleWebhookForm(w http.ResponseWriter, r *http.Request) {
	var hook *store.Webhook
	var ns *store.Namespace
	var ok bool
	if id := pathID(r, "id"); id > 0 {
		if hook, ns, ok = s.loadManagedHook(w, r, id); !ok {
			return
		}
	} else {
		if ns, ok = s.loadManagedNamespace(w, r); !ok {
			return
		}
		hook = &store.Webhook{NamespaceID: ns.ID, Method: "POST", ContentType: "application/json", Enabled: true, TaggedOnly: true, MaxAttempts: 3}
	}
	data := map[string]any{"NS": ns, "Hook": hook, "HeaderText": headerText(hook.Headers)}
	if hook.ID > 0 {
		f := deliveryFilter(r)
		f.WebhookID = hook.ID
		deliveries, err := s.Store.ListDeliveries(r.Context(), f)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		data["Deliveries"] = deliveries
		data["Filter"] = f
		data["NextPage"] = nextPage(r, deliveries, f.Limit)
	}
	title := "New webhook"
	if hook.ID > 0 {
		title = "Webhook · " + hook.Name
	}
	s.render(w, r, "webhook", title, data)
}

func headerText(hs []store.WebhookHeader) string {
	var b strings.Builder
	for _, h := range hs {
		fmt.Fprintf(&b, "%s: %s\n", h.Name, h.Value)
	}
	return b.String()
}

func parseHeaders(text string) ([]store.WebhookHeader, error) {
	var out []store.WebhookHeader
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		if !ok || name == "" || strings.ContainsAny(name, " \t") {
			return nil, fmt.Errorf("invalid header line %q (expected \"Name: value\")", line)
		}
		out = append(out, store.WebhookHeader{Name: name, Value: strings.TrimSpace(value)})
	}
	return out, nil
}

func (s *Server) handleWebhookSave(w http.ResponseWriter, r *http.Request) {
	var hook *store.Webhook
	var ns *store.Namespace
	var ok bool
	if id := pathID(r, "id"); id > 0 {
		if hook, ns, ok = s.loadManagedHook(w, r, id); !ok {
			return
		}
	} else {
		if ns, ok = s.loadManagedNamespace(w, r); !ok {
			return
		}
		hook = &store.Webhook{NamespaceID: ns.ID}
	}
	hook.Name = strings.TrimSpace(r.FormValue("name"))
	hook.URL = strings.TrimSpace(r.FormValue("url"))
	hook.Method = r.FormValue("method")
	hook.ContentType = r.FormValue("content_type")
	hook.Username = strings.TrimSpace(r.FormValue("username"))
	if pw := r.FormValue("password"); pw != "" || hook.Username == "" || r.FormValue("clear_password") == "1" {
		hook.Password = pw
	}
	hook.Enabled = r.FormValue("enabled") == "1"
	hook.TaggedOnly = r.FormValue("tagged_only") == "1"
	hook.MaxAttempts, _ = strconv.Atoi(r.FormValue("max_attempts"))
	headers, herr := parseHeaders(r.FormValue("headers"))
	hook.Headers = headers

	var msg string
	// Portus defaulted scheme-less URLs to http://, so do the same.
	if hook.URL != "" && !strings.Contains(hook.URL, "://") {
		hook.URL = "http://" + hook.URL
	}
	if u, err := url.Parse(hook.URL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		msg = "Enter a valid http(s) URL."
	}
	switch {
	case msg != "":
	case hook.Name == "":
		msg = "Name is required."
	case hook.Method != "GET" && hook.Method != "POST":
		msg = "Method must be GET or POST."
	case hook.ContentType != "application/json" && hook.ContentType != "application/x-www-form-urlencoded":
		msg = "Unsupported content type."
	case hook.MaxAttempts < 1 || hook.MaxAttempts > 10:
		msg = "Attempts must be between 1 and 10."
	case herr != nil:
		msg = herr.Error()
	case s.Dispatcher.CheckURL(r.Context(), hook.URL) != nil:
		msg = "Webhooks can't point at the registry."
	}
	if msg != "" {
		w.WriteHeader(http.StatusBadRequest)
		s.render(w, r, "webhook", "Webhook", map[string]any{"NS": ns, "Hook": hook, "HeaderText": r.FormValue("headers"), "Error": msg})
		return
	}
	isNew := hook.ID == 0
	if err := s.Store.SaveWebhook(r.Context(), hook); err != nil {
		s.serverError(w, r, err)
		return
	}
	action := "webhook.update"
	if isNew {
		action = "webhook.create"
	}
	s.Store.Audit(r.Context(), currentUser(r).Username, action, ns.DisplayName()+"/"+hook.Name, hook.URL)
	s.redirect(w, r, fmt.Sprintf("/webhooks/%d", hook.ID), "Webhook saved.")
}

func (s *Server) handleWebhookDelete(w http.ResponseWriter, r *http.Request) {
	hook, ns, ok := s.loadManagedHook(w, r, pathID(r, "id"))
	if !ok {
		return
	}
	if err := s.Store.DeleteWebhook(r.Context(), hook.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.Store.Audit(r.Context(), currentUser(r).Username, "webhook.delete", ns.DisplayName()+"/"+hook.Name, hook.URL)
	s.redirect(w, r, "/n/"+ns.Slug()+"/webhooks", "Webhook deleted.")
}

func (s *Server) handleWebhookTest(w http.ResponseWriter, r *http.Request) {
	hook, ns, ok := s.loadManagedHook(w, r, pathID(r, "id"))
	if !ok {
		return
	}
	// Prefer replaying the namespace's most recent real event so receivers see
	// a realistic payload; fall back to a synthetic one.
	d := &store.Delivery{WebhookID: hook.ID}
	var events []*store.RegistryEvent
	if !ns.Global {
		events, _ = s.Store.ListEvents(r.Context(), ns.Name+"/", "", 1)
	}
	if len(events) > 0 && r.FormValue("synthetic") != "1" {
		d.EventID = sql.NullInt64{Int64: events[0].ID, Valid: true}
		d.RequestBody = events[0].Raw
	} else {
		repo := ns.Name + "/example"
		if ns.Global {
			repo = "example"
		}
		d.RequestBody = hooks.TestPayload(s.Cfg.RegistryHost, repo, currentUser(r).Username)
	}
	if err := s.Store.QueueDelivery(r.Context(), d); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.Dispatcher.Wake()
	s.redirect(w, r, fmt.Sprintf("/deliveries/%d", d.ID), "Test delivery queued.")
}

func deliveryFilter(r *http.Request) store.DeliveryFilter {
	f := store.DeliveryFilter{Limit: 50}
	f.State = r.URL.Query().Get("state")
	f.Before, _ = strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	f.WebhookID, _ = strconv.ParseInt(r.URL.Query().Get("webhook"), 10, 64)
	return f
}

func nextPage(r *http.Request, ds []*store.Delivery, limit int) string {
	if len(ds) < limit {
		return ""
	}
	q := r.URL.Query()
	q.Set("before", strconv.FormatInt(ds[len(ds)-1].ID, 10))
	return r.URL.Path + "?" + q.Encode()
}

func (s *Server) handleDeliveries(w http.ResponseWriter, r *http.Request) {
	f := deliveryFilter(r)
	data := map[string]any{}
	title := "Deliveries"
	if r.PathValue("ns") != "" {
		ns, ok := s.loadManagedNamespace(w, r)
		if !ok {
			return
		}
		f.NamespaceID = ns.ID
		data["NS"] = ns
		title = "Deliveries · " + ns.DisplayName()
		data["Webhooks"], _ = s.Store.ListWebhooks(r.Context(), ns.ID)
	}
	ds, err := s.Store.ListDeliveries(r.Context(), f)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	data["Deliveries"] = ds
	data["Filter"] = f
	data["NextPage"] = nextPage(r, ds, f.Limit)
	s.render(w, r, "deliveries", title, data)
}

func (s *Server) loadDelivery(w http.ResponseWriter, r *http.Request) (*store.Delivery, *store.Webhook, *store.Namespace, bool) {
	d, err := s.Store.GetDelivery(r.Context(), pathID(r, "id"))
	if err != nil {
		s.handleErr(w, r, err)
		return nil, nil, nil, false
	}
	hook, ns, ok := s.loadManagedHook(w, r, d.WebhookID)
	return d, hook, ns, ok
}

func (s *Server) handleDelivery(w http.ResponseWriter, r *http.Request) {
	d, hook, ns, ok := s.loadDelivery(w, r)
	if !ok {
		return
	}
	related, _ := s.Store.RelatedDeliveries(r.Context(), d)
	var event *store.RegistryEvent
	if d.EventID.Valid {
		event, _ = s.Store.GetEvent(r.Context(), d.EventID.Int64)
	}
	s.render(w, r, "delivery", fmt.Sprintf("Delivery #%d", d.ID), map[string]any{
		"D": d, "Hook": hook, "NS": ns, "Related": related, "Event": event,
	})
}

func (s *Server) handleRedeliver(w http.ResponseWriter, r *http.Request) {
	d, hook, ns, ok := s.loadDelivery(w, r)
	if !ok {
		return
	}
	nd, err := hooks.Redeliver(r.Context(), s.Store, d)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.Dispatcher.Wake()
	s.Store.Audit(r.Context(), currentUser(r).Username, "delivery.redeliver", ns.DisplayName()+"/"+hook.Name, fmt.Sprintf("#%d -> #%d", d.ID, nd.ID))
	s.redirect(w, r, fmt.Sprintf("/deliveries/%d", nd.ID), "Redelivery queued.")
}
