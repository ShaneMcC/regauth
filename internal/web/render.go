package web

import (
	"bytes"
	"crypto/md5"
	"database/sql"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/ShaneMcC/regauth/internal/store"
)

type pageData struct {
	// Healthy drives the monitoring comment in the layout: the registry
	// checks out and the database answers.
	Healthy bool
	Title   string
	Theme   string // "", "light" or "dark"
	User    *store.User
	Flash   string
	Cfg     pageCfg
	D       any
	Path    string
	Version string
	Static  string // versioned base URL for static assets
}

type pageCfg struct {
	SiteName     string
	RegistryHost string
	OIDCEnabled  bool
	OIDCName     string
}

func (s *Server) parseTemplates() error {
	funcs := template.FuncMap{
		"ago":        agoHTML,
		"time":       func(t time.Time) string { return t.Local().Format("2006-01-02 15:04:05 MST") },
		"bytes":      humanBytes,
		"short":      shortDigest,
		"gravatar":   gravatar,
		"nulltime":   func(t sql.NullTime) time.Time { return t.Time },
		"prettyjson": prettyJSON,
		"join":       strings.Join,
		"hasPrefix":  strings.HasPrefix,
		"envpair": func(kv string) []string {
			k, v, _ := strings.Cut(kv, "=")
			return []string{k, v}
		},
		"jsonhl": highlightJSON,
		// html/template strips comments from templates, so the monitoring
		// marker has to be emitted as trusted HTML.
		"statusOK": func() template.HTML { return "<!-- registry status: okay -->" },
		"eq_s":     func(a, b any) bool { return fmt.Sprint(a) == fmt.Sprint(b) },
		"dict": func(kv ...any) map[string]any {
			m := map[string]any{}
			for i := 0; i+1 < len(kv); i += 2 {
				m[kv[i].(string)] = kv[i+1]
			}
			return m
		},
	}
	layout, err := template.New("layout.html").Funcs(funcs).ParseFS(templateFS, "templates/layout.html")
	if err != nil {
		return err
	}
	files, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil {
		return err
	}
	s.pages = map[string]*template.Template{}
	for _, f := range files {
		name := strings.TrimSuffix(path.Base(f), ".html")
		if name == "layout" {
			continue
		}
		t, err := template.Must(layout.Clone()).ParseFS(templateFS, f)
		if err != nil {
			return fmt.Errorf("parsing %s: %w", f, err)
		}
		s.pages[name] = t
	}
	return nil
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, page, title string, data any) {
	t, ok := s.pages[page]
	if !ok {
		http.Error(w, "unknown page "+page, http.StatusInternalServerError)
		return
	}
	pd := pageData{
		Title:   title,
		User:    currentUser(r),
		Flash:   s.popFlash(w, r),
		Theme:   themeFrom(r),
		Healthy: s.registryHealth().OK() && s.Store.DB.PingContext(r.Context()) == nil,
		Cfg: pageCfg{
			SiteName:     s.Cfg.SiteName,
			RegistryHost: s.Cfg.RegistryHost,
			OIDCEnabled:  s.Cfg.OIDC.Enabled(),
			OIDCName:     s.Cfg.OIDC.Name,
		},
		D:       data,
		Path:    r.URL.Path,
		Version: s.Version,
		Static:  "/static/" + staticVersion(),
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout.html", pd); err != nil {
		slog.Error("rendering template", "page", page, "err", err)
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = buf.WriteTo(w)
}

// agoHTML is ago for templates: a <time> that app.js keeps up to date.
func agoHTML(t time.Time) template.HTML {
	if t.IsZero() {
		return "never"
	}
	return template.HTML(fmt.Sprintf(`<time datetime="%s" data-rel>%s</time>`, t.UTC().Format(time.RFC3339), ago(t)))
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := time.Since(t)
	future := d < 0
	if future {
		d = -d
	}
	var s string
	switch {
	case d < time.Minute:
		s = fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		s = fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		s = fmt.Sprintf("%dh", int(d.Hours()))
	case d < 60*24*time.Hour:
		s = fmt.Sprintf("%dd", int(d.Hours()/24))
	case d < 730*24*time.Hour:
		s = fmt.Sprintf("%dmo", int(d.Hours()/24/30))
	default:
		s = fmt.Sprintf("%dy", int(d.Hours()/24/365))
	}
	if future {
		return "in " + s
	}
	return s + " ago"
}

func humanBytes(n int64) string {
	if n <= 0 {
		return "—"
	}
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func shortDigest(d string) string {
	d = strings.TrimPrefix(d, "sha256:")
	if len(d) > 12 {
		return d[:12]
	}
	return d
}

func gravatar(email string) string {
	sum := md5.Sum([]byte(strings.ToLower(strings.TrimSpace(email))))
	return fmt.Sprintf("https://www.gravatar.com/avatar/%x?s=64&d=identicon", sum)
}

func prettyJSON(s string) string {
	var buf bytes.Buffer
	if err := json.Indent(&buf, []byte(s), "", "  "); err != nil {
		return s
	}
	return buf.String()
}

const themeCookie = "regauth_theme"

func themeFrom(r *http.Request) string {
	if c, err := r.Cookie(themeCookie); err == nil && (c.Value == "light" || c.Value == "dark") {
		return c.Value
	}
	return ""
}

func (s *Server) handleTheme(w http.ResponseWriter, r *http.Request) {
	switch t := r.FormValue("theme"); t {
	case "light", "dark":
		http.SetCookie(w, &http.Cookie{Name: themeCookie, Value: t, Path: "/", MaxAge: 365 * 24 * 3600, Secure: s.Cfg.SecureCookies(), SameSite: http.SameSiteLaxMode})
	default:
		http.SetCookie(w, &http.Cookie{Name: themeCookie, Path: "/", MaxAge: -1})
	}
	http.Redirect(w, r, safeNext(r.FormValue("next")), http.StatusSeeOther)
}

// highlightJSON pretty-prints s and wraps tokens in spans for colouring. Input
// that isn't JSON is returned escaped and unchanged.
func highlightJSON(s string) template.HTML {
	var buf bytes.Buffer
	if err := json.Indent(&buf, []byte(s), "", "  "); err != nil {
		return template.HTML(template.HTMLEscapeString(s))
	}
	src := buf.String()
	var out strings.Builder
	span := func(class, text string) {
		out.WriteString(`<span class="` + class + `">`)
		out.WriteString(template.HTMLEscapeString(text))
		out.WriteString(`</span>`)
	}
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == '"':
			j := i + 1
			for j < len(src) && src[j] != '"' {
				if src[j] == '\\' {
					j++
				}
				j++
			}
			j++ // closing quote
			if j > len(src) {
				j = len(src)
			}
			// A string followed by a colon is an object key.
			k := j
			for k < len(src) && (src[k] == ' ' || src[k] == '\n') {
				k++
			}
			class := "j-str"
			if k < len(src) && src[k] == ':' {
				class = "j-key"
			}
			span(class, src[i:j])
			i = j
		case c == '-' || (c >= '0' && c <= '9'):
			j := i + 1
			for j < len(src) && strings.IndexByte("0123456789.eE+-", src[j]) >= 0 {
				j++
			}
			span("j-num", src[i:j])
			i = j
		case strings.HasPrefix(src[i:], "true"), strings.HasPrefix(src[i:], "null"):
			span("j-lit", src[i:i+4])
			i += 4
		case strings.HasPrefix(src[i:], "false"):
			span("j-lit", src[i:i+5])
			i += 5
		default:
			out.WriteString(template.HTMLEscapeString(string(c)))
			i++
		}
	}
	return template.HTML(out.String())
}
