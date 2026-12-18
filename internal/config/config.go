// Package config loads regauth configuration from the environment.
package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Listen  string
	DataDir string
	DBPath  string

	// BaseURL is the public URL of the UI (and usually the registry), e.g.
	// https://registry.example.com
	BaseURL string
	// RegistryHost is the hostname users push/pull with, shown in the UI.
	RegistryHost string
	// SiteName is shown in the page header and titles.
	SiteName string

	// Token issuing.
	Service   string
	Issuer    string
	TokenKey  string
	TokenCert string
	TokenTTL  time.Duration

	// RegistryURL is how regauth reaches the registry API directly (for sync
	// and manifest inspection), e.g. http://registry:5000
	RegistryURL  string
	SyncInterval time.Duration

	// NotifySecret, if set, must be presented as "Authorization: Bearer <secret>"
	// by the registry when posting notifications.
	NotifySecret string

	DeliveryWorkers   int
	DeliveryRetention time.Duration

	// TrustedProxies may set X-Forwarded-For.
	TrustedProxies []netip.Prefix
	Limits         AuthLimits

	OIDC OIDCConfig
}

// AuthLimits configures per-IP rate limiting and lockout of credential checks.
type AuthLimits struct {
	MaxFailures int
	Window      time.Duration
	Lockout     time.Duration
	MaxLockout  time.Duration
	Rate        float64
	Burst       int
	Allowlist   []netip.Prefix
	CacheTTL    time.Duration
}

type OIDCConfig struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	Name         string
	// AutoCreate creates users on first OIDC login if no match is found.
	AutoCreate bool
	// LinkByUsername links an OIDC login to an existing local user with the
	// same username (preferred_username claim) if not already linked.
	LinkByUsername bool
	// LinkByEmail links an OIDC login to an existing local user with the same
	// email address if not already linked.
	LinkByEmail bool
	// RequireVerifiedEmail limits LinkByEmail to emails the provider marks as
	// verified (email_verified).
	RequireVerifiedEmail bool
	// AdminValue, if set, grants admin on login to users whose AdminClaim
	// (a string or list of strings) contains it, and revokes it otherwise.
	AdminValue string
	AdminClaim string
	// Scopes requested from the provider.
	Scopes []string
}

func (o OIDCConfig) Enabled() bool {
	return o.Issuer != "" && o.ClientID != ""
}

func Load() (*Config, error) {
	c := &Config{
		Listen:            env("REGAUTH_LISTEN", ":8080"),
		DataDir:           env("REGAUTH_DATA_DIR", "./data"),
		BaseURL:           strings.TrimRight(env("REGAUTH_BASE_URL", "http://localhost:8080"), "/"),
		SiteName:          env("REGAUTH_SITE_NAME", "Registry"),
		RegistryURL:       strings.TrimRight(env("REGAUTH_REGISTRY_URL", "http://registry:5000"), "/"),
		NotifySecret:      os.Getenv("REGAUTH_NOTIFY_SECRET"),
		DeliveryWorkers:   envInt("REGAUTH_DELIVERY_WORKERS", 4),
		TokenTTL:          envDuration("REGAUTH_TOKEN_TTL", 15*time.Minute),
		SyncInterval:      envDuration("REGAUTH_SYNC_INTERVAL", 15*time.Minute),
		DeliveryRetention: envDuration("REGAUTH_DELIVERY_RETENTION", 180*24*time.Hour),
		OIDC: OIDCConfig{
			Issuer:               os.Getenv("REGAUTH_OIDC_ISSUER"),
			ClientID:             os.Getenv("REGAUTH_OIDC_CLIENT_ID"),
			ClientSecret:         os.Getenv("REGAUTH_OIDC_CLIENT_SECRET"),
			Name:                 env("REGAUTH_OIDC_NAME", "SSO"),
			AutoCreate:           envBool("REGAUTH_OIDC_AUTO_CREATE", false),
			LinkByUsername:       envBool("REGAUTH_OIDC_LINK_BY_USERNAME", true),
			LinkByEmail:          envBool("REGAUTH_OIDC_LINK_BY_EMAIL", false),
			RequireVerifiedEmail: envBool("REGAUTH_OIDC_REQUIRE_VERIFIED_EMAIL", true),
			AdminValue:           os.Getenv("REGAUTH_OIDC_ADMIN_VALUE"),
			AdminClaim:           env("REGAUTH_OIDC_ADMIN_CLAIM", "entitlements"),
			Scopes:               strings.Fields(env("REGAUTH_OIDC_SCOPES", "openid profile email")),
		},
		Limits: AuthLimits{
			MaxFailures: envInt("REGAUTH_AUTH_MAX_FAILURES", 10),
			Window:      envDuration("REGAUTH_AUTH_FAILURE_WINDOW", 15*time.Minute),
			Lockout:     envDuration("REGAUTH_AUTH_LOCKOUT", 15*time.Minute),
			MaxLockout:  envDuration("REGAUTH_AUTH_MAX_LOCKOUT", 24*time.Hour),
			Rate:        envFloat("REGAUTH_AUTH_RATE", 5),
			Burst:       envInt("REGAUTH_AUTH_BURST", 30),
			CacheTTL:    envDuration("REGAUTH_AUTH_CACHE_TTL", 5*time.Minute),
		},
	}
	// authentik puts entitlements in their own scope.
	if c.OIDC.AdminValue != "" && c.OIDC.AdminClaim == "entitlements" && !slices.Contains(c.OIDC.Scopes, "entitlements") {
		c.OIDC.Scopes = append(c.OIDC.Scopes, "entitlements")
	}

	var err error
	if c.TrustedProxies, err = parsePrefixes(env("REGAUTH_TRUSTED_PROXIES", "127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7")); err != nil {
		return nil, fmt.Errorf("REGAUTH_TRUSTED_PROXIES: %w", err)
	}
	if c.Limits.Allowlist, err = parsePrefixes(os.Getenv("REGAUTH_AUTH_ALLOWLIST")); err != nil {
		return nil, fmt.Errorf("REGAUTH_AUTH_ALLOWLIST: %w", err)
	}

	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid REGAUTH_BASE_URL %q", c.BaseURL)
	}
	c.RegistryHost = env("REGAUTH_REGISTRY_HOST", u.Host)
	c.Service = env("REGAUTH_SERVICE", c.RegistryHost)
	c.Issuer = env("REGAUTH_ISSUER", c.RegistryHost)
	c.DBPath = env("REGAUTH_DB", filepath.Join(c.DataDir, "regauth.db"))
	c.TokenKey = env("REGAUTH_TOKEN_KEY", filepath.Join(c.DataDir, "token.key"))
	c.TokenCert = env("REGAUTH_TOKEN_CERT", filepath.Join(c.DataDir, "token.crt"))
	return c, nil
}

func (c *Config) SecureCookies() bool {
	return strings.HasPrefix(c.BaseURL, "https://")
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil {
		return v
	}
	return def
}

func envFloat(k string, def float64) float64 {
	if v, err := strconv.ParseFloat(os.Getenv(k), 64); err == nil {
		return v
	}
	return def
}

// parsePrefixes parses a comma/space separated list of CIDRs or addresses.
func parsePrefixes(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		if !strings.Contains(f, "/") {
			a, err := netip.ParseAddr(f)
			if err != nil {
				return nil, err
			}
			a = a.Unmap()
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(f)
		if err != nil {
			return nil, err
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func envBool(k string, def bool) bool {
	if v, err := strconv.ParseBool(os.Getenv(k)); err == nil {
		return v
	}
	return def
}

func envDuration(k string, def time.Duration) time.Duration {
	if v, err := time.ParseDuration(os.Getenv(k)); err == nil {
		return v
	}
	return def
}
