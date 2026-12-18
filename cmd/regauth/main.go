// Command regauth is a registry auth server and UI (a Portus replacement).
package main

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"github.com/ShaneMcC/regauth/internal/auth"
	"github.com/ShaneMcC/regauth/internal/config"
	"github.com/ShaneMcC/regauth/internal/hooks"
	"github.com/ShaneMcC/regauth/internal/portus"
	"github.com/ShaneMcC/regauth/internal/registry"
	"github.com/ShaneMcC/regauth/internal/store"
	"github.com/ShaneMcC/regauth/internal/web"
)

var version = "dev"

func main() {
	setupLogging()
	cmd := "serve"
	args := os.Args[1:]
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "serve":
		err = serve()
	case "migrate-portus":
		err = migratePortus(args)
	case "create-user":
		err = createUser(args)
	case "set-password":
		err = setPassword(args)
	case "version":
		fmt.Println(version)
	default:
		fmt.Fprintf(os.Stderr, "usage: regauth [serve|migrate-portus|create-user|set-password|version]\n")
		os.Exit(2)
	}
	if err != nil {
		slog.Error(cmd+" failed", "err", err)
		os.Exit(1)
	}
}

func setupLogging() {
	level := slog.LevelInfo
	if strings.EqualFold(os.Getenv("REGAUTH_LOG_LEVEL"), "debug") {
		level = slog.LevelDebug
	}
	var h slog.Handler = slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})
	if strings.EqualFold(os.Getenv("REGAUTH_LOG_FORMAT"), "json") {
		h = slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level})
	}
	slog.SetDefault(slog.New(h))
}

func openStore() (*config.Config, *store.Store, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, nil, err
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return nil, nil, err
	}
	return cfg, st, nil
}

func serve() error {
	cfg, st, err := openStore()
	if err != nil {
		return err
	}
	defer st.Close()

	issuer, err := auth.LoadOrCreateIssuer(cfg.TokenKey, cfg.TokenCert, cfg.Issuer, cfg.Service, cfg.TokenTTL)
	if err != nil {
		return err
	}
	if n, _ := st.CountUsers(context.Background()); n == 0 {
		slog.Warn("no users exist yet; create an admin with `regauth create-user --username NAME --admin` or run `regauth migrate-portus`")
	}
	if cfg.NotifySecret == "" {
		slog.Warn("REGAUTH_NOTIFY_SECRET is not set; registry notifications are accepted without authentication")
	}

	limiter := &auth.Limiter{
		MaxFailures: cfg.Limits.MaxFailures,
		Window:      cfg.Limits.Window,
		Lockout:     cfg.Limits.Lockout,
		MaxLockout:  cfg.Limits.MaxLockout,
		Rate:        cfg.Limits.Rate,
		Burst:       cfg.Limits.Burst,
		Allowlist:   cfg.Limits.Allowlist,
		OnLockout: func(client string, until time.Time, username string) {
			slog.Warn("client locked out after repeated authentication failures", "client", client, "until", until, "last_username", username)
			st.Audit(context.Background(), "system", "auth.lockout", client, "until "+until.UTC().Format(time.RFC3339)+", last username "+username)
		},
	}
	authn := &auth.Authenticator{Store: st, Limiter: limiter, CacheTTL: cfg.Limits.CacheTTL}
	policy := &auth.Policy{Store: st}
	dispatcher := &hooks.Dispatcher{Store: st, Workers: cfg.DeliveryWorkers}
	if u, err := url.Parse(cfg.RegistryURL); err == nil && u.Hostname() != "" {
		dispatcher.ForbiddenHosts = []string{u.Hostname()}
	}
	regClient := registry.New(cfg.RegistryURL, issuer)
	health := registry.NewHealth()
	syncer := &registry.Syncer{Store: st, Client: regClient, Health: health}
	srv := &web.Server{
		Cfg:        cfg,
		Store:      st,
		Auth:       authn,
		Policy:     policy,
		Tokens: &auth.TokenHandler{Auth: authn, Policy: policy, Issuer: issuer, Store: st, TrustedProxies: cfg.TrustedProxies,
			// While the registry looks like it's on the wrong storage, only
			// allow pulls so nothing gets pushed into it (or deleted from it).
			WritesBlocked: health.Faulty},
		Events:     &hooks.Processor{Store: st, Dispatcher: dispatcher, Secret: cfg.NotifySecret},
		Dispatcher: dispatcher,
		Registry:   regClient,
		Syncer:     syncer,
		Version:    version,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := srv.Init(ctx); err != nil {
		return err
	}

	go dispatcher.Run(ctx)
	go syncer.Run(ctx, cfg.SyncInterval, 30*time.Second)
	go housekeeping(ctx, st, cfg.DeliveryRetention)

	hs := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	errc := make(chan error, 1)
	go func() {
		slog.Info("regauth listening", "addr", cfg.Listen, "version", version, "service", cfg.Service, "registry", cfg.RegistryURL)
		errc <- hs.ListenAndServe()
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	slog.Info("shutting down")
	shutCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return hs.Shutdown(shutCtx)
}

func housekeeping(ctx context.Context, st *store.Store, retention time.Duration) {
	for {
		if n, err := st.PurgeDeliveries(ctx, time.Now().Add(-retention)); err != nil {
			slog.Error("purging old deliveries", "err", err)
		} else if n > 0 {
			slog.Info("purged old deliveries", "count", n)
		}
		_ = st.PurgeExpiredSessions(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(6 * time.Hour):
		}
	}
}

func migratePortus(args []string) error {
	fs := flag.NewFlagSet("migrate-portus", flag.ExitOnError)
	dsn := fs.String("dsn", os.Getenv("PORTUS_DSN"), "Portus MySQL DSN, e.g. root:pass@tcp(db:3306)/portus_production?parseTime=true")
	deliveries := fs.Int("deliveries", 100, "import the N most recent deliveries per webhook (0 = none)")
	dryRun := fs.Bool("dry-run", false, "import into a throwaway database and report what would happen")
	_ = fs.Parse(args)
	if *dsn == "" {
		return errors.New("--dsn (or PORTUS_DSN) is required")
	}
	src, err := sql.Open("mysql", *dsn)
	if err != nil {
		return err
	}
	defer src.Close()
	if err := src.Ping(); err != nil {
		return fmt.Errorf("connecting to Portus database: %w", err)
	}
	_, st, err := openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	rep, err := portus.Migrate(context.Background(), src, st, portus.Options{
		Deliveries: *deliveries,
		DryRun:     *dryRun,
		Log:        func(format string, a ...any) { slog.Info(fmt.Sprintf(format, a...)) },
	})
	if err != nil {
		return err
	}
	prefix := ""
	if *dryRun {
		prefix = "[dry run] "
	}
	fmt.Printf("%susers=%d teams=%d members=%d namespaces=%d repositories=%d tags=%d webhooks=%d headers=%d tokens=%d deliveries=%d\n",
		prefix, rep.Users, rep.Teams, rep.Members, rep.Namespaces, rep.Repositories, rep.Tags, rep.Webhooks, rep.Headers, rep.Tokens, rep.Deliveries)
	for _, w := range rep.Warnings {
		fmt.Println("warning:", w)
	}
	return nil
}

func readPassword() (string, error) {
	if pw := os.Getenv("REGAUTH_PASSWORD"); pw != "" {
		return pw, nil
	}
	fmt.Fprint(os.Stderr, "Password: ")
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	pw := strings.TrimRight(line, "\r\n")
	if pw == "" {
		return "", errors.New("empty password")
	}
	return pw, nil
}

func createUser(args []string) error {
	fs := flag.NewFlagSet("create-user", flag.ExitOnError)
	username := fs.String("username", "", "username")
	email := fs.String("email", "", "email address")
	admin := fs.Bool("admin", false, "make the user an administrator")
	bot := fs.Bool("bot", false, "mark as a bot (no web login)")
	_ = fs.Parse(args)
	if *username == "" {
		return errors.New("--username is required")
	}
	_, st, err := openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	pw, err := readPassword()
	if err != nil {
		return err
	}
	hash, err := auth.HashPassword(pw)
	if err != nil {
		return err
	}
	u := &store.User{Username: *username, Email: *email, PasswordHash: hash, Admin: *admin, Bot: *bot, Enabled: true}
	if err := st.CreateUser(context.Background(), u); err != nil {
		return err
	}
	st.Audit(context.Background(), "cli", "user.create", u.Username, "")
	fmt.Printf("created user %s (id %d)\n", u.Username, u.ID)
	return nil
}

func setPassword(args []string) error {
	fs := flag.NewFlagSet("set-password", flag.ExitOnError)
	username := fs.String("username", "", "username")
	_ = fs.Parse(args)
	_, st, err := openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	u, err := st.GetUserByName(context.Background(), *username)
	if err != nil {
		return fmt.Errorf("user %q: %w", *username, err)
	}
	pw, err := readPassword()
	if err != nil {
		return err
	}
	hash, err := auth.HashPassword(pw)
	if err != nil {
		return err
	}
	if err := st.SetPassword(context.Background(), u.ID, hash); err != nil {
		return err
	}
	if err := st.DeleteUserSessions(context.Background(), u.ID); err != nil {
		return err
	}
	st.Audit(context.Background(), "cli", "user.password", u.Username, "")
	fmt.Printf("password updated for %s; their web sessions were logged out\n", u.Username)
	return nil
}
