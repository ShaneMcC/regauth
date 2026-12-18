package hooks

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"syscall"
	"time"
)

// ErrForbiddenDestination is returned for webhooks aimed at the registry.
var ErrForbiddenDestination = errors.New("webhooks may not connect to the registry")

// forbiddenAddrs resolves ForbiddenHosts. A name that doesn't resolve has
// nothing reachable behind it, so it's skipped.
func (d *Dispatcher) forbiddenAddrs(ctx context.Context) []netip.Addr {
	var out []netip.Addr
	for _, h := range d.ForbiddenHosts {
		out = append(out, resolve(ctx, h)...)
	}
	return out
}

func resolve(ctx context.Context, host string) []netip.Addr {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}
	}
	ips, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	for i := range ips {
		ips[i] = ips[i].Unmap()
	}
	return ips
}

// dial refuses connections to ForbiddenHosts. The check is on the address
// actually being connected to, so neither a hostname pointing at the
// registry nor DNS that changes between checks gets past it.
func (d *Dispatcher) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	forbidden := d.forbiddenAddrs(ctx)
	dialer := net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			if ap, err := netip.ParseAddrPort(address); err == nil && slices.Contains(forbidden, ap.Addr().Unmap()) {
				return ErrForbiddenDestination
			}
			return nil
		},
	}
	return dialer.DialContext(ctx, network, addr)
}

// CheckURL returns ErrForbiddenDestination if rawURL's host currently
// resolves to a forbidden address, so a webhook form can say so up front.
// Deliveries are checked again when they connect.
func (d *Dispatcher) CheckURL(ctx context.Context, rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil || len(d.ForbiddenHosts) == 0 {
		return nil
	}
	forbidden := d.forbiddenAddrs(ctx)
	for _, a := range resolve(ctx, u.Hostname()) {
		if slices.Contains(forbidden, a) {
			return ErrForbiddenDestination
		}
	}
	return nil
}
