package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// Resolve once and connect only to a checked literal IPv4 address.
var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func public(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, n := range reserved {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}
func (a *app) allowed(remote string) bool {
	addr, e := netip.ParseAddrPort(remote)
	if e != nil {
		return false
	}
	for _, p := range a.clients {
		if p.Contains(addr.Addr().Unmap()) {
			return true
		}
	}
	return false
}
func destination(r *http.Request) (string, string) {
	if r.URL.User != nil {
		return "", ""
	}
	if r.Method == "CONNECT" {
		h, p, e := net.SplitHostPort(r.Host)
		if e == nil && p == "443" && r.URL.Host == r.Host && r.URL.Scheme == "" && r.URL.Path == "" {
			return host(h), p
		}
	} else if (r.Method == "GET" || r.Method == "HEAD" || r.Method == "POST" || r.Method == "PUT" || r.Method == "DELETE" || r.Method == "OPTIONS" || r.Method == "PATCH") && r.URL.Scheme == "http" && r.URL.Host == r.Host {
		return host(strings.TrimSuffix(r.Host, ":80")), "80"
	}
	return "", ""
}
func strip(h http.Header) {
	for _, s := range h.Values("Connection") {
		for _, k := range strings.Split(s, ",") {
			h.Del(strings.TrimSpace(k))
		}
	}
	for _, k := range strings.Fields("Connection Proxy-Connection Keep-Alive Proxy-Authenticate Proxy-Authorization Te Trailer Transfer-Encoding Upgrade Forwarded X-Forwarded-For X-Real-IP") {
		h.Del(k)
	}
}
func (a *app) forward(w http.ResponseWriter, r *http.Request) {
	h, port := destination(r)
	if h == "" || !a.allowed(r.RemoteAddr) {
		w.WriteHeader(403)
		return
	}
	rr, e := a.rules()
	if e != nil {
		w.WriteHeader(503)
		return
	}
	if decide(rr, h) != "direct" {
		a.history.record(h, "Keine Direktfreigabe")
		w.WriteHeader(403)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	ips, e := a.lookup(ctx, "ip4", h+".")
	if e != nil || len(ips) == 0 {
		w.WriteHeader(502)
		return
	}
	for i, ip := range ips {
		ips[i] = ip.Unmap()
		if !public(ips[i]) {
			a.history.record(h, "Geschützte Zieladresse")
			w.WriteHeader(403)
			return
		}
	}
	addr := net.JoinHostPort(ips[0].String(), port)
	if r.Method == "CONNECT" {
		upstream, e := a.dial(ctx, "tcp4", addr)
		if e != nil {
			w.WriteHeader(502)
			return
		}
		defer upstream.Close()
		client, buf, e := w.(http.Hijacker).Hijack()
		if e != nil {
			return
		}
		defer client.Close()
		deadline := time.Now().Add(30 * time.Minute)
		client.SetDeadline(deadline)
		upstream.SetDeadline(deadline)
		if _, e = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); e != nil {
			return
		}
		done := make(chan struct{})
		go func() { io.Copy(upstream, buf.Reader); upstream.(*net.TCPConn).CloseWrite(); close(done) }()
		io.Copy(client, upstream)
		client.Close()
		upstream.Close()
		<-done
		return
	}
	tr := http.Transport{DisableKeepAlives: true, DisableCompression: true, ResponseHeaderTimeout: 30 * time.Second,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return a.dial(ctx, "tcp4", addr) }}
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.Host = h
	out.URL.Host = h
	strip(out.Header)
	res, e := tr.RoundTrip(out)
	if e != nil {
		w.WriteHeader(502)
		return
	}
	defer res.Body.Close()
	strip(res.Header)
	for k, v := range res.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(res.StatusCode)
	io.Copy(w, res.Body)
}
