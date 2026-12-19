package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

type denial struct {
	Domain, Reason string
	At             int64
}
type history struct {
	sync.Mutex
	active  bool
	entries []denial
}

func (s *history) record(h, reason string) {
	if !s.active {
		return
	}
	s.Lock()
	defer s.Unlock()
	if len(s.entries) >= 50 {
		s.entries = s.entries[1:]
	}
	s.entries = append(s.entries, denial{h, reason, time.Now().Unix()})
}
func (s *history) list(clear bool) []denial {
	s.Lock()
	defer s.Unlock()
	if clear {
		s.entries = nil
	}
	out := []denial{}
	for i := len(s.entries) - 1; i >= 0; i-- {
		out = append(out, s.entries[i])
	}
	return out
}
func (a *app) extra(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/ip" && r.URL.Path != "/denied" {
		return false
	}
	if r.Header.Get("X-ProxyPilot") != "1" {
		w.WriteHeader(403)
		return true
	}
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == "/denied" && (r.Method == "GET" || r.Method == "DELETE") {
		json.NewEncoder(w).Encode(a.history.list(r.Method == "DELETE"))
		return true
	}
	if r.URL.Path == "/ip" && r.Method == "POST" {
		ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "GET", "https://api.ipify.org/", nil)
		client := http.Client{Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		res, e := client.Do(req)
		if e != nil {
			w.WriteHeader(502)
			return true
		}
		defer res.Body.Close()
		data, e := io.ReadAll(io.LimitReader(res.Body, 64))
		ip, err := netip.ParseAddr(strings.TrimSpace(string(data)))
		if e != nil || err != nil || res.StatusCode != 200 || !public(ip) {
			w.WriteHeader(502)
			return true
		}
		json.NewEncoder(w).Encode(ip.String())
		return true
	}
	w.WriteHeader(405)
	return true
}
