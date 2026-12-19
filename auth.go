package main

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const sessionName = "__Host-pilot"
const flowName = "__Host-pilot-flow"

type tokenStore struct {
	sync.Mutex
	items map[string]time.Time
}

func (s *tokenStore) add(id string, seconds int) {
	s.Lock()
	defer s.Unlock()
	if s.items == nil {
		s.items = make(map[string]time.Time)
	}
	now := time.Now()
	for k, end := range s.items {
		if !end.After(now) {
			delete(s.items, k)
		}
	}
	if len(s.items) >= 512 {
		for k := range s.items {
			delete(s.items, k)
			break
		}
	}
	s.items[id] = now.Add(time.Duration(seconds) * time.Second)
}
func (s *tokenStore) valid(id string, consume bool) bool {
	s.Lock()
	defer s.Unlock()
	end := s.items[id]
	if consume {
		delete(s.items, id)
	}
	return end.After(time.Now())
}

type login struct {
	issuer, base, id, secret, subject string
	sessions                          tokenStore
}

func httpsURL(s string) bool {
	u, e := url.Parse(s)
	return e == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && u.Fragment == ""
}
func loginConfig() (*login, error) {
	l := &login{issuer: os.Getenv("OIDC_ISSUER"), base: strings.TrimSuffix(os.Getenv("PUBLIC_URL"), "/"), id: os.Getenv("OIDC_CLIENT_ID"), secret: os.Getenv("OIDC_CLIENT_SECRET"), subject: os.Getenv("OIDC_ADMIN_SUB")}
	if l.issuer == "" && l.id == "" && l.secret == "" && l.subject == "" {
		return nil, nil
	}
	u, e := url.Parse(l.base)
	if !httpsURL(l.issuer) || !httpsURL(l.base) || e != nil || u.Path != "" || l.id == "" || l.secret == "" || l.subject == "" {
		return nil, errors.New("incomplete OIDC configuration; see README")
	}
	return l, nil
}
func cookie(w http.ResponseWriter, name, value string, seconds int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: seconds})
}
func (l *login) handle(w http.ResponseWriter, r *http.Request) bool {
	c, _ := r.Cookie(sessionName)
	if r.URL.Path == "/logout" && r.Method == "POST" && r.Header.Get("X-ProxyPilot") == "1" {
		if c != nil {
			l.sessions.valid(c.Value, true)
		}
		cookie(w, sessionName, "", -1)
		w.WriteHeader(204)
		return false
	}
	if r.Method == "GET" && (r.URL.Path == "/login" || r.URL.Path == "/oidc/callback") {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		provider, e := oidc.NewProvider(ctx, l.issuer)
		if e != nil {
			http.Error(w, "OIDC discovery failed", 502)
			return false
		}
		cfg := oauth2.Config{ClientID: l.id, ClientSecret: l.secret, RedirectURL: l.base + "/oidc/callback", Endpoint: provider.Endpoint(), Scopes: []string{oidc.ScopeOpenID}}
		if r.URL.Path == "/login" {
			state, nonce, verifier := rand.Text(), rand.Text(), oauth2.GenerateVerifier()
			cookie(w, flowName, strings.Join([]string{state, nonce, verifier}, "."), 300)
			http.Redirect(w, r, cfg.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), 303)
			return false
		}
		f, e := r.Cookie(flowName)
		cookie(w, flowName, "", -1)
		if e != nil {
			w.WriteHeader(403)
			return false
		}
		fields := strings.Split(f.Value, ".")
		q := r.URL.Query()
		if len(fields) != 3 || fields[0] == "" || fields[1] == "" || !same(fields[0], q.Get("state")) || q.Get("code") == "" {
			w.WriteHeader(403)
			return false
		}
		token, e := cfg.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(fields[2]))
		if e != nil {
			http.Error(w, "OIDC code exchange failed", 403)
			return false
		}
		raw, _ := token.Extra("id_token").(string)
		id, e := provider.Verifier(&oidc.Config{ClientID: l.id}).Verify(ctx, raw)
		if e != nil || !same(id.Nonce, fields[1]) || id.Subject != l.subject {
			http.Error(w, "OIDC access denied", 403)
			return false
		}
		sid := rand.Text()
		l.sessions.add(sid, 3600)
		cookie(w, sessionName, sid, 3600)
		http.Redirect(w, r, l.base+"/", 303)
		return false
	}
	if c != nil && l.sessions.valid(c.Value, false) {
		return true
	}
	if r.URL.Path == "/" && r.Method == "GET" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(`<!doctype html><meta charset=utf-8><title>ProxyPilot</title><body style="background:#0c141c;color:white;font:18px system-ui;text-align:center;padding:12vh 0"><script>if(location.hash){sessionStorage.setItem("pilot",location.hash);history.replaceState(null,"","/")}</script><h1>ProxyPilot</h1><a style="color:#67e1cb" href="/login">Mit OpenID Connect anmelden</a>`))
	} else {
		w.WriteHeader(401)
	}
	return false
}
