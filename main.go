package main

import (
	"context"
	"crypto/subtle"
	"database/sql"
	_ "embed"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

//go:embed index.html
var page string

type rule struct {
	Expires int64
	Domain  string
	Mode    string
	Subs    bool
	Enabled bool
}
type app struct {
	login                    *login
	history                  history
	marker, homeIP           string
	lookup                   func(context.Context, string, string) ([]netip.Addr, error)
	dial                     func(context.Context, string, string) (net.Conn, error)
	db                       *sql.DB
	clients                  []netip.Prefix
	admin, key, proxy, socks string
}

var label = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

func host(s string) string {
	h := strings.TrimSuffix(strings.ToLower(s), ".")
	if len(h) > 253 || !strings.Contains(h, ".") {
		return ""
	}
	for _, v := range strings.Split(h, ".") {
		if !label.MatchString(v) {
			return ""
		}
	}
	last := h[strings.LastIndexByte(h, '.')+1:]
	if last[0] < 'a' || last[0] > 'z' {
		return ""
	}
	return h
}
func (a *app) rules() ([]rule, error) {
	rows, err := a.db.Query("SELECT domain, mode, subs, enabled, expires FROM rules ORDER BY length(domain) DESC, domain")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	rr := []rule{}
	for rows.Next() {
		var r rule
		if err := rows.Scan(&r.Domain, &r.Mode, &r.Subs, &r.Enabled, &r.Expires); err != nil {
			return nil, err
		}
		rr = append(rr, r)
	}
	return rr, rows.Err()
}
func decide(rr []rule, h string) string {
	for _, r := range rr {
		if r.Enabled && (r.Expires == 0 || r.Expires > time.Now().Unix()) && (h == r.Domain || r.Subs && strings.HasSuffix(h, "."+r.Domain)) {
			return r.Mode
		}
	}
	return "vpn"
}
func (a *app) pac(rr []rule) string {
	var b strings.Builder
	b.WriteString("function FindProxyForURL(url,h){\nh=h.toLowerCase().replace(/\\.$/,'');\n")
	if a.marker != "" {
		fmt.Fprintf(&b, "try{if(dnsResolve(%q)!==%q)return 'DIRECT';}catch(e){return 'DIRECT';}\n", a.marker, a.homeIP)
	}
	for _, r := range rr {
		if !r.Enabled {
			continue
		}
		target := "DIRECT"
		if r.Mode == "direct" {
			target = "PROXY " + a.proxy
		}
		if r.Mode == "socks" {
			target = "SOCKS5 " + a.socks
		}
		if r.Expires > 0 {
			fmt.Fprintf(&b, "if(new Date().getTime()<%d)", r.Expires*1000)
		}
		fmt.Fprintf(&b, "if(h===%q", r.Domain)
		if r.Subs {
			fmt.Fprintf(&b, "||h.slice(-%d)===%q", len(r.Domain)+1, "."+r.Domain)
		}
		fmt.Fprintf(&b, ")return %q;\n", target)
	}
	return b.String() + "return 'DIRECT';\n}\n"
}
func same(x, y string) bool { return subtle.ConstantTimeCompare([]byte(x), []byte(y)) == 1 }
func (a *app) ui(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self' https://api.ipify.org; frame-ancestors 'none'; base-uri 'none'")
	if r.Method == "GET" && same(r.URL.Path, "/pac/"+a.key+".pac") {
		rr, e := a.rules()
		if e != nil {
			w.WriteHeader(503)
			return
		}
		if r.URL.Query().Get("sync") == "1" {
			enabled := make([]rule, 0)
			for _, item := range rr {
				if item.Enabled {
					enabled = append(enabled, item)
				}
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"pac": a.pac(rr), "rules": enabled, "home": a.marker})
			return
		}
		w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
		fmt.Fprint(w, a.pac(rr))
		return
	}
	if a.login != nil {
		if !a.login.handle(w, r) {
			return
		}
	} else {
		u, p, ok := r.BasicAuth()
		if !ok || u != "admin" || !same(p, a.admin) {
			w.Header().Set("WWW-Authenticate", `Basic realm="ProxyPilot"`)
			w.WriteHeader(401)
			return
		}
	}
	if a.extra(w, r) {
		return
	}
	if r.URL.Path == "/" && r.Method == "GET" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, page)
		return
	}
	if r.URL.Path != "/rules" {
		http.NotFound(w, r)
		return
	}
	if r.Method == "POST" || r.Method == "DELETE" {
		var v rule
		if r.Header.Get("X-ProxyPilot") != "1" || json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&v) != nil {
			w.WriteHeader(400)
			return
		}
		if v.Expires < 0 || v.Expires > 4102444800 {
			w.WriteHeader(400)
			return
		}
		v.Domain = host(strings.TrimSpace(v.Domain))
		if v.Domain == "" {
			w.WriteHeader(400)
			return
		}
		var err error
		if r.Method == "DELETE" {
			_, err = a.db.Exec("DELETE FROM rules WHERE domain=?", v.Domain)
		} else {
			if v.Mode != "direct" && v.Mode != "socks" && v.Mode != "vpn" {
				w.WriteHeader(400)
				return
			}
			_, err = a.db.Exec("INSERT OR REPLACE INTO rules(domain,mode,subs,enabled,expires) VALUES(?,?,?,?,?)", v.Domain, v.Mode, v.Subs, v.Enabled, v.Expires)
		}
		if err != nil {
			w.WriteHeader(500)
			return
		}
	} else if r.Method != "GET" {
		w.WriteHeader(405)
		return
	}
	rr, e := a.rules()
	if e != nil {
		w.WriteHeader(503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"oidc": a.login != nil, "logging": a.history.active, "home": a.marker, "rules": rr, "pac": "/pac/" + a.key + ".pac", "proxy": a.proxy, "socks": a.socks})
}
func database(path string) (*sql.DB, error) {
	db, e := sql.Open("sqlite3", path)
	if e != nil {
		return nil, e
	}
	db.SetMaxOpenConns(1)
	_, e = db.Exec("CREATE TABLE IF NOT EXISTS rules(domain TEXT PRIMARY KEY,mode TEXT NOT NULL,subs INTEGER NOT NULL,enabled INTEGER NOT NULL)")
	if e != nil {
		return nil, e
	}
	var found int
	if e = db.QueryRow("SELECT count(*) FROM pragma_table_info('rules') WHERE name='expires'").Scan(&found); e != nil {
		return nil, e
	}
	if found == 0 {
		_, e = db.Exec("ALTER TABLE rules ADD COLUMN expires INTEGER NOT NULL DEFAULT 0")
	}
	return db, e
}
func endpoint(env string) string {
	s := os.Getenv(env)
	v, e := netip.ParseAddrPort(s)
	if e != nil || !v.Addr().Is4() || v.Port() == 0 {
		log.Fatal("Expected IPv4:port for ", env)
	}
	return v.String()
}
func main() {
	d := net.Dialer{Timeout: 10 * time.Second}
	a := &app{lookup: net.DefaultResolver.LookupNetIP, dial: d.DialContext, admin: os.Getenv("ADMIN_PASSWORD"), key: os.Getenv("PAC_TOKEN"), proxy: endpoint("PROXY_ADDR"), socks: endpoint("SOCKS_ADDR")}
	var authErr error
	a.login, authErr = loginConfig()
	if authErr != nil {
		log.Fatal(authErr)
	}
	a.history.active = os.Getenv("LOG_DENIED") == "true"
	a.marker = os.Getenv("HOME_HOST")
	a.homeIP = os.Getenv("HOME_IP")
	if a.marker != "" || a.homeIP != "" {
		ip, e := netip.ParseAddr(a.homeIP)
		if host(a.marker) == "" || e != nil || !ip.Is4() || !ip.IsPrivate() {
			log.Fatal("Invalid HOME_HOST / HOME_IP")
		}
	}
	if (a.login == nil && len(a.admin) < 20) || !regexp.MustCompile("^[a-zA-Z0-9_-]{32,128}$").MatchString(a.key) || a.key == a.admin {
		log.Fatal("Set separate ADMIN_PASSWORD (20+ characters) and PAC_TOKEN (32-128 URL-safe characters)")
	}
	for _, s := range strings.Split(os.Getenv("CLIENT_CIDRS"), ",") {
		p, e := netip.ParsePrefix(strings.TrimSpace(s))
		if e != nil || !p.Addr().Is4() || p.Bits() < 8 || !p.Masked().Addr().IsPrivate() || p.Bits() < privateBits(p.Addr()) {
			log.Fatal("Require explicit private IPv4 CLIENT_CIDRS")
		}
		a.clients = append(a.clients, p)
	}
	var e error
	a.db, e = database("data/pilot.db")
	if e != nil {
		log.Fatal(e)
	}
	ui := &http.Server{Addr: ":8080", Handler: http.HandlerFunc(a.ui), ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second}
	proxy := &http.Server{Addr: ":3128", Handler: http.HandlerFunc(a.forward), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32768}
	go func() { log.Fatal(ui.ListenAndServe()) }()
	log.Print("ProxyPilot 0.3.3 · UI/PAC 8080 · proxy 3128")
	log.Fatal(proxy.ListenAndServe())
}
func privateBits(ip netip.Addr) int {
	switch ip.As4()[0] {
	case 10:
		return 8
	case 172:
		return 12
	}
	return 16
}
