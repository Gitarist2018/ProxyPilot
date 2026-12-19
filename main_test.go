package main

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestTargets(t *testing.T) {
	for s, want := range map[string]bool{"8.8.8.8": true, "::1": false, "127.0.0.1": false, "10.0.0.1": false, "100.64.0.1": false, "169.254.169.254": false, "172.17.0.1": false, "192.168.1.1": false, "224.0.0.1": false, "255.255.255.255": false} {
		if public(netip.MustParseAddr(s)) != want {
			t.Error(s)
		}
	}
	for _, s := range []string{"localhost", "0x7f000001", "http://example.org", "a..b", "127.0.0.1", "*.example.org", "a.b/", "a.b:80", "host.%00"} {
		if host(s) != "" {
			t.Error(s)
		}
	}
	for s, want := range map[string]string{"EXAMPLE.org:443": "example.org", "example.org:25": "", "127.0.0.1:443": ""} {
		h, _ := destination(httptest.NewRequest("CONNECT", s, nil))
		if h != want {
			t.Error(s, h)
		}
	}
}
func TestPolicy(t *testing.T) {
	db, e := database(":memory:")
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	a := app{db: db, admin: "secret", key: "token", proxy: "192.168.1.9:3128", socks: "10.64.0.1:1080", clients: []netip.Prefix{netip.MustParsePrefix("192.168.1.2/32")}}
	if !a.allowed("192.168.1.2:111") || a.allowed("192.168.1.3:111") {
		t.Fatal("ACL")
	}
	post := func(method, d, m string, auth, header bool, want int) {
		r := httptest.NewRequest(method, "/rules", strings.NewReader(`{"Domain":"`+d+`","Mode":"`+m+`","Enabled":true,"Subs":true}`))
		if auth {
			r.SetBasicAuth("admin", "secret")
		}
		if header {
			r.Header.Set("X-ProxyPilot", "1")
		}
		w := httptest.NewRecorder()
		a.ui(w, r)
		if w.Code != want {
			t.Fatal(w.Code, want)
		}
	}
	post("POST", "a.com", "direct", false, true, 401)
	post("POST", "a.com", "direct", true, false, 400)
	post("POST", "*.org", "direct", true, true, 400)
	post("POST", "example.org", "direct", true, true, 200)
	post("POST", "a.example.org", "vpn", true, true, 200)
	post("POST", "b.example.org", "socks", true, true, 200)
	rr, e := a.rules()
	if e != nil {
		t.Fatal(e)
	}
	if decide(rr, "badexample.org") != "vpn" || decide(rr, "a.example.org") != "vpn" || decide(rr, "www.example.org") != "direct" {
		t.Fatal(rr)
	}
	if node, e := exec.LookPath("node"); e == nil {
		script := a.pac(rr) + `
 for(const [h,v] of Object.entries({"a.example.org":"DIRECT","badexample.org":"DIRECT","example.org":"PROXY 192.168.1.9:3128","WWW.example.org.":"PROXY 192.168.1.9:3128","b.example.org":"SOCKS5 10.64.0.1:1080"}))if(FindProxyForURL("",h)!==v)throw Error(h)`
		if out, e := exec.Command(node, "-e", script).CombinedOutput(); e != nil {
			t.Fatal(string(out))
		}
	}
	post("DELETE", "example.org", "", true, true, 200)
	for _, h := range []string{"example.org", "b.example.org", "unlisted.org"} {
		r := httptest.NewRequest("CONNECT", h+":443", nil)
		r.RemoteAddr = "192.168.1.2:1234"
		w := httptest.NewRecorder()
		a.forward(w, r)
		if w.Code != 403 {
			t.Fatal(h)
		}
	}
}

func TestForward(t *testing.T) {
	db, e := database(":memory:")
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	if _, e = db.Exec("INSERT INTO rules(domain,mode,subs,enabled) VALUES('example.org','direct',0,1)"); e != nil {
		t.Fatal(e)
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Error("proxy credentials leaked")
		}
		io.WriteString(w, "origin-ok")
	}))
	defer origin.Close()
	a := app{db: db, clients: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}
	a.lookup = func(_ context.Context, _, name string) ([]netip.Addr, error) {
		if name != "example.org." {
			t.Error(name)
		}
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	a.dial = func(_ context.Context, _, addr string) (net.Conn, error) {
		if addr != "8.8.8.8:80" && addr != "8.8.8.8:443" {
			t.Error(addr)
		}
		return net.Dial("tcp", origin.Listener.Addr().String())
	}
	srv := httptest.NewServer(http.HandlerFunc(a.forward))
	defer srv.Close()
	for _, tunnel := range []bool{false, true} {
		c, e := net.Dial("tcp", srv.Listener.Addr().String())
		if e != nil {
			t.Fatal(e)
		}
		c.SetDeadline(time.Now().Add(4 * time.Second))
		br := bufio.NewReader(c)
		target := "http://example.org/"
		if tunnel {
			io.WriteString(c, "CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n")
			line, _ := br.ReadString('\n')
			if !strings.Contains(line, "200") {
				t.Fatal(line)
			}
			br.ReadString('\n')
			target = "/"
		}
		headers := ""
		if !tunnel {
			headers = "Proxy-Authorization: secret\r\n"
		}
		io.WriteString(c, "GET "+target+" HTTP/1.1\r\nHost: example.org\r\n"+headers+"Connection: close\r\n\r\n")
		data, e := io.ReadAll(br)
		c.Close()
		if e != nil || !strings.Contains(string(data), "origin-ok") {
			t.Fatal(string(data), e)
		}
	}
}

func TestTemporaryRules(t *testing.T) {
	a := app{marker: "lan.example.org", homeIP: "192.168.1.1", proxy: "192.168.1.2:3128"}
	rr := []rule{{Domain: "example.org", Enabled: true, Subs: true, Mode: "direct", Expires: 1}}
	if decide(rr, "shop.example.org") != "vpn" {
		t.Fatal("expired")
	}
	if _, err := exec.LookPath("node"); err == nil {
		script := a.pac(rr) + "\nfunction dnsResolve(){return '192.168.1.1'};if(FindProxyForURL('', 'shop.example.org')!=='DIRECT')process.exit(1);"
		rr[0].Expires = 0
		script += "(()=>{" + a.pac(rr) + "if(!FindProxyForURL('', 'example.org').startsWith('PROXY'))process.exit(2);dnsResolve=()=>null;if(FindProxyForURL('', 'example.org')!=='DIRECT')process.exit(3)})()"
		if out, e := exec.Command("node", "-e", script).CombinedOutput(); e != nil {
			t.Fatalf("%v %s", e, out)
		}
	}
}
