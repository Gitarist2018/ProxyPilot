# ProxyPilot · 0.3.3

Self-hosted forward proxy and remote PAC generator with one shared SQLite rule set.
[Deutsche Anleitung](#deutsch) · MIT · Go with CGO · German UI

## English

Use a trusted LAN and a router that normally sends browser traffic through a VPN.
Give the container its own address on an existing Docker macvlan network. Reserve it outside DHCP.
Configure a narrow router exception for this source only, public TCP 80/443 via the WAN group,
before the VPN policy. Keep local DNS available. Allow the chosen clients to reach TCP 3128.
Restrict TCP 8080 to your trusted HTTPS reverse proxy. Do not expose either port to the internet.
A macvlan host usually cannot reach its own container directly. Use a separate reverse proxy host,
an appropriately configured host-side macvlan interface or a dedicated internal management network.
Check L2 isolation and VM MAC filtering before deployment.

Copy the variable names below to a private .env or set them in Portainer.
Replace all examples. Run docker compose up -d --build from this checkout.
Sign in as admin through HTTPS. Copy the PAC link into FoxyProxy as a remote PAC.
Never publish the URL. It grants read access to your domain list. Disable access logging for that path.
Use trusted DNS and TLS. Basic authentication is only safe behind HTTPS.

| UI | PAC result | Behavior |
|---|---|---|
| Standardnetz | DIRECT | Browser uses ordinary router policy (VPN only if enforced by router) |
| Direkt über Proxy | PROXY | Container connects via its own router policy |
| SOCKS5 | SOCKS5 | Browser contacts configured SOCKS endpoint through router |

The longest active matching domain wins. Subdomains are opt-in. No proxy fallback is appended.
The proxy checks current permissions for each new request or CONNECT. Cached PAC files and existing
connections can outlive a change. A PAC file cannot enforce a VPN or verify the actual egress IP.

## Deutsch

### Voraussetzungen und Start

1. Reserviere eine freie LAN-IP außerhalb des DHCP-Pools. Verwende ein bestehendes Docker-Macvlan
   mit passendem Subnetz und Gateway. Prüfe, ob die VM zusätzliche MAC-Adressen erlaubt.
2. Begrenze den Zugang am Netz. Port 3128 ist für zugelassene Clients, Port 8080 für den
   HTTPS-Reverse-Proxy. Keine WAN-Portfreigaben. Im gleichen LAN greift eine Router-Firewall
   zwischen den Geräten häufig nicht. Nutze ein getrenntes VLAN, wenn Zugriffsschutz nötig ist.
3. Der Docker-Host erreicht eigene Macvlan-Container normalerweise nicht direkt. Läuft Zoraxy auf
   demselben Host, brauchst du z. B. ein Host-Macvlan-Interface oder ein separates internes Netz
   für die Verwaltung. Prüfe die Erreichbarkeit vor der Browserumstellung.
4. Lege in OPNsense oberhalb der VPN-Regel eine Ausnahme nur für die Container-IP /32 an.
   Erlaube öffentliches TCP 80/443 über die WAN-Gruppe. Behalte den lokalen DNS-Zugriff bei.
   Prüfe Outbound NAT auf den WANs. Die LAN-Clients bleiben unter der bisherigen VPN-Regel.
5. Lege im Projektordner eine private Datei `.env` an. Ersetze sämtliche Beispielwerte.
   Erzeuge Passwort und PAC-Token getrennt mit jeweils `openssl rand -hex 32`.
   Die Beispieladressen sind keine Vorgabe für dein LAN.

```dotenv
PILOT_NETWORK=existing_macvlan
PILOT_IP=192.168.50.20
CLIENT_CIDRS=192.168.50.31/32,192.168.50.32/32
SOCKS_ADDR=10.64.0.1:1080
ADMIN_PASSWORD=
PAC_TOKEN=
```

```sh
docker compose up -d --build
docker compose logs --tail 20
```

Alternativ in Portainer mit lokalem Build aus dem Git-Repository arbeiten, sofern der Endpunkt
Compose-Builds unterstützt. Vor Updates das Volume sichern. Für das fertige Image build durch image ersetzen und den bisherigen Mount auf /app/data beibehalten.

### Einrichten und prüfen

- Leite einen internen HTTPS-Host auf Port 8080 weiter. Anmeldung mit **admin** und ADMIN_PASSWORD.
  Die PAC-URL enthält ein separates Geheimnis und funktioniert ohne interaktive Anmeldung.
  Nicht in Zugriffsprotokollen aufzeichnen. Bei Weitergabe PAC_TOKEN wechseln und Links erneuern.
- Gib nur Domainnamen ein. Internationale Namen als Punycode. Die spezifischste aktive Regel
  gewinnt. Für einzelne Ausnahmen unter einer direkt freigegebenen Domain wähle **Standardnetz**.
- In FoxyProxy den Typ PAC mit der kopierten URL als externe PAC-Datei auswählen. Das Profil
  selbst aktivieren. Vorhandene Muster werden durch die PAC-Logik ersetzt. Bei Änderungen
  ggf. PAC neu laden. In der PAC-Datei bedeutet DIRECT normale Router-Verbindung.
- Prüfe zunächst ohne Freigabe auf einem zugelassenen Rechner
  `curl --noproxy "" -x http://192.168.50.20:3128 https://example.org` (erwartet 403).
  Trage example.org als Direktregel ein und wiederhole den Test. Lösche die Regel und prüfe erneut.
  Vergleiche dann mit einer bewusst freigegebenen IP-Testseite den WAN-Ausgang mit dem normalen
  VPN-Ausgang. Der Direktzugriff legt die Anschluss-IP gegenüber der Zielseite offen.
- Bei SOCKS5 verbindet sich der Browser selbst mit dem Endpunkt. Der Router muss ihn erreichen.
  Beim Ausfall des VPN kann auch die DNS-Auflösung des Containers ausfallen.

### Grenzen / Limitations

This preview is for trusted users. The proxy trusts the actual source address, ignores forwarded
client headers for access checks and has no separate proxy password. Do not place it behind a shared
NAT or a public reverse proxy. Only IPv4 upstreams, HTTP on port 80 and CONNECT on 443 are supported.
DNS answers with special or private addresses are rejected before dialing the checked address.
No TLS inspection. CONNECT controls the requested hostname, not the contents of the tunnel or other
sites on shared infrastructure. Existing tunnels have a 30-minute lifetime. No OIDC, automatic PAC
refresh guarantee, high availability or public-facing hardening. Optional denial history is in memory only.

### Development

Go 1.26+, C compiler, Node.js for the PAC execution test. Run `go test -race ./...` and `go vet ./...`.
The integration tests route synthetic destinations to a local test server. No real user requests are needed.

## 0.2.0

- CI builds AMD64 and ARM64 for ghcr.io/gitarist2018/proxypilot:0.2.0. First publication may require the owner to set package visibility to public. Back up /app/data before upgrading. Existing rules migrate as permanent.
- Brave, Chrome und Edge unterstützen den Ordner extension als entpackte Erweiterung im Entwicklermodus. HTTPS-Adresse der Verwaltung einmal eingeben. Die Erweiterung öffnet die aktuelle Domain zur Bestätigung. Sie speichert keine Anmeldedaten. Nach dem Speichern die Zielseite neu laden. Bei veralteter PAC das WLAN neu verbinden.
- Mehrere Domains getrennt durch Kommas eintragen, etwa ebay.de, ebay.com. Laufzeit und Subdomains gelten für alle Einträge. Änderungen und Löschung erfolgen zentral. Bei Ablauf bleiben bereits offene Tunnel eventuell aktiv.
- iOS uses the copied PAC URL in Wi-Fi settings under Configure Proxy → Automatic. Apps may ignore system proxies.
- Optional HOME_HOST and HOME_IP check the local DNS answer before using proxy rules. A mismatch returns DIRECT using the current network. This is a convenience check, not authentication or VPN enforcement.
- Optional LOG_DENIED=true keeps up to 50 denied requests in memory. The manual IP comparison contacts api.ipify.org from browser and container. A browser result reflects routing for that service only.
- Pocket ID requires PUBLIC_URL (HTTPS origin), OIDC_ISSUER, OIDC_CLIENT_ID, OIDC_CLIENT_SECRET and OIDC_ADMIN_SUB (exact subject). Register PUBLIC_URL followed by /oidc/callback. Keep the PAC path available without interactive login. Test in staging and keep an administrative recovery path.

## 0.3.0 · Brave / Chromium

1. Set HOME_HOST to a unique internal DNS name and HOME_IP to its private IPv4 address. Confirm it resolves on the home network only. Upgrade the container to ghcr.io/gitarist2018/proxypilot:0.3.0 and keep the volume and existing environment.
2. Reload the unpacked extension, review the browser permissions and enter your HTTPS origin. Copy the confidential PAC link from the dashboard. Paste it under “Automatische PAC-Aktualisierung” and enable sync. Grant access only to your administration site. Reload any dashboard tabs once.
3. Save a rule and reload the target page. Edits in the same browser trigger a fetch. Other devices are checked about once per minute while the browser is running. Existing connections may persist. The popup shows the last synchronized matching rule, not the physical route. Disable sync to release browser proxy control.
4. The proxy permission is mandatory for loading the extension. Sync is opt-in. The secret URL and active rules are stored in the local browser profile. Use a trusted HTTPS server only. A PAC script can direct browser traffic. The last configuration remains on network failure. The DNS check returns DIRECT off the home network, so the current network determines egress. This does not enforce a VPN. System PAC and iOS are independent.

### Erweiterung 0.3.1

Ab Server 0.3.0 mit aktiver Synchronisierung kann das Popup direkt Regeln speichern und löschen. Es nutzt die bestehende HTTPS-Anmeldung. Bei abgelaufener Sitzung erneut in der Verwaltung anmelden und das Popup öffnen. Vor dem Überschreiben und Löschen wird die betroffene Domain angezeigt. Für eine Subdomain ohne eigenen Eintrag kann die übergeordnete Regel betroffen sein. Der PAC-Link allein berechtigt zu keinen Änderungen.

## Server 0.3.3

Das Webinterface übernimmt die dunkle Farbpalette der Erweiterung und behält die kompakte Regelliste. Für das Update auf ghcr.io/gitarist2018/proxypilot:0.3.3 bleiben Volume, Netzwerke und Umgebungsvariablen unverändert. Erweiterung 0.3.2 bleibt kompatibel.
