# ProxyPilot
Read only relevant files. main.go owns SQLite, API and PAC. proxy.go enforces HTTP/CONNECT. auth.go handles Basic or OIDC. extras.go handles diagnostics. index.html is embedded. extension/ is the MV3 helper. No credentials in browser extension or repository.
DIRECT in PAC uses normal gateway (VPN at home). UI direct means LAN proxy with dedicated WAN policy. Keep proxy and PAC matching in sync. No TLS interception. Device exceptions belong on the router.
Run go test -race ./... and go vet ./... plus node --check extension/popup.js. Check mobile layout and old database upgrades. Update image version in CI for a release.
