# Clash-Verge-CLI

A comfortable Clash Verge For AI Agents

`cvctl` is a small companion CLI for a running Clash Verge Rev / Mihomo
instance. The demo uses Mihomo's stable HTTP External Controller API; it does
not depend on Clash Verge's private IPC protocol.

## Demo commands

```powershell
cvctl doctor
cvctl status

cvctl mode
cvctl mode rule
cvctl mode global
cvctl mode direct

cvctl proxy groups
cvctl proxy current "节点选择"
cvctl proxy select "节点选择" "香港 01"
cvctl proxy delay "香港 01"

cvctl connection list
cvctl connection show "connection-id"
cvctl connection close "connection-id"
cvctl connection close --all --yes

cvctl provider list
cvctl provider show "provider-name"
cvctl provider update "provider-name"
cvctl provider healthcheck "provider-name"
```

Every read command supports `--json` for scripts:

```powershell
cvctl status --json
cvctl proxy groups --json
cvctl connection list --json
cvctl provider list --json
```

Closing one connection validates that its full ID is active before sending the
request. Closing every connection is intentionally guarded and requires both
`--all` and `--yes`.

## Configure the controller

The default endpoint is `http://127.0.0.1:9090`. Override it with flags:

```powershell
cvctl status --endpoint http://127.0.0.1:9097 --secret "your-secret"
```

Or use environment variables:

```powershell
$env:CVCTL_ENDPOINT = "http://127.0.0.1:9097"
$env:CVCTL_SECRET = "your-secret"
cvctl doctor
```

Keep the External Controller on loopback whenever possible and configure a
secret. If a remote endpoint is intentional, use HTTPS and a strong secret.

Example Mihomo configuration:

```yaml
external-controller: 127.0.0.1:9090
secret: change-me
```

## Build and test

Go 1.23 or newer is required.

```powershell
go test ./...
go vet ./...
go build -o cvctl.exe .
```

Tests use local `httptest` servers and never change a real controller.

## Scope

This demo intentionally supports only the stable HTTP(S) controller:

- `GET /version`
- `GET` and `PATCH /configs`
- `GET /proxies`
- `GET` and `PUT /proxies/:name`
- `GET /proxies/:name/delay`
- `GET` and `DELETE /connections`
- `DELETE /connections/:id`
- `GET /providers/proxies`
- `GET` and `PUT /providers/proxies/:name`
- `GET /providers/proxies/:name/healthcheck`

Unix sockets and Windows named pipes can be added behind a transport
abstraction later, but they are not part of this stable demo.
