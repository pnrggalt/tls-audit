# tls-audit

`tls-audit` is a concurrent TLS/X.509 posture auditor. It checks endpoint reachability, TLS handshake/protocol, and the presented certificate chain for expiration and near-expiration. It is not a full vulnerability scanner or cipher-suite fuzzer.

## Usage

```text
cargo run -- example.com:443
cargo run -- --targets targets.txt --concurrency 8 --timeout-seconds 5
cargo run -- [::1]:8443
```

Targets use `host:port` syntax. IPv6 addresses must be bracketed, for example `[::1]:8443`. A targets file contains one target per line; blank lines and lines beginning with `#` are ignored.

Text output reports each target as `PASS` or `FAIL`. When a certificate in the chain is expired or within the expiry warning window, its output line identifies the triggering chain index and reason (`finding=expired` or `finding=expires_soon`).

Use `--json` to write the report as JSON. The expiry warning window defaults to 30 days and can be changed with `--expiry-warning-days`; certificates expiring within that window are reported with `finding=expires_soon`.

CA-chain and hostname trust verification are performed by `rustls` using `webpki-roots`. Trust failures are reported as TLS handshake errors; they are not emitted as a separate finding type. The timeout is shared by address connection attempts and TLS handshake I/O after DNS resolution. DNS resolution uses the system resolver synchronously and is not bounded by `--timeout-seconds`.

## Example output

Successful endpoint (illustrative):

```text
PASS target=example.com:443 tcp=true tls=true protocol=Some("TLSv1_3") weak_protocol=false expires_in_days=80 expired=false expires_soon=false error=None
  certificate[0] finding=none subject="CN=example.com" issuer="CN=Example CA" sans=["DNS:example.com"]
summary targets=1 passed=1 failed=0
```

Unreachable endpoint (illustrative; the operating-system error text varies):

```text
FAIL target=127.0.0.1:1 tcp=false tls=false protocol=None weak_protocol=false error=Some("TCP connect failed for 127.0.0.1:1: ...")
summary targets=1 passed=0 failed=1
```

The process exits with code `0` when all targets pass and `1` when any target has a finding. Invalid command-line options or input files return an error.
