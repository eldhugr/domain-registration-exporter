# domain-registration-exporter

A Prometheus exporter for **domain registration health**: registry (EPP) status codes, expiry,
registrar identity and parent-zone delegation - probed over RDAP, WHOIS and DNS.

## Why

Uptime probes tell you when a domain has already stopped resolving. By then you are deep into a
registry grace period. What they don't tell you:

- The registrar put your domain on `clientHold` because a verification email went unanswered -
  often an email you never saw, because your registrar is a reseller (e.g., domains registered
  through a cloud provider are fronted by Gandi or another wholesale registrar, and neither party
  notifies *you*).
- A registry data-quality process (e.g., Nominet for `.uk`) started a 30-day clock towards
  suspension.
- Auto-renew silently stopped working, and the expiry date is no longer moving.
- The delegation was pulled from the parent zone or changed to nameservers you don't recognize.

All of these are visible in public registry data long before your users notice. This exporter
watches that data so you get paged at the *start* of the grace period, not at the end of it.

## Checks

| Check          | Source                                                                                                                                                    | What it catches                                                                                       |
|----------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------|
| `registration` | RDAP (any TLD in the [IANA bootstrap registry](https://data.iana.org/rdap/dns.json)), WHOIS fallback with automatic server discovery via `whois.iana.org` | EPP status codes (`clientHold`, `redemptionPeriod`, …), expiry date, registrar, deleted registrations |
| `delegation`   | Direct NS query against the parent zone's authoritative servers (recursion disabled, so resolver caches can't mask it)                                    | Delegation removed by the registry, delegation changed to unexpected nameservers                      |

## Quick start

```console
$ go install github.com/eldhugr/domain-registration-exporter/cmd/domain-registration-exporter@latest
$ domain-registration-exporter
$ curl 'localhost:10053/probe?target=example.com'
```

Or with Docker:

```console
$ docker run -p 10053:10053 ghcr.io/eldhugr/domain-registration-exporter:latest
```

Example probe output:

```
domain_probe_success 1
domain_registered 1
domain_registration_status{status="clientTransferProhibited"} 1
domain_registration_expiry_timestamp_seconds 1.893462245e+09
domain_registration_info{method="rdap",registrar="Example Registrar Ltd",server="rdap.example.net"} 1
domain_registration_ns_records 4
domain_delegation_ns_records 4
domain_check_success{check="delegation"} 1
domain_check_success{check="registration"} 1
```

## Usage

This is a multi-target exporter in the style of the
[blackbox_exporter](https://github.com/prometheus/blackbox_exporter): Prometheus (or vmagent,
Grafana Alloy, …) scrapes `/probe?target=<domain>&module=<module>` once per domain, and the
domain becomes the `instance` label through relabeling. See
[examples/prometheus.yml](examples/prometheus.yml) for a complete scrape config and
[examples/alerts.yml](examples/alerts.yml) for ready-made alerting rules.

Registries are slow and rate-limited, so scrape gently (`scrape_interval: 15m` is plenty - the
data changes on a scale of hours) and set a generous `scrape_timeout`.

Two mechanisms keep that promise no matter how the exporter is scraped. Concurrent probes of the
same target and module are collapsed into one set of lookups, so an HA Prometheus pair costs the
registry a single query. Successful results are then cached for `--cache.ttl` (default `5m`).
With the recommended 15m interval the cache is not what answers a normal scrape - it is there to
absorb retries, staggered replicas and a mistakenly frequent interval. Raise `--cache.ttl` towards
the scrape interval if you want normal scrapes served from cache too.

### Exposure

`/probe` performs outbound DNS, WHOIS and RDAP lookups for whatever domain the caller passes in
`target`, so anyone who can reach the endpoint can use the exporter to make it query third-party
registries on their behalf. Keep it on an internal network or put authentication in front of it
with `--web.config.file` (exporter-toolkit basic auth or TLS client certs). The `--cache.ttl`
window and the single-flight collapsing above bound how much traffic a repeated target can
generate, but they do not bound the set of domains a caller can ask about.

### Endpoints

| Path                                     | Purpose                                         |
|------------------------------------------|-------------------------------------------------|
| `/probe?target=<domain>[&module=<name>]` | Probe one domain (module defaults to `default`) |
| `/metrics`                               | Exporter self-metrics                           |
| `/-/healthy`, `/-/ready`                 | Health endpoints                                |

### Flags

```
--config.file=<path>        Configuration file (optional; a built-in "default" module is used without it)
--config.check              Validate the configuration and exit
--cache.ttl=5m              How long successful probe results are cached (0 disables)
--probe.timeout-offset=0.5  Seconds subtracted from the scrape timeout Prometheus announces
--web.listen-address=:10053 Listen address (exporter-toolkit; TLS/auth via --web.config.file)
--log.level=info            Log level
```

### Configuration

Modules are probing profiles selected per scrape with the `module` URL parameter
([full example](examples/config.yml)):

```yaml
modules:
  default: {}

  aws_route53:
    timeout: 30s
    registration:
      method: auto                 # auto | rdap | whois
      # whois_server: whois.iis.se # force a WHOIS server
      # rdap_base_url: https://... # force an RDAP endpoint
    delegation:
      # resolver: 10.0.0.2:53      # resolver used to find parent-zone servers (default: system)
      expected_ns_regexp: '\.awsdns-\d+\.(com|net|org|co\.uk)$'
```

With `method: auto` (the default) a TLD served by RDAP uses RDAP, anything else falls back to
WHOIS with the server discovered from the IANA root database. Both checks can be disabled per
module with `enabled: false`.

## Metrics

Per probe (on `/probe`):

| Metric                                               | Meaning                                                                       |
|------------------------------------------------------|-------------------------------------------------------------------------------|
| `domain_probe_success`                               | All enabled checks succeeded                                                  |
| `domain_probe_duration_seconds`                      | Total probe duration                                                          |
| `domain_check_success{check=…}`                      | Per-check success (`registration`, `delegation`)                              |
| `domain_check_duration_seconds{check=…}`             | Per-check duration                                                            |
| `domain_registered`                                  | Registry has a record for the domain (0 = deleted/expired)                    |
| `domain_registration_status{status=…}`               | One series per active EPP status code, value 1                                |
| `domain_registration_expiry_timestamp_seconds`       | When the registration expires                                                 |
| `domain_registration_last_changed_timestamp_seconds` | Last change to the registry record                                            |
| `domain_registration_ns_records`                     | Nameservers listed in the registry record                                     |
| `domain_registration_info{method,server,registrar}`  | Registration metadata, value 1                                                |
| `domain_delegation_ns_records`                       | NS records the parent zone serves (0 = delegation gone)                       |
| `domain_delegation_expected_ns_match`                | Any delegated NS matches `expected_ns_regexp` (only exported when configured) |

Status values are normalized to EPP camel case (`clientTransferProhibited`), so RDAP's RFC 8056
forms ("client transfer prohibited") and WHOIS variants alert with the same rules. Nominet's
sentence-style .uk WHOIS statuses map to `registered` and `suspended`, and a failed Nominet
data-validation check (the usual precursor to a suspension) is reported as `dataValidationFailed`
on both the RDAP and WHOIS paths, weeks before the delegation is pulled.

Exporter self-metrics (on `/metrics`): `domain_registration_exporter_build_info`,
`domain_registration_exporter_probes_total{module,result}`,
`domain_registration_exporter_cache_{hits,misses}_total`, plus standard Go/process metrics.

## Alerting

[examples/alerts.yml](examples/alerts.yml) contains rules for the states worth waking up for:

- **`DomainBadRegistryStatus`** - `clientHold`, `serverHold`, `inactive`, `redemptionPeriod`,
  `pendingDelete`, `suspended`: the domain is suspended or on its way out; the grace-period
  clock is running.
- **`DomainUnexpectedRegistryStatus`** - any status outside the known-good set, so novel registry
  states (verification and data-quality processes) alert without being explicitly listed.
- **`DomainDataValidationFailed`** - the registry could not validate the registrant data; with
  Nominet this starts a 30-day clock that ends in the delegation being pulled.
- **`DomainNotRegistered`**, **`DomainExpiringSoon`**, **`DomainDelegationGone`**,
  **`DomainDelegationUnexpectedNS`**, **`DomainProbeFailed`**.
- **`DomainProbeNotScraped`**, **`DomainExporterDown`**, **`DomainProbesAbsent`** - every other
  rule is filter-style and returns nothing when the exporter is dead or the job is gone, so these
  three are what tells you the rest have gone blind rather than quiet.

## Building

```console
$ go build ./cmd/domain-registration-exporter
$ go test -race ./...
$ docker build -t domain-registration-exporter .
```

Tagged releases (`vX.Y.Z`) are built as multi-arch images and pushed to
`ghcr.io/eldhugr/domain-registration-exporter` by CI.

## License

[Apache 2.0](LICENSE)
