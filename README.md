# CLM Security Analyzer

A long-running engine that watches a [Centreon Log Management](https://docs.centreon.com/logmanagement/)
tenant through its REST API and reports security findings. It combines:

- **signatures**: known-bad patterns as CLM queries, with thresholds — 33 shipped rules,
  23 of them ported from [Sigma](https://github.com/SigmaHQ/sigma) (DRL 1.1, authors kept);
- **history**: seasonal baselines per host/service, first-seen values, slow trends — a
  spike is judged against what is normal *for this entity at this time of the week*;
- **evidence**: each finding carries a few truncated sample log lines;
- **AI analysis** (optional): Claude, ChatGPT or Mistral adds a verdict, a confidence and
  next steps to each finding, and reviews recent logs on demand or on a schedule — advisory only, detection
  stays rule-based; every call is listed in *AI history*.

Findings are JSON lines on stdout (and optionally a webhook). Operational logs go to stderr.

## Quick start (turnkey)

```bash
docker compose up -d --build
docker compose exec clm-sa clm-sa admin-token   # prints the interface token
```

On a Mac with Apple silicon, Apple's `container` tool works too, without Docker:
`scripts/apple-container.sh up`, then `scripts/apple-container.sh token`
([docs/DEPLOY.md](docs/DEPLOY.md)).

Open <http://127.0.0.1:8080>, unlock with the token, and follow the setup:

1. **Settings**: region, organization, and a CLM API token with the **User** role
   (*Administration > Token management*). *Test connection*, then *Save and start the engine*.
2. **Rules**: the shipped rules are installed; review them, test any query on the last 24 h
   (*Live preview*), enable, tune or create rules.
3. **Overview / Findings**: findings appear as rules fire, with their evidence.
4. **Settings › AI analysis** (optional): pick a provider, paste its API key, load the
   models, choose the model and the reasoning effort. Findings, and sample log lines if you
   allow it, are then sent to that provider. **Log review** asks the model what stands out
   in recent logs, now or on a schedule; **AI history** lists every call. See [docs/AI.md](docs/AI.md).

Everything (configuration, rules, secrets, history) lives in the `clm-sa-state` volume.
Secrets typed in the interface are write-only: stored with mode 0600, never sent back.

### Configuration as code (optional)

The interface writes plain files, so the same setup can be kept in Git instead: mount a
`config.toml` (see [`config/config.example.toml`](config/config.example.toml)) and a rules
directory, set `CLM_SA_CONFIG`, and provide the API key with `CLM_API_KEY_FILE`. Set
`server.ui = false` to serve only the health and metrics endpoints.

## Commands

| Command | Purpose |
| --- | --- |
| `clm-sa run` | Run the engine and the web interface until SIGTERM. |
| `clm-sa once` | Evaluate every rule once and exit. |
| `clm-sa validate` | Validate configuration and rules offline. |
| `clm-sa fields` | List CLM log fields (helps writing rules). |
| `clm-sa admin-token` | Print the web interface token (generated on first start). |
| `clm-sa healthcheck` | Probe the local health endpoint (container health check). |

Port 8080 serves the interface (`/`, `/api`, token required) and the public `/healthz`,
`/readyz` and `/metrics` (Prometheus) endpoints. It has no TLS: keep it on localhost or put
a TLS reverse proxy in front.

## Documentation

- [Functional specification](docs/SPEC.md)
- [Architecture and roadmap](docs/ARCHITECTURE.md)
- [Architecture decision records](docs/adr/README.md)
- [AI analysis: triage, log review, scheduled reviews, history](docs/AI.md)
- [Writing and tuning rules](docs/RULES.md)
- [Deployment: Docker Compose, Apple container](docs/DEPLOY.md)
- [Development rules (security and quality)](docs/DEV_RULES.md)
- [Handoff: current state and next steps](HANDOFF.md)

## License

Apache-2.0
