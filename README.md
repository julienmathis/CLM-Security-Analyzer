# CLM Security Analyzer

A long-running engine that watches a [Centreon Log Management](https://docs.centreon.com/logmanagement/)
tenant through its REST API and reports security findings. It combines:

- **signatures**: known-bad patterns as CLM queries, with thresholds;
- **history**: seasonal baselines per host/service, first-seen values, slow trends — a
  spike is judged against what is normal *for this entity at this time of the week*;
- **evidence**: each finding carries a few truncated sample log lines.

Findings are JSON lines on stdout (and optionally a webhook). Operational logs go to stderr.

## Quick start

1. Create a CLM API token with the **User** role (*Administration > Token management*).
2. Configure:

   ```bash
   cp config/config.example.toml config/config.toml   # set clm.org
   mkdir -p secrets && printf '%s' '<token>' > secrets/clm_api_key && chmod 600 secrets/clm_api_key
   ```

3. Check field names and adapt `rules/` to what your collectors send:

   ```bash
   CLM_API_KEY_FILE=secrets/clm_api_key cargo run -- -c config/config.toml fields --filter 'attributes.*'
   ```

4. Run:

   ```bash
   docker compose up --build
   ```

## Commands

| Command | Purpose |
| --- | --- |
| `clm-sa run` | Run the engine until SIGTERM. |
| `clm-sa once` | Evaluate every rule once and exit. |
| `clm-sa validate` | Validate configuration and rules offline. |
| `clm-sa fields` | List CLM log fields (helps writing rules). |
| `clm-sa healthcheck` | Probe the local health endpoint (container health check). |

Endpoints: `/healthz`, `/readyz`, `/metrics` (Prometheus) on port 8080.

## Documentation

- [Architecture and roadmap](docs/ARCHITECTURE.md)
- [Writing rules](docs/RULES.md)
- [Development rules (security and quality)](docs/DEV_RULES.md)

## License

Apache-2.0
