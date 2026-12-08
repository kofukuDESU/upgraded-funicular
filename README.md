# Proxy Scanner

A no-frills proxy config scanner. It fetches subscriptions, keeps only configs whose server is reachable **from Iran** (verified via [check-host.net](https://check-host.net)), and publishes the survivors as clean lists.

```mermaid
flowchart LR
    A[sub_links.txt<br/>or custom file] --> B["Step 1<br/>Fetch + Parse + Dedupe"]
    B --> C["Step 2<br/>Iran Reachability Gate<br/>check-host.net"]
    C -->|PASS| D[ALIVE/working.txt]
    C -->|FAIL / ERROR| E[logs/endpoint_checks.txt]
    B --> F[ALIVE/all.txt]
    B --> G[logs/parse_failed.txt]
```

---

## What it does

| Step | Name | Action |
|:----:|------|--------|
| **1** | Source | Fetch subscription URLs (and/or a local `.txt`), decode base64 layers, extract links, dedupe by connection fingerprint |
| **2** | Iran Gate | Ask check-host.net's Iranian nodes if `host:port` is reachable. **Only PASSing configs go to `working.txt`** |
| 3 | ~~Enrich~~ | *Removed.* Geo/speed/endpoint testing are gone. |

**Remarks on configs are never changed.**

---

## Pipeline detail

```mermaid
sequenceDiagram
    participant U as User / CI
    participant P as proxy-pipeline.py
    participant S as Subscriptions
    participant C as check-host.net
    participant O as ALIVE/

    U->>P: --steps 1+2
    P->>S: GET sub_links.txt URLs
    S-->>P: base64 / plaintext config blobs
    P->>P: extract → parse → dedupe
    P->>O: write all.txt
    loop each unique config (workers)
        P->>C: /check-tcp {host}:{port}
        C-->>P: per-Iran-node result
        alt majority reachable
            P->>O: append working.partial.txt
        else
            P->>P: log to endpoint_checks.txt
        end
    end
    P->>O: finalize working.txt
```

---

## Files

| Path | Role |
|------|------|
| `proxy-pipeline.py` | The scanner |
| `sub_links.txt` | Subscription URLs (one per line, `#` comments OK) |
| `requirements.txt` | `requests` |
| `ALIVE/all.txt` | All parsed unique configs (step 1 output) |
| `ALIVE/working.txt` | Final list — configs reachable from Iran |
| `ALIVE/working.partial.txt` | Partial results (limited / batched / interrupted runs) |
| `logs/summary.json` | Machine-readable run stats |
| `logs/endpoint_checks.txt` | Per-config verdict evidence |
| `logs/parse_failed.txt` | Links that failed to parse |
| `logs/failed.txt` | Subscription URLs that failed to fetch |

---

## Usage

```bash
pip install -r requirements.txt

# Full run
python proxy-pipeline.py --steps "1+2"

# Cap runtime
python proxy-pipeline.py --steps "1+2" --time-budget 60

# Custom source file
python proxy-pipeline.py --steps "1+2" --custom-file my_configs.txt

# Batch across multiple runners
python proxy-pipeline.py --steps "1+2" --batch-count 4 --batch-index 0
```

Interactive (TTY) mode prompts for source + steps when `--steps` is omitted.

---

## Iran gate options

| Flag | Values | Default | Meaning |
|------|--------|:-------:|---------|
| `--iran-check` | `off` · `ping` · `tcp` · `ping+tcp` | `tcp` | Which check(s) to run |
| `--iran-rule` | `any` · `majority` · `all` | `majority` | How nodes combine into one verdict |
| `--iran-min-ok` | integer | `3` | Ping node passes only if OK count **>** this (default → 4/4) |

Also env-var overridable: `IRAN_CHECK`, `IRAN_RULE`.

**`--iran-check off`** = every parsed config passes without verification. Use only for smoke tests.

---

## Decision tree

```mermaid
flowchart TD
    S[Config parsed?] -->|no| X[parse_failed.txt]
    S -->|yes| D[Duplicate?]
    D -->|yes| Y[skip]
    D -->|no| C{Iran check mode}
    C -->|off| PASS
    C -->|tcp| T[TCP majority?]
    C -->|ping| P[Ping majority?]
    C -->|ping+tcp| B[Both must pass?]
    T -->|yes| PASS[working.txt]
    T -->|no| F[IRAN_UNREACHABLE]
    P -->|yes| PASS
    P -->|no| F
    B -->|yes| PASS
    B -->|no| F
```

---

## Output schema (`logs/summary.json`)

| Key | Description |
|-----|-------------|
| `steps` | Enabled steps, e.g. `[1,2]` |
| `source.unique` | Unique configs parsed |
| `source.raw` | Raw config strings before dedupe |
| `source.failed_urls` | Subscription URLs that errored |
| `iran.pass` | Configs reachable from Iran |
| `iran.fail` | Configs unreachable from Iran |
| `iran.error` | Configs where check-host errored |
| `iran.targets` | Unique `host:port` checks performed |
| `iran.cache_hits` | Reused checks (same target, other config) |
| `publishable` | `true` if the run completed cleanly with ≥1 pass |

---

## Exit codes

| Code | Meaning | Publishes? |
|:----:|---------|:----------:|
| `0` | Complete, ≥1 passing config | ✅ `working.txt` |
| `2` | Partial run / zero results | ❌ keeps previous `working.txt`, writes `.partial.txt` |
| `1` | Hard error (bad args, no Iran nodes, fetch failure) | ❌ |
| `130` | Interrupted (Ctrl-C / cancelled) | ❌ |

CI (`scan.yml`) treats `0` as publishable, `2` as "ran but nothing to publish", anything else as a real failure.

---

## Worker / cost model

| Parameter | Default | Notes |
|-----------|:-------:|-------|
| `--workers` | `40` | Thread pool size |
| check-host API rate | ≤ 1 req / 1.1 s | **Global** across all workers |
| Max inflight checks | 3 | Bounded by the rate limit, not workers |
| Result poll interval | 2 s | |
| Result timeout | 60 s | |

Because of the global throttle, extra workers help mainly by keeping the pipeline fed during long check-host waits, not by parallelizing the API itself. **Plan a full scan against a fresh input at roughly (unique targets × ~10–20 s) / 3 inflight.**

---

## GitHub Actions

`scan.yml` runs on `workflow_dispatch` (and an optional cron):

| Input | Default | Purpose |
|-------|:-------:|---------|
| `steps` | `1+2` | Pipeline steps |
| `time_budget` | `90` | Minutes |
| `iran_check` | `tcp` | Gate mode |

Publishes `ALIVE/working.txt` back to the repo when the scanner exits `0`. Artifacts (`ALIVE/` + `logs/`) upload regardless so you can inspect failures from a bad run.

> **Timeout caveat:** GH expressions have no arithmetic — `timeout-minutes` must be a literal. The workflow ships with `120` for a `90`-minute budget. If you raise the budget above ~100, bump `timeout-minutes` too (max 345).

---

## Self-test

```bash
python proxy-pipeline.py --self-test
```

Exercises the parser, fingerprinting, base64 layers, dedupe, and check-host stat aggregation — **offline**, no network. CI runs this before every scan.

---

## Design notes

- **No retries** in the probe path. One check-host attempt per unique target (transport-level 429/5xx backoff only, per their API etiquette).
- **One check per unique `host:port`**, cached across all configs for the run.
- **Connection fingerprint** ignores remark/label but respects `pbk`, `sid`, `allowInsecure`, transport, etc. — two configs that differ meaningfully are *not* deduped.
- **Partial-scan safety:** interrupted / limited runs never overwrite `working.txt`.

---

## Requirements

- Python **3.10+**
- `requests`
- Network access to `check-host.net` and your subscription URLs

---

## License

MIT
