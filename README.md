# upgraded-funicular

No-retry proxy config scanner: **source → endpoint + Iran reachability + speed → geo enrich**.
Publishes only configs that pass every gate, including reachability **from Iran** via check-host.net.

## Pipeline
1. **Source** – fetch `sub_links.txt` (or `--custom-file`), normalize, parse, fingerprint-dedupe → `ALIVE/all.txt`
2. **Endpoint** – one Xray session per config: multi-endpoint HTTPS corroboration + exit-IP transparency
   check + **Iran gate** (check-host.net, after endpoint/egress, before speed) + one 100 KB / 3 s probe → `ALIVE/working.txt`
3. **Enrich** – country code → `ALIVE/enriched.txt` (`🇩🇪-DE-001-1234KB`)

## Iran reachability gate
- Default `tcp` (majority of Iran nodes). ICMP is widely filtered, so TCP connect is the meaningful test.
- `--iran-check off|ping|tcp|ping+tcp` (env `IRAN_CHECK`); `ping+tcp` = full checkup (ping PASS **and** TCP PASS).
- One check per unique `host:port`, cached across configs; global ≤1 API req / 1.1 s (check-host etiquette).
- API-bound: ~6 s per unique target (~10/min). Size `--time-budget` accordingly (default CI: 60 min).

## Quick start
```bash
pip install -r requirements.txt
python proxy-pipeline.py --self-test
python proxy-pipeline.py --steps "1+2+3" --time-budget 60 --workers 16
