# drucker-survey-live

Source for the **Digital Drucker live evaluation dashboard** at <https://survey.puteri.co/drucker>.
Password-gated, aggregate-only view of the Qualtrics evaluation responses for the Fall 2026
Digital Drucker practicum (IST 343.1, course 16195). No names, IPs, geo, or completion codes
are stored; free-text answers are shown to the team only.

## Deploy

Push to `main` → Cloudflare Workers Builds deploys `survey-drucker` automatically →
<https://survey.puteri.co/drucker> is live. There is no manual deploy step.

- Worker script: `worker.js`
- Config: `wrangler.toml` (KV namespace `DRUCKER`, cron `*/5 * * * *`)
- Cron pulls a fresh Qualtrics export every 5 minutes when the `QUALTRICS_TOKEN` secret is set.

## Secrets (set on the Worker, never in this repo)

- `TEAM_PASS` — team dashboard password
- `QUALTRICS_TOKEN` — Qualtrics API token for the auto-refresh (optional)
- `INGEST_KEY` — key for the reserved Qualtrics webhook

## Backfill

`backfill.py <export.csv|zip> …` sanitizes a Qualtrics CSV export exactly like the worker
does and prints the record array as JSON (for seeding/auditing the KV store).

## Data policy

Raw responses are reduced to ~40 numeric/bucketed fields before storage. Free-text answers
are team-only; the JSONL export stays team-only. See the method notes on the dashboard page.
