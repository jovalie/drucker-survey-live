# drucker-survey-live

Source for the **Digital Drucker live evaluation dashboard** at <https://survey.puteri.co/drucker>.
Password-gated, aggregate-only view of the Qualtrics evaluation responses for the Fall 2026
Digital Drucker practicum (IST 343.1, course 16195). No names, IPs, geo, or completion codes
are stored; free-text answers are shown to the team only.

## Deploy

Push to `main` → GitHub Actions (`.github/workflows/deploy.yml`) regenerates `wrangler.toml`
from secrets and deploys with wrangler → <https://survey.puteri.co/drucker> is live.
There is no manual deploy step.

- Worker script: `worker.js`
- Config: `wrangler.toml` in this repo carries no resource ids; CI writes the full config
  (KV namespace `DRUCKER`) from the `CLOUDFLARE_KV_ID` repo secret before deploying.
- A 5-minute cron pulls a fresh Qualtrics export when the `QUALTRICS_TOKEN` secret is set.

## Secrets

Set on the Worker (never in this repo):

- `TEAM_PASS` — team dashboard password
- `COOKIE_SALT` — random salt for the team session cookie hash
- `QUALTRICS_TOKEN` — Qualtrics API token for the auto-refresh (optional)
- `QUALTRICS_SURVEY_IDS` — comma-separated survey ids; the first is the main survey ("main"),
  the rest are treated as no-completion-code copies ("nc")
- `INGEST_KEY` — key for the reserved Qualtrics webhook

Set on this GitHub repo (Actions secrets):

- `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID` — deploy credentials
- `CLOUDFLARE_KV_ID` — id of the `DRUCKER` KV namespace (kept out of the public source)

## Backfill

`backfill.py <export.csv|zip> …` sanitizes a Qualtrics CSV export exactly like the worker
does and prints the record array as JSON (for seeding/auditing the KV store).

## Data policy

Raw responses are reduced to ~40 numeric/bucketed fields before storage. Free-text answers
are team-only; the JSONL export stays team-only. No response data of any kind is stored in
this repository. See the method notes on the dashboard page.
