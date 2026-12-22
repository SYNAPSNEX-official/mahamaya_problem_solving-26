# API Contract — Digital Threat Investigation PoC

Base URL (local): `http://127.0.0.1:5000/api`

All endpoints return JSON (`application/json`) with `snake_case` keys and ISO-8601 UTC timestamps. There is no authentication and no external service dependency — this is a local proof of concept.

> **Important:** every result is a rule-based indicator for human review. Review-priority scores are heuristic point totals, not calibrated probabilities, and findings are not proof of wrongdoing or coordination.

---

## 1. Quick start for frontend development

```bash
# From the repository root, using the project venv
source /home/matheesha/nexus/bin/activate
python -m backend.run                 # serves http://127.0.0.1:5000
```

- CORS is enabled for `/api/*`. By default any origin is allowed (`*`). To restrict it:
  `FRONTEND_ORIGINS=http://localhost:5173,http://127.0.0.1:5173 python -m backend.run`
- Optional env vars: `HOST` (default `127.0.0.1`), `PORT` (default `5000`), `FLASK_DEBUG=1`.
- `public/` is reserved for the frontend; this backend does not serve it.

### Suggested frontend flow

1. `GET /api/datasets` → populate a dataset selector (`synthetic` is always present; uploads are in-memory only).
2. On upload: `POST /api/datasets` with `FormData` field `file`; on `201` select the returned `dataset.id` and show `validation` (accepted/rejected rows, warnings).
3. On dataset or module change: call `GET /api/analysis/full?dataset_id=...&module=...`
   for a single payload covering every dashboard tab, **or** call the individual section
   endpoints as tabs are opened. Responses are cached server-side per `(dataset_id, module)`.
4. Use `GET /api/analysis/events` for server-side search/filter/pagination of the event explorer.
5. Use `GET /api/analysis/report` for the markdown evidence summary (e.g. render with a markdown renderer or offer as download).

If you prefer stateless/section loading, every `/api/analysis/*` endpoint accepts:

| Query param | Values | Default | Notes |
|---|---|---|---|
| `dataset_id` | id from `GET /api/datasets` | `synthetic` | unknown id → `404` |
| `module` | `cyberbullying`, `scam`, `combined` | `combined` | anything else → `400 INVALID_MODULE` |

Module effects:

- `cyberbullying`: only bullying indicators/scores/patterns are computed; scam flags are false and campaign lists are empty.
- `scam`: only scam indicators/scores/campaigns are computed; bullying flags are false and bullying findings are omitted.
- `combined`: both categories; risk uses both.

---

## 2. Error format

Every error has the same shape:

```json
{
  "error": {
    "code": "MISSING_COLUMNS",
    "message": "The CSV is missing required column(s): target_id",
    "details": [
      {
        "missing_columns": ["target_id"],
        "required_columns": ["event_id", "account_id", "target_id", "timestamp", "message"]
      }
    ]
  }
}
```

| HTTP | Common `code` values |
|---|---|
| `400` | `INVALID_MODULE`, `INVALID_PARAMETER`, `CANNOT_DELETE_SYNTHETIC` |
| `404` | `NOT_FOUND`, `DATASET_NOT_FOUND` |
| `405` | `METHOD_NOT_ALLOWED` |
| `413` | `FILE_TOO_LARGE` |
| `422` | `EMPTY_FILE`, `INVALID_CSV`, `INVALID_ENCODING`, `INVALID_HEADER`, `MISSING_COLUMNS`, `MISSING_FILE`, `INVALID_FILE_TYPE`, `NO_VALID_ROWS` |
| `500` | `INTERNAL_ERROR` |

---

## 3. Service and dataset endpoints

### `GET /api/` or `GET /api`

Returns service metadata and an endpoint index.

### `GET /api/health`

```json
{ "status": "ok", "service": "digital-threat-investigation-api", "version": "1.0.0" }
```

### `GET /api/datasets`

```json
{
  "datasets": [
    {
      "id": "synthetic",
      "name": "Built-in synthetic demonstration dataset",
      "source": "builtin",
      "row_count": 28,
      "columns": ["event_id", "account_id", "target_id", "timestamp", "message", "platform", "url"],
      "created_at": "2026-12-22T17:17:44.733239+00:00"
    }
  ]
}
```

### `POST /api/datasets` — CSV upload

`multipart/form-data`, field name **`file`**, `.csv` only, max 5 MB.

Example:

```bash
curl -X POST http://127.0.0.1:5000/api/datasets \
  -F "file=@docs/sample_events.csv"
```

Success `201`:

```json
{
  "dataset": {
    "id": "upload-1a2b3c4d",
    "name": "sample_events.csv",
    "source": "upload",
    "row_count": 6,
    "columns": ["event_id", "account_id", "target_id", "timestamp", "message", "platform", "url"],
    "created_at": "..."
  },
  "validation": {
    "filename": "sample_events.csv",
    "rows_received": 6,
    "rows_accepted": 6,
    "rows_rejected": 0,
    "rejected_rows": [],
    "rejected_rows_truncated": false,
    "missing_optional_columns": [],
    "ignored_columns": [],
    "warnings": []
  }
}
```

- Row-level problems do **not** fail the whole upload: bad rows are excluded and reported in `rejected_rows` (`{"row": <CSV line number starting at 2>, "reason": "..."}`), capped at 50 entries.
- If no row is valid, the response is `422` with code `NO_VALID_ROWS` and the rejected rows in `details`.
- A missing/empty `target_id` rejects the row; targets are **never** inferred.
- Datasets are stored in memory (last 10 uploads kept, oldest evicted). Restarting the server clears uploads.

#### CSV schema

| Column | Required | Rules |
|---|---|---|
| `event_id` | yes | non-empty, unique per file (duplicates rejected) |
| `account_id` | yes | non-empty pseudonymous sender/account identifier |
| `target_id` | yes | non-empty pseudonymous recipient/target identifier |
| `timestamp` | yes | parseable date/time (naive values are treated as UTC; stored as ISO-8601 UTC) |
| `message` | yes | non-empty text |
| `platform` | no | default `"unspecified"` |
| `url` | no | default `""` |

Header names are matched case-insensitively after trimming whitespace. Unknown columns are ignored with a warning. UTF-8 (with or without BOM) is expected.

### `DELETE /api/datasets/<dataset_id>`

Deletes an uploaded dataset and its cached analyses. Returns `{"deleted": true, "dataset_id": "..."}`. The `synthetic` dataset returns `400 CANNOT_DELETE_SYNTHETIC`; unknown ids return `404`.

---

## 4. Analysis endpoints

Unless noted, all accept `dataset_id` and `module` query params.

### `GET /api/analysis/overview`

```json
{
  "dataset": { "id": "synthetic", "name": "Built-in synthetic demonstration dataset", "source": "builtin" },
  "module": "combined",
  "generated_at": "2026-12-22T17:17:44+00:00",
  "overview": {
    "dataset_id": "synthetic",
    "dataset_name": "Built-in synthetic demonstration dataset",
    "module": "combined",
    "total_events": 28,
    "accounts": 13,
    "targets": 20,
    "flagged_events": 17,
    "unflagged_events": 11,
    "bullying_flagged_events": 10,
    "scam_flagged_events": 7,
    "repeated_patterns": 1,
    "repeated_cyberbullying_patterns": 1,
    "campaign_clusters": 1,
    "isolated_toxicity_observations": 4,
    "event_risk_distribution": { "low": 6, "medium": 11, "high": 0 },
    "indicator_counts": [
      { "category": "cyberbullying", "subcategory": "aggressive_language", "label": "Aggressive language", "events": 7 }
    ],
    "date_range": { "start": "2026-12-01T09:10:00+00:00", "end": "2026-12-07T19:30:00+00:00" },
    "distinct_days": 7,
    "disclaimers": ["..."]
  }
}
```

Notes:
- `flagged_events` counts events with at least one indicator in the selected module.
- `repeated_patterns` counts pair-level repeated findings (cyberbullying repeated targeting, repeated suspicious pair); `campaign_clusters` counts possible scam campaign clusters separately.
- `event_risk_distribution` counts **flagged** events by event review-priority level (`low` / `medium` / `high`).

### `GET /api/analysis/events`

Event explorer with server-side filtering and pagination.

| Query param | Values | Default |
|---|---|---|
| `q` | case-insensitive substring across event id, account, target, message, platform, url | — |
| `account_id` | exact pseudonymous account id | — |
| `target_id` | exact pseudonymous target id | — |
| `risk_level` | `none`, `low`, `medium`, `high` | — |
| `flag` | `flagged`, `cyberbullying`, `scam` | — |
| `page` | integer ≥ 1 | `1` |
| `page_size` | integer 1–200 | `50` |

Invalid filter values or pagination → `400 INVALID_PARAMETER`.

Response:

```json
{
  "dataset_id": "synthetic",
  "module": "combined",
  "items": [
    {
      "event_id": "EVT-0001",
      "account_id": "acct_alpha",
      "target_id": "target_01",
      "timestamp": "2026-12-01T09:10:00+00:00",
      "date": "2026-12-01",
      "message": "You are so stupid, nobody wants you here.",
      "platform": "synthetic",
      "url": "",
      "indicators": [
        {
          "category": "cyberbullying",
          "subcategory": "insult",
          "label": "Hostile insult",
          "matched": ["stupid"],
          "weight": 1
        }
      ],
      "url_analysis": [],
      "flags": { "cyberbullying": true, "scam": false },
      "flagged": true,
      "risk": {
        "score": 2,
        "level": "low",
        "components": [
          { "signal": "Hostile insult", "category": "cyberbullying", "points": 1, "detail": "Matched: 'stupid'" }
        ],
        "reasons": ["Hostile insult (matched 'stupid')"],
        "disclaimer": "Review-priority scores are transparent rule-based indicators for human review. They are not calibrated probabilities and are not proof of wrongdoing."
      }
    }
  ],
  "total": 7,
  "page": 1,
  "page_size": 50,
  "total_pages": 1
}
```

`url_analysis` items: `{ "url", "domain", "signals": [{ "code", "label" }], "suspicious": bool }`.
Signal codes: `shortener`, `ip_literal`, `punycode`, `userinfo`, `lookalike`, `credential_path`, `insecure_http` (last one is informational and gives 0 points).

### `GET /api/analysis/behaviour`

```json
{
  "dataset_id": "synthetic",
  "module": "combined",
  "behaviour": {
    "module": "combined",
    "summary": { "pairs": 23, "repeated_patterns": 1, "isolated_observations": 4 },
    "pairs": [
      {
        "account_id": "acct_alpha",
        "target_id": "target_01",
        "event_count": 6,
        "flagged_events": 6,
        "bullying_events": 6,
        "scam_events": 0,
        "distinct_days": 4,
        "distinct_days_total": 4,
        "first_seen": "...",
        "last_seen": "...",
        "event_ids": ["EVT-0001"],
        "flagged_event_ids": ["EVT-0001"],
        "repeated_bullying": true,
        "repeated_scam": false,
        "max_message_similarity": 0.0,
        "risk": { "score": 10, "level": "high", "components": [], "reasons": [], "disclaimer": "..." },
        "category_risks": { "cyberbullying": {}, "scam": {} }
      }
    ],
    "accounts": [
      {
        "account_id": "acct_alpha",
        "total_events": 6,
        "flagged_events": 6,
        "bullying_events": 6,
        "scam_events": 0,
        "distinct_targets": 1,
        "target_ids": ["target_01"],
        "distinct_days": 4,
        "first_seen": "...",
        "last_seen": "...",
        "flagged_event_ids": ["EVT-0001"],
        "risk": { "score": 10, "level": "high", "components": [], "reasons": [], "disclaimer": "..." }
      }
    ],
    "targets": [
      {
        "target_id": "target_01",
        "total_events": 6,
        "flagged_events": 6,
        "distinct_accounts": 1,
        "account_ids": ["acct_alpha"],
        "first_seen": "...",
        "last_seen": "...",
        "flagged_event_ids": ["EVT-0001"],
        "max_event_risk_level": "medium"
      }
    ],
    "repeated_patterns": [
      {
        "id": "F-BULLY-01",
        "category": "cyberbullying",
        "pattern_type": "repeated_targeting",
        "title": "Repeated hostile interaction: acct_alpha toward target_01",
        "account_ids": ["acct_alpha"],
        "target_ids": ["target_01"],
        "event_ids": ["EVT-0001", "..."],
        "risk": { "score": 10, "level": "high", "components": [], "reasons": [], "disclaimer": "..." },
        "metrics": { "hostile_events": 6, "distinct_days": 4, "first_seen": "...", "last_seen": "...", "max_message_similarity": 0.0 },
        "indicator_labels": ["Aggressive language", "Hostile insult", "Intimidating language", "Threatening language"],
        "subcategories": ["aggressive_language", "insult", "intimidation", "threat"],
        "matched_terms": ["stupid", "loser", "..."],
        "uncertainty": "...",
        "alternative_explanations": ["..."],
        "disclaimer": "..."
      }
    ],
    "isolated_observations": [
      {
        "type": "isolated_toxicity",
        "account_id": "acct_bravo",
        "target_id": "target_02",
        "event_ids": ["EVT-0008"],
        "event_risk_level": "low",
        "reason": "A single hostile message was flagged. One toxic message does not establish persistent harassment or repeated targeting."
      }
    ],
    "note": "A repeated pattern requires multiple flagged events. ..."
  }
}
```

`pairs`, `accounts` and repeated findings are sorted by review-priority score (descending). `repeated_patterns` may also contain `pattern_type: "repeated_suspicious_pair"` with id prefix `F-SCAM-PAIR-` when the same sender repeatedly sends suspicious messages to the same target.

Lists that are shown as empty arrays in this excerpt (`components`, `reasons`, `category_risks`, etc.) are populated in real responses.

### `GET /api/analysis/timeline`

```json
{
  "dataset_id": "synthetic",
  "module": "combined",
  "timeline": {
    "module": "combined",
    "bucket": "day",
    "series": [
      { "date": "2026-12-01", "total": 4, "flagged": 2, "cyberbullying": 2, "scam": 0 }
    ],
    "start": "2026-12-01T09:10:00+00:00",
    "end": "2026-12-07T19:30:00+00:00",
    "distinct_days": 7
  }
}
```

### `GET /api/analysis/network`

```json
{
  "dataset_id": "synthetic",
  "module": "combined",
  "network": {
    "directed": true,
    "nodes": [
      { "id": "account:acct_alpha", "label": "acct_alpha", "type": "account", "event_count": 6, "flagged_events": 6, "repeated_pair": true },
      { "id": "target:target_01", "label": "target_01", "type": "target", "event_count": 6, "flagged_events": 6, "repeated_pair": true }
    ],
    "edges": [
      {
        "source": "account:acct_alpha",
        "target": "target:target_01",
        "source_label": "acct_alpha",
        "target_label": "target_01",
        "weight": 6,
        "flagged_weight": 6,
        "bullying_count": 6,
        "scam_count": 0,
        "event_ids": ["EVT-0001", "..."]
      }
    ],
    "stats": { "library": "networkx", "nodes": 33, "edges": 23, "weakly_connected_components": 2 },
    "disclaimer": "Interaction map only. Edges show observed sender-to-target messages in this dataset. The graph does not prove common ownership, coordination, or wrongdoing."
  }
}
```

- Node ids are prefixed (`account:<id>`, `target:<id>`) so an identifier appearing in both roles never collides.
- `weight` = total observed events from sender to target; `flagged_weight` = flagged events on that edge.

### `GET /api/analysis/campaigns`

```json
{
  "dataset_id": "synthetic",
  "module": "combined",
  "campaigns": {
    "module": "combined",
    "enabled": true,
    "clusters": [
      {
        "id": "F-SCAM-CLUSTER-01",
        "category": "scam",
        "pattern_type": "possible_campaign",
        "title": "Possible scam campaign lead: 2 account(s), 4 target(s)",
        "account_ids": ["acct_scam_a", "acct_scam_b"],
        "target_ids": ["target_06", "target_07", "target_08", "target_09"],
        "event_ids": ["EVT-0006", "..."],
        "risk": { "score": 13, "level": "high", "components": [], "reasons": [], "disclaimer": "..." },
        "metrics": { "flagged_events": 7, "distinct_days": 4, "distinct_targets": 4, "multi_account": true, "max_message_similarity": 1.0, "first_seen": "...", "last_seen": "..." },
        "shared_domains": [{ "domain": "example.com", "count": 7 }],
        "shared_templates": [{ "template": "urgent your account will be suspended verify your login credentials at <url> within <num> hours or access will be lost", "count": 7, "event_ids": ["..."], "account_ids": ["..."] }],
        "indicator_labels": ["Requests credentials or sensitive data", "Urgency or pressure"],
        "subcategories": ["credentials", "urgency"],
        "matched_terms": ["...", "urgent", "verify"],
        "uncertainty": "...",
        "alternative_explanations": ["..."],
        "disclaimer": "..."
      }
    ],
    "shared_domains": [
      { "domain": "example.com", "count": 7, "event_ids": ["..."], "account_ids": ["acct_scam_a", "acct_scam_b"], "target_ids": ["..."], "urls": ["https://example.com/secure-verify"], "repeated": true }
    ],
    "repeated_templates": [
      { "template": "urgent your account ...", "count": 7, "event_ids": ["..."], "account_ids": ["..."], "target_ids": ["..."] }
    ],
    "multi_target_accounts": [
      { "account_id": "acct_scam_a", "scam_events": 4, "distinct_targets": 4, "target_ids": ["..."], "event_ids": ["..."], "risk": { "score": 13, "level": "high", "components": [], "reasons": [], "disclaimer": "..." } }
    ],
    "disclaimer": "Campaign clusters are automated leads for human review ..."
  }
}
```

When `module` is `cyberbullying`, `enabled` is `false`, all lists are empty, and a `note` explains why.

### `GET /api/analysis/evidence`

```json
{
  "dataset_id": "synthetic",
  "module": "combined",
  "evidence": {
    "generated_at": "...",
    "dataset_id": "synthetic",
    "dataset_name": "Built-in synthetic demonstration dataset",
    "module": "combined",
    "summary_counts": {
      "total_findings": 2,
      "repeated_cyberbullying_patterns": 1,
      "scam_related_findings": 1,
      "isolated_observations": 4
    },
    "findings": [ /* repeated targeting findings + repeated scam pair findings + campaign clusters */ ],
    "isolated_observations": [ /* single hostile messages that are not repeated patterns */ ],
    "disclaimers": ["..."],
    "network_disclaimer": "..."
  }
}
```

Every finding contains: `id`, `category`, `pattern_type`, `title`, `account_ids`, `target_ids`, `event_ids` (non-empty, supporting evidence), `risk` (`score`, `level`, `components`, `reasons`, `disclaimer`), metrics, uncertainty, alternative explanations and disclaimers.

### `GET /api/analysis/report`

```json
{
  "dataset_id": "synthetic",
  "module": "combined",
  "generated_at": "...",
  "format": "markdown",
  "markdown": "# Digital Threat Investigation — Evidence Summary\n..."
}
```

The markdown report includes the dataset/module header, overview, each finding with supporting event IDs, reasons, an event table, uncertainty, alternative explanations, isolated observations, methodology/limitations and disclaimers.

### `GET /api/analysis/full`

Single-call convenience endpoint returning all sections:

```json
{
  "dataset": { "id": "synthetic", "name": "...", "source": "builtin" },
  "module": "combined",
  "generated_at": "...",
  "overview": {},
  "events": [],
  "behaviour": {},
  "timeline": {},
  "network": {},
  "campaigns": {},
  "evidence": {},
  "disclaimers": [],
  "report": { "format": "markdown", "markdown": "..." }
}
```

The `events` array is the full (unpaginated) event list — fine for the synthetic dataset and small uploads. For large uploaded CSVs use `GET /api/analysis/events` with pagination.

---

## 5. Scoring reference (transparent point tables)

Scores are review aids, not probabilities.

**Event review priority** (`risk.level` for an event):
- `none` = 0 points, `low` = 1–2, `medium` = 3–5, `high` ≥ 6.

| Source | Points |
|---|---|
| Bullying: hostile insult | 1 |
| Bullying: aggressive language | 1 |
| Bullying: intimidating language | 2 |
| Bullying: threatening language | 3 |
| Scam: urgency / pressure | 1 |
| Scam: credential request | 2 |
| Scam: payment request | 2 |
| Scam: impersonation language | 2 |
| Scam: unrealistic reward | 1 |
| Scam: move to another channel | 1 |
| URL: shortener / IP host / punycode / embedded `@` | 2 each |
| URL: lookalike-style domain / credential-themed path | 1 each |
| URL: unencrypted HTTP | 0 (informational signal only) |

**Pattern / account / campaign review priority** (`risk.level` for behavioural findings):
- `none` = 0, `low` = 1–3, `medium` = 4–7, `high` ≥ 8.

| Signal | Points |
|---|---|
| Flagged message indicators | 1 per event, capped at 4 |
| Activity across multiple days (≥ 2 flagged events) | 1 per extra day, capped at 3 |
| Repeated hostile targeting of the same target (≥ 3 hostile events across ≥ 2 days) | 3 |
| Shared suspicious link/domain (within pair/campaign) | 2 |
| Repeated or near-duplicate message template | 2 |
| Similar flagged messages to multiple targets | 2 |
| High text similarity (pair-level, TF-IDF cosine ≥ 0.75) | 1 |

Every score returns `components` (`signal`, `points`, `detail`) and plain-language `reasons`, so the UI can show exactly how a score was produced.

---

## 6. Example curl requests

```bash
BASE=http://127.0.0.1:5000/api

curl "$BASE/health"
curl "$BASE/datasets"
curl "$BASE/analysis/overview?module=combined"
curl "$BASE/analysis/events?flag=cyberbullying&risk_level=low&page=1&page_size=20"
curl "$BASE/analysis/events?module=scam&q=urgent"
curl "$BASE/analysis/behaviour?module=cyberbullying"
curl "$BASE/analysis/timeline?module=combined"
curl "$BASE/analysis/network?module=combined"
curl "$BASE/analysis/campaigns?module=scam"
curl "$BASE/analysis/evidence?module=combined"
curl "$BASE/analysis/report?module=combined"
curl "$BASE/analysis/full?module=combined"

# upload then analyse (replace upload id with the value returned)
curl -X POST "$BASE/datasets" -F "file=@docs/sample_events.csv"
curl "$BASE/analysis/full?dataset_id=upload-xxxxxxxx&module=combined"
```

An example upload file is available at `docs/sample_events.csv`.
