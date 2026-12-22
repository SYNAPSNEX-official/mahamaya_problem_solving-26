# Frontend Integration Guide — Digital Threat Investigation PoC

Backend: Python/Flask REST API at `http://127.0.0.1:5000/api`
Canonical contract: [`docs/API.md`](API.md) in the repo
Frontend: `Public/` (served by Flask at `http://127.0.0.1:5000/`; the legacy `public/` folder is unused)

## 1. Start the backend

```bash
source /home/matheesha/nexus/bin/activate
cd /home/matheesha/mahamaya_problem_solving-26
python -m backend.run
```

You should see `Running on http://127.0.0.1:5000`. Open **http://127.0.0.1:5000/** for the dashboard, and check `GET http://127.0.0.1:5000/api/health` → `{"status":"ok",...}`.

The dashboard in `Public/` (`index.html`, `app.js`, `styles.css`, `dashboard.css`) is served by Flask from the same origin. If a separate frontend dev server is used, CORS is already enabled for `/api/*` (`Access-Control-Allow-Origin: *` by default), so it can call the API directly. To restrict origins:

```bash
FRONTEND_ORIGINS=http://localhost:5173,http://127.0.0.1:5173 python -m backend.run
```

No auth, no API keys. Uploaded datasets are in memory only; restarting the backend clears them.

## 2. Core conventions

- All requests/responses are JSON, keys in `snake_case`, timestamps ISO-8601 UTC.
- Every analysis endpoint accepts two query params:
  - `dataset_id` — default `synthetic`; use an uploaded id from `POST /api/datasets`
  - `module` — `cyberbullying` | `scam` | `combined` (default `combined`)
- Errors always have the shape:
  ```json
  { "error": { "code": "MISSING_COLUMNS", "message": "...", "details": [...] } }
  ```
  Handle non-2xx responses by reading `error.message` / `error.details` rather than assuming success.
- Responses are cached server-side per `(dataset_id, module)`, so refetching sections is cheap.

## 3. Endpoint reference

| Method | Path | Use |
|---|---|---|
| `GET` | `/api/health` | liveness check |
| `GET` | `/api/datasets` | list built-in + uploaded datasets |
| `POST` | `/api/datasets` | upload CSV (`multipart/form-data`, field `file`) |
| `DELETE` | `/api/datasets/<dataset_id>` | remove an upload |
| `GET` | `/api/analysis/overview` | metric cards |
| `GET` | `/api/analysis/events` | event explorer (server-side filter + pagination) |
| `GET` | `/api/analysis/behaviour` | account/target summaries, repeated patterns |
| `GET` | `/api/analysis/timeline` | daily chart series |
| `GET` | `/api/analysis/network` | graph nodes/edges |
| `GET` | `/api/analysis/campaigns` | domains, templates, campaign clusters |
| `GET` | `/api/analysis/evidence` | findings with event IDs + explanations |
| `GET` | `/api/analysis/report` | markdown evidence report |
| `GET` | `/api/analysis/full` | **all sections in one call** |

## 4. Recommended app flow

1. **Load datasets**: `GET /api/datasets` → selector. `synthetic` is always present. On first load, default to `{ dataset_id: "synthetic", module: "combined" }`.
2. **Upload CSV**:
   ```ts
   const fd = new FormData();
   fd.append("file", file); // .csv only, max 5 MB
   const res = await fetch(`${API_BASE}/datasets`, { method: "POST", body: fd });
   // Do NOT set Content-Type manually; the browser sets the multipart boundary.
   ```
   On `201`: read `res.dataset.id`, select it, show `res.validation` (rows_accepted, rows_rejected, rejected_rows, warnings). On `422`: show `error.message` and `error.details`.
3. **Module selector**: `cyberbullying | scam | combined`.
4. **Load dashboard data**: either one call to
   ```
   GET /api/analysis/full?dataset_id=<id>&module=<module>
   ```
   and distribute the sections to tabs, or call the individual section endpoints lazily per tab. Use `GET /api/analysis/events` when the event explorer needs search/filter/pagination.

## 5. Data shapes you'll actually render

### Datasets — `GET /api/datasets`

```json
{
  "datasets": [
    {
      "id": "synthetic",
      "name": "Built-in synthetic demonstration dataset",
      "source": "builtin",
      "row_count": 28,
      "columns": ["event_id", "account_id", "target_id", "timestamp", "message", "platform", "url"],
      "created_at": "..."
    }
  ]
}
```

Upload response `201`: `{ "dataset": {...}, "validation": { "rows_accepted", "rows_rejected", "rejected_rows": [{"row", "reason"}], "warnings": [] } }`.

### Overview — `/api/analysis/overview`

`payload.overview` contains:
`total_events, accounts, targets, flagged_events, unflagged_events, bullying_flagged_events, scam_flagged_events, repeated_patterns, repeated_cyberbullying_patterns, campaign_clusters, isolated_toxicity_observations, event_risk_distribution:{low,medium,high}, indicator_counts:[{category,subcategory,label,events}], date_range:{start,end}, distinct_days, disclaimers`.

### Event item — `/api/analysis/events` and `.events[]` in `/full`

```ts
{
  event_id: string;
  account_id: string;
  target_id: string;
  timestamp: string;
  date: string;
  message: string;
  platform: string;
  url: string;
  indicators: {
    category: "cyberbullying" | "scam";
    subcategory: string;
    label: string;
    matched: string[];
    weight: number;
  }[];
  url_analysis: {
    url: string;
    domain: string;
    signals: { code: string; label: string }[];
    suspicious: boolean;
  }[];
  flags: { cyberbullying: boolean; scam: boolean };
  flagged: boolean;
  risk: {
    score: number;
    level: "none" | "low" | "medium" | "high";
    components: { signal: string; category: string; points: number; detail: string }[];
    reasons: string[];
    disclaimer: string;
  };
}
```

Query params on `/events`: `q`, `account_id`, `target_id`, `risk_level` (`none|low|medium|high`), `flag` (`flagged|cyberbullying|scam`), `page` (≥1), `page_size` (1–200, default 50). Response: `{ items, total, page, page_size, total_pages }`. Invalid values → `400 INVALID_PARAMETER`.

### Behaviour — `/api/analysis/behaviour`

`payload.behaviour`:

- `summary: { pairs, repeated_patterns, isolated_observations }`
- `pairs[]`: `account_id, target_id, event_count, flagged_events, bullying_events, scam_events, distinct_days, first_seen, last_seen, event_ids, flagged_event_ids, repeated_bullying, repeated_scam, max_message_similarity, risk, category_risks`
- `accounts[]`: `account_id, total_events, flagged_events, distinct_targets, distinct_days, flagged_event_ids, risk`
- `targets[]`: `target_id, total_events, flagged_events, distinct_accounts, account_ids, max_event_risk_level`
- `repeated_patterns[]` and `isolated_observations[]` (same finding shape as evidence).
- Sorted by review-priority score descending.

### Timeline — `/api/analysis/timeline`

`payload.timeline.series[]`: `{ date, total, flagged, cyberbullying, scam }` — ready for a line/bar chart.

### Network — `/api/analysis/network`

```ts
{
  nodes: {
    id: "account:acct_alpha" | "target:target_01";
    label: string;
    type: "account" | "target";
    event_count: number;
    flagged_events: number;
    repeated_pair: boolean;
  }[];
  edges: {
    source: string;
    target: string;
    source_label: string;
    target_label: string;
    weight: number;
    flagged_weight: number;
    bullying_count: number;
    scam_count: number;
    event_ids: string[];
  }[];
  stats: { library: "networkx"; nodes: number; edges: number; weakly_connected_components: number };
  disclaimer: string;
}
```

**Important:** node ids are prefixed (`account:<id>`, `target:<id>`). Use `node.id` for linking edges, `node.label` for display. Do not assume an id only appears in one role.

### Campaigns — `/api/analysis/campaigns`

`payload.campaigns`: `{ enabled, clusters[], shared_domains[], repeated_templates[], multi_target_accounts[], disclaimer }`.

- Cluster: `id, title, account_ids, target_ids, event_ids, risk, shared_domains:[{domain,count}], shared_templates:[{template,count,event_ids,account_ids}], metrics, uncertainty, alternative_explanations`.
- For `module=cyberbullying`, `enabled` is `false` and lists are empty — show a friendly empty state.

### Evidence & findings — `/api/analysis/evidence`

`payload.evidence`: `{ generated_at, summary_counts, findings[], isolated_observations[], disclaimers[] }`.

Every finding has: `id, category, pattern_type ("repeated_targeting" | "repeated_suspicious_pair" | "possible_campaign"), title, account_ids, target_ids, event_ids, risk, metrics, indicator_labels, matched_terms, uncertainty, alternative_explanations, disclaimer`.

### Report — `/api/analysis/report`

`payload.markdown` — render with a markdown component, or offer as a `.md` download.

### `/api/analysis/full`

Returns `{ dataset, module, generated_at, overview, events, behaviour, timeline, network, campaigns, evidence, disclaimers, report: { format, markdown } }`. The `events` list here is **unpaginated**; use `/events` for large uploads.

## 6. Start file for the API client

```ts
// src/api.ts
const API_BASE =
  (import.meta as any).env?.VITE_API_BASE_URL ?? "http://127.0.0.1:5000/api";

export type Module = "cyberbullying" | "scam" | "combined";

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
    public details: unknown[] = [],
  ) {
    super(message);
  }
}

async function api<T>(path: string, options?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, options);
  const body = await res.json().catch(() => null);
  if (!res.ok) {
    const err = body?.error;
    throw new ApiError(
      res.status,
      err?.code ?? "HTTP_ERROR",
      err?.message ?? res.statusText,
      err?.details ?? [],
    );
  }
  return body as T;
}

export const getDatasets = () => api<{ datasets: any[] }>("/datasets");

export const uploadCsv = (file: File) => {
  const fd = new FormData();
  fd.append("file", file);
  return api<{ dataset: any; validation: any }>("/datasets", {
    method: "POST",
    body: fd,
  });
};

export const getOverview = (dataset_id: string, module: Module) =>
  api<any>(
    `/analysis/overview?dataset_id=${encodeURIComponent(dataset_id)}&module=${module}`,
  );

export const getEvents = (
  dataset_id: string,
  module: Module,
  params: Record<string, string | number> = {},
) => {
  const qs = new URLSearchParams({
    dataset_id,
    module,
    ...Object.fromEntries(
      Object.entries(params).map(([k, v]) => [k, String(v)]),
    ),
  });
  return api<any>(`/analysis/events?${qs}`);
};

export const getFullAnalysis = (dataset_id: string, module: Module) =>
  api<any>(
    `/analysis/full?dataset_id=${encodeURIComponent(dataset_id)}&module=${module}`,
  );

export const getReport = (dataset_id: string, module: Module) =>
  api<{ markdown: string }>(
    `/analysis/report?dataset_id=${encodeURIComponent(dataset_id)}&module=${module}`,
  );
```

## 7. Display rules the UI must follow

- Render `risk.level` as **Low / Medium / High review priority** — never "bully", "scammer", "criminal", "guilty".
- Show `risk.components` / `risk.reasons` next to scores; show the disclaimer text from the API. Scores are **not calibrated probabilities**.
- Never call findings "confirmed" — use "indicator", "review priority", "possible campaign lead".
- Show `uncertainty` and `alternative_explanations` on findings.
- Show the network and campaign `disclaimer` strings.
- Show the ethics note on the landing screen: synthetic data / authorised data only, no identifying real people, no automated action against anyone.
- Distinguish **repeated patterns** from **isolated observations** in the behaviour/evidence views.
- Only use the `event_ids` provided by the API for traceability; don't invent links to real users/platforms.

## 8. Suggested tab mapping

| Tab | Data source | Suggested UI |
|---|---|---|
| Overview | `overview` | metric cards (events, accounts, targets, flagged), risk-level pills, indicator breakdown |
| Event Explorer | `/events` | filter bar (search, module flag, risk level) + paginated table; expandable row with matched terms, URL signals, score components |
| Behaviour | `behaviour` | pairs table sorted by score, repeated vs isolated badges, accounts/targets summaries |
| Timeline | `timeline.series` | stacked/grouped bars: total vs flagged, plus category series |
| Network | `network` | force-directed graph using prefixed node ids; edge width = weight; highlight `repeated_pair` / flagged edges; show disclaimer |
| Scam Campaign | `campaigns` | cluster cards with shared domains/templates, domain & template tables, multi-target accounts; empty state when `enabled: false` |
| Evidence Summary | `evidence` + `report.markdown` | finding cards with event id chips, reasons, uncertainty/alternatives; markdown report preview/download |

## 9. Smoke test checklist against the running backend

On the default synthetic dataset with `module=combined`:

- `overview`: `total_events: 28`, `flagged_events: 17`, `bullying_flagged_events: 10`, `scam_flagged_events: 7`, `repeated_cyberbullying_patterns: 1`, `campaign_clusters: 1`, `isolated_toxicity_observations: 4`, `event_risk_distribution: {low: 6, medium: 11, high: 0}`.
- `evidence.findings` includes `F-BULLY-01` (`acct_alpha` → `target_01`, 6 event IDs) and `F-SCAM-CLUSTER-01` (`acct_scam_a` + `acct_scam_b`, 4 targets, `example.com`).
- `behaviour.isolated_observations` has 4 accounts (`acct_bravo`, `acct_charlie`, `acct_delta`, `acct_echo`), each 1 event.
- `network`: 33 nodes, 23 edges.
- `module=cyberbullying`: `scam_flagged_events: 0`, `campaigns.enabled: false`.
- `module=scam`: `bullying_flagged_events: 0`, `repeated_cyberbullying_patterns: 0`.
- Upload `docs/sample_events.csv` → `201`, 6 accepted → findings for `acct_demo_1` (repeated targeting) and `acct_demo_2` (possible campaign).
- Upload a CSV missing a required column → `422` with `error.code: "MISSING_COLUMNS"`.

## 10. Gotchas

- Don't set `Content-Type` on `FormData` uploads.
- `risk_level: "none"` is valid (unflagged events); `flag` accepts only `flagged | cyberbullying | scam`.
- `full.events` is unpaginated; use `/events` for explorer pagination.
- Uploaded datasets disappear on backend restart (in-memory store, max 10 uploads, 5 MB per file).
- Timeline buckets are **per day** (`bucket: "day"`).
- In `combined`, an event can have both bullying and scam flags; counts `bullying_flagged_events` and `scam_flagged_events` can overlap, while `flagged_events` counts it once.
- The dashboard lives in `Public/` (capital P) and is served by Flask at `/`. The legacy `public/` folder is not served. Set `FRONTEND_DISABLED=1` to run the API only, or `FRONTEND_DIR` to serve a different folder.
- The bundled `Public/app.js` auto-detects `window.location.origin + '/api'` when served from Flask, falls back to `http://127.0.0.1:5000/api` when opened from another port/file, and accepts `?api=<base>` or `window.MAHAMAYA_API_BASE` overrides.
