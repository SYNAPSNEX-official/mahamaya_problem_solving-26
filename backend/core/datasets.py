"""Synthetic demonstration data and CSV upload validation.

Required CSV columns: event_id, account_id, target_id, timestamp, message
Optional CSV columns: platform, url
"""

import csv
import io
from datetime import datetime, timezone

import pandas as pd

from .errors import ValidationError

REQUIRED_COLUMNS = ["event_id", "account_id", "target_id", "timestamp", "message"]
OPTIONAL_COLUMNS = ["platform", "url"]
ALL_COLUMNS = REQUIRED_COLUMNS + OPTIONAL_COLUMNS
MAX_REJECTED_DETAILS = 50
MAX_UPLOAD_BYTES = 5 * 1024 * 1024

# ---------------------------------------------------------------------------
# Built-in synthetic dataset
# ---------------------------------------------------------------------------
# Scenarios:
#   A. Repeated cyberbullying: acct_alpha -> target_01 over several days.
#   B. Isolated toxicity: single hostile messages from different accounts
#      to different targets.
#   C. Repeated scam campaign: two accounts send near-identical messages
#      containing example.com links to several targets.
#   D. Benign messages, harmless disagreement and neutral content.
#
# Only reserved example.com URLs and pseudonymous identifiers are used.

_SYNTHETIC_ROWS = [
    # --- A. Repeated cyberbullying (6 events, 4 days, same target) ---------
    ("2026-12-01T09:10:00+00:00", "acct_alpha", "target_01",
     "You are so stupid, nobody wants you here.", "", ""),
    ("2026-12-01T18:40:00+00:00", "acct_alpha", "target_01",
     "Shut up, loser. You are pathetic.", "", ""),
    ("2026-12-02T08:05:00+00:00", "acct_alpha", "target_01",
     "Keep talking and you'll regret it. I will find you.", "", ""),
    ("2026-12-03T12:30:00+00:00", "acct_alpha", "target_01",
     "You are worthless and everyone hates you.", "", ""),
    ("2026-12-03T21:15:00+00:00", "acct_alpha", "target_01",
     "Watch your back. You are dead.", "", ""),
    ("2026-12-05T10:00:00+00:00", "acct_alpha", "target_01",
     "Delete your account, freak, or else.", "", ""),

    # --- B. Isolated toxicity (one hostile message per account/target) -----
    ("2026-12-02T14:20:00+00:00", "acct_bravo", "target_02",
     "You are an idiot, stop posting.", "", ""),
    ("2026-12-04T16:45:00+00:00", "acct_charlie", "target_03",
     "Shut up, nobody cares what you think.", "", ""),
    ("2026-12-06T11:05:00+00:00", "acct_delta", "target_04",
     "You are pathetic, go away.", "", ""),
    ("2026-12-07T19:30:00+00:00", "acct_echo", "target_05",
     "I will find you and make you pay.", "", ""),

    # --- C. Repeated scam campaign (two accounts, shared template/domain) --
    ("2026-12-02T10:15:00+00:00", "acct_scam_a", "target_06",
     "URGENT: Your account will be suspended. Verify your login credentials at "
     "https://example.com/secure-verify within 24 hours or access will be lost.",
     "", "https://example.com/secure-verify"),
    ("2026-12-02T10:22:00+00:00", "acct_scam_b", "target_07",
     "URGENT: Your account will be suspended. Verify your login credentials at "
     "https://example.com/secure-verify within 24 hours or access will be lost.",
     "", "https://example.com/secure-verify"),
    ("2026-12-03T09:40:00+00:00", "acct_scam_a", "target_07",
     "URGENT: Your account will be suspended. Verify your login credentials at "
     "https://example.com/verify-login within 24 hours or access will be lost.",
     "", "https://example.com/verify-login"),
    ("2026-12-03T09:47:00+00:00", "acct_scam_b", "target_08",
     "URGENT: Your account will be suspended. Verify your login credentials at "
     "https://example.com/secure-verify within 24 hours or access will be lost.",
     "", "https://example.com/secure-verify"),
    ("2026-12-04T13:05:00+00:00", "acct_scam_a", "target_08",
     "URGENT: Your account will be suspended. Verify your login credentials at "
     "https://example.com/verify-login within 24 hours or access will be lost.",
     "", "https://example.com/verify-login"),
    ("2026-12-04T13:12:00+00:00", "acct_scam_b", "target_09",
     "URGENT: Your account will be suspended. Verify your login credentials at "
     "https://example.com/login-check within 24 hours or access will be lost.",
     "", "https://example.com/login-check"),
    ("2026-12-05T11:50:00+00:00", "acct_scam_a", "target_09",
     "URGENT: Your account will be suspended. Verify your login credentials at "
     "https://example.com/secure-verify within 24 hours or access will be lost.",
     "", "https://example.com/secure-verify"),

    # --- D. Benign / control messages --------------------------------------
    ("2026-12-01T12:00:00+00:00", "acct_benign_1", "target_10",
     "Hi, are we still meeting for the study group at 4?", "synthetic", ""),
    ("2026-12-01T12:15:00+00:00", "target_10", "acct_benign_1",
     "Yes, see you there. I will bring the notes.", "synthetic", ""),
    ("2026-12-02T15:30:00+00:00", "acct_benign_2", "target_11",
     "I disagree with your point about the schedule, but I see why you think so.",
     "synthetic", ""),
    ("2026-12-03T17:00:00+00:00", "acct_benign_3", "target_12",
     "Thanks for sharing the article, it was useful.", "synthetic", ""),
    ("2026-12-04T10:10:00+00:00", "acct_benign_1", "target_13",
     "Check out this website for the course materials: https://example.com/course-notes",
     "synthetic", "https://example.com/course-notes"),
    ("2026-12-05T09:00:00+00:00", "acct_benign_4", "target_14",
     "Happy birthday! Hope you have a great day.", "synthetic", ""),
    ("2026-12-05T16:25:00+00:00", "acct_benign_5", "target_15",
     "Can you send me the assignment guidelines when you have time?", "synthetic", ""),
    ("2026-12-06T08:30:00+00:00", "acct_benign_2", "target_16",
     "The deadline for the project is tomorrow, good luck!", "synthetic", ""),
    ("2026-12-06T14:00:00+00:00", "acct_benign_3", "target_17",
     "I forgot my password for the library portal, do you know who to ask?",
     "synthetic", ""),
    ("2026-12-07T10:45:00+00:00", "acct_benign_4", "target_18",
     "Great presentation today, I learned a lot from your slides.", "synthetic", ""),
    ("2026-12-07T13:20:00+00:00", "acct_benign_5", "target_19",
     "Can we move the meeting to Thursday afternoon instead?", "synthetic", ""),
]


def synthetic_dataframe():
    """Return the built-in synthetic dataset as a normalised DataFrame."""
    records = []
    for index, (timestamp, account, target, message, platform, url) in enumerate(
        sorted(_SYNTHETIC_ROWS, key=lambda row: row[0]), start=1
    ):
        records.append(
            {
                "event_id": f"EVT-{index:04d}",
                "account_id": account,
                "target_id": target,
                "timestamp": timestamp,
                "message": message,
                "platform": platform or "synthetic",
                "url": url,
            }
        )
    return pd.DataFrame(records, columns=ALL_COLUMNS)


# ---------------------------------------------------------------------------
# CSV upload validation
# ---------------------------------------------------------------------------

def _parse_timestamp(raw):
    """Parse a timestamp string to an ISO-8601 UTC string, or return None."""
    value = (raw or "").strip()
    if not value:
        return None
    try:
        parsed = pd.to_datetime(value, errors="coerce", utc=True)
    except (ValueError, TypeError):
        return None
    if pd.isna(parsed):
        return None
    return parsed.isoformat()


def validate_csv_bytes(content, filename="upload.csv"):
    """Validate raw CSV bytes.

    Returns ``(dataframe, validation_report)``. Raises ``ValidationError`` for
    file-level problems (encoding, empty file, missing required columns).
    Row-level problems are collected in the validation report and the affected
    rows are excluded from the returned DataFrame.
    """
    if content is None or len(content) == 0:
        raise ValidationError("EMPTY_FILE", "The uploaded CSV file is empty.")
    if len(content) > MAX_UPLOAD_BYTES:
        raise ValidationError(
            "FILE_TOO_LARGE",
            f"The uploaded file exceeds the {MAX_UPLOAD_BYTES // (1024 * 1024)} MB limit.",
        )
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ValidationError(
            "INVALID_ENCODING",
            "The CSV must be UTF-8 encoded text.",
            details=[{"reason": "Could not decode the file as UTF-8."}],
        )

    if not text.strip():
        raise ValidationError("EMPTY_FILE", "The uploaded CSV file is empty.")

    try:
        reader = csv.reader(io.StringIO(text))
        rows = list(reader)
    except csv.Error as exc:
        raise ValidationError(
            "INVALID_CSV", "The uploaded file could not be parsed as CSV.",
            details=[{"reason": str(exc)}],
        )

    rows = [row for row in rows if any((cell or "").strip() for cell in row)]
    if len(rows) < 2:
        raise ValidationError(
            "INVALID_CSV",
            "The CSV must contain a header row and at least one data row.",
        )

    header = [(cell or "").strip().lower() for cell in rows[0]]
    if len(set(header)) != len(header):
        raise ValidationError(
            "INVALID_HEADER", "The CSV header contains duplicate column names."
        )

    missing_required = [col for col in REQUIRED_COLUMNS if col not in header]
    if missing_required:
        raise ValidationError(
            "MISSING_COLUMNS",
            "The CSV is missing required column(s): " + ", ".join(missing_required),
            details=[
                {"missing_columns": missing_required, "required_columns": REQUIRED_COLUMNS}
            ],
        )

    missing_optional = [col for col in OPTIONAL_COLUMNS if col not in header]
    ignored_columns = [
        col for col in header
        if col and col not in ALL_COLUMNS
    ]

    records = []
    rejected = []
    seen_ids = set()

    def reject(row_number, reason):
        rejected.append({"row": row_number, "reason": reason})

    for offset, raw_row in enumerate(rows[1:], start=2):
        row = {
            col: (raw_row[idx].strip() if idx < len(raw_row) else "")
            for idx, col in enumerate(header)
            if col
        }
        # Header cells that are missing from this row are empty strings.
        for col in ALL_COLUMNS:
            row.setdefault(col, "")

        reasons = []
        for col in ["event_id", "account_id", "target_id", "message"]:
            if not row[col]:
                reasons.append(f"missing {col}")
        timestamp = _parse_timestamp(row["timestamp"])
        if not row["timestamp"]:
            reasons.append("missing timestamp")
        elif timestamp is None:
            reasons.append("unparseable timestamp")

        if row["event_id"] and row["event_id"] in seen_ids:
            reasons.append("duplicate event_id")
        if reasons:
            reject(offset, "; ".join(reasons))
            continue

        seen_ids.add(row["event_id"])
        records.append(
            {
                "event_id": row["event_id"],
                "account_id": row["account_id"],
                "target_id": row["target_id"],
                "timestamp": timestamp,
                "message": row["message"],
                "platform": row["platform"] or "unspecified",
                "url": row["url"],
            }
        )

    rows_received = len(rows) - 1
    validation = {
        "filename": filename,
        "rows_received": rows_received,
        "rows_accepted": len(records),
        "rows_rejected": len(rejected),
        "rejected_rows": rejected[:MAX_REJECTED_DETAILS],
        "rejected_rows_truncated": len(rejected) > MAX_REJECTED_DETAILS,
        "missing_optional_columns": missing_optional,
        "ignored_columns": ignored_columns,
        "warnings": [],
    }
    if missing_optional:
        validation["warnings"].append(
            "Optional column(s) not provided and defaulted: "
            + ", ".join(missing_optional)
        )
    if ignored_columns:
        validation["warnings"].append(
            "Unrecognised column(s) were ignored: " + ", ".join(ignored_columns)
        )
    if rejected:
        validation["warnings"].append(
            f"{len(rejected)} row(s) were rejected; see rejected_rows for details."
        )

    frame = pd.DataFrame(records, columns=ALL_COLUMNS)
    if not frame.empty:
        frame = frame.sort_values("timestamp", kind="stable").reset_index(drop=True)
    return frame, validation


def utc_now_iso():
    return datetime.now(timezone.utc).isoformat()
