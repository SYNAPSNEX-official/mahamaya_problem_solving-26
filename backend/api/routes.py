"""REST endpoints for the Digital Threat Investigation PoC backend."""

from flask import Blueprint, current_app, jsonify, request

from ..core.analysis import MODULES, query_events
from ..core.errors import APIError, ValidationError
from ..core.report import build_markdown

bp = Blueprint("api", __name__, url_prefix="/api")

API_VERSION = "1.0.0"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _store():
    return current_app.extensions["store"]


def _dataset_id():
    return (request.args.get("dataset_id") or "synthetic").strip()


def _module():
    module = (request.args.get("module") or "combined").strip().lower()
    if module not in MODULES:
        raise APIError(
            400,
            "INVALID_MODULE",
            f"Unsupported module '{module}'. Use one of: {', '.join(MODULES)}.",
        )
    return module


def _analysis():
    return _store().get_analysis(_dataset_id(), _module())


def _int_arg(name, default, minimum, maximum):
    raw = request.args.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise APIError(400, "INVALID_PARAMETER", f"Query parameter '{name}' must be an integer.")
    if value < minimum or value > maximum:
        raise APIError(
            400,
            "INVALID_PARAMETER",
            f"Query parameter '{name}' must be between {minimum} and {maximum}.",
        )
    return value


def _endpoint_index():
    return {
        "service": "Digital Threat Investigation PoC API",
        "version": API_VERSION,
        "documentation": "docs/API.md",
        "disclaimers": [
            "Rule-based indicators for human review only; not proof of wrongdoing.",
            "Use only synthetic data or data you are authorised to analyse.",
            "Do not use to identify real people or make claims of guilt.",
        ],
        "endpoints": {
            "GET /api/health": "Service liveness check",
            "GET /api/datasets": "List built-in and uploaded datasets",
            "POST /api/datasets": "Upload a CSV (multipart/form-data, field 'file')",
            "DELETE /api/datasets/<dataset_id>": "Delete an uploaded dataset",
            "GET /api/analysis/overview": "Summary metrics and indicator counts",
            "GET /api/analysis/events": "Searchable, filterable event explorer",
            "GET /api/analysis/behaviour": "Account/target summaries and repeated patterns",
            "GET /api/analysis/timeline": "Daily activity series",
            "GET /api/analysis/network": "Sender-to-target interaction graph",
            "GET /api/analysis/campaigns": "Shared domains, templates and campaign clusters",
            "GET /api/analysis/evidence": "Findings with supporting event IDs and reasons",
            "GET /api/analysis/report": "Evidence-grounded markdown report",
            "GET /api/analysis/full": "All analysis sections in a single response",
        },
        "common_query_parameters": {
            "dataset_id": "Dataset id from GET /api/datasets (default: synthetic)",
            "module": "cyberbullying | scam | combined (default: combined)",
        },
    }


# ---------------------------------------------------------------------------
# Service + dataset management
# ---------------------------------------------------------------------------

@bp.get("")
@bp.get("/")
def api_index():
    return jsonify(_endpoint_index())


@bp.get("/health")
def health():
    return jsonify(
        {
            "status": "ok",
            "service": "digital-threat-investigation-api",
            "version": API_VERSION,
        }
    )


@bp.get("/datasets")
def list_datasets():
    return jsonify({"datasets": _store().list_datasets()})


@bp.post("/datasets")
def upload_dataset():
    if "file" not in request.files:
        raise ValidationError(
            "MISSING_FILE",
            "Upload a CSV file using multipart/form-data with the field name 'file'.",
        )
    upload = request.files["file"]
    filename = upload.filename or ""
    if not filename:
        raise ValidationError("MISSING_FILE", "The uploaded file has no filename.")
    if not filename.lower().endswith(".csv"):
        raise ValidationError(
            "INVALID_FILE_TYPE",
            "Only .csv files are accepted. Download the documented schema in docs/API.md.",
        )
    content = upload.read()
    summary, validation = _store().add_upload(content, filename)
    return jsonify({"dataset": summary, "validation": validation}), 201


@bp.delete("/datasets/<dataset_id>")
def delete_dataset(dataset_id):
    _store().delete_dataset(dataset_id)
    return jsonify({"deleted": True, "dataset_id": dataset_id})


# ---------------------------------------------------------------------------
# Analysis sections
# ---------------------------------------------------------------------------

@bp.get("/analysis/overview")
def analysis_overview():
    result = _analysis()
    return jsonify(
        {
            "dataset": result["dataset"],
            "module": result["module"],
            "generated_at": result["generated_at"],
            "overview": result["overview"],
        }
    )


@bp.get("/analysis/events")
def analysis_events():
    result = _analysis()
    risk_level = (request.args.get("risk_level") or "").strip().lower()
    if risk_level and risk_level not in ("none", "low", "medium", "high"):
        raise APIError(
            400,
            "INVALID_PARAMETER",
            "Query parameter 'risk_level' must be one of: none, low, medium, high.",
        )
    flag = (request.args.get("flag") or "").strip().lower()
    if flag and flag not in ("flagged", "cyberbullying", "scam"):
        raise APIError(
            400,
            "INVALID_PARAMETER",
            "Query parameter 'flag' must be one of: flagged, cyberbullying, scam.",
        )
    page = _int_arg("page", 1, 1, 100000)
    page_size = _int_arg("page_size", 50, 1, 200)
    page_result = query_events(
        result["events"],
        q=request.args.get("q", ""),
        account_id=request.args.get("account_id", ""),
        target_id=request.args.get("target_id", ""),
        risk_level=risk_level,
        flag=flag,
        page=page,
        page_size=page_size,
    )
    return jsonify(
        {
            "dataset_id": result["dataset"]["id"],
            "module": result["module"],
            **page_result,
        }
    )


@bp.get("/analysis/behaviour")
def analysis_behaviour():
    result = _analysis()
    return jsonify(
        {
            "dataset_id": result["dataset"]["id"],
            "module": result["module"],
            "behaviour": result["behaviour"],
        }
    )


@bp.get("/analysis/timeline")
def analysis_timeline():
    result = _analysis()
    return jsonify(
        {
            "dataset_id": result["dataset"]["id"],
            "module": result["module"],
            "timeline": result["timeline"],
        }
    )


@bp.get("/analysis/network")
def analysis_network():
    result = _analysis()
    return jsonify(
        {
            "dataset_id": result["dataset"]["id"],
            "module": result["module"],
            "network": result["network"],
        }
    )


@bp.get("/analysis/campaigns")
def analysis_campaigns():
    result = _analysis()
    return jsonify(
        {
            "dataset_id": result["dataset"]["id"],
            "module": result["module"],
            "campaigns": result["campaigns"],
        }
    )


@bp.get("/analysis/evidence")
def analysis_evidence():
    result = _analysis()
    return jsonify(
        {
            "dataset_id": result["dataset"]["id"],
            "module": result["module"],
            "evidence": result["evidence"],
        }
    )


@bp.get("/analysis/report")
def analysis_report():
    result = _analysis()
    return jsonify(
        {
            "dataset_id": result["dataset"]["id"],
            "module": result["module"],
            "generated_at": result["generated_at"],
            "format": "markdown",
            "markdown": build_markdown(result),
        }
    )


@bp.get("/analysis/full")
def analysis_full():
    result = _analysis()
    payload = {
        "dataset": result["dataset"],
        "module": result["module"],
        "generated_at": result["generated_at"],
        "overview": result["overview"],
        "events": result["events"],
        "behaviour": result["behaviour"],
        "timeline": result["timeline"],
        "network": result["network"],
        "campaigns": result["campaigns"],
        "evidence": result["evidence"],
        "disclaimers": result["disclaimers"],
        "report": {"format": "markdown", "markdown": build_markdown(result)},
    }
    return jsonify(payload)
