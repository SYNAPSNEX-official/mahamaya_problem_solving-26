"""In-memory dataset and analysis store for the PoC backend."""

import threading
import uuid

from .core.analysis import build_analysis
from .core.datasets import (
    MAX_UPLOAD_BYTES,
    synthetic_dataframe,
    utc_now_iso,
    validate_csv_bytes,
)
from .core.errors import APIError, ValidationError

SYNTHETIC_ID = "synthetic"
MAX_UPLOADED_DATASETS = 10


class DataStore:
    """Thread-safe in-memory store.

    The built-in synthetic dataset is always present. Uploaded datasets live in
    memory only and are capped in number and size; restarting the server clears
    uploads. This is intentional for a local proof of concept.
    """

    def __init__(self, max_uploaded=MAX_UPLOADED_DATASETS):
        self._lock = threading.RLock()
        self._datasets = {}
        self._analyses = {}
        self._max_uploaded = max_uploaded

        frame = synthetic_dataframe()
        self._datasets[SYNTHETIC_ID] = {
            "id": SYNTHETIC_ID,
            "name": "Built-in synthetic demonstration dataset",
            "source": "builtin",
            "df": frame,
            "created_at": utc_now_iso(),
            "validation": {
                "filename": "synthetic_demo.csv",
                "rows_received": int(len(frame)),
                "rows_accepted": int(len(frame)),
                "rows_rejected": 0,
                "rejected_rows": [],
                "rejected_rows_truncated": False,
                "missing_optional_columns": [],
                "ignored_columns": [],
                "warnings": [],
            },
        }

    def _summary(self, record):
        return {
            "id": record["id"],
            "name": record["name"],
            "source": record["source"],
            "row_count": int(len(record["df"])),
            "columns": list(record["df"].columns),
            "created_at": record["created_at"],
        }

    def list_datasets(self):
        with self._lock:
            return [self._summary(record) for record in self._datasets.values()]

    def get_dataset(self, dataset_id):
        with self._lock:
            record = self._datasets.get(dataset_id)
        if not record:
            raise APIError(
                404,
                "DATASET_NOT_FOUND",
                f"No dataset exists with id '{dataset_id}'. Use GET /api/datasets to list available datasets.",
            )
        return record

    def add_upload(self, content, filename):
        if content is not None and len(content) > MAX_UPLOAD_BYTES:
            raise ValidationError(
                "FILE_TOO_LARGE",
                f"The uploaded file exceeds the {MAX_UPLOAD_BYTES // (1024 * 1024)} MB limit.",
            )
        frame, validation = validate_csv_bytes(content, filename or "upload.csv")
        if frame.empty:
            raise ValidationError(
                "NO_VALID_ROWS",
                "No valid rows were found in the CSV. Check rejected_rows for details.",
                details=validation["rejected_rows"],
            )

        dataset_id = "upload-" + uuid.uuid4().hex[:8]
        record = {
            "id": dataset_id,
            "name": filename or "Uploaded CSV",
            "source": "upload",
            "df": frame,
            "created_at": utc_now_iso(),
            "validation": validation,
        }
        with self._lock:
            uploads = [
                item for item in self._datasets.values() if item["source"] == "upload"
            ]
            if len(uploads) >= self._max_uploaded:
                oldest = min(uploads, key=lambda item: item["created_at"])
                self._datasets.pop(oldest["id"], None)
                for key in [key for key in self._analyses if key[0] == oldest["id"]]:
                    self._analyses.pop(key, None)
            self._datasets[dataset_id] = record
        return self._summary(record), validation

    def delete_dataset(self, dataset_id):
        if dataset_id == SYNTHETIC_ID:
            raise APIError(
                400,
                "CANNOT_DELETE_SYNTHETIC",
                "The built-in synthetic dataset cannot be deleted.",
            )
        with self._lock:
            if dataset_id not in self._datasets:
                raise APIError(
                    404,
                    "DATASET_NOT_FOUND",
                    f"No dataset exists with id '{dataset_id}'.",
                )
            self._datasets.pop(dataset_id, None)
            for key in [key for key in self._analyses if key[0] == dataset_id]:
                self._analyses.pop(key, None)

    def get_analysis(self, dataset_id, module):
        record = self.get_dataset(dataset_id)
        key = (dataset_id, module)
        with self._lock:
            cached = self._analyses.get(key)
        if cached is not None:
            return cached
        result = build_analysis(record["df"], self._summary(record), module)
        with self._lock:
            # Dataset may have been deleted while analysis was running.
            if dataset_id in self._datasets:
                self._analyses[key] = result
        return result
