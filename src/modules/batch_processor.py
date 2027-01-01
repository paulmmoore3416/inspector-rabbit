# Copyright (c) 2026 Paul Moore. All rights reserved.
# Proprietary and confidential. Unauthorised copying, use or distribution is prohibited.
"""
Inspector Rabbit - Batch Processor Module
Process multiple targets in bulk across OSINT modules.
"""

import csv
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

from PyQt6.QtCore import QThread, pyqtSignal

from .lookups import LOOKUPS, run_lookup


@dataclass
class BatchJob:
    job_id: str
    target: str
    module: str
    status: str        # pending / running / done / error
    result: dict = field(default_factory=dict)
    error_msg: str = ""
    started_at: str = ""
    completed_at: str = ""


class BatchProcessorThread(QThread):
    """Runs the same lookups as the individual modules, one target at a time."""
    job_update = pyqtSignal(dict)
    progress = pyqtSignal(int, int)
    done = pyqtSignal(list)

    def __init__(self, targets: list, module: str, settings: dict = None):
        super().__init__()
        self.targets = targets
        self.module = module
        self.settings = settings or {}
        self._stop = False

    def stop(self):
        self._stop = True

    def run(self):
        jobs = []
        total = len(self.targets)

        for idx, target in enumerate(self.targets):
            if self._stop:
                break

            job = BatchJob(
                job_id=str(uuid.uuid4())[:8],
                target=target,
                module=self.module,
                status="running",
                started_at=_now(),
            )
            self.job_update.emit(_job_to_dict(job))

            try:
                result = self._run_module(target, self.module)
                job.result = result
                job.status = "done"
            except Exception as exc:
                job.error_msg = str(exc)
                job.status = "error"

            job.completed_at = _now()
            jobs.append(job)
            self.job_update.emit(_job_to_dict(job))
            self.progress.emit(idx + 1, total)

        self.done.emit([_job_to_dict(j) for j in jobs])

    def _run_module(self, target: str, module: str) -> dict:
        if module not in LOOKUPS:
            raise ValueError(f"Unknown module: {module}")
        return run_lookup(module, target, self.settings, lambda: self._stop)


# ------------------------------------------------------------------
# Utilities
# ------------------------------------------------------------------

def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _job_to_dict(job: BatchJob) -> dict:
    return {
        "job_id": job.job_id,
        "target": job.target,
        "module": job.module,
        "status": job.status,
        "result": job.result,
        "error_msg": job.error_msg,
        "started_at": job.started_at,
        "completed_at": job.completed_at,
    }


def parse_csv_targets(file_path: str) -> list:
    """Read a CSV file and return first-column values, skipping header rows."""
    targets = []
    HEADER_WORDS = {"target", "email", "domain", "ip", "username", "phone", "url", "name"}
    try:
        with open(file_path, "r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.reader(fh)
            for row_idx, row in enumerate(reader):
                if not row:
                    continue
                value = row[0].strip()
                if not value:
                    continue
                # Skip header rows
                if row_idx == 0 and value.lower() in HEADER_WORDS:
                    continue
                targets.append(value)
    except Exception:
        pass
    return targets
