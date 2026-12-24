"""CLI entrypoint for the lean single-worker polling loop (`python -m app.worker`)."""

from __future__ import annotations

import logging
import os
import signal
import socket
import time

from app.core.config import get_settings
from app.core.db import get_session_factory
from app.worker.processor import process_one_job

logger = logging.getLogger("cybersentinel.worker")
_STOP = False


def _handle_stop(_signum, _frame) -> None:
    global _STOP
    _STOP = True
    logger.info("Shutdown signal received; exiting after current job.")


def main() -> None:
    settings = get_settings()
    logging.basicConfig(level=getattr(logging, settings.cs_log_level.upper(), logging.INFO))
    signal.signal(signal.SIGINT, _handle_stop)
    signal.signal(signal.SIGTERM, _handle_stop)

    worker_id = f"{socket.gethostname()}-{os.getpid()}"
    poll_seconds = float(os.getenv("CS_WORKER_POLL_SECONDS", "2.0"))
    session_factory = get_session_factory()
    logger.info("Starting CyberSentinel worker %s (profile=%s)", worker_id, settings.cs_profile)

    while not _STOP:
        outcome = process_one_job(
            session_factory,
            worker_id=worker_id,
            data_dir=settings.cs_data_dir,
            max_line_bytes=settings.cs_max_line_bytes,
            max_uncompressed_bytes=settings.cs_max_uncompressed_bytes,
            max_records_per_batch=settings.cs_max_records_per_batch,
        )
        if outcome is None:
            time.sleep(poll_seconds)
        else:
            logger.info(
                "Processed job %s -> %s (rows=%d, rejected=%d, ms=%.1f)",
                outcome.job_id,
                outcome.status,
                outcome.row_count,
                outcome.rejected_count,
                outcome.duration_ms,
            )


if __name__ == "__main__":
    main()
