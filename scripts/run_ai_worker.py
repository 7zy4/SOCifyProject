"""AI triage worker: sends queued evidence packs to the operator's model and stores validated, cited results.

It runs as its own service so the case worker, which opens untrusted files, keeps no network at all; this one only needs
to reach the model server (docker compose profile "ai").
"""

import argparse
import logging
import os
import time
import uuid
from pathlib import Path

from flask import Flask

from scripts.environment import load_environment
from socify import create_app
from socify.ai_triage import run_once
from socify.db import get_db
from socify.worker_health import Heartbeat


def serve(application: Flask, identity: str, poll_seconds: float, once: bool = False) -> None:
    heartbeat = Heartbeat("ai-worker", identity)
    with application.app_context():
        heartbeat.beat(get_db(), "ready", force=True)
        while True:
            try:
                handled = run_once(identity)
            except Exception as exc:  # A broken run must not stop the queue; its lease expires and it is retried.
                logging.getLogger("socify.worker").error("ai_worker_failure error_type=%s", type(exc).__name__)
                handled = None
            heartbeat.beat(get_db(), "idle" if handled is None else "active", force=handled is not None)
            if once:
                break
            if handled is None:
                time.sleep(poll_seconds)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--poll-seconds", type=float, default=2.0)
    arguments = parser.parse_args()
    if not 0.1 <= arguments.poll_seconds <= 60:
        parser.error("poll seconds must be between 0.1 and 60")
    if os.environ.get("SOCIFY_ENV", "development") != "production":
        load_environment(Path(__file__).resolve().parent.parent)
    application = create_app()
    if application.config.get("AI_PROVIDER", "off") == "off":
        parser.error("SOCIFY_AI_PROVIDER is off; set it to offline or local to run the AI worker")
    serve(application, f"ai-worker-{uuid.uuid4().hex}", arguments.poll_seconds, arguments.once)


if __name__ == "__main__":
    main()
