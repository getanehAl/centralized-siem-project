"""Shared helpers for the collectors (stdlib only: no pip installs needed on the lab VM)."""
import json
import logging
import os
import random
import tempfile
import time

try:
    import fcntl          # Linux/Unix file locking (the collectors run on Ubuntu)
except ImportError:      # Windows (only used to run the offline tests on a laptop)
    fcntl = None


def load_env(path=None):
    """Load KEY=VALUE pairs from .env (next to the collectors by default) into os.environ (existing vars win)."""
    path = path or os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    if not os.path.exists(path):
        return
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def get_logger(name):
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    return logging.getLogger(name)


def read_state(path, default):
    try:
        with open(path) as fh:
            return json.load(fh)
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def write_state(path, state):
    """Atomic write so a crash never leaves a half-written state file (duplicates/loss)."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), suffix=".tmp")
    with os.fdopen(fd, "w") as fh:
        json.dump(state, fh)
    os.replace(tmp, path)


def append_jsonl(path, events):
    """Append one JSON object per line (what JSON log inputs expect)."""
    if not events:
        return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a") as fh:
        if fcntl:
            fcntl.flock(fh, fcntl.LOCK_EX)
        for e in events:
            fh.write(json.dumps(e, separators=(",", ":")) + "\n")
        if fcntl:
            fcntl.flock(fh, fcntl.LOCK_UN)


def backoff_delay(attempt, base=1.0, cap=60.0):
    """Exponential backoff with jitter: base*2^attempt, capped."""
    return min(cap, base * (2 ** attempt)) * (0.5 + random.random() / 2)


def sleep(seconds):
    time.sleep(seconds)
