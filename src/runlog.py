import json, subprocess, os, platform
from datetime import datetime, timezone
def log_run(kind, params, metrics):
    os.makedirs("runs", exist_ok=True)
    git = lambda *a: subprocess.run(["git", *a], capture_output=True, text=True).stdout.strip()
    now = datetime.now(timezone.utc)
    rec = dict(timestamp_utc=now.isoformat(timespec="seconds"), kind=kind, git_commit=git("rev-parse", "HEAD"),
               model=os.getenv("OLLAMA_MODEL"), seed=int(os.getenv("SEED", "42")), python=platform.python_version(),
               params=params, metrics=metrics)
    json.dump(rec, open(f"runs/{now:%Y%m%dT%H%M%SZ}_{kind}.json", "w"), indent=2, ensure_ascii=False)