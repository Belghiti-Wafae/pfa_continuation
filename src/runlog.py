"""N5 : chaque exécution d'évaluation est enregistrée (date, version du code, modèle, paramètres)."""
import csv
import json
import os
import platform
import subprocess
from datetime import datetime, timezone

FIELDS = ["timestamp_utc", "kind", "git_commit", "git_dirty", "model", "seed", "params", "metrics"]


def _git(*args):
    try:
        return subprocess.run(["git", *args], capture_output=True, text=True).stdout.strip() or None
    except Exception:
        return None


def log_run(kind, params, metrics):
    os.makedirs("runs", exist_ok=True)
    os.makedirs("eval", exist_ok=True)
    now = datetime.now(timezone.utc)
    rec = dict(timestamp_utc=now.isoformat(timespec="seconds"), kind=kind,
               git_commit=_git("rev-parse", "HEAD"), git_dirty=bool(_git("status", "--porcelain")),
               model=f"{os.getenv('LLM_PROVIDER', 'groq')}:{os.getenv('LLM_MODEL')}",
               seed=int(os.getenv("SEED", "42")), python=platform.python_version(),
               params=params, metrics=metrics)
    json.dump(rec, open(f"runs/{now:%Y%m%dT%H%M%SZ}_{kind}.json", "w"), indent=2, ensure_ascii=False)
    path = "eval/runs_log.csv"
    new = not os.path.exists(path)
    with open(path, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, extrasaction="ignore")
        if new:
            w.writeheader()
        w.writerow({**rec, "params": json.dumps(params, ensure_ascii=False), "metrics": json.dumps(metrics, ensure_ascii=False)})
    return rec