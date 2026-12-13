"""N5 : chaque exécution d'évaluation est enregistrée (date, version du code, modèle, paramètres)."""
import csv
import json
import os
import platform
import subprocess
from datetime import datetime, timezone

FIELDS = ["date", "commit", "modele", "version", "temperature", "jeu_de_test",
          "metrique", "valeur", "remarque"]


def _git(*args):
    try:
        return subprocess.run(["git", *args], capture_output=True, text=True).stdout.strip() or None
    except Exception:
        return None


def log_run(kind, params, metrics):
    os.makedirs("runs", exist_ok=True)
    os.makedirs("eval", exist_ok=True)
    now = datetime.now(timezone.utc)
    commit = _git("rev-parse", "HEAD")
    # les fichiers produits par les runs eux-mêmes ne comptent pas comme « arbre non propre »
    dirty = bool(_git("status", "--porcelain", "--", ".", ":(exclude)eval/runs_log.csv", ":(exclude)runs",
                      ":(exclude)output", ":(exclude)eval/a3_*", ":(exclude)docs/resultats.md",
                      ":(exclude)docs/analyse_erreurs_A2.md"))
    provider = os.getenv("LLM_PROVIDER", "ollama")
    model = os.getenv("LLM_MODEL") or "(non configuré)"
    seed = int(os.getenv("SEED", "42"))
    temperature = float(os.getenv("LLM_TEMPERATURE", "0"))
    rec = dict(timestamp_utc=now.isoformat(timespec="seconds"), kind=kind,
               git_commit=commit, git_dirty=dirty, model=f"{provider}:{model}",
               seed=seed, temperature=temperature, python=platform.python_version(),
               params=params, metrics=metrics)

    path = "eval/runs_log.csv"
    with open(path, "a+", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        if os.path.getsize(path) == 0:
            w.writeheader()
        else:
            f.seek(0)
            header = next(csv.reader(f), [])
            if header != FIELDS:
                raise ValueError(f"En-tête incompatible dans {path}: {header}")
            f.seek(0, os.SEEK_END)

        remark = json.dumps(
            {"kind": kind, "seed": seed, "git_dirty": dirty, "python": rec["python"], "params": params},
            ensure_ascii=False,
        )
        test_set = params.get("test_set", kind)

        def write_metrics(prefix, values):
            for name, value in values.items():
                metric = f"{prefix}.{name}" if prefix else str(name)
                if isinstance(value, dict):
                    write_metrics(metric, value)
                else:
                    csv_value = value if isinstance(value, (str, int, float, bool)) or value is None else \
                        json.dumps(value, ensure_ascii=False)
                    w.writerow({
                        "date": rec["timestamp_utc"],
                        "commit": commit,
                        "modele": provider,
                        "version": model,
                        "temperature": temperature,
                        "jeu_de_test": test_set,
                        "metrique": metric,
                        "valeur": csv_value,
                        "remarque": remark,
                    })

        write_metrics("", metrics)

    with open(f"runs/{now:%Y%m%dT%H%M%S%fZ}_{kind}.json", "w", encoding="utf-8") as f:
        json.dump(rec, f, indent=2, ensure_ascii=False)
    return rec