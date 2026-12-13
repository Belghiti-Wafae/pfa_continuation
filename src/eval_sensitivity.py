"""Analyse de sensibilité des poids du score F6 (A1). Ce n'est PAS un réglage sur KEV : on rapporte l'effet
des poids, on ne choisit pas les poids qui maximisent le résultat."""
import json
import os

from src.eval_a1 import evaluate
from src.runlog import log_run
from src.scoring import aggregate

VARIANTS = {
    "base 0.30/0.45/0.25": {"cvss": 0.30, "epss": 0.45, "crit": 0.25},
    "EPSS +0.10": {"cvss": 0.20, "epss": 0.55, "crit": 0.25},
    "criticité -0.10": {"cvss": 0.30, "epss": 0.55, "crit": 0.15},
    "criticité +0.10": {"cvss": 0.30, "epss": 0.35, "crit": 0.35},
    "sans criticité": {"cvss": 0.40, "epss": 0.60, "crit": 0.00},
}


def run_sensitivity(pairs, kev, seed=42, trials=200):
    out = {}
    for name, w in VARIANTS.items():
        per = aggregate(pairs, w)
        ids = sorted(per)
        r = evaluate(ids, [per[c]["score"] for c in ids], {c for c in ids if c in kev}, seed=seed, trials=trials)
        out[name] = {"weights": w, "auc": r["auc"], "precision@20": r["precision@20"], "median_rank": r["median_rank"]}
    return out


if __name__ == "__main__":
    from src.graph import read
    from src.scoring import PAIRS

    with open("data/raw/kev.json", encoding="utf-8") as f:
        kev = {v["cveID"] for v in json.load(f)["vulnerabilities"]}
    seed = int(os.getenv("SEED", "42"))
    res = run_sensitivity(read(PAIRS), kev, seed)
    for name, r in res.items():
        print(f"{name:22} AUC={r['auc']:.4f}  P@20={r['precision@20']:.3f}  rang médian={r['median_rank']:.1f}")
    log_run("A1_sensibilite", {"test_set": "CVE du parc; positives CISA KEV", "variants": list(VARIANTS),
                               "n_trials": 200, "seed": seed}, res)
