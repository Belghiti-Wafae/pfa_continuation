"""Répartit la feuille de relecture A3 entre relecteurs puis fusionne les réponses.
  python -m src.a3_split split eval/a3_review_<date>.csv "Wafae Belghiti" "Khadija Malki"
  python -m src.a3_split merge eval/a3_review_<date>.csv eval/a3_review_<date>_wafae-belghiti.csv ..."""
import csv
import re
import sys
from pathlib import Path

from src.eval_a3 import REVIEW_FIELDS


def _read(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


def _write(path, rows):
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=REVIEW_FIELDS)
        w.writeheader()
        w.writerows(rows)


def _slug(name):
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def split(sheet, reviewers):
    rows = _read(sheet)
    paths = []
    for i, name in enumerate(reviewers):
        part = [{**r, "reviewer": name} for k, r in enumerate(rows) if k % len(reviewers) == i]
        p = Path(sheet).with_name(f"{Path(sheet).stem}_{_slug(name)}.csv")
        _write(p, part)
        paths.append(str(p))
    return paths


def merge(sheet, parts):
    rows = _read(sheet)
    by_cve = {r["cve"]: r for r in rows}
    for part in parts:
        for r in _read(part):
            if r["review_status"].strip():
                tgt = by_cve[r["cve"]]
                for k in ("review_status", "reviewer", "notes"):
                    tgt[k] = r[k]
    _write(sheet, rows)
    return sum(1 for r in rows if not r["review_status"].strip())


if __name__ == "__main__":
    if len(sys.argv) < 4 or sys.argv[1] not in ("split", "merge"):
        sys.exit(__doc__)
    if sys.argv[1] == "split":
        print("\n".join(split(sys.argv[2], sys.argv[3:])))
    else:
        left = merge(sys.argv[2], sys.argv[3:])
        print(f"{left} recommandation(s) encore sans statut" if left else "Toutes les lignes ont un statut : lancer --finalize-review")
