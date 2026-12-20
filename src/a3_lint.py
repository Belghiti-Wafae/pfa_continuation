"""Contrôle de cohérence d'une feuille de relecture A3 remplie (ne remplace pas la relecture, la vérifie).
  python -m src.a3_lint eval/a3_review_<date>.csv
Contrôles : statuts valides, relecteur et note présents, versions citées vs versions affectées du graphe,
mention du CVSS / EPSS / ATT&CK, répartition entre relecteurs, formulations répétées."""
import csv
import json
import re
import sys
from collections import Counter

STATUSES = {"confirmed", "incorrect", "unverifiable"}
VER = re.compile(r"\b\d+(?:\.\d+)+[a-z]?\b")


def affected_versions(cves, cve_id):
    c = cves.get(cve_id)
    return sorted({k.split(":")[2] for k in c["affects"]}) if c else []


def lint(rows, cves):
    issues = []
    for r in rows:
        cve, st, notes = r["cve"], r["review_status"].strip().lower(), (r.get("notes") or "").strip()
        if st not in STATUSES:
            issues.append((cve, "ERREUR", f"statut invalide ou vide : {st!r}"))
        if not r["reviewer"].strip():
            issues.append((cve, "ERREUR", "relecteur manquant"))
        if st != "confirmed" and not notes:
            issues.append((cve, "ERREUR", "note obligatoire hors `confirmed`"))
        cited = set(VER.findall(notes))
        missing = [v for v in affected_versions(cves, cve) if v not in cited]
        if missing and notes:
            issues.append((cve, "ATTENTION", f"versions du parc affectées non citées : {', '.join(missing)}"))
        low = notes.lower()
        if notes and not any(k in low for k in ("cvss", "epss", "att&ck", "attack")):
            issues.append((cve, "INFO", "la note ne dit rien du CVSS, de l'EPSS ni d'ATT&CK"))
    reviewers = Counter(r["reviewer"].strip() for r in rows)
    if len([n for n in reviewers if n]) == 1 and len(rows) >= 10:
        issues.append(("*", "ATTENTION", f"un seul relecteur pour {len(rows)} lignes ({next(iter(reviewers))}) : la répartition à deux était prévue"))
    sentences = Counter(s.strip().lower() for r in rows for s in re.split(r"(?<=\.)\s+", r.get("notes") or "") if len(s) > 30)
    for s, n in sentences.items():
        if n >= max(5, len(rows) // 4):
            issues.append(("*", "INFO", f"formulation identique dans {n} lignes : « {s[:70]}… »"))
    return issues


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    with open(sys.argv[1], newline="", encoding="utf-8-sig") as f:
        sheet = list(csv.DictReader(f))
    cves = {c["id"]: c for c in json.load(open("data/processed/cves.json", encoding="utf-8"))}
    found = lint(sheet, cves)
    for cve, level, msg in found:
        print(f"[{level}] {cve} : {msg}")
    print(f"\n{sum(1 for i in found if i[1] == 'ERREUR')} erreur(s), {sum(1 for i in found if i[1] == 'ATTENTION')} attention(s), "
          f"{sum(1 for i in found if i[1] == 'INFO')} info(s) sur {len(sheet)} lignes")