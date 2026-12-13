"""A3 : contrôle des citations et feuille de revue humaine des sources du bulletin."""
import argparse
import csv
import hashlib
import json
import math
import os
import random
import re
from datetime import datetime, timezone

from src.runlog import log_run

REVIEW_STATUSES = {"confirmed", "incorrect", "unverifiable"}
REVIEW_FIELDS = [
    "run_id", "sample_order", "rank", "cve", "automatic_verdict", "failed_checks",
    "score", "cvss", "epss", "assets", "nvd_url", "epss_url", "attack_urls",
    "review_status", "reviewer", "notes",
]


def parse_bulletin(markdown):
    headings = list(re.finditer(
        r"(?m)^##\s+(\d+)\.\s+(CVE-\d{4}-\d+)\s+-\s+([\d.]+)/100\s*$",
        markdown,
    ))
    recommendations = []
    for index, heading in enumerate(headings):
        end = headings[index + 1].start() if index + 1 < len(headings) else len(markdown)
        section = markdown[heading.end():end]
        score_match = re.search(r"(?m)^- CVSS ([^|]+) \| EPSS ([\d.]+) %\s*$", section)
        assets_match = re.search(r"(?m)^- Actifs\s*:\s*(.*)$", section)
        justification_match = re.search(r"(?m)^\*\*Justification\.\*\*\s*(.*)$", section)
        analysis_match = re.search(r"(?m)^\*\*Analyse[^*]*\*\*\s*(.*)$", section)
        sources_match = re.search(r"(?m)^\*\*Sources\*\*\s*:\s*(.*)$", section)
        links = re.findall(r"\[([^\]]+)\]\(([^)]+)\)", sources_match.group(1)) if sources_match else []
        recommendations.append({
            "rank": int(heading.group(1)),
            "cve": heading.group(2),
            "score": float(heading.group(3)),
            "cvss": _number(score_match.group(1)) if score_match else None,
            "epss_percent": float(score_match.group(2)) if score_match else None,
            "assets": (
                [asset.strip() for asset in assets_match.group(1).split(",") if asset.strip()]
                if assets_match else None
            ),
            "justification": justification_match.group(1).strip() if justification_match else None,
            "analysis": analysis_match.group(1).strip() if analysis_match else None,
            "links": links,
        })
    return recommendations


def _number(value):
    value = value.strip()
    if value.lower() in {"none", "null", ""}:
        return None
    try:
        return float(value)
    except ValueError:
        return None


def _expected_links(fact):
    cve = fact["cve"]
    links = [
        ("NVD", f"https://nvd.nist.gov/vuln/detail/{cve}"),
        ("EPSS", f"https://api.first.org/data/v1/epss?cve={cve}"),
    ]
    links.extend(
        (f"ATT&CK {technique['id']}", technique["url"])
        for technique in fact.get("techs", [])
        if technique.get("id")
    )
    return links


def _close(actual, expected, tolerance):
    if expected is None:
        return actual is None
    return actual is not None and math.isclose(actual, expected, abs_tol=tolerance, rel_tol=0)


def _analysis_ok(text, fact):
    """L'analyse rédigée par le LLM ne doit contenir aucun nombre absent des faits (hors identifiants CVE/ATT&CK)."""
    if not text:
        return True
    text = re.sub(r"CVE-\d{4}-\d+|T\d{4}(\.\d{3})?", "", text)
    allowed = [fact["score"], fact["cvss"] or 0, fact["epss"], fact["epss"] * 100, fact.get("pct") or 0,
               (fact.get("pct") or 0) * 100, fact["n_assets"], 100, 5]
    for asset in fact["assets"]:
        allowed += [asset["criticality"], asset.get("score", 0)]
    numbers = [float(x.replace(",", ".")) for x in re.findall(r"\d+(?:[.,]\d+)?", text)]
    return all(any(abs(n - a) <= max(0.06, 0.006 * abs(a)) for a in allowed) for n in numbers)


def _justification_matches(text, fact):
    if not text or not fact.get("assets"):
        return False
    match = re.fullmatch(
        r"Score ([\d.]+)/100 : CVSS ([^,]+), EPSS ([\d.]+) %, "
        r"(\d+) actif\(s\) concerné\(s\), dont (.+?) \(criticité (\d+)/5, ([^)]+)\)\.",
        text,
    )
    if not match:
        return False
    first_asset = fact["assets"][0]
    return (
        _close(float(match.group(1)), fact["score"], 0.0051)
        and _close(_number(match.group(2)), fact["cvss"], 0.0001)
        and _close(float(match.group(3)), fact["epss"] * 100, 0.051)
        and int(match.group(4)) == fact["n_assets"]
        and match.group(5) == first_asset["hostname"]
        and int(match.group(6)) == first_asset["criticality"]
        and match.group(7) == first_asset["exposure"]
    )


def evaluate_a3(markdown, facts, seed=42, top_n=50, sample_size=30):
    if top_n < sample_size:
        raise ValueError("A3 exige au moins autant de recommandations que la taille de l'échantillon")
    recommendations = parse_bulletin(markdown)
    if len(recommendations) < top_n:
        raise ValueError(f"A3 attend au moins {top_n} recommandations dans le bulletin")

    recommendations = sorted(recommendations, key=lambda item: item["rank"])[:top_n]
    if [item["rank"] for item in recommendations] != list(range(1, top_n + 1)):
        raise ValueError(f"Les {top_n} recommandations doivent avoir des rangs uniques de 1 à {top_n}")
    fact_by_rank = {item["rank"]: item for item in facts}
    if len(fact_by_rank) < top_n or any(rank not in fact_by_rank for rank in range(1, top_n + 1)):
        raise ValueError(f"A3 attend les faits du graphe pour les rangs 1 à {top_n}")

    selected = random.Random(seed).sample(recommendations, sample_size)
    details = []
    for order, recommendation in enumerate(selected, 1):
        fact = fact_by_rank[recommendation["rank"]]
        checks = {
            "cve_matches": recommendation["cve"] == fact["cve"],
            "score_matches": _close(recommendation["score"], fact["score"], 0.0051),
            "cvss_matches": _close(recommendation["cvss"], fact["cvss"], 0.0001),
            "epss_matches": _close(recommendation["epss_percent"], fact["epss"] * 100, 0.051),
            "assets_match": recommendation["assets"] == [
                asset["hostname"] for asset in fact["assets"][:5]
            ],
            "justification_matches": _justification_matches(recommendation["justification"], fact),
            "analysis_numbers": _analysis_ok(recommendation.get("analysis"), fact),
            "sources_match": recommendation["links"] == _expected_links(fact),
        }
        failed_checks = [name for name, passed in checks.items() if not passed]
        details.append({
            "sample_order": order,
            "rank": recommendation["rank"],
            "cve": recommendation["cve"],
            "automatic_verdict": "conform" if not failed_checks else "non_conform",
            "checks": checks,
            "failed_checks": failed_checks,
            "score": fact["score"],
            "cvss": fact["cvss"],
            "epss": fact["epss"],
            "assets": [asset["hostname"] for asset in fact["assets"][:5]],
            "links": _expected_links(fact),
        })

    conforming = sum(item["automatic_verdict"] == "conform" for item in details)
    return {
        "seed": seed,
        "n_candidates": top_n,
        "n": sample_size,
        "n_auto_conform": conforming,
        "taux_sources_auto_conformes": conforming / sample_size,
        "par_recommandation": details,
    }


def write_review_sheet(path, run_id, details):
    with open(path, "w", newline="", encoding="utf-8-sig") as file:
        writer = csv.DictWriter(file, fieldnames=REVIEW_FIELDS)
        writer.writeheader()
        for item in details:
            links = item["links"]
            writer.writerow({
                "run_id": run_id,
                "sample_order": item["sample_order"],
                "rank": item["rank"],
                "cve": item["cve"],
                "automatic_verdict": item["automatic_verdict"],
                "failed_checks": ";".join(item["failed_checks"]),
                "score": item["score"],
                "cvss": item["cvss"],
                "epss": item["epss"],
                "assets": json.dumps(item["assets"], ensure_ascii=False),
                "nvd_url": next(url for label, url in links if label == "NVD"),
                "epss_url": next(url for label, url in links if label == "EPSS"),
                "attack_urls": json.dumps(
                    [{"label": label, "url": url} for label, url in links if label.startswith("ATT&CK ")],
                    ensure_ascii=False,
                ),
                "review_status": "",
                "reviewer": "",
                "notes": "",
            })


def finalize_review(path):
    with open(path, newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)
        if reader.fieldnames != REVIEW_FIELDS:
            raise ValueError(f"En-tête de feuille A3 invalide : {reader.fieldnames}")
        rows = list(reader)
    if len(rows) != 30:
        raise ValueError("La revue A3 doit contenir exactement 30 recommandations")

    seen = set()
    for row in rows:
        cve = row["cve"]
        if not cve or cve in seen:
            raise ValueError("Identifiant CVE absent ou dupliqué dans la revue A3")
        seen.add(cve)
        status = row["review_status"].strip().lower()
        if status not in REVIEW_STATUSES:
            raise ValueError(
                f"Statut de revue invalide pour {cve}; valeurs autorisées : "
                f"{', '.join(sorted(REVIEW_STATUSES))}"
            )
        if not row["reviewer"].strip():
            raise ValueError(f"Relecteur manquant pour {cve}")
        if status != "confirmed" and not row["notes"].strip():
            raise ValueError(f"Ajouter une note pour le statut {status} de {cve}")

    counts = {status: sum(row["review_status"].strip().lower() == status for row in rows)
              for status in sorted(REVIEW_STATUSES)}
    metrics = {
        "n": len(rows),
        "n_confirmed": counts["confirmed"],
        "n_incorrect": counts["incorrect"],
        "n_unverifiable": counts["unverifiable"],
        "taux_sources_confirmees": counts["confirmed"] / len(rows),
        "par_recommandation": [
            {"rank": int(row["rank"]), "cve": row["cve"],
             "review_status": row["review_status"].strip().lower(),
             "automatic_verdict": row["automatic_verdict"]}
            for row in rows
        ],
    }
    return log_run("A3", {
        "test_set": path,
        "n_recommendations": len(rows),
        "seed": 42,
        "run_type": "revue humaine finalisée",
        "source_run_id": rows[0]["run_id"],
    }, metrics)


def run_a3(seed=42, top_n=50, sample_size=30):
    from src.writer import facts as build_facts, render_bulletin

    facts = build_facts(top_n)
    markdown = render_bulletin(top_n, facts, with_analysis=os.getenv("A3_WITH_ANALYSIS") == "1")
    result = evaluate_a3(markdown, facts, seed=seed, top_n=top_n, sample_size=sample_size)
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    review_path = f"eval/a3_review_{run_id}.csv"
    if os.path.exists(review_path):
        raise FileExistsError(f"La feuille de revue existe déjà : {review_path}")
    write_review_sheet(review_path, run_id, result["par_recommandation"])

    log_run("A3", {
        "test_set": "50 recommandations du bulletin générées depuis le graphe",
        "n_candidates": top_n,
        "n_recommendations": sample_size,
        "seed": seed,
        "bulletin_sha256": hashlib.sha256(markdown.encode("utf-8")).hexdigest(),
        "review_sheet": review_path,
        "run_type": "contrôle automatique préalable à la revue humaine",
    }, {
        "n": result["n"],
        "n_candidates": result["n_candidates"],
        "n_auto_conform": result["n_auto_conform"],
        "taux_sources_auto_conformes": result["taux_sources_auto_conformes"],
        "par_recommandation": result["par_recommandation"],
    })
    print(f"Contrôle automatique A3 : {result['n_auto_conform']}/{result['n']} conformes")
    print(f"Compléter la revue humaine dans : {review_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Évaluation A3 des sources du bulletin")
    parser.add_argument(
        "--finalize-review",
        metavar="CSV",
        help="Valider et journaliser le taux après avoir complété la feuille de revue humaine",
    )
    args = parser.parse_args()
    if args.finalize_review:
        record = finalize_review(args.finalize_review)
        print("Revue humaine A3 journalisée :", record["metrics"]["taux_sources_confirmees"])
    else:
        run_a3()
