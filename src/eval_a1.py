import json
import math
import numbers
import os
import random
import statistics

from src.runlog import log_run


def evaluate(ids, scores, pos, ks=(10, 20, 50), seed=42, trials=200):
    if not ids:
        raise ValueError("Le jeu A1 ne contient aucune CVE")
    if len(scores) != len(ids):
        raise ValueError("Chaque CVE doit avoir exactement un score")
    if len(set(ids)) != len(ids):
        raise ValueError("Les identifiants CVE du classement doivent être uniques")
    if any(not isinstance(cve, str) or not cve for cve in ids):
        raise ValueError("Chaque CVE doit avoir un identifiant non vide")
    if not ks or any(not isinstance(k, int) or isinstance(k, bool) or k <= 0 for k in ks):
        raise ValueError("Les valeurs de k doivent être des entiers strictement positifs")
    if len(set(ks)) != len(ks):
        raise ValueError("Les valeurs de k doivent être uniques")
    if not isinstance(trials, int) or isinstance(trials, bool) or trials <= 0:
        raise ValueError("Le nombre de tirages doit être un entier strictement positif")

    positive_ids = set(pos)
    unknown_positives = positive_ids.difference(ids)
    if unknown_positives:
        raise ValueError(f"Des positifs KEV sont absents du classement: {sorted(unknown_positives)}")
    positive_indices = [i for i, cve in enumerate(ids) if cve in positive_ids]
    n, npos = len(ids), len(positive_indices)
    nneg = n - npos
    if npos == 0:
        raise ValueError("Aucune CVE KEV positive dans le jeu A1; métriques non calculables")
    if nneg == 0:
        raise ValueError("Le jeu A1 ne contient aucune CVE négative; AUC non calculable")

    numeric_scores = []
    for score in scores:
        if score is None:
            numeric_scores.append(None)
        elif isinstance(score, numbers.Real) and not isinstance(score, bool) and math.isfinite(score):
            numeric_scores.append(float(score))
        else:
            raise ValueError("Les scores doivent être des nombres finis ou None pour CVSS manquant")

    rng = random.Random(seed)
    trial_metrics = {f"precision@{k}": [] for k in ks}
    trial_metrics.update({f"recall@{k}": [] for k in ks})
    trial_metrics.update({"mean_rank": [], "median_rank": [], "auc": []})
    for _ in range(trials):
        order = sorted(
            range(n),
            key=lambda i: (
                -(numeric_scores[i] if numeric_scores[i] is not None else -math.inf),
                rng.random(),
            ),
        )
        ranks = [0] * n
        for pos_, i in enumerate(order, 1): ranks[i] = pos_
        positive_ranks = sorted(ranks[i] for i in positive_indices)
        for k in ks:
            hits = sum(rank <= k for rank in positive_ranks)
            denominator = min(k, n)
            trial_metrics[f"precision@{k}"].append(hits / denominator)
            trial_metrics[f"recall@{k}"].append(hits / npos)
        trial_metrics["mean_rank"].append(statistics.mean(positive_ranks))
        trial_metrics["median_rank"].append(statistics.median(positive_ranks))
        trial_metrics["auc"].append(
            1 - (sum(positive_ranks) - npos * (npos + 1) / 2) / (npos * nneg)
        )

    out = {}
    for metric, values in trial_metrics.items():
        out[metric] = statistics.mean(values)
        out[f"{metric}_std"] = statistics.pstdev(values)
    out.update(n=n, n_kev=npos)
    return out


def compare_to_cvss(results):
    baseline = results["CVSS seul (baseline)"]
    proposed = results["Score F6"]
    delta_auc = proposed["auc"] - baseline["auc"]
    delta_precision_20 = proposed["precision@20"] - baseline["precision@20"]
    return {
        "delta_auc_f6_moins_cvss": delta_auc,
        "delta_precision@20_f6_moins_cvss": delta_precision_20,
        "critere_succes": delta_auc > 0 and delta_precision_20 > 0,
    }


if __name__ == "__main__":
    from src.graph import read
    from src.scoring import PAIRS, aggregate

    per = aggregate(read(PAIRS)); ids = sorted(per)
    kev_path = "data/raw/kev.json"
    if not os.path.isfile(kev_path):
        raise FileNotFoundError(f"Fichier KEV absent: {kev_path}; exécuter la collecte avant A1")
    with open(kev_path, encoding="utf-8") as f:
        kev_data = json.load(f)
    if not isinstance(kev_data, dict):
        raise ValueError(f"Format KEV invalide dans {kev_path}: objet racine attendu")
    if not isinstance(kev_data.get("dateReleased"), str) or not kev_data["dateReleased"]:
        raise ValueError(f"Date de publication KEV absente ou invalide dans {kev_path}")
    vulnerabilities = kev_data.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise ValueError(f"Format KEV invalide dans {kev_path}: champ 'vulnerabilities' absent")
    if any(not isinstance(item, dict) or not isinstance(item.get("cveID"), str) for item in vulnerabilities):
        raise ValueError(f"Format KEV invalide dans {kev_path}: cveID manquant ou invalide")

    processed_path = "data/processed/cves.json"
    if not os.path.isfile(processed_path):
        raise FileNotFoundError(f"Fichier préparé absent: {processed_path}; exécuter la préparation avant A1")
    with open(processed_path, encoding="utf-8") as f:
        processed_cves = json.load(f)
    if not isinstance(processed_cves, list) or any(not isinstance(cve, dict) for cve in processed_cves):
        raise ValueError(f"Format invalide dans {processed_path}: liste d'objets CVE attendue")
    epss_dates = sorted({cve.get("epss_date") for cve in processed_cves if cve.get("epss_date")})
    processed_ids = {cve.get("id") for cve in processed_cves if isinstance(cve.get("id"), str)}
    if not set(ids).issubset(processed_ids):
        raise ValueError("Le graphe contient des CVE absentes de data/processed/cves.json; reconstruire le graphe")
    if not epss_dates:
        raise ValueError(f"Aucune date EPSS disponible dans {processed_path}")

    kev = {item["cveID"] for item in vulnerabilities}
    pos = {c for c in ids if c in kev}
    methods = {"CVSS seul (baseline)": [per[c]["cvss"] for c in ids],
               "EPSS seul": [per[c]["epss"] or 0 for c in ids],
               "Score F6": [per[c]["score"] for c in ids]}
    seed = int(os.getenv("SEED", "42"))
    results = {name: evaluate(ids, scores, pos, seed=seed, trials=200) for name, scores in methods.items()}
    comparison = compare_to_cvss(results)
    for name, metrics in results.items():
        print(name, {
            key: round(value, 4) if isinstance(value, float) else value
            for key, value in metrics.items()
        })
    print("Comparaison F6 vs CVSS", comparison)
    results["Comparaison F6 vs CVSS"] = comparison

    log_run("A1", {
        "test_set": "CVE affectant les logiciels de l'inventaire; positives CISA KEV",
        "n_trials": 200,
        "ks": [10, 20, 50],
        "seed": seed,
        "n_cve": len(ids),
        "n_kev": len(pos),
        "kev_date": kev_data.get("dateReleased"),
        "epss_dates": epss_dates,
    }, results)
