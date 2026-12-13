"""Génère docs/resultats.md à partir de eval/runs_log.csv (tableaux A1, sensibilité, A2, A3).
Usage : python -m src.report_results"""
import csv
import json
from collections import OrderedDict
from pathlib import Path

LOG = "eval/runs_log.csv"
OUT = "docs/resultats.md"


def _val(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return v


def load_runs(path=LOG):
    """Une exécution = lignes du CSV partageant (date, kind). Retourne une liste triée par date."""
    runs = OrderedDict()
    if not Path(path).exists():
        return []
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            try:
                remark = json.loads(row.get("remarque") or "{}")
            except json.JSONDecodeError:
                remark = {}
            kind = remark.get("kind", "?")
            n = 0
            while True:  # deux runs de même type dans la même seconde : la métrique qui se répète ouvre un nouveau run
                key = (row["date"], kind, n)
                run = runs.get(key)
                if run is None or row["metrique"] not in run["metrics"]:
                    break
                n += 1
            run = runs.setdefault(key, {"date": row["date"], "kind": kind, "commit": row.get("commit"),
                                        "model": f"{row.get('modele')}:{row.get('version')}",
                                        "dirty": bool(remark.get("git_dirty")),
                                        "params": remark.get("params", {}), "metrics": {}})
            run["metrics"][row["metrique"]] = _val(row["valeur"])
    return sorted(runs.values(), key=lambda r: r["date"])


def _by_group(metrics, wanted):
    """{'Méthode.metrique': v} -> {'Méthode': {'metrique': v}} pour les métriques voulues."""
    out = OrderedDict()
    for name, v in metrics.items():
        if "." not in name:
            continue
        group, metric = name.rsplit(".", 1)
        if metric in wanted:
            out.setdefault(group, {})[metric] = v
    return out


def _fmt(v, nd=3):
    return f"{v:.{nd}f}" if isinstance(v, float) else ("n/a" if v is None else str(v))


def _flag(run):
    return " (arbre non propre)" if run["dirty"] else ""


def render(runs):
    L = ["# Résultats (généré par `python -m src.report_results`)", "",
         "Source unique : `eval/runs_log.csv`. Ne pas modifier ce fichier à la main.", ""]
    a1 = [r for r in runs if r["kind"] == "A1"]
    if a1:
        r = a1[-1]
        p = r["params"]
        L += [f"## A1 : classement vs CVSS ({r['date']}, commit {str(r['commit'])[:7]}{_flag(r)})", "",
              f"{p.get('n_cve', '?')} CVE du parc, {p.get('n_kev', '?')} dans KEV, {p.get('n_trials', '?')} tirages "
              f"(graine {p.get('seed', '?')}). KEV : {p.get('kev_date', '?')} ; EPSS : {p.get('epss_dates', '?')}.", "",
              "| Méthode | AUC | Précision@10 | @20 | @50 | Rang médian KEV |", "|---|---|---|---|---|---|"]
        for g, m in _by_group(r["metrics"], {"auc", "precision@10", "precision@20", "precision@50", "median_rank"}).items():
            if "auc" in m:
                L.append(f"| {g} | {_fmt(m.get('auc'), 4)} | {_fmt(m.get('precision@10'))} | {_fmt(m.get('precision@20'))} "
                         f"| {_fmt(m.get('precision@50'))} | {_fmt(m.get('median_rank'), 1)} |")
        crit = r["metrics"].get("Comparaison F6 vs CVSS.critere_succes")
        if crit is not None:
            L += ["", f"Critère de succès du protocole (F6 > CVSS sur AUC et précision@20) : **{crit}**."]
        L.append("")
    sens = [r for r in runs if r["kind"] == "A1_sensibilite"]
    if sens:
        r = sens[-1]
        L += [f"## Sensibilité des poids de F6 ({r['date']}{_flag(r)})", "",
              "| Variante | AUC | Précision@20 | Rang médian KEV |", "|---|---|---|---|"]
        for g, m in _by_group(r["metrics"], {"auc", "precision@20", "median_rank"}).items():
            L.append(f"| {g} | {_fmt(m.get('auc'), 4)} | {_fmt(m.get('precision@20'))} | {_fmt(m.get('median_rank'), 1)} |")
        L.append("")
    a2 = [r for r in runs if r["kind"] == "A2"]
    if a2:
        L += ["## A2 : requêtes Cypher", "", "| Date | Modèle | Type de run | Jeu | Exécutées | Exactes | Arbre |", "|---|---|---|---|---|---|---|"]
        for r in a2:
            m = r["metrics"]
            L.append(f"| {r['date']} | {r['model']} | {r['params'].get('run_type', 'non renseigné')} | "
                     f"{r['params'].get('test_set', '?')} | {_fmt(m.get('taux_execution'))} | {_fmt(m.get('exactitude'))} | "
                     f"{'non propre' if r['dirty'] else 'propre'} |")
        final = [r for r in a2 if r["params"].get("run_type") == "final_jeu_neuf"]
        L += ["", "Mesure finale (jeu neuf) : " + (f"**{_fmt(final[-1]['metrics'].get('exactitude'))}** exactes." if final else
                                                  "**pas encore réalisée**.") + " Les runs « itératif sur jeu pilote » ne sont pas des mesures indépendantes.", ""]
    a3 = [r for r in runs if r["kind"] == "A3"]
    if a3:
        L += ["## A3 : sources du bulletin", ""]
        human = [r for r in a3 if "taux_sources_confirmees" in r["metrics"]]
        auto = [r for r in a3 if "taux_sources_auto_conformes" in r["metrics"]]
        if auto:
            m = auto[-1]["metrics"]
            L.append(f"- Pré-contrôle automatique ({auto[-1]['date']}) : {_fmt(m.get('n_auto_conform'), 0)}/{_fmt(m.get('n'), 0)} "
                     f"conformes. Il ne prouve pas que les sources soutiennent les affirmations.")
        if human:
            m = human[-1]["metrics"]
            L.append(f"- **Relecture humaine** ({human[-1]['date']}) : {_fmt(m.get('n_confirmed'), 0)} confirmées, "
                     f"{_fmt(m.get('n_incorrect'), 0)} incorrectes, {_fmt(m.get('n_unverifiable'), 0)} non vérifiables "
                     f"=> taux confirmé **{_fmt(m.get('taux_sources_confirmees'))}**.")
        else:
            L.append("- **Relecture humaine : pas encore finalisée** (aucun taux A3 final).")
        L.append("")
    if not runs:
        L.append("Aucune exécution enregistrée.")
    return "\n".join(L)


def main(path=LOG, out=OUT):
    text = render(load_runs(path))
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(text, encoding="utf-8")
    return text


if __name__ == "__main__":
    print(main())
