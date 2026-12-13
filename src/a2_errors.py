"""Analyse d'erreurs A2 : rejoue référence et requête générée, classe chaque échec, écrit docs/analyse_erreurs_A2.md.
Usage : python -m src.a2_errors [--run runs/<A2>.json] [--questions eval/questions.json]  (nécessite Neo4j)"""
import argparse
import glob
import json
from pathlib import Path

from src.eval_a2 import norm


def _rows(rows):
    return [tuple(r.values()) for r in rows]


def classify(gen_rows, ref_rows, error=None):
    if error:
        return "erreur_execution", "la requête générée a échoué après les essais"
    g, r = _rows(gen_rows), _rows(ref_rows)
    if not g and r:
        return "resultat_vide", "la requête ne renvoie aucune ligne alors que la référence en renvoie"
    if len(r) == 1 and len(r[0]) == 1 and isinstance(r[0][0], (int, float)) and len(g) > 1:
        return "liste_au_lieu_d_un_comptage", "la question demande un nombre, la requête renvoie des lignes"
    if g and r and len(g[0]) != len(r[0]):
        return ("colonnes_en_trop" if len(g[0]) > len(r[0]) else "colonnes_manquantes",
                f"{len(g[0])} colonnes générées contre {len(r[0])} attendues (énoncé ambigu ?)")
    if len(g) != len(r):
        return "nombre_de_lignes_different", f"{len(g)} lignes générées contre {len(r)} attendues (filtre ou DISTINCT ?)"
    return "valeurs_differentes", "même forme, valeurs différentes (égalités non départagées, mauvaise propriété ?)"


def analyse(details, questions, read):
    ref = {q["id"]: q for q in questions}
    out = []
    for d in details:
        if d.get("exact"):
            continue
        q = ref[d["id"]]
        try:
            ref_rows = read(q["reference_cypher"])
        except Exception as e:  # référence cassée : à corriger avant toute interprétation
            out.append({"id": d["id"], "categorie": "reference_invalide", "detail": str(e)[:120], "question": q["question"],
                        "cypher": d.get("cypher") or "", "reference": q["reference_cypher"]})
            continue
        try:
            gen_rows = read(d["cypher"]) if d.get("cypher") and not d.get("error") else []
        except Exception as e:
            out.append({"id": d["id"], "categorie": "erreur_execution", "detail": str(e)[:120], "question": q["question"],
                        "cypher": d["cypher"], "reference": q["reference_cypher"]})
            continue
        cat, detail = classify(gen_rows, ref_rows, d.get("error"))
        if cat == "valeurs_differentes" and norm(gen_rows) == norm(ref_rows):
            cat, detail = "faux_negatif_de_comparaison", "résultats identiques : vérifier la normalisation"
        out.append({"id": d["id"], "categorie": cat, "detail": detail, "question": q["question"],
                    "cypher": d["cypher"], "reference": q["reference_cypher"]})
    return out


def render(items, run_name):
    L = [f"# Analyse d'erreurs A2 ({run_name})", "", f"{len(items)} échecs analysés.", "",
         "| Id | Catégorie | Détail |", "|---|---|---|"]
    L += [f"| {i['id']} | {i['categorie']} | {i['detail']} |" for i in items]
    for i in items:
        L += ["", f"### {i['id']} : {i['question']}", "", "Générée :", "```cypher", i["cypher"], "```",
              "Référence :", "```cypher", i["reference"], "```"]
    return "\n".join(L)


if __name__ == "__main__":
    from src.graph import read
    p = argparse.ArgumentParser()
    p.add_argument("--run")
    p.add_argument("--questions", default="eval/questions.json")
    a = p.parse_args()
    run = a.run or sorted(glob.glob("runs/*_A2.json"))[-1]
    details = json.load(open(run, encoding="utf-8"))["metrics"]["par_question"]
    questions = json.load(open(a.questions, encoding="utf-8"))
    text = render(analyse(details, questions, read), Path(run).name)
    Path("docs").mkdir(exist_ok=True)
    Path("docs/analyse_erreurs_A2.md").write_text(text, encoding="utf-8")
    print(text[:2500])
