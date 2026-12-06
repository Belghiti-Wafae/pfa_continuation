import json
from src.correlation import answer
from src.graph import read
def norm(rows):  # compare les valeurs, sans tenir compte de l'ordre des lignes ni des noms de colonnes
    f = lambda v: str(round(v, 4)) if isinstance(v, float) else str(v)
    return sorted(tuple(sorted(f(v) for v in r.values())) for r in rows)
if __name__ == "__main__":
    qs = json.load(open("eval/questions.json", encoding="utf-8")); ok = valid = 0
    for q in qs:
        res = answer(q["question"]); executed = res["error"] is None
        good = executed and norm(res["rows"]) == norm(read(q["reference_cypher"]))
        valid += executed; ok += good
        print("OK " if good else "KO ", q["id"], q["question"])
    print({"n": len(qs), "syntaxe_valide": valid / len(qs), "exactitude": ok / len(qs)})