import hashlib
import json
import os
from src.runlog import log_run


def _norm_value(value):
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, (int, float)):
        return ("number", round(value, 4))
    if isinstance(value, dict):
        return ("map", tuple(sorted((str(key), _norm_value(item)) for key, item in value.items())))
    if isinstance(value, (list, tuple)):
        return ("list", tuple(_norm_value(item) for item in value))
    return (type(value).__name__, value)


def norm(rows):
    """Ignore la permutation des lignes et les alias, mais préserve colonnes et doublons."""
    normalized = []
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("Chaque ligne de résultat doit être un dictionnaire")
        normalized.append(tuple(_norm_value(value) for value in row.values()))
    return sorted(normalized, key=repr)


def validate_questions(questions):
    if not isinstance(questions, list) or len(questions) != 30:
        raise ValueError("A2 attend exactement 30 questions dans eval/questions.json")
    ids = set()
    for index, question in enumerate(questions, 1):
        if not isinstance(question, dict):
            raise ValueError(f"La question A2 numéro {index} doit être un objet")
        qid = question.get("id")
        if not isinstance(qid, str) or not qid or qid in ids:
            raise ValueError(f"Identifiant A2 absent ou dupliqué à la question {index}")
        ids.add(qid)
        if not isinstance(question.get("question"), str) or not question["question"].strip():
            raise ValueError(f"Texte de question absent pour {qid}")
        if not isinstance(question.get("reference_cypher"), str) or not question["reference_cypher"].strip():
            raise ValueError(f"Requête Cypher de référence absente pour {qid}")

    return questions

if __name__ == "__main__":
    from src.correlation import SYSTEM, answer
    from src.graph import read

    QPATH = os.getenv("A2_QUESTIONS", "eval/questions.json")
    with open(QPATH, "rb") as f:
        question_data = f.read()
    qs = validate_questions(json.loads(question_data.decode("utf-8")))

    expected = {
        q["id"]: norm(read(q["reference_cypher"]))
        for q in qs
    }

    details = []
    for q in qs:
        res = answer(q["question"])
        executed = res["error"] is None
        good = executed and norm(res["rows"]) == expected[q["id"]]
        details.append({
            "id": q["id"],
            "question": q["question"],
            "executed": executed,
            "exact": good,
            "attempts": res["attempts"],
            "cypher": res["cypher"],
            "error": res["error"],
        })
        print("OK " if good else "KO ", q["id"], q["question"])

    valid = sum(item["executed"] for item in details)
    ok = sum(item["exact"] for item in details)
    metrics = {
        "n": len(qs),
        "taux_execution": valid / len(qs),
        "exactitude": ok / len(qs),
        "par_question": details,
    }
    print(metrics)
    log_run("A2", {
        "test_set": QPATH,
        "n_questions": len(qs),
        "seed": int(os.getenv("SEED", "42")),
        "questions_sha256": hashlib.sha256(question_data).hexdigest(),
        "prompt_sha256": hashlib.sha256(SYSTEM.encode("utf-8")).hexdigest(),
        "run_type": os.getenv("A2_RUN_TYPE", "itératif sur jeu pilote"),
    }, metrics)
