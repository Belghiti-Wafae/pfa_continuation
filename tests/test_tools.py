import csv
import hashlib
import json
import subprocess

import src.a3_split as a3_split
import src.check_all as check_all
import src.eval_a3 as eval_a3
from src import a2_errors, report_results
from src.runlog import log_run

ROOT = check_all.ROOT


def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=cwd, check=True, capture_output=True)


def _last_dirty(path):
    rows = list(csv.DictReader(open(path, encoding="utf-8")))
    return json.loads(rows[-1]["remarque"])["git_dirty"]


def test_runlog_dirty_ignores_own_outputs_but_not_code_changes(tmp_path, monkeypatch):
    _git(tmp_path, "init", "-q")
    (tmp_path / "code.py").write_text("x = 1\n")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-qm", "init")
    monkeypatch.chdir(tmp_path)
    log_run("A1", {"test_set": "t"}, {"m": {"auc": 0.9}})
    log_run("A1", {"test_set": "t"}, {"m": {"auc": 0.9}})       # le 1er run a créé eval/runs_log.csv
    assert _last_dirty("eval/runs_log.csv") is False
    (tmp_path / "code.py").write_text("x = 2\n")
    log_run("A1", {"test_set": "t"}, {"m": {"auc": 0.9}})
    assert _last_dirty("eval/runs_log.csv") is True


def test_report_results_builds_every_table(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    a1 = {n: {"auc": a, "precision@10": p, "precision@20": p, "precision@50": p, "median_rank": 9.0}
          for n, a, p in (("CVSS seul (baseline)", 0.9, 0.2), ("EPSS seul", 0.99, 0.7), ("Score F6", 0.97, 0.4))}
    a1["Comparaison F6 vs CVSS"] = {"critere_succes": True}
    log_run("A1", {"n_cve": 100, "n_kev": 5, "n_trials": 200, "seed": 42}, a1)
    log_run("A1_sensibilite", {}, {"sans criticité": {"auc": 0.98, "precision@20": 0.5, "median_rank": 8.0, "weights": {"cvss": 0.4}}})
    log_run("A2", {"test_set": "eval/questions.json", "run_type": "itératif sur jeu pilote"}, {"taux_execution": 1.0, "exactitude": 0.8})
    log_run("A2", {"test_set": "eval/questions_test.json", "run_type": "final_jeu_neuf"}, {"taux_execution": 1.0, "exactitude": 0.7})
    log_run("A3", {"test_set": "x"}, {"n": 30, "n_auto_conform": 30, "taux_sources_auto_conformes": 1.0})
    log_run("A3", {"test_set": "y"}, {"n": 30, "n_confirmed": 27, "n_incorrect": 1, "n_unverifiable": 2, "taux_sources_confirmees": 0.9})
    text = report_results.main("eval/runs_log.csv", "docs/resultats.md")
    assert "| Score F6 | 0.9700" in text and "| sans criticité |" in text
    assert "Mesure finale (jeu neuf) : **0.700**" in text
    assert "taux confirmé **0.900**" in text and (tmp_path / "docs/resultats.md").exists()


def test_report_without_final_or_human_review_says_so(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    log_run("A2", {"run_type": "itératif sur jeu pilote"}, {"taux_execution": 1.0, "exactitude": 0.8})
    log_run("A3", {}, {"n": 30, "n_auto_conform": 30, "taux_sources_auto_conformes": 1.0})
    text = report_results.render(report_results.load_runs("eval/runs_log.csv"))
    assert "pas encore réalisée" in text and "pas encore finalisée" in text


def test_check_secrets_flags_planted_key_and_tracked_env(tmp_path):
    (tmp_path / ".gitignore").write_text(".env\n")
    (tmp_path / "ok.py").write_text("print('hello')\n")
    assert check_all.check_secrets(tmp_path)[0] == check_all.PASS
    (tmp_path / "leak.py").write_text("KEY = '" + "gsk_" + "a" * 30 + "'\n")
    status, detail = check_all.check_secrets(tmp_path)
    assert status == check_all.FAIL and "leak.py" in detail
    (tmp_path / ".gitignore").write_text("")
    assert "gitignore" in check_all.check_secrets(tmp_path)[1]


def test_check_kev_isolation_detects_leak(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src/scoring.py").write_text("from src.collect.kev import kev_ids\n")
    assert check_all.check_kev_isolation(tmp_path)[0] == check_all.FAIL
    (tmp_path / "src/scoring.py").write_text("# score sans signal d'exploitation externe\n")
    assert check_all.check_kev_isolation(tmp_path)[0] == check_all.PASS


def test_check_placeholders_is_warn_then_fail_in_strict_mode(tmp_path):
    (tmp_path / "README.md").write_text("| [Nom Prénom] | Chef |\n")
    assert check_all.check_placeholders(tmp_path, False)[0] == check_all.WARN
    assert check_all.check_placeholders(tmp_path, True)[0] == check_all.FAIL


def test_repo_data_and_docker_checks_pass_on_this_repo():
    assert check_all.check_data(ROOT)[0] == check_all.PASS
    assert check_all.check_docker(ROOT) == (check_all.PASS, "Dockerfile, compose et .env.example cohérents")
    assert check_all.check_kev_isolation(ROOT)[0] == check_all.PASS


def test_check_runs_detects_prompt_changed_after_final_measure(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    from src.correlation import SYSTEM
    now = hashlib.sha256(SYSTEM.encode("utf-8")).hexdigest()
    (tmp_path / "eval").mkdir()
    (tmp_path / "eval/questions_test.json").write_text("[]")
    qsha = hashlib.sha256(b"[]").hexdigest()
    for kind in ("A1", "A3"):
        log_run(kind, {}, {"x": 1.0})
    log_run("A2", {"run_type": "final_jeu_neuf", "prompt_sha256": "autre", "questions_sha256": qsha}, {"exactitude": 0.7})
    res = check_all.check_runs(tmp_path, strict=False)
    assert any(s == check_all.FAIL and "prompt a changé" in d for s, d in res)
    log_run("A2", {"run_type": "final_jeu_neuf", "prompt_sha256": now, "questions_sha256": qsha}, {"exactitude": 0.7})
    res = check_all.check_runs(tmp_path, strict=False)
    assert not any(s == check_all.FAIL for s, d in res)


def test_a2_error_classification():
    c = a2_errors.classify
    assert c([{"a": 1}, {"a": 2}], [{"n": 5}])[0] == "liste_au_lieu_d_un_comptage"
    assert c([{"id": "x", "epss": 1, "cvss": 9}], [{"id": "x", "epss": 1}])[0] == "colonnes_en_trop"
    assert c([], [{"id": "x"}])[0] == "resultat_vide"
    assert c([{"id": "x"}], [{"id": "x"}, {"id": "y"}])[0] == "nombre_de_lignes_different"
    assert c([{"id": "x"}], [{"id": "y"}])[0] == "valeurs_differentes"
    assert c([], [], "boom")[0] == "erreur_execution"


def test_a2_analyse_runs_both_queries_and_skips_exact_ones():
    data = {"REF1": [{"n": 3}], "GEN1": [{"a": 1}, {"a": 2}], "REF2": [{"id": "x"}]}
    qs = [{"id": "Q1", "question": "Combien ?", "reference_cypher": "REF1"},
          {"id": "Q2", "question": "Quoi ?", "reference_cypher": "REF2"}]
    details = [{"id": "Q1", "exact": False, "cypher": "GEN1", "error": None},
               {"id": "Q2", "exact": True, "cypher": "REF2", "error": None}]
    out = a2_errors.analyse(details, qs, lambda cypher: data[cypher])
    assert [o["id"] for o in out] == ["Q1"] and out[0]["categorie"] == "liste_au_lieu_d_un_comptage"
    assert "Q1" in a2_errors.render(out, "run.json")


def test_a3_split_and_merge_round_trip(tmp_path):
    facts = [{"sample_order": i, "rank": i, "cve": f"CVE-2026-{i:06d}", "automatic_verdict": "conform", "failed_checks": [],
              "score": 1.0, "cvss": 9.0, "epss": 0.5, "assets": ["h"],
              "links": [("NVD", "https://nvd.nist.gov/vuln/detail/x"), ("EPSS", "https://api.first.org/data/v1/epss?cve=x")]}
             for i in range(1, 31)]
    sheet = tmp_path / "a3_review_x.csv"
    eval_a3.write_review_sheet(str(sheet), "run", facts)
    parts = a3_split.split(str(sheet), ["Ada L", "Bob K"])
    assert len(parts) == 2 and all(len(a3_split._read(p)) == 15 for p in parts)
    for p in parts:
        rows = a3_split._read(p)
        for r in rows:
            r["review_status"] = "confirmed"
        a3_split._write(p, rows)
    assert a3_split.merge(str(sheet), parts) == 0
    rows = a3_split._read(str(sheet))
    assert all(r["review_status"] == "confirmed" and r["reviewer"] in ("Ada L", "Bob K") for r in rows)


def test_check_secrets_flags_plain_assignment_but_not_documented_examples(tmp_path):
    (tmp_path / ".gitignore").write_text(".env\n")
    (tmp_path / "NOTES.md").write_text("NEO4J_PASSWORD=exemple-de-doc\n")
    (tmp_path / ".env.example").write_text("NEO4J_PASSWORD=\nNVD_API_KEY=\n")
    assert check_all.check_secrets(tmp_path)[0] == check_all.PASS
    (tmp_path / "config.py").write_text("NEO4J_PASSWORD = 'hunter2hunter2'\n")
    assert check_all.check_secrets(tmp_path)[0] == check_all.FAIL
