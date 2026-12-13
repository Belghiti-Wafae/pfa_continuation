import csv

import pytest

import src.eval_a3 as eval_a3


def _sample_facts(count=50):
    facts = []
    for rank in range(1, count + 1):
        hostname = f"host-{rank:02d}"
        asset = {"hostname": hostname, "criticality": 5, "exposure": "internet"}
        facts.append({
            "rank": rank,
            "cve": f"CVE-2026-{rank:06d}",
            "score": round(100 - rank / 10, 2),
            "cvss": 9.0,
            "epss": 0.5,
            "n_assets": 2,
            "assets": [asset],
            "techs": [{
                "id": "T1190",
                "url": "https://attack.mitre.org/techniques/T1190/",
            }],
        })
    return facts


def _bulletin(facts):
    sections = ["# Bulletin"]
    for fact in facts:
        asset = fact["assets"][0]
        justification = (
            f"Score {fact['score']}/100 : CVSS {fact['cvss']}, EPSS {fact['epss'] * 100:.1f} %, "
            f"{fact['n_assets']} actif(s) concerné(s), dont {asset['hostname']} "
            f"(criticité {asset['criticality']}/5, {asset['exposure']})."
        )
        sections.extend([
            f"## {fact['rank']}. {fact['cve']} - {fact['score']}/100",
            f"- CVSS {fact['cvss']} | EPSS {fact['epss'] * 100:.1f} %",
            f"- Actifs : {asset['hostname']}",
            f"**Justification.** {justification}",
            "**Sources** : "
            f"[NVD](https://nvd.nist.gov/vuln/detail/{fact['cve']}) · "
            f"[EPSS](https://api.first.org/data/v1/epss?cve={fact['cve']}) · "
            "[ATT&CK T1190](https://attack.mitre.org/techniques/T1190/)",
        ])
    return "\n".join(sections)


def test_a3_samples_thirty_of_top_fifty_deterministically():
    facts = _sample_facts()
    markdown = _bulletin(facts)

    first = eval_a3.evaluate_a3(markdown, facts)
    second = eval_a3.evaluate_a3(markdown, facts)

    assert first["n"] == 30
    assert first["n_candidates"] == 50
    assert first["taux_sources_auto_conformes"] == 1
    assert [item["cve"] for item in first["par_recommandation"]] == [
        item["cve"] for item in second["par_recommandation"]
    ]


def test_a3_flags_wrong_source_and_claim_in_sampled_recommendations():
    facts = _sample_facts()
    markdown = _bulletin(facts)
    sample = eval_a3.evaluate_a3(markdown, facts)["par_recommandation"][0]
    cve = sample["cve"]
    section_start = markdown.index(f"## {sample['rank']}. {cve}")
    next_section = markdown.find("\n## ", section_start + 1)
    section_end = next_section if next_section != -1 else len(markdown)
    section = markdown[section_start:section_end]
    section = section.replace(
        f"https://nvd.nist.gov/vuln/detail/{cve}",
        f"https://example.com/{cve}",
    ).replace("- CVSS 9.0 | EPSS 50.0 %", "- CVSS 8.0 | EPSS 50.0 %", 1)
    markdown = markdown[:section_start] + section + markdown[section_end:]

    result = eval_a3.evaluate_a3(markdown, facts)

    checked = {item["cve"]: item for item in result["par_recommandation"]}
    assert checked[cve]["automatic_verdict"] == "non_conform"
    assert "sources_match" in checked[cve]["failed_checks"]
    assert "cvss_matches" in checked[cve]["failed_checks"]


def test_a3_requires_fifty_candidates_with_sequential_ranks():
    with pytest.raises(ValueError, match="au moins 50"):
        eval_a3.evaluate_a3("", [], top_n=50, sample_size=30)


def test_finalize_review_requires_all_human_verdicts(tmp_path, monkeypatch):
    facts = _sample_facts()
    result = eval_a3.evaluate_a3(_bulletin(facts), facts)
    review_path = tmp_path / "review.csv"
    eval_a3.write_review_sheet(str(review_path), "run-1", result["par_recommandation"])

    with review_path.open(newline="", encoding="utf-8-sig") as file:
        rows = list(csv.DictReader(file))
    for row in rows:
        row["review_status"] = "confirmed"
        row["reviewer"] = "reviewer"
    rows[0]["review_status"] = "incorrect"
    rows[0]["notes"] = "La source ne confirme pas le fait cité."
    with review_path.open("w", newline="", encoding="utf-8-sig") as file:
        writer = csv.DictWriter(file, fieldnames=eval_a3.REVIEW_FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    logged = {}

    def fake_log_run(kind, params, metrics):
        logged.update(kind=kind, params=params, metrics=metrics)
        return logged

    monkeypatch.setattr(eval_a3, "log_run", fake_log_run)
    result = eval_a3.finalize_review(str(review_path))

    assert result["kind"] == "A3"
    assert result["metrics"]["n_confirmed"] == 29
    assert result["metrics"]["taux_sources_confirmees"] == pytest.approx(29 / 30)


def test_finalize_review_rejects_unreviewed_recommendations(tmp_path):
    facts = _sample_facts()
    result = eval_a3.evaluate_a3(_bulletin(facts), facts)
    review_path = tmp_path / "review.csv"
    eval_a3.write_review_sheet(str(review_path), "run-1", result["par_recommandation"])

    with pytest.raises(ValueError, match="Statut de revue invalide"):
        eval_a3.finalize_review(str(review_path))


def test_a3_flags_invented_number_in_llm_analysis():
    facts = _sample_facts()
    markdown = _bulletin(facts)
    sample = eval_a3.evaluate_a3(markdown, facts)["par_recommandation"][0]
    marker = f"**Justification.**"
    start = markdown.index(f"## {sample['rank']}. {sample['cve']}")
    pos = markdown.index("**Sources**", start)
    markdown = markdown[:pos] + "**Analyse (rédigée par LLM, à relire).** Elle touche 47 serveurs.\n" + markdown[pos:]
    checked = {i["cve"]: i for i in eval_a3.evaluate_a3(markdown, facts)["par_recommandation"]}
    assert "analysis_numbers" in checked[sample["cve"]]["failed_checks"]
