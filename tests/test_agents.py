import src.eval_a3 as eval_a3
from src import agents_graph, demo_new_cve, ingest_cve
from src.eval_sensitivity import VARIANTS, run_sensitivity

NVD_ITEM = {"vulnerabilities": [{"cve": {
    "id": "CVE-2026-1", "published": "2026-12-01T00:00:00.000",
    "descriptions": [{"lang": "en", "value": "Remote code execution in nginx."}],
    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
    "weaknesses": [],
    "configurations": [{"nodes": [{"cpeMatch": [{
        "vulnerable": True, "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", "versionEndExcluding": "1.25.0"}]}]}],
}}]}
SOFT = [{"key": "f5:nginx:1.24.0", "vendor": "f5", "product": "nginx", "version": "1.24.0"},
        {"key": "f5:nginx:1.18.0", "vendor": "f5", "product": "nginx", "version": "1.18.0"},
        {"key": "openssl:openssl:3.0.7", "vendor": "openssl", "product": "openssl", "version": "3.0.7"}]


def _patch_ingest(monkeypatch, nvd, writes):
    monkeypatch.setattr(ingest_cve, "get", lambda params: nvd)
    monkeypatch.setattr(ingest_cve, "read", lambda q, **p: SOFT)
    monkeypatch.setattr(ingest_cve, "write", lambda q, **p: writes.append(p))
    monkeypatch.setattr(ingest_cve, "epss", lambda ids: {ids[0]: (0.5, 0.9, "2026-12-13")})
    monkeypatch.setattr(ingest_cve, "techniques",
                        lambda: {"T1190": {"id": "T1190", "name": "Exploit Public-Facing Application",
                                           "tactic": "initial-access", "url": "https://attack.mitre.org/techniques/T1190"}})


def test_ingest_matches_only_affected_versions_and_maps_attack(monkeypatch):
    writes = []
    _patch_ingest(monkeypatch, NVD_ITEM, writes)
    result = ingest_cve.ingest("CVE-2026-1")
    assert result["ingested"] and result["affects"] == ["f5:nginx:1.24.0", "f5:nginx:1.18.0"]
    assert result["techniques"] == ["T1190"] and result["epss"] == 0.5
    assert any(w.get("keys") == result["affects"] for w in writes)


def test_ingest_refuses_cve_outside_the_fleet_or_unknown(monkeypatch):
    writes = []
    _patch_ingest(monkeypatch, {"vulnerabilities": []}, writes)
    assert ingest_cve.ingest("CVE-2026-2") == {"ingested": False, "reason": "CVE introuvable dans NVD"}
    other = {"vulnerabilities": [{"cve": {**NVD_ITEM["vulnerabilities"][0]["cve"], "configurations": []}}]}
    _patch_ingest(monkeypatch, other, writes)
    assert ingest_cve.ingest("CVE-2026-1")["ingested"] is False and writes == []


def test_langgraph_pipeline_runs_all_agents(monkeypatch):
    monkeypatch.setattr(agents_graph, "ingest", lambda cve: {"ingested": True})
    monkeypatch.setattr(agents_graph, "build_facts", lambda top: [{"cve": "CVE-2026-1", "rank": 1}])
    monkeypatch.setattr(agents_graph, "render_bulletin", lambda top, facts, with_analysis=False: "# bulletin")
    out = agents_graph.build_app().invoke({"new_cve": "CVE-2026-1", "top": 5})
    assert out["ingest"] == {"ingested": True} and out["markdown"] == "# bulletin"
    assert out["check"]["present_dans_bulletin"] is True
    out = agents_graph.build_app().invoke({"top": 5})
    assert "ingest" not in out and "check" not in out


def test_demo_cleans_up_fictive_cve_by_default(monkeypatch, tmp_path):
    calls = []
    monkeypatch.chdir(tmp_path)
    (tmp_path / "output").mkdir()
    (tmp_path / "demo").mkdir()
    (tmp_path / "demo" / "new_cve.json").write_text(
        '{"id":"CVE-2026-99999","product":"nginx","cvss":9.8,"severity":"CRITICAL","epss":0.9,"epss_percentile":0.99,'
        '"published":"2026-12-20","cwe":"CWE-94","description":"FICTIVE","url":"https://example.invalid/x"}')
    monkeypatch.setattr(demo_new_cve, "read", lambda q, **p: [{"key": "f5:nginx:1.24.0"}])
    monkeypatch.setattr(demo_new_cve, "write", lambda q, **p: calls.append(q))
    state = {"n": 0}

    def fake_facts(top):
        state["n"] += 1
        base = [{"cve": "CVE-A", "rank": 1, "justification": "x"}]
        return base if state["n"] == 1 else [{"cve": "CVE-2026-99999", "rank": 1, "justification": "ok"}] + base
    monkeypatch.setattr(demo_new_cve, "facts", fake_facts)
    monkeypatch.setattr(demo_new_cve, "render_bulletin", lambda top, f, a=False: "md")
    hit = demo_new_cve.run(top=5)
    assert hit["cve"] == "CVE-2026-99999"
    assert any("DETACH DELETE" in q for q in calls)


def test_sensitivity_covers_every_variant():
    pairs = []
    for i in range(30):
        pairs.append({"cve": f"C{i}", "cvss": 5 + i % 5, "epss": i / 30, "crit": 1 + i % 5,
                      "exposure": "internet" if i % 2 else "internal", "asset": "A1", "hostname": "h"})
    res = run_sensitivity(pairs, {"C29", "C28", "C27"}, trials=20)
    assert set(res) == set(VARIANTS) and all(0 <= r["auc"] <= 1 for r in res.values())


def test_analysis_check_flags_invented_numbers_and_is_parsed():
    fact = {"score": 80.5, "cvss": 9.8, "epss": 0.92, "pct": 0.99, "n_assets": 3,
            "assets": [{"criticality": 5, "score": 80.5}]}
    assert eval_a3._analysis_ok("Score 80.5 sur 3 actifs, EPSS 92 %, voir CVE-2026-1 et T1190.", fact)
    assert not eval_a3._analysis_ok("Cette faille touche 47 serveurs.", fact)
    assert eval_a3._analysis_ok(None, fact)
    md = ("## 1. CVE-2026-000001 - 80.5/100\n- CVSS 9.8 | EPSS 92.0 %\n- Actifs : h\n"
          "**Justification.** x\n**Analyse (rédigée par LLM, à relire).** Touche 47 serveurs.\n**Sources** : [NVD](u)\n")
    assert eval_a3.parse_bulletin(md)[0]["analysis"] == "Touche 47 serveurs."
