import pytest

from src.eval_a1 import compare_to_cvss, evaluate


def test_missing_cvss_ranks_after_available_scores():
    result = evaluate(
        ["CVE-KEV", "CVE-A", "CVE-B"],
        [None, 8.0, 7.0],
        {"CVE-KEV"},
        ks=(3,),
        trials=5,
    )

    assert result["mean_rank"] == 3
    assert result["auc"] == 0
    assert result["precision@3"] == pytest.approx(1 / 3)


def test_tie_breaking_is_reproducible_and_reports_variability():
    args = (["CVE-KEV", "CVE-A"], [5.0, 5.0], {"CVE-KEV"})

    first = evaluate(*args, ks=(1,), seed=42, trials=200)
    second = evaluate(*args, ks=(1,), seed=42, trials=200)

    assert first == second
    assert first["precision@1_std"] > 0


def test_a1_requires_both_positive_and_negative_examples():
    with pytest.raises(ValueError, match="Aucune CVE KEV positive"):
        evaluate(["CVE-A"], [5.0], set(), ks=(1,))

    with pytest.raises(ValueError, match="aucune CVE négative"):
        evaluate(["CVE-KEV"], [5.0], {"CVE-KEV"}, ks=(1,))


def test_success_requires_auc_and_precision_at_20_to_improve():
    baseline = {"auc": 0.6, "precision@20": 0.2}
    improved = {"auc": 0.7, "precision@20": 0.25}
    equal_precision = {"auc": 0.8, "precision@20": 0.2}

    assert compare_to_cvss({
        "CVSS seul (baseline)": baseline,
        "Score F6": improved,
    })["critere_succes"]
    assert not compare_to_cvss({
        "CVSS seul (baseline)": baseline,
        "Score F6": equal_precision,
    })["critere_succes"]
