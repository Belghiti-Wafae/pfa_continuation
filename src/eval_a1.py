import json, random, statistics
from src.graph import read
from src.scoring import PAIRS, aggregate

def evaluate(ids, scores, pos, ks=(10, 20, 50), seed=42, trials=200):
    P = [i for i, c in enumerate(ids) if c in pos]; n, npos = len(ids), len(P); nneg = n - npos
    rng = random.Random(seed)
    acc = {f"precision@{k}": 0.0 for k in ks}; acc.update({f"recall@{k}": 0.0 for k in ks})
    mean_r = med_r = auc = 0.0
    for _ in range(trials):   # égalités départagées au hasard, graine fixée
        order = sorted(range(n), key=lambda i: (-scores[i], rng.random()))
        ranks = [0] * n
        for pos_, i in enumerate(order, 1): ranks[i] = pos_
        pr = sorted(ranks[i] for i in P)
        for k in ks:
            h = sum(r <= k for r in pr); acc[f"precision@{k}"] += h / k; acc[f"recall@{k}"] += h / npos
        mean_r += statistics.mean(pr); med_r += statistics.median(pr)
        auc += 1 - (sum(pr) - npos * (npos + 1) / 2) / (npos * nneg)
    out = {k: round(v / trials, 4) for k, v in acc.items()}
    out.update(n=n, n_kev=npos, mean_rank=round(mean_r / trials, 1), median_rank=round(med_r / trials, 1), auc=round(auc / trials, 4))
    return out

if __name__ == "__main__":
    per = aggregate(read(PAIRS)); ids = sorted(per)
    kev = {v["cveID"] for v in json.load(open("data/raw/kev.json", encoding="utf-8"))["vulnerabilities"]}
    pos = {c for c in ids if c in kev}
    methods = {"CVSS seul (baseline)": [per[c]["cvss"] or 0 for c in ids],
               "EPSS seul": [per[c]["epss"] or 0 for c in ids],
               "Score F6": [per[c]["score"] for c in ids]}
    for name, s in methods.items(): print(name, evaluate(ids, s, pos))