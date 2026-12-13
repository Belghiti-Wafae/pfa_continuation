#!/usr/bin/env bash
# Mesures finales, À LANCER APRÈS LE GEL, sur le commit tagué et un arbre propre (Neo4j et Ollama démarrés).
set -euo pipefail
cd "$(dirname "$0")/.."
TAG="${1:-v1.0-gel}"
git rev-parse -q --verify "refs/tags/$TAG" >/dev/null || { echo "Tag $TAG absent : lancer scripts/freeze.sh"; exit 1; }
[ "$(git rev-parse HEAD)" = "$(git rev-parse "$TAG^{commit}")" ] || { echo "HEAD n'est pas sur $TAG (git checkout $TAG)"; exit 1; }
[ -z "$(git status --porcelain)" ] || { echo "Arbre non propre : annulez ou commitez vos modifications."; exit 1; }
python -m src.check_all --demo --no-pytest || { echo "Contrôle en ligne en échec : corriger avant de mesurer."; exit 1; }
echo "== A1 =="; python -m src.eval_a1
echo "== Sensibilité =="; python -m src.eval_sensitivity
echo "== A2 final (jeu neuf, UN SEUL run) =="
A2_QUESTIONS=eval/questions_test.json A2_RUN_TYPE=final_jeu_neuf python -m src.eval_a2
echo "== Analyse d'erreurs A2 (jeu final) =="; python -m src.a2_errors --questions eval/questions_test.json
echo "== A3 : pré-contrôle et feuille de relecture =="; A3_WITH_ANALYSIS=1 python -m src.eval_a3
python -m src.report_results >/dev/null
echo "Terminé. Reste : relecture humaine A3 (python -m src.a3_split split ...), puis --finalize-review."
