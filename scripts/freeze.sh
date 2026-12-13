#!/usr/bin/env bash
# Gel fonctionnel (J3) : refuse si l'arbre n'est pas propre ou si un test échoue, puis crée le tag.
set -euo pipefail
cd "$(dirname "$0")/.."
TAG="${1:-v1.0-gel}"
[ -z "$(git status --porcelain)" ] || { echo "Arbre non propre : commitez d'abord (git status)."; exit 1; }
python -m pytest -q
python -m src.check_all --offline --no-pytest
git tag -a "$TAG" -m "Gel fonctionnel (J3) : plus de nouvelle fonctionnalité, seulement corrections, rapport et soutenance"
echo "Tag $TAG créé sur $(git rev-parse --short HEAD). Le pousser : git push origin $TAG"
