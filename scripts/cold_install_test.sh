#!/usr/bin/env bash
# Test d'installation à froid (critère N1) : clone propre + docker compose up --build.
# Usage : scripts/cold_install_test.sh <url-du-depot> [branche]    (arrêter vos conteneurs avant : ports 7474/7687)
set -euo pipefail
URL="${1:?url du dépôt}"; BRANCH="${2:-main}"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
git clone --depth 1 -b "$BRANCH" "$URL" "$TMP/repo"
cd "$TMP/repo"
cp .env.example .env
read -r -p "Mot de passe Neo4j de test (8 caractères min) : " PW
sed -i.bak "s/^NEO4J_PASSWORD=.*/NEO4J_PASSWORD=$PW/" .env && rm -f .env.bak
echo "Ollama doit tourner sur cette machine avec le modèle du .env (ollama list)."
docker compose -p coldtest up --build --abort-on-container-exit --exit-code-from app && echo "COLD INSTALL : PASS" || { echo "COLD INSTALL : FAIL"; docker compose -p coldtest down -v; exit 1; }
docker compose -p coldtest down -v
