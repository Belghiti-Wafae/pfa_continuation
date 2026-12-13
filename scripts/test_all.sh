#!/usr/bin/env bash
# Teste tout d'un coup. Usage : scripts/test_all.sh [offline|full|demo|final]
set -uo pipefail
cd "$(dirname "$0")/.."
MODE="${1:-offline}"
case "$MODE" in
  offline) python -m src.check_all --offline ;;
  full)    python -m src.check_all ;;
  demo)    python -m src.check_all --demo ;;
  final)   python -m src.report_results >/dev/null && python -m src.check_all --final ;;
  *) echo "usage : $0 [offline|full|demo|final]"; exit 2 ;;
esac
