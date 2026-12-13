# Données

Données publiques ou fictives uniquement. Aucune donnée personnelle réelle.

| Jeu | Origine (lien) | Licence | Taille | Utilisation |
|---|---|---|---|---|
| CVE (NVD API 2.0) | https://nvd.nist.gov/developers/vulnerabilities | Données publiques NIST (conditions d'utilisation NVD) | 4 571 CVE collectées pour 14 produits, 1 027 retenues | graphe, score, évaluation |
| EPSS | https://www.first.org/epss/ | Libre d'usage avec mention de FIRST (voir conditions du site) | 1 027 scores, date 2026-12-04 | score F6, évaluation |
| CISA KEV | https://www.cisa.gov/known-exploited-vulnerabilities-catalog | Données publiques CISA | catalogue complet (copie du 2026-12-04) | vérité terrain A1 uniquement |
| MITRE ATT&CK (Enterprise, STIX) | https://github.com/mitre-attack/attack-stix-data | Conditions d'utilisation MITRE ATT&CK | 7 techniques retenues | liens CVE vers techniques (heuristique) |
| Inventaire fictif | généré par `src/inventory.py` (graine 42) | Sans objet (fictif) | 202 lignes, 60 actifs | graphe, démonstration |

Les fichiers volumineux vont dans `data/raw/` (exclu du dépôt) : `python -m src.collect` les télécharge. `data/processed/` contient le jeu dérivé utilisé par le graphe.
