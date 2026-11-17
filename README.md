# [Code du sujet] · [Titre du sujet]

Projet encadré S9 · EMSI · 2026/2027
Encadrement : Pr. Lalla Amina Charaf

> Ce dépôt est créé à partir du modèle commun. Remplacez chaque passage entre crochets.

## Équipe et rôles

| Membre | Rôle(s) |
|---|---|
| [Nom Prénom] | Chef de projet, responsable rapport |
| [Nom Prénom] | Responsable évaluation, responsable infrastructure |

Secteur choisi (C1 et C2 uniquement) : [secteur]

## Organisation du travail

- Tableau du sprint : voir [`SPRINT.md`](SPRINT.md) (GitHub Projects, un sprint par semaine).
- Règles du dépôt : voir [`REGLES_DU_DEPOT.md`](REGLES_DU_DEPOT.md).
- Tâches et blocages : onglet *Issues*, modèles « Tâche de sprint » et « Point de blocage ».

## Objectif

[Une phrase : ce que fait le système et ce que l'on mesure.]

## Architecture

[Schéma ou lien vers `docs/note_de_cadrage.md`.]

## Installation (une seule commande)

```bash
cp .env.example .env      # puis compléter .env, jamais commité
docker compose up --build
```

Modèle de langage utilisé : [nom et version exacte, par exemple via Ollama]

## Utilisation

[Commande pour lancer une démonstration de bout en bout.]

## Reproduire l'évaluation

```bash
[commande unique qui relance toute l'évaluation]
```

Le protocole est décrit dans `eval/protocole.md`. Chaque exécution est notée dans `eval/runs_log.csv`.

## Résultats

| Système | Métrique | Valeur | Jeu de test |
|---|---|---|---|
| Baseline | [ ] | [ ] | [ ] |
| Notre système | [ ] | [ ] | [ ] |

## Limites, sécurité et éthique

[Ce que le système ne fait pas, les risques identifiés, les données utilisées.]
