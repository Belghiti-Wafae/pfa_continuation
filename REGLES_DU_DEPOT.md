# Règles du dépôt

Ces règles reprennent les exigences non fonctionnelles du cahier des charges. Elles sont vérifiées aux jalons et à la soutenance.

1. **Commits de chaque membre.** Chaque membre commite son propre travail avec son propre compte. La contribution individuelle est vérifiée.
2. **Aucun secret.** Pas de clé d'API, de mot de passe ni de jeton dans le dépôt. Les valeurs vont dans `.env`, qui est exclu par `.gitignore`. Seul `.env.example` (sans valeurs) est commité. Si un secret a été commité par erreur : le révoquer immédiatement, puis prévenir l'encadrante.
3. **Données publiques ou fictives.** Aucune donnée personnelle réelle. L'origine et la licence de chaque jeu sont notées dans `data/README.md`.
4. **Reproductibilité.** Installation par `docker compose` ou un script unique, versions figées dans `requirements.txt`, graines aléatoires fixées.
5. **Traçabilité des mesures.** Chaque exécution d'évaluation est ajoutée à `eval/runs_log.csv` : date, commit, modèle, version, paramètres, résultat.
6. **Branches et pull requests.** On travaille sur une branche par tâche, puis on fusionne dans `main` par pull request relue par un autre membre.
7. **Actions sensibles.** Toute action à effet réel est simulée ou soumise à validation humaine.
8. **Laboratoire isolé.** Toute attaque se fait uniquement dans l'environnement créé par l'équipe, jamais sur un service réel, le réseau de l'école ou un tiers. Les charges d'attaque restent dans ce dépôt privé.
