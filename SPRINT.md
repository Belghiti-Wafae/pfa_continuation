# Tableau du sprint (GitHub Projects)

On travaille en mode agile : **un sprint = une semaine**, d'une séance à la suivante.
Le tableau du sprint remplace Planner. Il se crée une fois, au début du projet.

## 1. Créer le tableau (une seule fois, par le chef de projet)

1. Sur GitHub : votre photo de profil → **Your projects** → **New project** → modèle **Board**.
2. Nom : `Sprint – [Code]-B[nn]` (exemple : `Sprint – C1-B11`).
3. Colonnes (champ *Status*) : **Backlog**, **À faire (sprint)**, **En cours**, **Fait**.
4. Ajouter un champ **Sprint** de type *Iteration*, durée 1 semaine.
5. **Settings → Manage access** :
   - l'autre membre du binôme : **Write** ;
   - l'encadrante `EMSI-PFA-S9-2026` : **Read**.

## 2. Remplir le tableau

- Chaque tâche est une **issue** du dépôt, créée avec le modèle « Tâche de sprint » (onglet *Issues* → *New issue*).
- Dans le tableau : **+ Add item** → `#` → choisir l'issue.
- Une tâche = **un responsable** (*Assignees*) et une taille raisonnable (au plus 1 à 2 jours de travail).
- Étiquettes utiles : `jalon-1`, `jalon-2`, `jalon-3`, `evaluation`, `securite`, `rapport`.

## 3. Le rythme d'une semaine

| Moment | Action |
|---|---|
| Fin de séance | Choisir les tâches du sprint : **Backlog → À faire (sprint)** |
| Pendant la semaine | **À faire → En cours → Fait** ; une branche et une pull request par tâche |
| Veille de la séance | Fiche d'avancement (Forms) avec le lien du dernier commit |
| En séance | Revue de sprint : démonstration de ce qui est **Fait**, puis 2 minutes de rétrospective |

Une tâche n'est **Faite** que si le code est fusionné dans `main` et que la pull request a été relue par l'autre membre.
