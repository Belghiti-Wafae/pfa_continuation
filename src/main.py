"""Aide : liste des commandes du projet (le pipeline complet se lance avec run_all.py)."""

COMMANDES = [
    ("python run_all.py", "pipeline complet : inventaire, collecte, préparation, graphe, A1, bulletin"),
    ("python -m src.writer --llm", "bulletin avec analyse rédigée par le LLM"),
    ("python -m src.agents_graph --new-cve CVE-AAAA-NNNN", "agents (LangGraph) : ingestion d'une CVE puis bulletin"),
    ("python -m src.demo_new_cve", "A4 : CVE fictive ajoutée puis supprimée, bulletin avant/après"),
    ("python -m src.eval_a1 / eval_sensitivity", "A1 et sensibilité des poids"),
    ("python -m src.eval_a2", "A2 (A2_QUESTIONS=eval/questions_test.json pour le jeu final)"),
    ("python -m src.eval_a3", "A3 : pré-contrôle et feuille de relecture humaine"),
]

if __name__ == "__main__":
    for cmd, desc in COMMANDES:
        print(f"{cmd:55} {desc}")
