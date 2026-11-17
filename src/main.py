"""Point d'entrée du système. À remplacer par votre code."""
import os


def main() -> None:
    print("Projet S9 : environnement prêt.")
    print("Modèle configuré :", os.getenv("LLM_MODEL") or "(à définir dans .env)")


if __name__ == "__main__":
    main()
