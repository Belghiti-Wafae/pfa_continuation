"""Pipeline de bout en bout lancé par `docker compose up --build` (N1)."""
import os
import subprocess
import sys
import time

from neo4j import GraphDatabase
from dotenv import load_dotenv
load_dotenv()
STEPS = ["src.inventory", "src.collect", "src.build", "src.graph", "src.eval_a1", "src.writer"]


def wait_neo4j(tries=30):
    drv = GraphDatabase.driver(os.getenv("NEO4J_URI", "bolt://localhost:7687"),
                               auth=(os.getenv("NEO4J_USER", "neo4j"), os.environ["NEO4J_PASSWORD"]))
    for _ in range(tries):
        try:
            drv.verify_connectivity()
            return
        except Exception:
            time.sleep(5)
    sys.exit("Neo4j injoignable")


if __name__ == "__main__":
    wait_neo4j()
    for module in STEPS:
        print(f"\n=== {module} ===", flush=True)
        if subprocess.run([sys.executable, "-m", module]).returncode != 0:
            sys.exit(f"Échec à l'étape {module}")
    print("\nTerminé : voir output/ et eval/runs_log.csv")
