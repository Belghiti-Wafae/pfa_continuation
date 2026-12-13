"""Orchestration des trois agents avec LangGraph : collecte -> corrélation -> rédaction -> vérification."""
import argparse
from typing import TypedDict

from langgraph.graph import END, START, StateGraph

from src.ingest_cve import ingest
from src.writer import facts as build_facts, render_bulletin


class State(TypedDict, total=False):
    new_cve: str
    top: int
    with_analysis: bool
    ingest: dict
    facts: list
    markdown: str
    check: dict


def collecte(s):
    if s.get("new_cve"):
        return {"ingest": ingest(s["new_cve"])}
    return None


def correlation(s):
    return {"facts": build_facts(s.get("top", 20))}


def redaction(s):
    return {"markdown": render_bulletin(s.get("top", 20), s["facts"], s.get("with_analysis", False))}


def verification(s):
    if s.get("new_cve"):
        return {"check": {"cve": s["new_cve"], "present_dans_bulletin": any(f["cve"] == s["new_cve"] for f in s["facts"])}}
    return None


def build_app():
    g = StateGraph(State)
    for name, fn in (("collecte", collecte), ("correlation", correlation),
                     ("redaction", redaction), ("verification", verification)):
        g.add_node(name, fn)
    g.add_edge(START, "collecte")
    g.add_edge("collecte", "correlation")
    g.add_edge("correlation", "redaction")
    g.add_edge("redaction", "verification")
    g.add_edge("verification", END)
    return g.compile()


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Pipeline d'agents (LangGraph)")
    p.add_argument("--new-cve", help="identifiant NVD à ingérer avant de régénérer le bulletin")
    p.add_argument("--top", type=int, default=20)
    p.add_argument("--llm", action="store_true")
    a = p.parse_args()
    out = build_app().invoke({"new_cve": a.new_cve, "top": a.top, "with_analysis": a.llm})
    open("output/bulletin.md", "w", encoding="utf-8").write(out["markdown"])
    print("collecte :", out.get("ingest"), "| vérification :", out.get("check"))
