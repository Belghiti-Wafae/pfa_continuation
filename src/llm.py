import os, requests
from dotenv import load_dotenv
load_dotenv()
def chat(messages, model=None):
    r = requests.post(os.getenv("OLLAMA_URL", "http://localhost:11434") + "/api/chat", timeout=600, json={
        "model": model or os.getenv("OLLAMA_MODEL", "qwen2.5:7b"), "messages": messages, "stream": False,
        "options": {"temperature": 0, "seed": int(os.getenv("SEED", "42"))}})
    r.raise_for_status()
    return r.json()["message"]["content"]