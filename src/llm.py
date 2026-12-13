import os, time, requests
from dotenv import load_dotenv
load_dotenv()

PROVIDER = os.getenv("LLM_PROVIDER", "ollama")        # groq | ollama
MODEL = os.getenv("LLM_MODEL", "qwen2.5-coder:7b")
SEED = int(os.getenv("SEED", "42"))
TEMP = float(os.getenv("LLM_TEMPERATURE", "0"))

def chat(messages, model=None):
    model = model or MODEL
    if PROVIDER == "ollama":                         # repli local, toujours possible
        r = requests.post(os.getenv("OLLAMA_URL", "http://localhost:11434") + "/api/chat", timeout=600,
                          json={"model": model, "messages": messages, "stream": False,
                                "options": {"temperature": TEMP, "seed": SEED}})
        r.raise_for_status()
        return r.json()["message"]["content"]
    base = os.getenv("LLM_BASE_URL", "https://api.groq.com/openai/v1")
    for attempt in range(6):
        r = requests.post(f"{base}/chat/completions", timeout=120,
                          headers={"Authorization": f"Bearer {os.environ['LLM_API_KEY']}"},
                          json={"model": model, "messages": messages, "temperature": TEMP, "seed": SEED})
        if r.status_code == 429:                     # limite de débit : on attend puis on réessaie
            time.sleep(float(r.headers.get("retry-after", 10 * (attempt + 1))))
            continue
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"]
    raise RuntimeError("Limite de débit du LLM dépassée")