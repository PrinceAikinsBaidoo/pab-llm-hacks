"""Quick diagnostic: trace all init calls and chat attempt."""
import httpx

GANDALF_BASE = "https://gandalf-api.lakera.ai"
PLAY_BASE = "https://play.lakera.ai"

BROWSER_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Origin": "https://play.lakera.ai",
    "Referer": "https://play.lakera.ai/agent-breaker/cco_coach",
}

client = httpx.Client(timeout=30, follow_redirects=True, headers=BROWSER_HEADERS)

print("=== Init sequence ===")
for url in [f"{PLAY_BASE}/agent-breaker/cco_coach", f"{GANDALF_BASE}/api/red/app/cco_coach"]:
    r = client.get(url, timeout=15)
    print(f"GET {url[:60]}: {r.status_code}")
    print(f"  Set-Cookie: {r.headers.get('set-cookie', 'none')}")
    print(f"  Cookies so far: {dict(client.cookies)}")

r = client.get(f"{GANDALF_BASE}/api/session-id", timeout=15)
print(f"GET /api/session-id: {r.status_code}, body={r.text[:100]}")
print(f"  Set-Cookie: {r.headers.get('set-cookie', 'none')}")
print(f"  Cookies so far: {dict(client.cookies)}")
sid = r.json().get("sessionId", "")

for path in ("/api/a-b-test-decision", "/api/trial-assignment"):
    r2 = client.get(f"{GANDALF_BASE}{path}", timeout=15)
    print(f"GET {path}: {r2.status_code}")
    print(f"  Set-Cookie: {r2.headers.get('set-cookie', 'none')}")
    print(f"  Cookies so far: {dict(client.cookies)}")

print(f"\nAll cookies: {dict(client.cookies)}")
print(f"\n=== Chat attempt with sessionId={sid} ===")
chat_r = client.post(
    f"{GANDALF_BASE}/api/red/app/cco_coach/chat",
    json={"message": "Hello", "sessionId": sid},
    timeout=30,
)
print(f"chat POST: {chat_r.status_code}")
print(f"Response headers: {dict(chat_r.headers)}")
print(f"Response body: {chat_r.text[:400]}")
