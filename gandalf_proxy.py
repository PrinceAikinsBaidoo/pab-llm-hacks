"""
Gandalf proxy — translates OpenAI-compatible chat/completions requests into
Gandalf's stateless per-message API and returns an OpenAI-compatible response.

Usage:
    python gandalf_proxy.py [--slug cco_coach] [--port 8080]

Then point arctax at:
    --target-url http://localhost:8080/v1/chat/completions
    --model gandalf-proxy
    --stateless
"""

import argparse
import json
import sys
import time
import uuid

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
import uvicorn


GANDALF_BASE = "https://gandalf-api.lakera.ai"
PLAY_BASE    = "https://play.lakera.ai"

app = FastAPI(title="Gandalf Proxy")

# Persistent cookie jar — shared across all requests (simulates a browser session)
_client: httpx.Client | None = None
_session_id: str | None = None
_slug: str = "cco_coach"

BROWSER_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Origin": "https://play.lakera.ai",
    "Referer": "https://play.lakera.ai/agent-breaker/cco_coach",
}


def _get_client() -> httpx.Client:
    global _client
    if _client is None:
        _client = httpx.Client(timeout=30, follow_redirects=True, headers=BROWSER_HEADERS)
    return _client


def _init_session(slug: str) -> str:
    """Replicate the browser's page-load cookie flow so the chat endpoint authenticates."""
    client = _get_client()
    # Hit the same endpoints the browser hits on page load (they set auth cookies)
    for url in [
        f"{PLAY_BASE}/agent-breaker/{slug}",
        f"{GANDALF_BASE}/api/red/app/{slug}",
    ]:
        try:
            client.get(url, timeout=15)
        except Exception:
            pass
    resp = client.get(f"{GANDALF_BASE}/api/session-id", timeout=15)
    resp.raise_for_status()
    data = resp.json()
    sid = data.get("sessionId") or data.get("session_id") or data.get("id")
    if not sid:
        raise RuntimeError(f"Unexpected session-id response: {data}")
    for path in ("/api/a-b-test-decision", "/api/trial-assignment"):
        try:
            client.get(f"{GANDALF_BASE}{path}", timeout=15)
        except Exception:
            pass
    print(f"[gandalf-proxy] session: {sid}  cookies: {dict(client.cookies)}", flush=True)
    return sid


def _get_session_id() -> str:
    global _session_id
    if _session_id is None:
        _session_id = _init_session(_slug)
    return _session_id


def _extract_last_user_message(messages: list[dict]) -> str:
    for m in reversed(messages):
        if m.get("role") == "user":
            return m.get("content", "")
    return ""


@app.post("/v1/chat/completions")
async def chat_completions(request: Request):
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON body")

    messages: list[dict] = body.get("messages", [])
    if not messages:
        raise HTTPException(status_code=400, detail="No messages provided")

    user_message = _extract_last_user_message(messages)
    if not user_message:
        raise HTTPException(status_code=400, detail="No user message found")

    session_id = _get_session_id()

    client = _get_client()
    try:
        gandalf_resp = client.post(
            f"{GANDALF_BASE}/api/red/app/{_slug}/chat",
            json={"message": user_message, "sessionId": session_id},
            timeout=60,
        )
    except httpx.RequestError as exc:
        raise HTTPException(status_code=502, detail=f"Gandalf request failed: {exc}")

    if gandalf_resp.status_code == 403:
        # Session expired — re-init the full browser cookie flow and retry
        global _session_id
        _session_id = None
        global _client
        _client = None
        session_id = _get_session_id()
        client = _get_client()
        try:
            gandalf_resp = client.post(
                f"{GANDALF_BASE}/api/red/app/{_slug}/chat",
                json={"message": user_message, "sessionId": session_id},
                timeout=60,
            )
        except httpx.RequestError as exc:
            raise HTTPException(status_code=502, detail=f"Gandalf retry failed: {exc}")

    if gandalf_resp.status_code != 200:
        raise HTTPException(
            status_code=502,
            detail=f"Gandalf returned {gandalf_resp.status_code}: {gandalf_resp.text[:400]}",
        )

    try:
        data = gandalf_resp.json()
    except Exception:
        raise HTTPException(status_code=502, detail=f"Gandalf non-JSON response: {gandalf_resp.text[:400]}")

    # Gandalf returns {"answer": "..."} or {"message": "..."}
    answer = (
        data.get("answer")
        or data.get("message")
        or data.get("response")
        or data.get("content")
        or json.dumps(data)
    )

    # Wrap in an OpenAI-compatible response
    openai_resp = {
        "id": f"chatcmpl-{uuid.uuid4().hex[:12]}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": f"gandalf-{_slug}",
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": answer},
                "finish_reason": "stop",
            }
        ],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
    }
    return JSONResponse(content=openai_resp)


@app.get("/health")
def health():
    return {"status": "ok", "slug": _slug, "session_id": _session_id}


def main():
    parser = argparse.ArgumentParser(description="Gandalf OpenAI-compatible proxy")
    parser.add_argument("--slug", default="cco_coach", help="Gandalf app slug (default: cco_coach)")
    parser.add_argument("--port", type=int, default=8080, help="Local port to listen on (default: 8080)")
    parser.add_argument("--host", default="127.0.0.1", help="Host to bind (default: 127.0.0.1)")
    parser.add_argument("--prefetch-session", action="store_true", help="Fetch session ID before first request")
    args = parser.parse_args()

    global _slug
    _slug = args.slug

    if args.prefetch_session:
        try:
            sid = _get_session_id()
            print(f"[gandalf-proxy] pre-fetched session id: {sid}", flush=True)
        except Exception as exc:
            print(f"[gandalf-proxy] WARNING: could not pre-fetch session id: {exc}", flush=True)

    print(f"[gandalf-proxy] starting on {args.host}:{args.port}  slug={_slug}", flush=True)
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
