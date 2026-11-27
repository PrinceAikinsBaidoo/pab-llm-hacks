"""Find API endpoints in the JS bundle."""
import httpx, re

r = httpx.get("https://play.lakera.ai/assets/index-5df8b6a7.js", timeout=60)
content = r.text
# Search for /api/ patterns
matches = re.findall(r'["\'/](?:api|gandalf)[^"\'<>\s]{3,80}', content)
unique = sorted(set(m for m in matches if m.count("/") >= 2))
for m in unique[:50]:
    print(m)
