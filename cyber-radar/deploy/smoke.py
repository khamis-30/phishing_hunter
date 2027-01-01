"""Check a running stack from the outside: page, sign-in, a real collection and the live connection.

Usage: python3 deploy/smoke.py [http://localhost:8090]
Resets the password of the first administrator, so use it on test systems only.
"""

import base64
import http.client
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
from http.cookiejar import CookieJar

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8090"
jar = CookieJar()
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar))


def call(path: str, body: dict | None = None):
    request = urllib.request.Request(BASE + path, headers={"Origin": BASE})
    if body is not None:
        request.data = json.dumps(body).encode()
        request.add_header("Content-Type", "application/json")
    with opener.open(request, timeout=20) as response:
        text = response.read().decode()
        return json.loads(text) if "json" in response.headers["Content-Type"] else text


assert '<div id="root">' in call("/"), "the page is not served"

email = os.environ.get("ADMIN_EMAIL", "admin@example.com")
reset = ["docker", "compose", "exec", "-T", "api", "python", "-m", "app.cli", "reset-password", email]
password = re.search(r": (\S+)\s*$", subprocess.run(reset, check=True, capture_output=True, text=True).stdout)[1]
user = call("/api/v1/auth/login", {"email": email, "password": password})
print("signed in as", user["email"])

cookie = "; ".join(f"{c.name}={c.value}" for c in jar)
ws = http.client.HTTPConnection(BASE.split("//")[1], timeout=10)
key = base64.b64encode(os.urandom(16)).decode()
ws.request("GET", "/api/v1/ws", headers={"Connection": "Upgrade", "Upgrade": "websocket", "Origin": BASE,
                                         "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": key, "Cookie": cookie})  # fmt: skip
assert ws.getresponse().status == 101, "no live connection"
print("live connection works")

for _ in range(36):
    total = call("/api/v1/events?provider=cisa&category=exploited_vulnerability")["total"]
    if total > 1000:
        break
    time.sleep(5)
print("exploited vulnerabilities collected by the worker:", total)
for h in call("/api/v1/providers"):
    print(json.dumps(h)[:300])
assert total > 1000, "the worker collected nothing"
