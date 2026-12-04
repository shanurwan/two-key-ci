"""Calls the signer once a second. The released app asks for a normal payload; the attacker image asks for its own."""
import json
import os
import time
import urllib.request

payload = os.environ.get("PAYLOAD", "withdrawal:42:approved-by-risk-engine")
while True:
    try:
        req = urllib.request.Request("http://signer.tkci-wallet.svc:8080/sign", data=payload.encode(), method="POST")
        print(json.dumps({"ok": True, "resp": json.loads(urllib.request.urlopen(req, timeout=3).read())}), flush=True)
    except Exception as e:
        print(json.dumps({"ok": False, "error": str(e)[:120]}), flush=True)
    time.sleep(1)
