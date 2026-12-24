"""Use a built MANTIS backend like a person would, on a throwaway home folder.

python .github/scripts/selftest_backend.py <backend executable> [tor executable]

Must pass: start, create a vault, reject a wrong password, unlock, mint a StealthKEM address, reach Tor.
Only reported: free Devnet SOL, upload and download, because the public faucet is often rate-limited.
"""
import base64
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

exe, tor = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else "")
home, port, token = tempfile.mkdtemp(), "18977", "selftest-token"
env = {**os.environ, "HOME": home, "USERPROFILE": home, "MANTIS_API_TOKEN": token}
if tor:
    env["MANTIS_TOR_BIN"] = os.path.abspath(tor)
# the app backend and the pip command take different options for "no window"
options = ["--no-browser"] if os.environ.get("SELFTEST_CLI") == "1" else ["--no-window", "--no-tray"]
proc = subprocess.Popen([exe, *options, "--port", port], env=env, start_new_session=True)
base, failed = f"http://127.0.0.1:{port}", []


def api(path, body=None, timeout=120, raw=False):
    req = urllib.request.Request(
        base + path,
        data=None if body is None else json.dumps(body).encode(),
        headers={"X-Mantis-Token": token, "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = r.read()
            return r.status, data if raw else json.loads(data)
    except urllib.error.HTTPError as e:
        return e.code, e.read()[:200]
    except Exception as e:
        return 0, repr(e)


def check(name, ok, info="", required=True):
    print(("PASS " if ok else "FAIL " if required else "SKIP ") + name, info, flush=True)
    if required and not ok:
        failed.append(name)


try:
    for _ in range(120):
        if api("/api/auth/state", timeout=2)[0] == 200:
            break
        time.sleep(0.5)
    check("backend starts", api("/api/auth/state")[0] == 200)
    pw = {"password": "selftest-pass-1", "confirm_password": "selftest-pass-1"}
    code, res = api("/api/auth/create", pw)
    check("create vault, 12 words", code == 200 and len(res["mnemonic"]) == 12)
    api("/api/auth/lock", {})
    check("wrong password refused", api("/api/auth/unlock", {"password": "not-the-one"})[0] == 401)
    check("right password opens", api("/api/auth/unlock", {"password": pw["password"]})[0] == 200)
    code, res = api("/api/status")
    check("Falcon-512 helper ready", code == 200 and res.get("pq_status") == "ready", str(res.get("pq_status") if code == 200 else res))
    code, res = api("/api/stealth/mint", {})
    check("mint StealthKEM address", code == 200 and bool(res.get("ok")), "" if code == 200 else str(res))
    code, res = api("/api/airdrop", {})
    funded = code == 200 and isinstance(res, dict) and bool(res.get("ok"))
    check("free Devnet SOL", funded, "" if funded else str(res)[:160], required=False)
    if funded:
        time.sleep(8)
        text = b"MANTIS self test " + os.urandom(6).hex().encode()
        code, res = api("/api/upload", {"filename": "selftest.txt", "content_b64": base64.b64encode(text).decode()}, 240)
        check("upload to Devnet", code == 200, str(res)[:160], required=False)
        time.sleep(6)
        code, res = api("/api/download?name=selftest.txt", timeout=120, raw=True)
        check("download and decrypt", code == 200 and res == text, required=False)
    if tor and os.environ.get("SELFTEST_NO_NETWORK") != "1":
        api("/api/privacy/settings", {"tor_enabled": True})
        st = {}
        for _ in range(75):
            time.sleep(2)
            code, st = api("/api/privacy/status")
            blob = json.dumps(st) if code == 200 else ""
            if '"tor_ready": true' in blob or '"bootstrap_pct": 100' in blob:
                break
        # the first circuit can be slow or the check site busy: that is the network, not the build
        for _ in range(6):
            code, res = api("/api/privacy/test-tor", {})
            if code == 200 and res.get("is_tor"):
                break
            time.sleep(10)
        check("bundled Tor connects", code == 200 and bool(res.get("ok")) and bool(res.get("is_tor")), str(res if code != 200 else {k: res.get(k) for k in ("ok", "is_tor", "rtt_ms", "error")})[:200] + " " + str({k: st.get(k) for k in ("tor_mode", "bootstrap_pct", "last_error")} if isinstance(st, dict) else st)[:200])
finally:
    try:
        api("/api/wipe-on-exit", {}, 10)
    except Exception:
        pass
    if os.name == "nt":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True)
    else:
        try:
            os.killpg(proc.pid, 15)
        except OSError:
            pass  # already gone
print("RESULT", "failed: " + ", ".join(failed) if failed else "all required checks passed")
sys.exit(1 if failed else 0)
