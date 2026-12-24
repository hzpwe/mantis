"""Use every feature of a built MANTIS backend on a local Solana and Arweave stand-in.

pip install solders cryptography pillow
python tests/e2e/full_run.py <mantis-backend executable>
"""
import atexit, base64, io, json, os, pathlib, random, signal, subprocess, sys, tempfile, time, urllib.error, urllib.parse, urllib.request
from PIL import Image
from PIL.TiffImagePlugin import IFDRational

exe = os.path.abspath(sys.argv[1]); tmp = tempfile.mkdtemp(prefix="mantis-e2e")
net = subprocess.Popen([sys.executable, str(pathlib.Path(__file__).with_name("local_network.py")), tmp], stdout=subprocess.PIPE)
atexit.register(net.kill)
assert net.stdout.readline().strip() == b"up", "local network did not start"
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
class App:
    n = 0
    def __init__(s, extra=()):
        App.n += 1; s.port = 19100 + App.n; s.home = tempfile.mkdtemp(prefix="mh")
        env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
        env.update(HOME=s.home, USERPROFILE=s.home, APPDATA=s.home, LOCALAPPDATA=s.home, MANTIS_API_TOKEN="t", HTTPS_PROXY="http://127.0.0.1:9555", HTTP_PROXY="http://127.0.0.1:9555", REQUESTS_CA_BUNDLE=os.path.join(tmp, "c.pem"), NO_PROXY="127.0.0.1")
        s.p = subprocess.Popen([exe, "--no-window", "--no-tray", "--port", str(s.port)], env=env, start_new_session=True, stdout=open(os.path.join(tmp, f"app{App.n}.log"), "w"), stderr=subprocess.STDOUT)
        atexit.register(s.kill)
        for _ in range(120):
            if s("/api/auth/state")[0] == 200: break
            time.sleep(.5)
    def __call__(s, path, body=None, raw=False, t=400):
        r = urllib.request.Request(f"http://127.0.0.1:{s.port}{path}", None if body is None else json.dumps(body).encode(), {"X-Mantis-Token": "t", "Content-Type": "application/json"})
        try:
            with opener.open(r, timeout=t) as f: d = f.read(); return f.status, d if raw else json.loads(d)
        except urllib.error.HTTPError as e:
            d = e.read()
            try: return e.code, json.loads(d)
            except Exception: return e.code, d[:200]
        except Exception as e: return 0, repr(e)
    def kill(s):
        if os.name == "nt": subprocess.run(["taskkill", "/F", "/T", "/PID", str(s.p.pid)], capture_output=True); return
        try: os.killpg(s.p.pid, signal.SIGKILL)
        except OSError: pass
bad = []
def ck(name, ok, info=""):
    print(("PASS " if ok else "FAIL ") + name, str(info)[:260] if (info != "" ) else "", flush=True)
    if not ok: bad.append(name)
def up(a, name, data, **k): return a("/api/upload", {"filename": name, "content_b64": base64.b64encode(data).decode(), "confirm_heavy": True, "override_limit": True, **k})
def get(a, name, slot=None):
    c, d = a("/api/download?" + urllib.parse.urlencode({"name": name, **({"slot": slot} if slot else {})}), raw=True); return d if c == 200 else (c, d)
PW = "correct horse 9"
A = App(); c, r = A("/api/auth/create", {"password": PW, "confirm_password": PW}); words = r["mnemonic"]; ck("vault created, 12 words", c == 200 and len(words) == 12)
c, r = up(A, "x.txt", b"hello"); ck("upload with 0 SOL is refused with a clear message", c == 409 and r.get("insufficient_sol"), r.get("error"))
c, r = A("/api/airdrop", {})
ck("free test SOL", c == 200 and r.get("ok"), r if not (isinstance(r, dict) and r.get("ok")) else "")
c, st = A("/api/status"); addrA = st.get("pubkey"); ck("status: Devnet by default, 1 SOL", c == 200 and st["network"] == "devnet" and st["balance_sol"] == 1.0)
# files
im = Image.effect_noise((900, 700), 60).convert("RGB"); ex = Image.Exif(); ex[0x010F] = "SECRETCAM"; ex[0x013B] = "SecretAuthor"
g = ex.get_ifd(0x8825); g[1] = "N"; g[2] = (IFDRational(48), IFDRational(51), IFDRational(29)); g[3] = "E"; g[4] = (IFDRational(2), IFDRational(17), IFDRational(40))
b = io.BytesIO(); im.save(b, "JPEG", exif=ex, quality=90); jpg = b.getvalue()
small = ("private diary line " * 60).encode(); rnd = random.Random(7).randbytes(3_300_000)
c, r = up(A, "diary.txt", small, tags="notes,private"); ck("small file, stored on Solana", c == 200 and r.get("ok"), r.get("error") or "")
c, r = up(A, "holiday.jpg", jpg); ck("photo, stored on Arweave", c == 200 and r.get("ok"), r.get("error") or "")
c, r = up(A, "archive.bin", rnd); ck("3.3 MB file, paid Arweave upload", c == 200 and r.get("ok"), r.get("error") or "")
c, r = up(A, "chain-only.bin", rnd[:20000], storage_mode="inline"); ck("20 KB forced on Solana only", c == 200 and r.get("ok"), r.get("error") or "")
c, f = A("/api/files"); names = [x["name"] for x in f["files"]]; ck("file list", sorted(names) == ["archive.bin", "chain-only.bin", "diary.txt", "holiday.jpg"], names)
ck("download small = original", get(A, "diary.txt") == small); ck("download 3.3 MB = original", get(A, "archive.bin") == rnd); ck("download 20 KB = original", get(A, "chain-only.bin") == rnd[:20000])
j = get(A, "holiday.jpg"); ok = isinstance(j, bytes); e2 = Image.open(io.BytesIO(j)).getexif() if ok else {}
ck("photo comes back without GPS, camera, author", ok and b"SECRETCAM" in jpg and b"SECRETCAM" not in j and b"SecretAuthor" not in j and not dict(e2.get_ifd(0x8825)) and Image.open(io.BytesIO(j)).size == (900, 700))
c, r = A("/api/search?q=diary"); ck("search by name", c == 200 and "diary.txt" in json.dumps(r)); c, r = A("/api/search?q=&tag=private"); ck("search by tag", c == 200 and "diary.txt" in json.dumps(r) and "archive.bin" not in json.dumps(r.get("results", r)))
c, r = A("/api/preview", {"filename": "diary.txt"}, raw=True); ck("preview", c == 200 and b"private diary" in r)
c, r = A("/api/save-download", {"name": "holiday.jpg"}); ck("save to Downloads", c == 200 and os.path.isfile(r.get("path", "")) and open(r["path"], "rb").read() == j, r.get("error") or "")
# time machine
c, r = A("/api/snapshots"); s1 = max(x["slot"] for x in r["snapshots"]); time.sleep(1.2)
c, r = up(A, "diary.txt", b"second version"); ck("same name uploaded again", c == 200 and r.get("ok"), r.get("error") or ""); time.sleep(1)
c, r = A("/api/delete", {"filename": "archive.bin"}); ck("delete", c == 200 and r.get("ok", True), r.get("error") or ""); c, f = A("/api/files"); ck("deleted file gone from list", "archive.bin" not in [x["name"] for x in f["files"]])
ck("new version is read", get(A, "diary.txt") == b"second version")
c, r = A("/api/time-travel", {"slot": s1}); c2, f = A("/api/files"); ck("Time Machine: old state, read-only", c == 200 and r["read_only"] and "archive.bin" in [x["name"] for x in f["files"]])
ck("Time Machine: old version and deleted file open", get(A, "diary.txt", s1) == small and get(A, "archive.bin", s1) == rnd)
c, r = A("/api/delete", {"filename": "diary.txt"}); ck("Time Machine: delete refused", c == 409); A("/api/time-travel", {"slot": None}); c, f = A("/api/files"); ck("back to now", not f["read_only"])
# second person
B = App(); B("/api/auth/create", {"password": PW, "confirm_password": PW}); B("/api/airdrop", {}); c, sb = B("/api/status"); addrB = sb.get("pubkey"); ck("second person has own address", addrB and addrB != addrA)
c, r = A("/api/share", {"filename": "holiday.jpg", "recipient": addrB, "send_on_chain": True, "note": "for you"}); tok = r.get("share_token"); ck("share one file on chain", c == 200 and tok and r.get("tx_sig"), r.get("error") or "")
c, r = B("/api/shares/incoming"); ck("receiver finds it", c == 200 and "holiday.jpg" in json.dumps(r), r.get("error") if isinstance(r, dict) else r)
c, r = B("/api/shares/open", {"token": tok}); ck("receiver opens it", c == 200 and open(r["path"], "rb").read() == j and r["note"] == "for you", r.get("error") or "")
c, r = A("/api/shares/open", {"token": tok[:-6] + "AAAAAA"}); ck("changed share token refused", c in (400, 403, 500))
C = App(); C("/api/auth/create", {"password": PW, "confirm_password": PW}); c, r = C("/api/shares/open", {"token": tok}); ck("a stranger cannot open it", c != 200, r.get("error"))
# StealthKEM
c, r = B("/api/stealth/mint", {}); sk = r["minted"]["copy_address"]; c, r = A("/api/stealth/seal", {"recipient_address": sk, "filename": "deal.pdf", "file_b64": base64.b64encode(rnd[:300000]).decode(), "save_to_downloads": True}); ck("StealthKEM: seal", c == 200 and r.get("ok"), r.get("error") or ""); skem = r["skem_json"]
c, r = B("/api/stealth/unseal", {"skem_json": skem}); ck("StealthKEM: receiver opens", c == 200 and base64.b64decode(r["file_b64"]) == rnd[:300000]); c, r = C("/api/stealth/unseal", {"skem_json": skem}); ck("StealthKEM: stranger cannot", c != 200 or not r.get("ok"))
c, r = A("/api/stealth/send-via-solana", {"recipient": addrB}); ck("StealthKEM: send through Solana", c == 200 and r.get("ok"), r.get("error") or ""); c, r = B("/api/stealth/unseal-share", {"token": r.get("share_token") or ""}); ck("StealthKEM: open from Solana", c == 200 and base64.b64decode(r["file_b64"]) == rnd[:300000], r.get("error") or "")
B("/api/stealth/rotate", {}); c, r = B("/api/stealth/unseal", {"skem_json": skem}); ck("StealthKEM: old envelope opens after ROTATE", c == 200 and r.get("ok"))
# one-time wallet
A("/api/privacy/settings", {"burner_wallets_enabled": True}); c, r = up(A, "burner.txt", b"one-time wallet"); ck("one-time wallet upload", c == 200 and r.get("ok") and get(A, "burner.txt") == b"one-time wallet", r.get("error") or r.get("message") or "")
A("/api/privacy/settings", {"burner_wallets_enabled": False})
# recovery
c, r = A("/api/recovery/split", {"password": PW, "threshold": 3, "total": 5}); sh = [x if isinstance(x, str) else (x.get("text") or x.get("shard") or x.get("encoded") or x.get("payload")) for x in r.get("shards", [])]; ck("3-of-5 shards made", c == 200 and len(sh) == 5 and all(sh), r.get("error") or list(r))
want = {n: get(A, n) for n in [x["name"] for x in A("/api/files")[1]["files"]]}
D = App(); c, r = D("/api/recovery/recover", {"shards": sh[:2], "new_password": "another pass 1"}); ck("2 shards are not enough", c != 200)
c, r = D("/api/recovery/recover", {"shards": [sh[0], sh[2], sh[4]], "new_password": "another pass 1"}); ck("3 shards restore the vault on a clean PC", c == 200, r.get("error") or ""); D("/api/refresh", {})
got = {x["name"] for x in D("/api/files")[1]["files"]}; ck("  all files are back and equal", got == set(want) and all(get(D, n) == v for n, v in want.items()), sorted(got ^ set(want)))
E = App(); c, r = E("/api/auth/restore", {"mnemonic": " ".join(words), "password": "third pass 1", "confirm_password": "third pass 1"}); ck("12 words restore the vault on a clean PC", c == 200, r.get("error") or ""); E("/api/refresh", {})
got = {x["name"] for x in E("/api/files")[1]["files"]}; ck("  all files are back and equal", got == set(want) and all(get(E, n) == v for n, v in want.items()), sorted(got ^ set(want)))
# lock, duress, wipe
c, r = A("/api/auth/duress/setup", {"current_password": PW, "duress_password": "decoy pass 1"}); ck("duress password set", c == 200, r.get("error") or ""); A("/api/auth/lock", {}); c, f = A("/api/files"); ck("locked vault shows nothing", c in (401, 403, 423), c)
c, r = A("/api/auth/unlock", {"password": "wrong one"}); ck("wrong password refused", c in (401, 403)); c, r = A("/api/auth/unlock", {"password": "decoy pass 1"}); A("/api/refresh", {}); c, f = A("/api/files"); ck("duress password opens an empty vault", c == 200 and f["files"] == [])
A("/api/auth/lock", {}); A("/api/auth/unlock", {"password": PW}); A("/api/refresh", {}); c, f = A("/api/files"); ck("real password still opens the real vault", c == 200 and {x["name"] for x in f["files"]} == set(want))
c, r = E("/api/wipe", {}); ck("wipe", c == 200, r.get("error") or ""); c, d = E("/api/download?name=diary.txt", raw=True); ck("nothing opens after wipe", c != 200, c)
# what outsiders see
d = json.loads(opener.open("http://127.0.0.1:9555/__dump").read()); blob = "\n".join(d["memos"]).encode() + b"".join(base64.b64decode(x) + base64.b64decode(y) for x, y in d["blobs"])
leak = [w for w in (b"diary", b"holiday", b"archive.bin", b"private", b"SECRETCAM", b"deal.pdf", b"for you", small[:12], rnd[1000:1016], rnd[:16]) if w in blob]; ck("public data holds no names, tags or content", not leak, leak)
st = json.loads(opener.open("http://127.0.0.1:9555/__stats").read()); ck("network accepted every transaction and signature", st["bad_items"] == 0, st)
print("RESULT", "all checks passed" if not bad else "FAILED: " + "; ".join(bad))
sys.exit(bool(bad))
