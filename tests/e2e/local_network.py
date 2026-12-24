"""Local stand-in network for the full feature run.

A real Solana runtime (LiteSVM) answers the RPC calls MANTIS makes, and a small Irys/Arweave store
checks every ANS-104 signature with its own code. MANTIS reaches both through HTTPS_PROXY, so the
released app runs with its default settings.

python tests/e2e/local_network.py <folder for the test certificate>
"""
import base64, datetime, hashlib, json, os, re, ssl, struct, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from solders.litesvm import LiteSVM
from solders.pubkey import Pubkey
from solders.keypair import Keypair
from solders.transaction import VersionedTransaction
from solders.transaction_metadata import FailedTransactionMetadata
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.x509.oid import NameOID

HOSTS = ("api.devnet.solana.com", "devnet.rpcpool.com", "devnet.irys.xyz", "gateway.irys.xyz", "arweave.net", "ar-io.net")
svm = LiteSVM().with_sigverify(True).with_blockhash_check(True)
L = threading.RLock(); T0 = time.time(); SLOT0 = 1000
txs, by_addr, blobs, irys_bal = {}, {}, {}, {}
DEPOSIT = Keypair()
stats = {"tx": 0, "failed": 0, "blobs": 0, "bad_items": 0, "airdrops": 0}
credited = set()
def slot(): return SLOT0 + int((time.time() - T0) / 0.4)

def record(tx, meta, sl):
    msg = tx.message; keys = [str(k) for k in msg.account_keys]; sig = str(tx.signatures[0])
    memo, ins = None, []
    for ix in msg.instructions:
        pid = keys[ix.program_id_index]; d = {"programId": pid}
        if pid.startswith("Memo"):
            t = bytes(ix.data).decode(); d.update(program="spl-memo", parsed=t); memo = f"[{len(t.encode())}] {t}"
        ins.append(d)
    txs[sig] = {"slot": sl, "blockTime": int(time.time()), "version": "legacy",
        "meta": {"err": None, "fee": 5000 * len(tx.signatures), "logMessages": list(meta.logs())},
        "transaction": {"signatures": [sig], "message": {"accountKeys": [{"pubkey": k} for k in keys], "instructions": ins}}}
    for k in keys:
        by_addr.setdefault(k, []).append({"signature": sig, "slot": sl, "err": None, "memo": memo, "blockTime": int(time.time()), "confirmationStatus": "confirmed"})
    return sig

def rpc(m, p):
    with L:
        sl = slot(); svm.warp_to_slot(sl); ctx = {"slot": sl}
        if m == "getSlot": return sl
        if m == "getBalance": return {"context": ctx, "value": svm.get_balance(Pubkey.from_string(p[0])) or 0}
        if m == "getLatestBlockhash": return {"context": ctx, "value": {"blockhash": str(svm.latest_blockhash()), "lastValidBlockHeight": sl + 150}}
        if m == "requestAirdrop":
            r = svm.airdrop(Pubkey.from_string(p[0]), int(p[1])); stats["airdrops"] += 1
            sig = str(r.signature()); txs[sig] = {"slot": sl, "meta": {"err": None, "fee": 0}, "transaction": {"signatures": [sig], "message": {"accountKeys": [], "instructions": []}}}
            by_addr.setdefault(p[0], []).append({"signature": sig, "slot": sl, "err": None, "memo": None, "confirmationStatus": "confirmed"})
            return sig
        if m == "sendTransaction":
            raw = base64.b64decode(p[0])
            if len(raw) > 1232: raise ValueError(f"transaction too large: {len(raw)}")
            tx = VersionedTransaction.from_bytes(raw)
            if str(tx.signatures[0]) in txs: return str(tx.signatures[0])
            r = svm.send_transaction(tx)
            if isinstance(r, FailedTransactionMetadata):
                stats["failed"] += 1; raise ValueError(f"Transaction simulation failed: {r.err()}")
            stats["tx"] += 1
            return record(tx, r, sl)
        if m == "getSignatureStatuses":
            return {"context": ctx, "value": [({"slot": txs[s]["slot"], "err": None, "confirmations": 1, "confirmationStatus": "confirmed"} if s in txs else None) for s in p[0]]}
        if m == "getTransaction": return txs.get(p[0])
        if m == "getSignaturesForAddress":
            o = p[1] if len(p) > 1 else {}; rows = list(reversed(by_addr.get(p[0], [])))
            if o.get("before"):
                i = next((i for i, r in enumerate(rows) if r["signature"] == o["before"]), None); rows = [] if i is None else rows[i + 1:]
            if o.get("until"):
                i = next((i for i, r in enumerate(rows) if r["signature"] == o["until"]), len(rows)); rows = rows[:i]
            return rows[: int(o.get("limit", 1000))]
        raise ValueError("Method not found: " + m)

def dh(x):
    h = lambda b: hashlib.sha384(b).digest()
    if isinstance(x, bytes): return h(h(b"blob" + str(len(x)).encode()) + h(x))
    acc = h(b"list" + str(len(x)).encode())
    for c in x: acc = h(acc + dh(c))
    return acc

def check_item(b):
    assert struct.unpack("<H", b[:2])[0] == 2, "sig type"
    sig, owner, i = b[2:66], b[66:98], 98
    target = anchor = b""
    f, i = b[i], i + 1
    if f: target, i = b[i:i + 32], i + 32
    f, i = b[i], i + 1
    if f: anchor, i = b[i:i + 32], i + 32
    n, ln = struct.unpack("<QQ", b[i:i + 16]); i += 16; tags, data = b[i:i + ln], b[i + ln:]
    Ed25519PublicKey.from_public_bytes(owner).verify(sig, dh([b"dataitem", b"1", b"2", owner, target, anchor, tags, data]))
    return base64.urlsafe_b64encode(hashlib.sha256(sig).digest()).decode().rstrip("="), str(Pubkey(owner)), data, tags

def price(n): return 0 if n < 102400 else n * 40 // 1000 + 1000

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def out(self, code, body, ct="application/json"):
        body = body if isinstance(body, bytes) else (body if isinstance(body, str) else json.dumps(body)).encode()
        self.send_response(code); self.send_header("Content-Type", ct); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_CONNECT(self):
        host = self.path.split(":")[0]; self.log_host = host
        if host not in HOSTS:
            self.send_error(403); return
        self.send_response(200); self.end_headers()
        try:
            s = CTX.wrap_socket(self.connection, server_side=True)
        except Exception: return
        self.connection = s; self.rfile = s.makefile("rb", -1); self.wfile = s.makefile("wb", 0); self.host = host; self.close_connection = False
    def body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))
    def do_POST(self):
        b = self.body(); host = getattr(self, "host", "local")
        if "irys" in host:
            if self.path == "/tx/solana":
                try: cid, owner, data, tags = check_item(b)
                except Exception as e: stats["bad_items"] += 1; return self.out(400, "bad item " + repr(e))
                with L:
                    cost = price(len(b))
                    if cost > irys_bal.get(owner, 0): return self.out(402, "Not enough balance")
                    irys_bal[owner] = irys_bal.get(owner, 0) - cost; blobs[cid] = (data, tags); stats["blobs"] += 1
                return self.out(200, {"id": cid})
            if self.path == "/account/balance/solana":
                t = json.loads(b)["tx_id"]
                with L:
                    if t in credited or t not in txs: return self.out(400, "unknown tx")
                    credited.add(t); payer = txs[t]["transaction"]["message"]["accountKeys"][0]["pubkey"]
                    now = svm.get_balance(DEPOSIT.pubkey()) or 0; irys_bal[payer] = irys_bal.get(payer, 0) + now - seen_dep[0]; seen_dep[0] = now
                return self.out(200, {"confirmed": True})
            return self.out(404, "no")
        q = json.loads(b)
        def one(c):
            try: return {"jsonrpc": "2.0", "id": c.get("id"), "result": rpc(c["method"], c.get("params") or [])}
            except Exception as e: return {"jsonrpc": "2.0", "id": c.get("id"), "error": {"code": -32002, "message": str(e)}}
        self.out(200, [one(c) for c in q] if isinstance(q, list) else one(q))
    def do_GET(self):
        p = self.path
        if p == "/__stats": return self.out(200, stats)
        if p == "/__dump":
            with L: return self.out(200, {"memos": [i["parsed"] for t in txs.values() for i in t["transaction"]["message"]["instructions"] if "parsed" in i], "blobs": [[base64.b64encode(d).decode(), base64.b64encode(t).decode()] for d, t in blobs.values()]})
        if p == "/info": return self.out(200, {"addresses": {"solana": str(DEPOSIT.pubkey())}})
        m = re.match(r"/price/solana/(\d+)", p)
        if m: return self.out(200, str(price(int(m[1]))), "text/plain")
        if p.startswith("/account/balance/solana"):
            return self.out(200, {"balance": irys_bal.get(p.split("address=")[1], 0)})
        m = re.match(r"/(?:tx/)?([\w-]{43})(?:/data)?$", p)
        if m and m[1] in blobs: return self.out(200, blobs[m[1]][0], "application/octet-stream")
        self.out(404, "not found")
seen_dep = [0]
svm.airdrop(DEPOSIT.pubkey(), 1_000_000); seen_dep[0] = svm.get_balance(DEPOSIT.pubkey())


def make_cert(folder):
    key = ec.generate_private_key(ec.SECP256R1()); now = datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mantis-local-test")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=2))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(h) for h in HOSTS]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True).sign(key, hashes.SHA256()))
    c, k = os.path.join(folder, "c.pem"), os.path.join(folder, "k.pem")
    open(c, "wb").write(cert.public_bytes(serialization.Encoding.PEM))
    open(k, "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return c, k


if __name__ == "__main__":
    CTX = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    CTX.load_cert_chain(*make_cert(sys.argv[1]))
    ThreadingHTTPServer.handle_error = lambda *a: None  # the app closing a connection is not an error
    print("up", flush=True)
    ThreadingHTTPServer(("127.0.0.1", 9555), H).serve_forever()
