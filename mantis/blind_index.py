"""MANTIS Local Encrypted Blind Search Index (SQLite + HMAC-SHA256 Blind Tokens + AES-256-GCM + Solana Integrity Hash)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_WORD_RE = re.compile(r"[a-z0-9\u0400-\u04ff]+")
_TAG_CLEAN_RE = re.compile(r"[^a-z0-9_\-\u0400-\u04ff]+")
NONCE_SIZE = 12


def derive_index_keys(master_key_bytes: bytes) -> tuple[bytes, bytes]:
    """Derive independent 32-byte HMAC token key and AES-256-GCM metadata key via HKDF-SHA256."""
    if not master_key_bytes or len(master_key_bytes) < 16:
        raise ValueError("master_key_bytes must be at least 16 bytes")
    salt = b"MANTIS-BLIND-INDEX-SALT-V1"
    hmac_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"MANTIS-BLIND-INDEX-HMAC-V1",
    ).derive(bytes(master_key_bytes))
    meta_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"MANTIS-BLIND-INDEX-META-V1",
    ).derive(bytes(master_key_bytes))
    return hmac_key, meta_key


def normalize_tags(tags: Optional[list[str] | str]) -> list[str]:
    """Normalize tags to lowercase, deduplicated, alphanumeric/underscore/hyphen tokens."""
    if tags is None:
        return []
    raw_list = [tags] if isinstance(tags, str) else list(tags)
    out: list[str] = []
    seen: set[str] = set()
    for item in raw_list:
        for piece in str(item).replace(",", " ").split():
            cleaned = _TAG_CLEAN_RE.sub("", piece.strip().lstrip("#").lower())[:32]
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                out.append(cleaned)
    out.sort()
    return out[:16]


def tokenize_for_index(
    filename: str,
    tags: Optional[list[str]] = None,
    storage_mode: str = "inline",
) -> set[str]:
    """Generate deterministic pre-HMAC blind search tokens (words, trigrams, ext, tags, storage mode)."""
    tokens: set[str] = set()
    fn_low = filename.lstrip("/").lower()
    words = _WORD_RE.findall(fn_low)
    for w in words:
        tokens.add(f"w:{w}")
        if len(w) >= 3:
            for i in range(len(w) - 2):
                tokens.add(f"tri:{w[i : i + 3]}")
        elif len(w) == 2:
            tokens.add(f"bi:{w}")

    ext = Path(fn_low).suffix.lstrip(".")
    if ext:
        tokens.add(f"ext:{ext}")

    for t in normalize_tags(tags):
        tokens.add(f"tag:{t}")
        if len(t) >= 3:
            for i in range(len(t) - 2):
                tokens.add(f"tri:{t[i : i + 3]}")

    mode = "hybrid" if storage_mode == "hybrid" else "inline"
    tokens.add(f"mode:{mode}")
    return tokens


class BlindSearchIndex:
    """
    Zero-plaintext local SQLite blind index.
    On disk: ONLY opaque HMAC-SHA256 blind tokens and AES-256-GCM encrypted metadata rows.
    """

    def __init__(self, db_path: str | Path, master_key_bytes: bytes):
        self._is_memory = str(db_path) == ":memory:"
        self.db_path = Path(db_path) if not self._is_memory else Path(":memory:")
        self._mem_conn: Optional[sqlite3.Connection] = None
        if not self._is_memory:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        else:
            self._mem_conn = sqlite3.connect(":memory:", check_same_thread=False)
        self._hmac_key, self._meta_key = derive_index_keys(master_key_bytes)
        self._aesgcm = AESGCM(self._meta_key)
        self._lock = threading.RLock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        if self._is_memory:
            if self._mem_conn is None:
                self._mem_conn = sqlite3.connect(":memory:", check_same_thread=False)
            return self._mem_conn
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.execute("PRAGMA journal_mode=DELETE;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def close(self) -> None:
        with self._lock:
            if self._mem_conn is not None:
                try:
                    self._mem_conn.close()
                except Exception:
                    pass
                self._mem_conn = None

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS files (
                    file_key TEXT PRIMARY KEY,
                    enc_meta BLOB NOT NULL,
                    meta_hash TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS tokens (
                    token_hmac TEXT NOT NULL,
                    file_key TEXT NOT NULL,
                    PRIMARY KEY (token_hmac, file_key)
                );
                CREATE INDEX IF NOT EXISTS idx_tokens_hmac ON tokens(token_hmac);
                CREATE TABLE IF NOT EXISTS state (
                    k TEXT PRIMARY KEY,
                    v TEXT NOT NULL
                );
                """
            )
            conn.execute("INSERT OR IGNORE INTO state(k, v) VALUES('schema_version', '1')")

    def _file_key(self, filename: str) -> str:
        clean = filename.lstrip("/")
        return hmac.new(self._hmac_key, b"file:" + clean.encode("utf-8"), hashlib.sha256).hexdigest()

    def _token_hmac(self, token: str) -> str:
        return hmac.new(self._hmac_key, token.encode("utf-8"), hashlib.sha256).digest()[:16].hex()

    def _encrypt_meta(self, file_key: str, meta_obj: dict[str, Any]) -> tuple[bytes, str]:
        canonical = json.dumps(meta_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        meta_hash = hashlib.sha256(canonical).hexdigest()
        nonce = os.urandom(NONCE_SIZE)
        ct = self._aesgcm.encrypt(nonce, canonical, file_key.encode("ascii"))
        return nonce + ct, meta_hash

    def _decrypt_meta(self, file_key: str, enc_meta: bytes) -> dict[str, Any]:
        if len(enc_meta) < NONCE_SIZE + 16:
            raise ValueError("Truncated encrypted index row")
        pt = self._aesgcm.decrypt(enc_meta[:NONCE_SIZE], enc_meta[NONCE_SIZE:], file_key.encode("ascii"))
        return json.loads(pt.decode("utf-8"))

    @staticmethod
    def _build_entry_obj(filename: str, meta: dict[str, Any]) -> dict[str, Any]:
        clean = filename.lstrip("/")
        storage = str(meta.get("storage", "inline"))
        cid = meta.get("cid")
        return {
            "name": clean,
            "size": int(meta.get("size", 0)),
            "sectors": int(meta.get("n", len(meta.get("sectors", [])))),
            "sha256": str(meta.get("sha256", ""))[:12],
            "mtime": int(meta.get("mtime", 0)),
            "storage": storage,
            "backend": str(meta.get("backend", "solana-memo")),
            "cid": cid,
            "gateway_url": f"https://gateway.irys.xyz/{cid}" if cid else None,
            "tags": normalize_tags(meta.get("tags")),
        }

    def upsert_file(self, filename: str, meta: dict[str, Any]) -> str:
        """Encrypt and upsert a single file entry + its blind tokens, returning the new index SHA-256."""
        entry = self._build_entry_obj(filename, meta)
        fk = self._file_key(entry["name"])
        enc_meta, meta_hash = self._encrypt_meta(fk, entry)
        tok_hashes = [
            (self._token_hmac(t), fk)
            for t in tokenize_for_index(entry["name"], entry["tags"], entry["storage"])
        ]
        now = int(time.time())
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO files(file_key, enc_meta, meta_hash, updated_at) VALUES(?, ?, ?, ?)",
                (fk, enc_meta, meta_hash, now),
            )
            conn.execute("DELETE FROM tokens WHERE file_key = ?", (fk,))
            conn.executemany("INSERT OR IGNORE INTO tokens(token_hmac, file_key) VALUES(?, ?)", tok_hashes)
            idx_hash = self._compute_hash_conn(conn)
            conn.execute("INSERT OR REPLACE INTO state(k, v) VALUES('index_sha256', ?)", (idx_hash,))
            return idx_hash

    def remove_file(self, filename: str) -> str:
        """Remove a file entry and all its blind tokens, returning the new index SHA-256."""
        fk = self._file_key(filename)
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM tokens WHERE file_key = ?", (fk,))
            conn.execute("DELETE FROM files WHERE file_key = ?", (fk,))
            idx_hash = self._compute_hash_conn(conn)
            conn.execute("INSERT OR REPLACE INTO state(k, v) VALUES('index_sha256', ?)", (idx_hash,))
            return idx_hash

    def rebuild_from_manifest(self, manifest: dict[str, Any]) -> str:
        """Atomically wipe and rebuild the encrypted SQLite blind index from a verified Solana manifest."""
        files_map = manifest.get("files", {}) if isinstance(manifest, dict) else {}
        now = int(time.time())
        file_rows: list[tuple[str, bytes, str, int]] = []
        tok_rows: list[tuple[str, str]] = []
        for name, meta in sorted(files_map.items()):
            if not isinstance(meta, dict) or meta.get("deleted", False):
                continue
            entry = self._build_entry_obj(name, meta)
            fk = self._file_key(entry["name"])
            enc_meta, meta_hash = self._encrypt_meta(fk, entry)
            file_rows.append((fk, enc_meta, meta_hash, now))
            for t in tokenize_for_index(entry["name"], entry["tags"], entry["storage"]):
                tok_rows.append((self._token_hmac(t), fk))

        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM tokens")
            conn.execute("DELETE FROM files")
            if file_rows:
                conn.executemany(
                    "INSERT INTO files(file_key, enc_meta, meta_hash, updated_at) VALUES(?, ?, ?, ?)",
                    file_rows,
                )
            if tok_rows:
                conn.executemany(
                    "INSERT OR IGNORE INTO tokens(token_hmac, file_key) VALUES(?, ?)",
                    tok_rows,
                )
            idx_hash = self._compute_hash_conn(conn)
            conn.execute("INSERT OR REPLACE INTO state(k, v) VALUES('index_sha256', ?)", (idx_hash,))
            return idx_hash

    def _compute_hash_conn(self, conn: sqlite3.Connection) -> str:
        rows = conn.execute("SELECT file_key, meta_hash FROM files ORDER BY file_key ASC").fetchall()
        canonical = "\n".join(f"{fk}:{mh}" for fk, mh in rows).encode("ascii")
        return hashlib.sha256(canonical).hexdigest()

    def compute_index_hash(self) -> str:
        """Compute deterministic SHA-256 over all sorted (file_key, meta_hash) records."""
        with self._lock, self._connect() as conn:
            return self._compute_hash_conn(conn)

    def verify_against_chain_hash(self, expected_hash: Optional[str]) -> dict[str, Any]:
        """Verify local SQLite index rows (AES-GCM authenticity + meta_hash) against Solana manifest index_sha256."""
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT file_key, enc_meta, meta_hash FROM files ORDER BY file_key ASC").fetchall()
            recomputed_pairs: list[str] = []
            for fk, enc_meta, stored_mh in rows:
                try:
                    obj = self._decrypt_meta(fk, bytes(enc_meta))
                    canonical = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                    actual_mh = hashlib.sha256(canonical).hexdigest()
                    if actual_mh != stored_mh:
                        return {
                            "verified": False,
                            "local_hash": "corrupted",
                            "chain_hash": expected_hash,
                            "status": "mismatch",
                        }
                    recomputed_pairs.append(f"{fk}:{actual_mh}")
                except Exception:
                    return {
                        "verified": False,
                        "local_hash": "corrupted",
                        "chain_hash": expected_hash,
                        "status": "mismatch",
                    }
            local_hash = hashlib.sha256("\n".join(recomputed_pairs).encode("ascii")).hexdigest()

        if not expected_hash:
            return {
                "verified": True,
                "local_hash": local_hash,
                "chain_hash": None,
                "status": "unanchored",
            }
        if local_hash == expected_hash:
            return {
                "verified": True,
                "local_hash": local_hash,
                "chain_hash": expected_hash,
                "status": "verified",
            }
        return {
            "verified": False,
            "local_hash": local_hash,
            "chain_hash": expected_hash,
            "status": "mismatch",
        }

    def search(
        self,
        query: str = "",
        tag: Optional[str] = None,
        storage_mode: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        """
        Perform blind search over HMAC-SHA256 tokens using SQL INTERSECT,
        decrypting ONLY matching candidate rows and verifying exact substrings.
        """
        req_tokens: list[str] = []
        plain_terms: list[str] = []
        req_tags: list[str] = []
        req_exts: list[str] = []

        if tag:
            for t in normalize_tags(tag):
                req_tags.append(t)
                req_tokens.append(f"tag:{t}")

        if storage_mode in ("hybrid", "inline"):
            req_tokens.append(f"mode:{storage_mode}")

        for raw_part in (query or "").strip().split():
            p = raw_part.strip().lower()
            if not p:
                continue
            if p.startswith("#") and len(p) > 1:
                for t in normalize_tags(p[1:]):
                    req_tags.append(t)
                    req_tokens.append(f"tag:{t}")
            elif p.startswith(".") and len(p) > 1:
                ext = _TAG_CLEAN_RE.sub("", p[1:])
                if ext:
                    req_exts.append(ext)
                    req_tokens.append(f"ext:{ext}")
            else:
                words = _WORD_RE.findall(p)
                for w in words:
                    plain_terms.append(w)
                    if len(w) >= 3:
                        for i in range(len(w) - 2):
                            req_tokens.append(f"tri:{w[i : i + 3]}")
                    elif len(w) == 2:
                        req_tokens.append(f"bi:{w}")

        with self._lock, self._connect() as conn:
            if req_tokens:
                uniq_hmacs = list(dict.fromkeys(self._token_hmac(t) for t in req_tokens))
                subq = " INTERSECT ".join("SELECT file_key FROM tokens WHERE token_hmac = ?" for _ in uniq_hmacs)
                fks = [r[0] for r in conn.execute(subq, uniq_hmacs).fetchall()]
                if not fks:
                    return []
                placeholders = ",".join("?" for _ in fks)
                rows = conn.execute(
                    f"SELECT file_key, enc_meta FROM files WHERE file_key IN ({placeholders})",
                    fks,
                ).fetchall()
            else:
                rows = conn.execute("SELECT file_key, enc_meta FROM files").fetchall()

        results: list[dict[str, Any]] = []
        for fk, enc_meta in rows:
            obj = self._decrypt_meta(fk, bytes(enc_meta))
            name_low = obj["name"].lower()
            tags_set = set(obj.get("tags") or [])

            if req_tags and not all(t in tags_set for t in req_tags):
                continue
            if req_exts and not any(name_low.endswith("." + ext) for ext in req_exts):
                continue
            if plain_terms:
                haystack = name_low + " " + " ".join(tags_set)
                if not all(term in haystack for term in plain_terms):
                    continue
            results.append(obj)

        results.sort(key=lambda x: x["name"].lower())
        return results

    def list_all_tags(self) -> list[dict[str, Any]]:
        """Return sorted list of {tag, count} across all indexed files."""
        counts: dict[str, int] = {}
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT file_key, enc_meta FROM files").fetchall()
        for fk, enc_meta in rows:
            obj = self._decrypt_meta(fk, bytes(enc_meta))
            for t in obj.get("tags") or []:
                counts[t] = counts.get(t, 0) + 1
        return [{"tag": k, "count": v} for k, v in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))]
