"""MANTIS-TUN: Multi-RPC Failover Engine & Priority Fee Mode Controller for Solana Devnet."""

from __future__ import annotations

import os
import random
from concurrent.futures import ThreadPoolExecutor
import threading
import time
from dataclasses import dataclass
from typing import Any, Optional

import requests

from privacy import TorProxyUnavailableError, get_active_privacy

PUBLIC_DEVNET_RPC = "https://api.devnet.solana.com"
TRITON_DEVNET_RPC = "https://devnet.rpcpool.com"
PUBLIC_MAINNET_RPC = "https://api.mainnet-beta.solana.com"
ANKR_MAINNET_RPC = "https://rpc.ankr.com/solana"

# Priority fee presets (micro-lamports per CU at 600,000 CU limit)
# cheap: 0 priority fee -> 5,000 lamports/tx (0.000005 SOL)
# fast:  50,000 micro-lamports/CU * 600,000 CU = 30,000 lamports priority -> 35,000 lamports/tx (0.000035 SOL)
FEE_MODES = {
    "cheap": {"label": "Standard (low fee)", "micro_lamports_per_cu": 0},
    "fast": {"label": "Fast (priority fee)", "micro_lamports_per_cu": 50_000},
}


@dataclass
class RpcNode:
    name: str
    url: str
    healthy: bool = True
    latency_ms: Optional[float] = None
    last_slot: int = 0
    last_error: Optional[str] = None
    fail_count: int = 0
    success_count: int = 0

    def public_dict(self) -> dict[str, Any]:
        # Never expose raw URLs that may contain API keys
        return {
            "name": self.name,
            "healthy": self.healthy,
            "latency_ms": round(self.latency_ms, 1) if self.latency_ms is not None else None,
            "last_slot": self.last_slot,
            "fail_count": self.fail_count,
            "success_count": self.success_count,
            "last_error": self.last_error,
        }


@dataclass
class FailoverEvent:
    timestamp: float
    from_node: str
    to_node: str
    method: str
    reason: str
    switch_ms: float


def _url_net(url: str) -> Optional[str]:
    try:
        from urllib.parse import urlparse
        host = (urlparse(url).hostname or url).lower()
    except Exception:
        host = str(url).lower()
    d, m = "devnet" in host, "mainnet" in host
    return "devnet" if d and not m else ("mainnet" if m and not d else None)


class MantisTun:
    """Serverless multi-RPC tunnel with live health/latency probing and automatic mid-op failover."""

    def __init__(
        self,
        nodes: Optional[list[RpcNode]] = None,
        fee_mode: str = "cheap",
        timeout: float = 12.0,
        network: str = "devnet",
        custom_rpc_url: Optional[str] = None,
    ):
        self.network: str = "mainnet" if network == "mainnet" else "devnet"
        custom = (custom_rpc_url or "").strip()
        if nodes is None:
            nodes = self.default_nodes_for_network(self.network)
            if custom and _url_net(custom) not in (None, self.network):
                custom = ""
            if custom.startswith(("http://", "https://")):
                nodes.insert(0, RpcNode(name="Custom RPC", url=custom))
        self.has_dedicated_rpc: bool = bool(custom) or bool(os.environ.get("HELIUS_API_KEY", "").strip()) or any("helius" in n.url for n in nodes)
        self.rate_limit_hits: int = 0
        if not nodes:
            raise ValueError("MantisTun requires at least one RPC node")
        self.nodes: list[RpcNode] = nodes
        self.active_idx: int = 0
        self.timeout = timeout
        self.fee_mode: str = fee_mode if fee_mode in FEE_MODES else "cheap"
        self.failover_events: list[FailoverEvent] = []
        self._lock = threading.Lock()
        self.session = requests.Session()

    @classmethod
    def default_nodes_for_network(cls, network: str) -> list[RpcNode]:
        if network == "mainnet":
            return cls.default_mainnet_nodes()
        return cls.default_devnet_nodes()

    @staticmethod
    def default_mainnet_nodes() -> list[RpcNode]:
        nodes: list[RpcNode] = []
        helius_key = os.environ.get("HELIUS_API_KEY", "").strip()
        if helius_key:
            nodes.append(
                RpcNode(
                    name="Helius Mainnet",
                    url=f"https://mainnet.helius-rpc.com/?api-key={helius_key}",
                )
            )
        nodes.append(RpcNode(name="Solana Official Mainnet", url=PUBLIC_MAINNET_RPC))
        nodes.append(RpcNode(name="Ankr Solana Mainnet", url=ANKR_MAINNET_RPC))
        return nodes

    @staticmethod
    def default_devnet_nodes() -> list[RpcNode]:
        nodes: list[RpcNode] = []
        helius_key = os.environ.get("HELIUS_API_KEY", "").strip()
        if helius_key:
            nodes.append(
                RpcNode(
                    name="Helius Devnet",
                    url=f"https://devnet.helius-rpc.com/?api-key={helius_key}",
                )
            )
        nodes.append(RpcNode(name="Solana Official Devnet", url=PUBLIC_DEVNET_RPC))
        nodes.append(RpcNode(name="Triton RPC Pool Devnet", url=TRITON_DEVNET_RPC))
        return nodes

    @property
    def active_node(self) -> RpcNode:
        return self.nodes[self.active_idx]

    @property
    def priority_micro_lamports(self) -> int:
        return FEE_MODES[self.fee_mode]["micro_lamports_per_cu"]

    def set_fee_mode(self, mode: str) -> str:
        if mode not in FEE_MODES:
            raise ValueError(f"Unknown fee mode: {mode}")
        self.fee_mode = mode
        return self.fee_mode

    def probe_all(self, select_best: bool = True, timeout: float = 2.5) -> list[dict[str, Any]]:
        """Probe every RPC node in parallel with getSlot and record RTT in ms."""
        proxies = get_active_privacy().get_proxies_or_raise()
        if proxies is not None:
            self.session.trust_env = False

        def _probe_one(node: RpcNode) -> None:
            t0 = time.perf_counter()
            try:
                r = self.session.post(
                    node.url,
                    json={"jsonrpc": "2.0", "id": 1, "method": "getSlot", "params": [{"commitment": "confirmed"}]},
                    timeout=timeout,
                    proxies=proxies,
                )
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                if r.status_code == 200:
                    body = r.json()
                    if "result" in body:
                        node.healthy = True
                        node.latency_ms = elapsed_ms
                        node.last_slot = int(body["result"])
                        node.last_error = None
                        return
                node.healthy = False
                node.latency_ms = None
                node.last_error = f"HTTP {r.status_code}"
            except Exception as exc:
                node.healthy = False
                node.latency_ms = None
                # Sanitize any accidental URL/key from exception message
                node.last_error = type(exc).__name__

        if len(self.nodes) <= 1:
            for node in self.nodes:
                _probe_one(node)
        else:
            with ThreadPoolExecutor(max_workers=min(len(self.nodes), 6)) as pool:
                list(pool.map(_probe_one, self.nodes))

        if select_best:
            healthy_indices = [i for i, n in enumerate(self.nodes) if n.healthy and n.latency_ms is not None]
            if healthy_indices:
                best = min(healthy_indices, key=lambda i: self.nodes[i].latency_ms or 99999.0)
                with self._lock:
                    self.active_idx = best
        return [n.public_dict() for n in self.nodes]

    @staticmethod
    def _is_rate_limit_error(err_obj: Any) -> bool:
        if isinstance(err_obj, dict):
            code = err_obj.get("code")
            if code in (-32005, 429):
                return True
            msg = str(err_obj.get("message") or "").lower()
            return any(tok in msg for tok in ("too many requests", "rate limit", "rate-limit", "429"))
        low = str(err_obj or "").lower()
        return any(tok in low for tok in ("too many requests", "rate limit", "rate-limit", "429"))

    @staticmethod
    def _is_non_transient_rpc_error(err_obj: Any) -> bool:
        if isinstance(err_obj, dict):
            code = err_obj.get("code")
            if code in (-32002, -32600, -32601, -32602):
                return True
        low = str(err_obj or "").lower()
        return any(tok in low for tok in ("invalidaccountforfee", "insufficientfunds", "may not be used to pay transaction fees"))

    def rpc_call(self, method: str, params: list[Any], retries_per_node: int = 4, max_rounds: int = 5) -> Any:
        """Execute JSON-RPC call on active node; exponential backoff on HTTP 429 / -32005 / rate-limit and failover across nodes."""
        n_nodes = len(self.nodes)
        start_idx = self.active_idx
        last_err: Optional[str] = None
        failover_t0: Optional[float] = None
        failed_from_name: Optional[str] = None
        failed_reason: Optional[str] = None

        backoffs = [1.2, 2.5, 5.0, 8.0]
        round_rate_limited = False
        for round_idx in range(max_rounds):
            if round_idx > 0:
                if round_rate_limited:
                    time.sleep(backoffs[min(round_idx - 1, len(backoffs) - 1)] + random.uniform(0, 0.4))
                else:
                    time.sleep(min(0.6 * (2 ** (round_idx - 1)), 3.0))
            round_rate_limited = False
            for offset in range(n_nodes):
                idx = (start_idx + offset) % n_nodes
                node = self.nodes[idx]
                payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}

                node_rate_limited = False
                for attempt in range(retries_per_node):
                    t0 = time.perf_counter()
                    try:
                        proxies = get_active_privacy().get_proxies_or_raise()
                        if proxies is not None:
                            self.session.trust_env = False
                        resp = self.session.post(node.url, json=payload, timeout=self.timeout, proxies=proxies)
                        rtt_ms = (time.perf_counter() - t0) * 1000.0
                        if resp.status_code == 429:
                            last_err = "Rate-limited (auto-pacing)"
                            node.last_error = last_err
                            node_rate_limited = True
                            round_rate_limited = True
                            with self._lock:
                                self.rate_limit_hits += 1
                            if attempt < retries_per_node - 1:
                                ra = resp.headers.get("Retry-After")
                                base_delay = backoffs[min(attempt, len(backoffs) - 1)]
                                try:
                                    wait = float(ra) if ra else base_delay + random.uniform(0, 0.35)
                                except ValueError:
                                    wait = base_delay + random.uniform(0, 0.35)
                                time.sleep(min(max(wait, 0.2), 12.0))
                                continue
                            break
                        resp.raise_for_status()
                        body = resp.json()
                        if "error" in body:
                            err_obj = body["error"]
                            if self._is_non_transient_rpc_error(err_obj):
                                raise RuntimeError(f"RPC {method} chain error: {err_obj}")
                            if self._is_rate_limit_error(err_obj):
                                last_err = "Rate-limited (auto-pacing)"
                                node.last_error = last_err
                                node_rate_limited = True
                                round_rate_limited = True
                                with self._lock:
                                    self.rate_limit_hits += 1
                                if attempt < retries_per_node - 1:
                                    base_delay = backoffs[min(attempt, len(backoffs) - 1)]
                                    time.sleep(base_delay + random.uniform(0, 0.35))
                                    continue
                                break
                            last_err = f"RPC error: {err_obj}"
                            node.last_error = last_err
                            break

                        # Success!
                        node.healthy = True
                        node.latency_ms = rtt_ms
                        node.last_error = None
                        node.success_count += 1
                        if method == "getSlot" and isinstance(body["result"], int):
                            node.last_slot = body["result"]

                        if offset > 0 and failed_from_name is not None and failover_t0 is not None:
                            switch_ms = (time.perf_counter() - failover_t0) * 1000.0
                            with self._lock:
                                self.active_idx = idx
                                self.failover_events.append(
                                    FailoverEvent(
                                        timestamp=time.time(),
                                        from_node=failed_from_name,
                                        to_node=node.name,
                                        method=method,
                                        reason=failed_reason or "unreachable",
                                        switch_ms=switch_ms,
                                    )
                                )
                        return body["result"]

                    except RuntimeError:
                        raise
                    except TorProxyUnavailableError:
                        raise
                    except Exception as exc:
                        last_err = type(exc).__name__
                        node.last_error = last_err
                        if attempt < retries_per_node - 1:
                            time.sleep(0.15)

                # Node failed all attempts -> begin failover (429 = slow down, not an outage)
                if not node_rate_limited:
                    node.healthy = False
                node.fail_count += 1
                if failover_t0 is None:
                    failover_t0 = time.perf_counter()
                    failed_from_name = node.name
                    failed_reason = last_err or "timeout"

        raise RuntimeError(f"MANTIS-TUN: all {n_nodes} RPC nodes failed for {method} (last: {last_err})")


    def rpc_batch_call(
        self,
        calls: list[tuple[str, list[Any]]],
        retries_per_node: int = 3,
        max_rounds: int = 3,
    ) -> list[Any]:
        """Execute multiple JSON-RPC calls in a single HTTP POST batch with graceful fallback to single calls."""
        if not calls:
            return []
        if len(calls) == 1:
            return [self.rpc_call(calls[0][0], calls[0][1])]

        n_nodes = len(self.nodes)
        start_idx = self.active_idx
        payload = [
            {"jsonrpc": "2.0", "id": i, "method": method, "params": params}
            for i, (method, params) in enumerate(calls)
        ]
        backoffs = [0.8, 1.8, 3.5]

        for round_idx in range(max_rounds):
            if round_idx > 0:
                time.sleep(backoffs[min(round_idx - 1, len(backoffs) - 1)] + random.uniform(0, 0.25))
            for offset in range(n_nodes):
                idx = (start_idx + offset) % n_nodes
                node = self.nodes[idx]
                for attempt in range(retries_per_node):
                    t0 = time.perf_counter()
                    try:
                        proxies = get_active_privacy().get_proxies_or_raise()
                        if proxies is not None:
                            self.session.trust_env = False
                        resp = self.session.post(node.url, json=payload, timeout=self.timeout, proxies=proxies)
                        rtt_ms = (time.perf_counter() - t0) * 1000.0
                        if resp.status_code == 429:
                            node.last_error = "Rate-limited (auto-pacing)"
                            with self._lock:
                                self.rate_limit_hits += 1
                            if attempt < retries_per_node - 1:
                                ra = resp.headers.get("Retry-After")
                                base_delay = backoffs[min(attempt, len(backoffs) - 1)]
                                try:
                                    wait = float(ra) if ra else base_delay + random.uniform(0, 0.3)
                                except ValueError:
                                    wait = base_delay + random.uniform(0, 0.3)
                                time.sleep(min(max(wait, 0.2), 8.0))
                                continue
                            break
                        if resp.status_code in (400, 405, 413, 415, 422):
                            # Node does not support JSON-RPC batching -> fallback cleanly
                            return [self.rpc_call(m, p) for m, p in calls]
                        resp.raise_for_status()
                        body = resp.json()
                        if not isinstance(body, list):
                            return [self.rpc_call(m, p) for m, p in calls]

                        by_id: dict[int, dict[str, Any]] = {}
                        for item in body:
                            if isinstance(item, dict) and isinstance(item.get("id"), int):
                                by_id[item["id"]] = item

                        node.healthy = True
                        node.latency_ms = rtt_ms
                        node.last_error = None
                        node.success_count += 1
                        if offset > 0:
                            with self._lock:
                                self.active_idx = idx

                        results: list[Any] = [None] * len(calls)
                        retry_indices: list[int] = []
                        for i, (m, _p) in enumerate(calls):
                            entry = by_id.get(i)
                            if entry is None:
                                retry_indices.append(i)
                                continue
                            if "error" in entry:
                                err_obj = entry["error"]
                                if self._is_non_transient_rpc_error(err_obj):
                                    raise RuntimeError(f"RPC {m} chain error: {err_obj}")
                                if self._is_rate_limit_error(err_obj):
                                    with self._lock:
                                        self.rate_limit_hits += 1
                                retry_indices.append(i)
                                continue
                            results[i] = entry.get("result")

                        for i in retry_indices:
                            m, p = calls[i]
                            results[i] = self.rpc_call(m, p)
                        return results
                    except RuntimeError:
                        raise
                    except TorProxyUnavailableError:
                        raise
                    except Exception:
                        if attempt < retries_per_node - 1:
                            time.sleep(0.15)
        # Final graceful fallback to individual calls
        return [self.rpc_call(m, p) for m, p in calls]

    def status_dict(self) -> dict[str, Any]:
        healthy_count = sum(1 for n in self.nodes if n.healthy)
        latest_slot = max((n.last_slot for n in self.nodes), default=0)
        return {
            "active_node": self.active_node.name,
            "healthy_count": healthy_count,
            "total_nodes": len(self.nodes),
            "latest_slot": latest_slot,
            "fee_mode": self.fee_mode,
            "fee_mode_label": FEE_MODES[self.fee_mode]["label"],
            "priority_micro_lamports": self.priority_micro_lamports,
            "nodes": [n.public_dict() for n in self.nodes],
            "failover_count": len(self.failover_events),
            "recent_failovers": [
                {
                    "from": e.from_node,
                    "to": e.to_node,
                    "method": e.method,
                    "reason": e.reason,
                    "switch_ms": round(e.switch_ms, 1),
                }
                for e in self.failover_events[-5:]
            ],
        }
