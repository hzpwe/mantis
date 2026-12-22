import re
import shutil
import subprocess
from pathlib import Path

import pytest

PANEL = Path(__file__).resolve().parents[1] / "mantis" / "panel.html"


def _html():
    return PANEL.read_text(encoding="utf-8")


def test_onboard_modal_four_steps_and_persistence():
    h = _html()
    assert 'id="onboard-modal"' in h
    assert "WELCOME &amp; OPSEC BRIEFING" in h
    assert "OPSEC WARNING: Never fund your MANTIS wallet from a KYC exchange (Binance, Coinbase, Kraken, OKX)" in h
    for t in ("Encrypted Drive M:\\", "Tor &amp; Privacy Shield", "Zcash × StealthKEM"):
        assert t in h
    assert "Don't show on startup" in h
    for bid in ("ob-skip", "ob-back", "ob-next", "btn-quick-guide", "ob-hide-startup"):
        assert f'id="{bid}"' in h
    assert 'localStorage.setItem("mantis_onboarded_v1", "1")' in h
    assert 'localStorage.getItem("mantis_opsec_hide_v041")' in h
    assert "mantis_tour_done_v1" in h
    assert '[data-theme="zcash"]' in h
    assert 'data-th="zcash"' in h
    assert "ZCASH GOLD" in h
    assert "DEVNET (Free Sandbox)" in h
    assert "MAINNET (Permanent Storage)" in h
    assert "Unlimited vault · 1 GB/file" in h


def test_tour_selectors_exist():
    h = _html()
    block = h[h.index("var TOUR_STEPS = ["):]
    block = block[: block.index("];")]
    sels = re.findall(r'el: "#([\w-]+)"', block)
    assert len(sels) >= 6
    for sid in sels:
        assert f'id="{sid}"' in h, sid
    assert "tour-shield-card" in sels and "tour-wallet" in sels


def test_tabs_actions_and_wipe_intact():
    h = _html()
    for tab in ("FILES", "TIME MACHINE", "SHARE", "3-OF-5 QR", "SECURITY", "SETTINGS"):
        assert re.search(r'class="nav-tab[^"]*"[^>]*>' + re.escape(tab) + "</button>", h), tab
    assert 'id="p-security"' in h
    for act in ("share", "tag", "view", "dl", "del"):
        assert f'data-act="{act}"' in h
    assert "UNMOUNT &amp; WIPE" in h and 'id="btn-wipe"' in h
    for bid in ("tg-tor", "tg-burner", "tg-padding", "tg-wipe", "tg-meta", "btn-duress-open", "btn-test-tor",
                "btn-bal-refresh", "btn-airdrop", "btn-load-file", "btn-shield", "btn-tor-pill", "btn-top-lock",
                "btn-shield-configure", "net-btn-devnet", "net-btn-mainnet", "ft-tour", "btn-start-tour", "kv-pq"):
        assert f'id="{bid}"' in h, bid


def test_security_toggles_moved_out_of_sidebar():
    h = _html()
    side = h[h.index('<aside class="side-col">'): h.index("</aside>")]
    assert 'id="tg-tor"' not in side and 'id="tour-shield-card"' in side
    sec = h[h.index('id="p-security"'): h.index('id="p-settings"')]
    for g in ("NETWORK &amp; ANONYMITY", "FILE PROTECTION", "EMERGENCY &amp; VAULT"):
        assert g in sec
    for bid in ("tg-tor", "tg-burner", "tg-padding", "tg-wipe", "tg-meta", "btn-duress-open"):
        assert f'id="{bid}"' in sec


def test_key_controls_have_titles():
    h = _html()
    for bid in ("btn-wipe", "tg-tor", "tg-burner", "tg-padding", "tg-wipe", "tg-meta", "btn-duress-open", "btn-bal-refresh"):
        m = re.search(r'<button[^>]*id="' + bid + r'"[^>]*>', h)
        assert m and 'title="' in m.group(0), bid
    for t in ("tt", "shared", "qr", "settings", "security"):
        m = re.search(r'<button class="nav-tab[^"]*" data-t="' + t + r'"[^>]*>', h)
        assert m and 'title="' in m.group(0), t


def test_big_watermarks():
    h = _html()
    assert 'class="ws-watermark"' in h and 'class="auth-watermark"' in h
    css = h.split(".ws-watermark {")[1].split("}")[0]
    assert "pointer-events: none" in css and "84vmin" in css


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_inline_js_syntax(tmp_path):
    for i, code in enumerate(re.findall(r"<script>(.*?)<\/script>", _html(), re.S)):
        f = tmp_path / f"s{i}.js"
        f.write_text(code, encoding="utf-8")
        r = subprocess.run(["node", "--check", str(f)], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
