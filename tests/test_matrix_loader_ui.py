from pathlib import Path
import re

PANEL = Path(__file__).resolve().parents[1] / "mantis" / "panel.html"


def _html():
    return PANEL.read_text(encoding="utf-8")


def test_matrix_mantis_loader_present():
    h = _html()
    assert "MATRIX MANTIS" in h
    assert "MANTIS_MX_SVG" in h and "mantisFillLoaders" in h
    assert "@keyframes mxWave" in h
    m = re.search(r'var MANTIS_MX_SVG = "(.*?)";', h)
    assert m and m.group(1).count("<rect") >= 40
    assert "var(--accent)" in h and "fill: currentColor" in h
    assert "border-right-color: transparent" not in h.split(".btn-loading {")[0].split(".mantis-spinner {")[-1]


def test_all_loading_states_use_matrix_loader():
    h = _html()
    assert 'class="tor-boot-ind"><span class="mantis-spinner">' in h
    assert '<span class="mantis-spinner lg"></span><div>Syncing encrypted files' in h
    assert '<span class="mantis-spinner lg"></span><div>Decrypting in RAM' in h
    assert "bal-ref-btn.spin" not in h


def test_auth_watermark_offline_and_passive():
    h = _html()
    assert '<img class="auth-watermark" src="/assets/mantis-mascot.png"' in h
    css = h.split("#auth-overlay .auth-watermark {")[1].split("}")[0]
    assert "pointer-events: none" in css
    op = float(re.search(r"opacity:\s*([0-9.]+)", css).group(1))
    assert 0.05 <= op <= 0.10
    assert "https://" not in h.split("MANTIS_MX_SVG")[1].split("</script>")[0].replace("http://www.w3.org/2000/svg", "")
