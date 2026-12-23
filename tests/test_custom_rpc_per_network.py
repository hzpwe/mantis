import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "mantis"))

from mantis_panel_server import custom_rpc_for_network, load_settings, rpc_mismatch_error, rpc_url_network, save_settings  # noqa: E402
from mantis_tun import MantisTun  # noqa: E402

DEV = "https://devnet.helius-rpc.com/?api-key=TEST"
MAIN = "https://mainnet.helius-rpc.com/?api-key=TEST"


def _write(tmp_path, data):
    (tmp_path / "settings.json").write_text(json.dumps(data), encoding="utf-8")


def test_per_network_rpc_persist_independently(tmp_path):
    save_settings(tmp_path, {"network": "devnet", "custom_rpc_devnet": DEV})
    save_settings(tmp_path, {"network": "mainnet", "custom_rpc_mainnet": MAIN})
    save_settings(tmp_path, {"network": "devnet"})
    s = load_settings(tmp_path)
    assert s["custom_rpc_devnet"] == DEV and s["custom_rpc_mainnet"] == MAIN
    assert custom_rpc_for_network(s, "devnet") == DEV
    assert custom_rpc_for_network(s, "mainnet") == MAIN


def test_devnet_rpc_never_used_on_mainnet(tmp_path):
    save_settings(tmp_path, {"network": "devnet", "custom_rpc_devnet": DEV})
    s = save_settings(tmp_path, {"network": "mainnet"})
    assert custom_rpc_for_network(s, "mainnet") is None
    tun = MantisTun(network="mainnet", custom_rpc_url=custom_rpc_for_network(s, "mainnet"))
    assert all("devnet" not in n.url for n in tun.nodes)


def test_tunnel_drops_opposite_network_url():
    assert all("devnet" not in n.url for n in MantisTun(network="mainnet", custom_rpc_url=DEV).nodes)
    assert all("mainnet" not in n.url for n in MantisTun(network="devnet", custom_rpc_url=MAIN).nodes)
    assert MantisTun(network="mainnet", custom_rpc_url=MAIN).nodes[0].url == MAIN


@pytest.mark.parametrize("legacy,network,expect_dev,expect_main", [
    (DEV, "mainnet", DEV, ""),
    (MAIN, "devnet", "", MAIN),
    ("https://rpc.example.com/", "mainnet", "", "https://rpc.example.com/"),
    ("https://rpc.example.com/", "devnet", "https://rpc.example.com/", ""),
])
def test_legacy_custom_rpc_migrates(tmp_path, legacy, network, expect_dev, expect_main):
    _write(tmp_path, {"network": network, "custom_rpc": legacy})
    s = load_settings(tmp_path)
    assert s["custom_rpc_devnet"] == expect_dev
    assert s["custom_rpc_mainnet"] == expect_main
    if network == "mainnet":
        assert "devnet" not in (custom_rpc_for_network(s, "mainnet") or "")


def test_legacy_ignored_when_new_fields_present(tmp_path):
    _write(tmp_path, {"network": "mainnet", "custom_rpc": DEV, "custom_rpc_mainnet": MAIN})
    s = load_settings(tmp_path)
    assert s["custom_rpc_mainnet"] == MAIN and s["custom_rpc_devnet"] == ""


def test_mismatched_save_rejected_with_clear_error(tmp_path):
    with pytest.raises(ValueError) as e:
        save_settings(tmp_path, {"custom_rpc_mainnet": DEV})
    assert "mainnet.helius-rpc.com" in str(e.value)
    msg = rpc_mismatch_error(MAIN, "devnet")
    assert "Mainnet" in msg and "devnet.helius-rpc.com" in msg
    assert rpc_url_network(DEV) == "devnet" and rpc_url_network(MAIN) == "mainnet"
    assert rpc_url_network("https://rpc.example.com/") is None


def test_api_guard_present_in_handler():
    src = (Path(__file__).resolve().parents[1] / "mantis" / "mantis_panel_server.py").read_text(encoding="utf-8")
    assert "rpc_mismatch_error(url, net)" in src
    html = (Path(__file__).resolve().parents[1] / "mantis" / "panel.html").read_text(encoding="utf-8")
    assert '".helius-rpc.com/?api-key=..."' in html
