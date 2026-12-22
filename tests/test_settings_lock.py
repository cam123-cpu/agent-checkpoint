"""CA-1: two writers of keys.json / policy.json could undo each other, so a revoked key worked again."""

import os
import subprocess
import sys
import threading
import time
from dataclasses import replace

import pytest

from agent_checkpoint import filelock
from agent_checkpoint.policy import AgentScope
from agent_checkpoint.tenancy import Registry

SCOPE = AgentScope(("pay",), 100_00, 200_00)


@pytest.fixture
def home(tmp_path):
    reg = Registry(str(tmp_path / "home"))
    reg.create_org("acme", "Acme")
    return reg.home


def test_a_revoked_key_stays_revoked_while_another_process_adds_keys(home):
    """The command line adds agents in a loop while the server revokes: nothing comes back, nothing is lost."""
    code = ("import sys; from agent_checkpoint.tenancy import Registry; from agent_checkpoint.policy import AgentScope\n"
            "r = Registry(sys.argv[1]); print('go', flush=True)\n"
            "for i in range(25): r.add_agent('acme', f'cli-{i}', AgentScope(('pay',), 100, 200))\n")
    src = os.path.join(os.path.dirname(__file__), "..", "src")
    server = Registry(home)
    keys = [server.add_agent("acme", f"old-{i}", SCOPE) for i in range(25)]
    other = subprocess.Popen([sys.executable, "-c", code, home], stdout=subprocess.PIPE, text=True,
                             env={**os.environ, "PYTHONPATH": os.path.abspath(src)})
    assert other.stdout.readline().strip() == "go"
    for i, key in enumerate(keys):
        assert server.revoke(key) if i % 2 else server.remove_agent("acme", f"old-{i}") == 1
    assert other.wait(60) == 0
    assert [k for k in keys if server.lookup(k)] == []
    agents = server.policy("acme").agents
    assert {f"cli-{i}" for i in range(25)} <= set(agents)
    assert not any(f"old-{i}" in agents for i in range(0, 25, 2))


def test_simultaneous_changes_in_one_server_are_all_kept(home):
    reg, errors = Registry(home), []

    def add(i):
        try:
            reg.add_agent("acme", f"a{i}", SCOPE)
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=add, args=(i,)) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == [] and len(reg.policy("acme").agents) == 20 and len(reg.agent_key_count("acme")) == 20
    assert [f for f in os.listdir(home) if f.endswith(".tmp")] == []


def test_a_settings_change_keeps_what_another_process_changed(home):
    server, cli = Registry(home), Registry(home)
    gw = server.gateway("acme")
    cli.change_policy("acme", lambda p: replace(p, approval_limit_cents=500_00))
    server.change_policy("acme", lambda p: replace(p, mode="enforce"))
    now = Registry(home).policy("acme")
    assert (now.mode, now.approval_limit_cents) == ("enforce", 500_00)
    gw.refresh()
    assert gw.org.policy == now


def test_waiting_for_the_lock_is_bounded_and_changes_nothing(home, monkeypatch):
    monkeypatch.setattr(filelock, "LOCK_SECONDS", 0.2)
    a, b = Registry(home), Registry(home)
    before = b.policy("acme")
    with a._settings():
        start = time.monotonic()
        with pytest.raises(filelock.SettingsBusy):
            b.change_policy("acme", lambda p: replace(p, mode="enforce"))
        assert time.monotonic() - start < 3
    assert b.policy("acme") == before
    b.change_policy("acme", lambda p: replace(p, mode="enforce"))   # free again


def test_the_single_sign_on_secret_moves_with_the_other_keys(home, tmp_path):
    from agent_checkpoint.oidc import SSOConfig
    reg = Registry(home)
    cfg = SSOConfig("google", "client", domain="acme.com")
    cfg.save(reg.org_dir("acme"), "hush", reg.secret_path("sso.secret", "acme"))
    assert any(p.endswith("sso.secret") for p in reg.secrets_beside_data())
    apart = Registry(home, str(tmp_path / "keys"))
    apart.move_secrets()
    assert apart.secrets_beside_data() == []
    assert SSOConfig.load(apart.org_dir("acme"), apart.secret_path("sso.secret", "acme"))[1] == "hush"
