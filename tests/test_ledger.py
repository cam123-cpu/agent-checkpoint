"""The log: refuses edits, detects rewrites even with the database protections removed, and truncation."""

import hashlib
import hmac
import json
import sqlite3

import pytest

from agent_checkpoint.ledger import Ledger


def fill(path, n=5):
    led = Ledger(path, b"k" * 32)
    for i in range(n):
        led.append("decision", f"R{i}", {"verdict": "block", "amount": 48_000_00, "i": i})
    return led


def test_refuses_update_and_delete(tmp_path):
    fill(str(tmp_path / "l.db"))
    raw = sqlite3.connect(str(tmp_path / "l.db"))
    for sql in ("UPDATE ledger SET body = '{}'", "DELETE FROM ledger"):
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            raw.execute(sql)


def test_detects_rewrite_with_triggers_dropped(tmp_path):
    path = str(tmp_path / "l.db")
    led = fill(path)
    assert led.verify()[0]
    raw = sqlite3.connect(path, isolation_level=None)
    raw.execute("DROP TRIGGER ledger_no_update")
    raw.execute("""UPDATE ledger SET body = '{"amount":4800000,"i":2,"verdict":"go"}' WHERE seq = 3""")
    ok, why = led.verify()
    assert not ok and "entry 3" in why


def test_detects_rehash_without_the_key(tmp_path):
    path = str(tmp_path / "l.db")
    led = fill(path, 1)
    raw = sqlite3.connect(path, isolation_level=None)
    raw.execute("DROP TRIGGER ledger_no_update")
    seq, at, kind, rid, prev = raw.execute("SELECT seq, at, kind, request_id, prev_hash FROM ledger").fetchone()
    body = '{"verdict":"go"}'
    digest = hashlib.sha256(json.dumps([prev, at, kind, rid, body], sort_keys=True,
                                       separators=(",", ":")).encode()).hexdigest()
    raw.execute("UPDATE ledger SET body = ?, hash = ? WHERE seq = 1", (body, digest))
    ok, why = led.verify()
    assert not ok and "not signed" in why


def test_published_head_catches_truncation(tmp_path):
    path = str(tmp_path / "l.db")
    led = fill(path, 4)
    published = led.head()
    raw = sqlite3.connect(path, isolation_level=None)
    raw.execute("DROP TRIGGER ledger_no_delete")
    raw.execute("DELETE FROM ledger WHERE seq = 4")
    assert led.verify()[0]                       # a chain alone can't see a missing tail...
    ok, why = led.verify(expected_head=published)
    assert not ok and "published" in why         # ...a published head can


def test_old_published_head_still_matches_after_growth(tmp_path):
    led = fill(str(tmp_path / "l.db"), 3)
    head = led.head()
    led.append("decision", "R9", {})
    assert led.verify(expected_head=head)[0]


def test_gateway_writes_every_step(gw):
    from conftest import pay
    d = gw.submit(pay(amount=12_000_00, po="PO-BIG"), agent_id="ap")
    gw.resolve(d.ticket_id, "cfo@acme.com", True, "ok")
    kinds = [e["kind"] for e in gw.org.ledger.entries()]
    assert kinds == ["decision", "human_decision", "executed"]
    assert gw.org.ledger.verify()[0]


def test_verify_for_pages_is_cached_until_the_head_moves(tmp_path):
    """Resilience: the overview and audit pages re-verified the whole chain on every load."""
    led = fill(str(tmp_path / "l.db"))
    calls = []
    real = led.verify
    led.verify = lambda *a, **k: calls.append(1) or real(*a, **k)
    assert led.verify_cached()[0] and led.verify_cached()[0]
    assert len(calls) == 1
    led.append("decision", "R9", {"verdict": "go"})
    assert led.verify_cached() == (True, "6 entries, chain intact") and len(calls) == 2


def _rewrite_with(path, key):
    """Audit M-5 (P11): drop the trigger, change every approver name, and re-sign the chain with `key`."""
    from agent_checkpoint.ledger import GENESIS, _canonical
    db = sqlite3.connect(path, isolation_level=None)
    db.execute("DROP TRIGGER ledger_no_update")
    prev = GENESIS
    for seq, at, kind, rid, body in db.execute("SELECT seq, at, kind, request_id, body FROM ledger ORDER BY seq").fetchall():
        b = json.loads(body)
        if b.get("approver"):
            b["approver"] = "someone-else@acme.com"
            body = _canonical(b)
        digest = hashlib.sha256(_canonical([prev, at, kind, rid, body]).encode()).hexdigest()
        sig = hmac.new(key, digest.encode(), hashlib.sha256).hexdigest()
        db.execute("UPDATE ledger SET body=?, prev_hash=?, hash=?, sig=? WHERE seq=?", (body, prev, digest, sig, seq))
        prev = digest
    db.close()


def _company(tmp_path, monkeypatch, key_dir=None):
    from dataclasses import replace

    from agent_checkpoint.notify import WebhookNotifier
    from agent_checkpoint.tenancy import Registry
    if key_dir:
        monkeypatch.setenv("CHECKPOINT_LEDGER_KEY_DIR", str(key_dir))
    else:
        monkeypatch.delenv("CHECKPOINT_LEDGER_KEY_DIR", raising=False)
    reg = Registry(str(tmp_path / "home"))
    reg.create_org("acme", "Acme")
    reg.save_policy("acme", replace(reg.policy("acme"), approvers=("bob@acme.com",)))
    (tmp_path / "home" / "orgs" / "acme" / "notify.json").write_text(json.dumps(
        {"webhook_url": "https://hooks.example/x", "publish_head": True, "publish_head_minutes": 0}))
    sent = []
    real_init = WebhookNotifier.__init__

    def init(self, url, approve_url=""):  # never touch the network: collect what would be posted
        real_init(self, url, approve_url, post=lambda u, body, headers: sent.append(json.loads(body)))
    monkeypatch.setattr(WebhookNotifier, "__init__", init)
    return reg, sent


def test_published_head_exposes_a_rewrite_signed_with_the_key_next_to_the_ledger(tmp_path, monkeypatch):
    """With the key in the data folder a rewrite re-signs cleanly (verify() alone passes), but the head that was
    published to the webhook no longer matches."""
    reg, sent = _company(tmp_path, monkeypatch)
    gw = reg.gateway("acme")
    gw.org.ledger.append("human_decision", "R1", {"approver": "bob@acme.com", "status": "approved"})
    published = gw.publish_head()
    assert published and sent[-1]["ledger_head"]["hash"] == published["hash"]
    path = str(tmp_path / "home" / "orgs" / "acme" / "ledger.db")
    _rewrite_with(path, (tmp_path / "home" / "orgs" / "acme" / "ledger.key").read_bytes())
    led = Ledger(path, (tmp_path / "home" / "orgs" / "acme" / "ledger.key").read_bytes())
    assert led.verify()[0]  # what the key-next-to-the-ledger setup can't catch on its own
    ok, why = led.verify(published)
    assert not ok and "published" in why


def test_ledger_key_kept_outside_the_data_folder(tmp_path, monkeypatch, capsys):
    reg, _ = _company(tmp_path, monkeypatch, key_dir=tmp_path / "keys")
    assert not (tmp_path / "home" / "orgs" / "acme" / "ledger.key").exists()
    assert (tmp_path / "keys" / "acme.key").exists()
    gw = reg.gateway("acme")
    gw.org.ledger.append("human_decision", "R1", {"approver": "bob@acme.com", "status": "approved"})
    assert "warning" not in capsys.readouterr().err
    path = str(tmp_path / "home" / "orgs" / "acme" / "ledger.db")
    _rewrite_with(path, b"a key the attacker guessed".ljust(32, b"!"))  # the real key isn't in the data folder
    assert not gw.org.ledger.verify()[0]


def test_ledger_key_next_to_the_ledger_warns_and_two_different_keys_are_refused(tmp_path, monkeypatch, capsys):
    from agent_checkpoint.tenancy import Registry
    reg, _ = _company(tmp_path, monkeypatch)
    reg.gateway("acme")
    assert "stored next to the ledger" in capsys.readouterr().err
    (tmp_path / "keys").mkdir()
    (tmp_path / "keys" / "acme.key").write_bytes(b"x" * 32)
    monkeypatch.setenv("CHECKPOINT_LEDGER_KEY_DIR", str(tmp_path / "keys"))
    with pytest.raises(ValueError, match="differs"):
        Registry(str(tmp_path / "home")).gateway("acme")


def test_verify_against_a_published_head_over_http(tmp_path, monkeypatch):
    import threading
    import urllib.request

    from agent_checkpoint.server import make_server
    reg, _ = _company(tmp_path, monkeypatch)
    key = reg.add_approver("acme", "bob@acme.com")
    gw = reg.gateway("acme")
    gw.org.ledger.append("decision", "R1", {"x": 1})
    head = gw.org.ledger.head()
    srv = make_server(reg, port=0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        def verify(seq, h):
            req = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}/v1/ledger/verify?seq={seq}&hash={h}",
                                         headers={"Authorization": f"Bearer {key}"})
            with urllib.request.urlopen(req) as r:
                return json.loads(r.read())["ok"]
        assert verify(head["seq"], head["hash"])
        assert not verify(head["seq"] + 5, head["hash"])
    finally:
        srv.shutdown()
