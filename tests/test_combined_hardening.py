"""Where the two lines of hardening meet: each protection still holds with the other one in place."""

import secrets
import threading
from dataclasses import replace
from datetime import date

import pytest
from conftest import ACCT, bank_change, checks, pay

from agent_checkpoint.checks import IntelSnapshot
from agent_checkpoint.gateway import CheckpointError
from agent_checkpoint.models import Verdict
from agent_checkpoint.store import Payment, Store, Vendor
from agent_checkpoint.tenancy import LEDGER_KEY_DIR, Registry

FRAUD = "GB33BUKB20201555555555"


def row(line, inv, cents, vendor="V1"):
    return {"line": line, "vendor_id": vendor, "vendor_name": vendor, "invoice_number": inv, "amount_cents": cents}


def test_snapshot_keeps_own_and_other_reports_apart_and_belongs_to_one_company(intel):
    intel.report("acme", account=FRAUD)
    intel.report("beta", account=FRAUD)
    snap = IntelSnapshot(intel, "acme", [FRAUD])
    assert snap.standing("account", "gb33 bukb 2020 1555 5555 55", "acme") == (True, 1)
    with pytest.raises(ValueError):
        snap.standing("account", FRAUD, "beta")
    late = IntelSnapshot(intel, "acme", [FRAUD], seconds=-1)
    with pytest.raises(TimeoutError):
        late.standing("account", FRAUD, "acme")


def test_own_report_blocks_even_when_the_account_is_on_file(gw, intel):
    intel.report("acme", account=ACCT)
    d = gw.submit(pay(), agent_id="ap")
    assert d.verdict is Verdict.BLOCK and "known_fraud" in checks(d)


def test_a_file_line_repeating_an_earlier_instalment_exactly_is_a_duplicate(gw, clock):
    for i, cents in enumerate((500_00, 700_00)):  # two instalments already paid
        gw.org.store.record_payment(Payment(f"H{i}", "h", "V1", "9", cents, ACCT, date(2026, 8, 1), "pay", "imported"))
    out = gw.check_run([row(1, "INV-9", 700_00)], "cfo@acme.com", "a" * 64)
    assert out["rows"][0]["verdict"] == "block"
    out = gw.check_run([row(1, "INV-9", 300_00)], "cfo@acme.com", "b" * 64)
    assert out["rows"][0]["verdict"] == "pause"


def test_payment_left_pending_by_a_crash_becomes_unknown_and_is_never_sent_again(gw, clock):
    sent = []

    def die(*a, **k):
        sent.append(1)
        raise KeyboardInterrupt  # the process dies while the bank has the payment

    gw.org.rail.execute = die
    with pytest.raises(KeyboardInterrupt):
        gw.submit(pay(), agent_id="ap")
    assert gw.org.store.execution("R1")["status"] == "pending"
    assert gw.recover() == []  # it may still be under way in another process
    clock.advance(minutes=16)
    assert gw.recover() == ["R1"] and gw.recover() == []
    assert gw.org.store.execution("R1")["status"] == "unknown"
    again = gw.submit(pay(), agent_id="ap")
    assert again.replayed and again.status == "unknown" and again.returned is Verdict.BLOCK
    copy = gw.submit(pay("R2"), agent_id="ap")
    assert copy.verdict is Verdict.BLOCK and "duplicate_payment" in checks(copy)
    assert len(sent) == 1 and gw.org.ledger.find("R1", "executed") is None and gw.org.ledger.pending() == 0


def test_books_that_cannot_be_updated_after_the_bank_took_it_never_say_done(gw, monkeypatch):
    import sqlite3
    real = gw.org.store.finish_execution

    def full(rid, status, detail=""):
        raise sqlite3.OperationalError("disk full")

    monkeypatch.setattr(gw.org.store, "finish_execution", full)
    d = gw.submit(pay(), agent_id="ap")
    assert d.status == "unknown" and d.returned is Verdict.BLOCK
    monkeypatch.setattr(gw.org.store, "finish_execution", real)
    assert gw.submit(pay("R2"), agent_id="ap").verdict is Verdict.BLOCK


def test_vendor_without_an_account_is_never_paid_to_the_invoice_account(gw):
    gw.org.store.upsert_vendor(Vendor("V9", "Blank Co", "--", (), date(2024, 1, 1)))
    d = gw.submit(pay(vendor="V9", po=None, amount=100_00, bank_account_on_invoice=FRAUD), agent_id="ap")
    assert d.verdict is Verdict.BLOCK and "no_account_on_file" in checks(d)


def test_disabled_person_can_do_nothing_an_approver_can(gw):
    d = gw.submit(bank_change(), agent_id="ap")
    gw.resolve(d.ticket_id, "cfo@acme.com", False)
    change = gw.request_contact_change("V1", " Controller@Acme.com ", phone="+1 555 0199")["change_id"]
    with pytest.raises(CheckpointError, match="someone other"):
        gw.decide_contact_change(change, "CONTROLLER@acme.com", True)
    run = gw.check_run([row(1, "INV-9", 700_00)], "cfo@acme.com", "a" * 64)["run_id"]
    gw.person_disabled = lambda p: p == "cfo@acme.com"
    for act in (lambda who: gw.decide_contact_change(change, who, True), lambda who: gw.release_run(run, who),
                gw.allowed_accounts, lambda who: gw.withdraw_report("C1", who), lambda who: gw.report_fraud("C1", who)):
        with pytest.raises(CheckpointError) as e:
            act("CFO@acme.com")
        assert e.value.status == 403
    with pytest.raises(CheckpointError):
        gw.request_contact_change("V2", "cfo@acme.com", phone="+1 555 0111")


def test_log_entry_from_another_thread_does_not_wait_in_this_ones_outbox(gw):
    entered, done = threading.Event(), threading.Event()

    def hold():
        with gw.org.store.tx():
            entered.set()
            done.wait(5)

    t = threading.Thread(target=hold)
    t.start()
    entered.wait(5)
    gw.org.ledger.append("note", "-", {"x": 1})
    assert len(gw.org.ledger.entries("note")) == 1
    done.set()
    t.join()


def test_books_upgraded_by_either_branch_open_whatever_the_column_order(tmp_path):
    path, key = str(tmp_path / "b.db"), secrets.token_bytes(32)
    s = Store(path, key)
    s.upsert_vendor(Vendor("V1", "A", ACCT, (), date(2024, 1, 1), contact_changed_on=date(2026, 1, 2)))
    s.db.execute("ALTER TABLE vendors DROP COLUMN contact_changed_on")  # now bank_fp comes before it
    s.db.close()
    s = Store(path, key)
    assert s.vendor("V1").contact_changed_on is None
    s.upsert_vendor(replace(s.vendor("V1"), contact_changed_on=date(2026, 3, 4)))
    assert s.vendors()[0].contact_changed_on == date(2026, 3, 4) and s.vendor_using_account(ACCT, "") is not None


def test_ledger_key_places_work_together(tmp_path, monkeypatch, capsys):
    data, keys, ledger_keys = tmp_path / "data", tmp_path / "keys", tmp_path / "lk"
    monkeypatch.delenv(LEDGER_KEY_DIR, raising=False)
    Registry(str(data)).create_org("acme", "Acme")
    reg = Registry(str(data), str(keys))
    reg.move_secrets()
    capsys.readouterr()
    reg.gateway("acme").org.ledger.append("note", "-", {})
    assert "next to the ledger" not in capsys.readouterr().err and reg.secrets_beside_data() == []
    ledger_keys.mkdir()
    (keys / "acme" / "ledger.key").rename(ledger_keys / "acme.key")
    monkeypatch.setenv(LEDGER_KEY_DIR, str(ledger_keys))
    assert Registry(str(data), str(keys)).gateway("acme").org.ledger.verify()[0]
    (keys / "acme" / "ledger.key").write_bytes(b"x" * 32)
    with pytest.raises(ValueError, match="differs"):
        Registry(str(data), str(keys)).gateway("acme")
