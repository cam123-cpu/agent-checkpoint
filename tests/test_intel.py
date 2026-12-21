"""The shared fraud network."""

from datetime import date

from conftest import ACCT, bank_change, checks, pay, policy

from agent_checkpoint.models import Verdict
from agent_checkpoint.sandbox import make_org
from agent_checkpoint.store import Vendor

FRAUD = "GB33BUKB20201555555555"


def other_company(intel, clock, org_id="beta"):
    g = make_org(org_id, org_id.title() + " Corp", policy(), intel=intel, clock=clock)
    g.org.store.upsert_vendor(Vendor("V1", "Acme Supplies", "US1111", ("acmesupplies.com",), date(2024, 1, 1)))
    return g


def test_rejected_as_fraud_protects_every_company(gw, intel, clock):
    d = gw.submit(pay(bank_account_on_invoice=FRAUD), agent_id="ap")
    gw.resolve(d.ticket_id, "cfo@acme.com", False, "vendor says they never changed banks", fraud=True)
    beta = other_company(intel, clock)
    d2 = beta.submit(bank_change(acct=FRAUD), agent_id="ap")  # from the vendor's real domain, even
    # One other company's report warns; it doesn't block on its own say-so.
    assert d2.verdict is Verdict.PAUSE and "network_report" in checks(d2) and "known_fraud" not in checks(d2)
    intel.report("gamma", account=FRAUD)  # a second company saw it too
    d3 = beta.submit(bank_change(rid="C2", acct=FRAUD), agent_id="ap")
    assert d3.verdict is Verdict.BLOCK and "known_fraud" in checks(d3)
    # The reporting company's own report blocks for itself.
    d4 = gw.submit(bank_change(rid="C9", acct=FRAUD), agent_id="ap")
    assert d4.verdict is Verdict.BLOCK and "known_fraud" in checks(d4)


def test_one_company_cannot_poison_the_network_against_another_companys_real_vendor(gw, intel, clock):
    """Audit H-2 (P4): a company submits a payment carrying the victim's real vendor account and domain, then
    reports it. The victim's normal payment to that vendor must not be blocked."""
    from agent_checkpoint.sandbox import make_org
    evil = make_org("evil", "Evil Co", policy(), intel=intel, clock=clock)
    evil.org.store.upsert_vendor(Vendor("X1", "Shell Co", "US1111", ("shellco.example",), date(2024, 1, 1)))
    evil.submit({"request_id": "P1", "action": "pay", "vendor_id": "X1", "amount_cents": 100_00, "invoice_number": "1",
                 "bank_account_on_invoice": ACCT,
                 "evidence": [{"kind": "invoice", "ref": "x", "sender": "billing@acmesupplies.com"}],
                 "instructed_by": {"source": "human", "identity": "x"}}, agent_id="ap")
    evil.report_fraud("P1", "cfo@acme.com")
    intel.report("evil-2", account=ACCT, domain="acmesupplies.com")  # even a second company can't block it
    d = gw.submit(pay("V-1", 1_000_00, "INV-5", po=None), agent_id="ap")
    assert d.verdict is Verdict.PAUSE and "known_fraud" in checks(d)
    assert all(f.verdict is not Verdict.BLOCK for f in d.findings), [f.message for f in d.findings]


def test_fraud_reports_lapse_and_can_be_withdrawn(intel, monkeypatch):
    import agent_checkpoint.intel as intel_mod
    intel.report("acme", account=FRAUD, domain="evil.example")
    assert intel.account_reports(FRAUD) == 1 and len(intel.reports("acme")) == 2
    assert intel.withdraw("acme", domain="evil.example") == 1 and intel.domain_reports("evil.example") == 0
    monkeypatch.setattr(intel_mod, "REPORT_DAYS", -1)  # every report is now older than the window
    assert intel.account_reports(FRAUD) == 0 and intel.reports()[0]["lapsed"]


def test_blocked_lookalike_domain_can_be_reported(gw, intel, clock):
    gw.submit(bank_change(sender="ap@acmesupp1ies.com"), agent_id="ap")
    gw.report_fraud("C1", "cfo@acme.com")
    beta = other_company(intel, clock)
    d = beta.submit(pay(sender="ap@acmesupp1ies.com"), agent_id="ap")
    assert "network_report" in checks(d)


def test_our_own_forwarding_domain_is_never_reported(gw, intel):
    d = gw.submit(pay(amount=12_000_00, po="PO-BIG", sender="fraud@evil.example",
                      instructed_by={"source": "email", "identity": "fraud@evil.example via ap@acme.com"}), agent_id="ap")
    gw.resolve(d.ticket_id, "cfo@acme.com", False, fraud=True)
    assert intel.domain_reports("evil.example") == 1 and intel.domain_reports("acme.com") == 0


def test_real_vendor_details_are_never_reported(gw, intel):
    d = gw.submit(pay(amount=12_000_00, po="PO-BIG"), agent_id="ap")
    gw.resolve(d.ticket_id, "cfo@acme.com", False, fraud=True)
    assert intel.domain_reports("acmesupplies.com") == 0
    assert intel.account_reports(gw.org.store.vendor("V1").bank_account) == 0


def test_payment_to_a_reported_account_on_file_is_stopped_even_if_the_request_omits_it(gw, intel):
    """The payee is the account on file. The request does not have to repeat it for the fraud list to apply.
    Because it is on file, a report pauses it for a person (H-2) rather than blocking it outright."""
    intel.report("beta", account=ACCT)
    intel.report("gamma", account=ACCT)
    d = gw.submit(pay(), agent_id="ap")
    assert d.verdict is Verdict.PAUSE and "known_fraud" in checks(d)
    assert gw.org.store.payments() == []


def test_network_stores_no_raw_account_numbers(intel):
    intel.report("acme", account=FRAUD)
    intel.report("acme", domain="evil.example")
    rows = intel.db.execute("SELECT value FROM reports").fetchall()
    assert FRAUD not in str(rows) and "evil" not in str(rows)  # neither accounts nor domains are readable
    assert intel.account_reports("gb33 bukb 2020 1555 5555 55") == 1 and intel.domain_reports("EVIL.example") == 1


def test_free_mail_is_never_listed(gw, intel):
    d = gw.submit(pay(amount=12_000_00, po="PO-BIG", sender="acme.billing@gmail.com"), agent_id="ap")
    gw.resolve(d.ticket_id, "cfo@acme.com", False, fraud=True)
    assert intel.domain_reports("gmail.com") == 0
    assert intel.report("beta", domain="outlook.com") is False


def test_a_report_can_be_withdrawn_and_it_is_logged(gw, intel, clock):
    d = gw.submit(pay(bank_account_on_invoice=FRAUD), agent_id="ap")
    gw.resolve(d.ticket_id, "cfo@acme.com", False, fraud=True)
    assert intel.account_reports(FRAUD) == 1
    import pytest

    from agent_checkpoint.gateway import CheckpointError
    with pytest.raises(CheckpointError):
        gw.withdraw_report("R1", "someone@else.com")
    out = gw.withdraw_report("R1", "cfo@acme.com", "the vendor really did move banks")
    assert out["withdrawn"] >= 1 and intel.account_reports(FRAUD) == 0
    assert gw.org.ledger.entries("fraud_report_withdrawn")[-1]["body"]["by"] == "cfo@acme.com"
    with pytest.raises(CheckpointError):  # nothing left to withdraw
        gw.withdraw_report("R1", "cfo@acme.com")


def test_old_readable_domains_are_hashed_on_upgrade(tmp_path):
    import sqlite3

    from agent_checkpoint.intel import Intel
    path, key = str(tmp_path / "intel.db"), b"k" * 32
    db = sqlite3.connect(path)
    db.executescript("""CREATE TABLE reports (kind TEXT NOT NULL, value TEXT NOT NULL, org_id TEXT NOT NULL,
                        at TEXT NOT NULL, PRIMARY KEY (kind, value, org_id));
                        INSERT INTO reports VALUES ('domain', 'evil.example', 'acme', '2026-01-01');
                        INSERT INTO reports VALUES ('domain', 'gmail.com', 'acme', '2026-01-01');""")
    db.commit()
    db.close()
    intel = Intel(path, key)
    rows = intel.db.execute("SELECT value FROM reports").fetchall()
    assert len(rows) == 1 and "evil" not in str(rows)
    assert intel.standing("domain", "evil.example", "beta") == (False, 1)


def test_locked_fraud_network_blocks_quickly_without_holding_the_books(tmp_path, monkeypatch):
    """Resilience (audit H4): with the network database locked, a payment waited ~14 s holding the company's
    write lock. Now it is read before the lock, for at most a couple of seconds, and the payment is blocked."""
    import sqlite3
    import threading
    import time
    from dataclasses import replace

    import agent_checkpoint.store as store_mod
    from agent_checkpoint.policy import AgentScope
    from agent_checkpoint.tenancy import Registry
    reg = Registry(str(tmp_path))
    reg.create_org("acme", "Acme")
    reg.save_policy("acme", replace(reg.policy("acme"), mode="enforce"))
    reg.add_agent("acme", "ap", AgentScope(("pay",), 100_000_00, 200_000_00))
    gw = reg.gateway("acme")
    gw.org.store.upsert_vendor(Vendor("V1", "Acme Supplies", ACCT, ("acmesupplies.com",), date(2024, 1, 1)))
    lock = sqlite3.connect(str(tmp_path / "network" / "intel.db"), isolation_level=None)
    lock.execute("BEGIN EXCLUSIVE")
    monkeypatch.setattr(store_mod, "LOCK_SECONDS", 1.0)
    out, books_free = {}, {}

    def submit():
        started = time.monotonic()
        out["d"] = gw.submit(pay("L1", 1_000_00, "INV-L1", po=None), agent_id="ap")
        out["seconds"] = time.monotonic() - started
    t = threading.Thread(target=submit)
    t.start()
    time.sleep(0.5)  # the payment is waiting for the fraud network now
    with gw.org.store.tx():
        books_free["yes"] = True
    t.join(15)
    lock.execute("ROLLBACK")
    assert books_free and out["seconds"] < 6
    assert out["d"].verdict is Verdict.BLOCK and "checkpoint_error" in checks(out["d"])
    assert gw.org.store.payments() == []


def test_concurrent_lookups_on_the_shared_connection_do_not_interleave(tmp_path):
    """Found re-running the audit's HTTP PoC: with the network read moved outside the store lock, request threads
    shared one SQLite connection and got each other's rows (TypeError, HTTP 500). Reads are serialised now."""
    from concurrent.futures import ThreadPoolExecutor

    from agent_checkpoint.intel import Intel
    intel = Intel(str(tmp_path / "i.db"), b"k" * 32)
    intel.report("o1", account="US123", domain="bad.example")

    def look(i):
        return intel.account_reports("US123") + intel.domain_reports("bad.example") + intel.account_reports(f"US9{i}")
    with ThreadPoolExecutor(64) as ex:
        assert set(ex.map(look, range(3000))) == {2}


def test_a_vendors_own_sub_domain_is_never_reported(gw, intel):
    """mail.vendor.com belongs to the vendor: listing it would block the real vendor's mail for every company."""
    sender = {"source": "email", "identity": "billing@mail.acmesupplies.com"}
    d = gw.submit(pay(amount=12_000_00, po="PO-BIG", instructed_by=sender), agent_id="ap")
    gw.resolve(d.ticket_id, "cfo@acme.com", False, fraud=True)
    assert intel.domain_reports("mail.acmesupplies.com") == 0
