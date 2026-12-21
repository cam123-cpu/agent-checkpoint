"""Command line: set up companies and keys, run the server or the MCP server, read reports.

    agent-checkpoint demo                         one-command sandbox company with keys, for trying the MCP tools
    agent-checkpoint create-org acme --name "Acme Manufacturing"
    agent-checkpoint add-agent acme ap-agent --actions pay,change_bank --max 100000 --daily 150000
    agent-checkpoint add-approver acme controller@acme.com           (API key for an approver tool)
    agent-checkpoint add-user acme cfo@acme.com --role admin         (web sign-in; prints a password once)
    agent-checkpoint import-vendors acme vendors.csv      /  import-pos acme pos.csv
    agent-checkpoint import-history acme payments.csv [--date-order mdy|dmy]
    agent-checkpoint set-mode acme enforce
    agent-checkpoint serve --port 8077 --tls-cert cert.pem --tls-key key.pem   (or behind a proxy: --force-https)
    agent-checkpoint serve --dev                  (plain HTTP on localhost for development only)
    agent-checkpoint mcp                          (reads CHECKPOINT_AGENT_KEY; --url for a remote checkpoint)
    agent-checkpoint tickets acme | approve acme T-... --as cfo@acme.com [--callback-verified] | reject ...
    agent-checkpoint unconfirmed acme | confirm-payment acme R1 paid|not-paid --as cfo@acme.com   (two people)
    agent-checkpoint releases acme | void-release acme run-... --as cfo@acme.com [--lines 2,5]   (two people)
    agent-checkpoint report acme [--since 2026-10-01] | verify acme [--expect HEAD] | head acme | publish-head acme
    agent-checkpoint public-key acme
    agent-checkpoint fraud-reports [--org acme] | withdraw-fraud-report acme --account ... | --domain ...
    agent-checkpoint simulate [--seeds 10]

Home folder: --home, or CHECKPOINT_HOME, or ./checkpoint-data. Ledger keys: CHECKPOINT_LEDGER_KEY_DIR (recommended).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import sys
from dataclasses import replace
from datetime import date

from .accounts import AuthError
from .gateway import CheckpointError
from .importers import import_history, import_pos, import_vendors, read_payment_run
from .models import parse_amount
from .policy import AgentScope
from .report import render_text, shadow_report
from .store import PurchaseOrder, Vendor
from .tenancy import Registry


def _registry(args) -> Registry:
    return Registry(args.home or os.environ.get("CHECKPOINT_HOME", "./checkpoint-data"), getattr(args, "keys", None))


def cmd_demo(args) -> int:
    reg = _registry(args)
    if os.path.isdir(os.path.join(reg.home, "orgs", "demo")):
        print("demo company already exists; delete the folder to start again", file=sys.stderr)
        return 1
    reg.create_org("demo", "Demo Manufacturing")
    reg.change_policy("demo", lambda p: replace(p, mode="enforce", internal_domains=("demo.example",)))
    agent_key = reg.add_agent("demo", "claude-ap", AgentScope(("pay", "change_bank", "refund"), 100_000_00,
                                                              150_000_00, "Claude"))
    approver_key = reg.add_approver("demo", "controller@demo.example")
    web_password = secrets.token_urlsafe(15)
    reg.add_user("demo", "controller@demo.example", "admin", web_password)
    store = reg.gateway("demo").org.store
    for vid, name, acct, domain in (("V-NORTH", "Northwind Supplies", "US00021000001234", "northwind-supplies.com"),
                                    ("V-CONTO", "Contoso Packaging", "US00021000005678", "contoso.com"),
                                    ("V-FABRI", "Fabrikam Freight", "US00021000009012", "fabrikam.com")):
        store.upsert_vendor(Vendor(vid, name, acct, (domain,), date(2024, 1, 1), phone="+1 415 555 0100"))
    store.upsert_po(PurchaseOrder("PO-1001", "V-CONTO", 4_800_00))
    store.upsert_po(PurchaseOrder("PO-1002", "V-NORTH", 6_200_00))
    store.upsert_po(PurchaseOrder("PO-1003", "V-CONTO", 4_800_00))
    print(json.dumps({"home": reg.home, "org": "demo", "mode": "enforce",
                      "agent_key": agent_key, "approver_key": approver_key,
                      "web_sign_in": {"email": "controller@demo.example", "password": web_password,
                                      "start": f"agent-checkpoint --home {reg.home} serve --dev"},
                      "try": ["pay V-CONTO invoice INV-77 for 4800.00 on PO-1001 (goes through)",
                              "pay V-CONTO invoice INV-78 for 48000.00 on PO-1003 (blocked: decimal slip)",
                              "pay V-CONTO invoice INV-77 again (blocked: duplicate)",
                              "change V-NORTH bank account, email from billing@northwind-supp1ies.com (blocked)",
                              "pay V-NORTH 6200.00 on PO-1002, invoice printing another account (paused)"]},
                     indent=2))
    print("\nKeys are shown once. Keep them out of git.", file=sys.stderr)
    return 0


def cmd_create_org(args) -> int:
    _registry(args).create_org(args.org, args.name)
    print(f"created {args.org}; edit orgs/{args.org}/policy.json, then add agents and approvers")
    return 0


def cmd_add_agent(args) -> int:
    scope = AgentScope(tuple(a.strip() for a in args.actions.split(",") if a.strip()),
                       parse_amount(args.max) if args.max else 0, parse_amount(args.daily) if args.daily else 0,
                       args.vendor or "")
    key = _registry(args).add_agent(args.org, args.agent, scope)
    print(key)
    print(f"agent key for {args.agent} (shown once). Give it to the agent's MCP server as CHECKPOINT_AGENT_KEY.",
          file=sys.stderr)
    return 0


def cmd_add_approver(args) -> int:
    print(_registry(args).add_approver(args.org, args.email))
    print(f"approver key for {args.email} (shown once).", file=sys.stderr)
    return 0


def cmd_add_user(args) -> int:
    password = sys.stdin.readline().rstrip("\n") if args.password_stdin else secrets.token_urlsafe(15)
    _registry(args).add_user(args.org, args.email, args.role, password)
    if not args.password_stdin:
        print(password)
        print(f"password for {args.email} (shown once; they can't change it in the app yet, so send it securely)",
              file=sys.stderr)
    return 0


def cmd_user_state(args, disabled: bool) -> int:
    revoked = _registry(args).set_person_disabled(args.email, disabled)
    print(f"{args.email} {'disabled; their sessions are ended' if disabled else 'enabled'}"
          + (f", {revoked} approver key{'s' if revoked != 1 else ''} revoked" if revoked else ""))
    return 0


def cmd_set_password(args) -> int:
    password = sys.stdin.readline().rstrip("\n") if args.password_stdin else secrets.token_urlsafe(15)
    _registry(args).accounts().set_password(args.email, password)
    if not args.password_stdin:
        print(password)
    print("password changed; existing sessions are ended", file=sys.stderr)
    return 0


def cmd_reset_two_step(args) -> int:
    _registry(args).accounts().reset_two_step(args.email)
    print(f"two-step sign-in reset for {args.email}; they set it up again at their next sign-in")
    return 0


def cmd_set_sso(args) -> int:
    from .oidc import SSOConfig
    reg = _registry(args)
    secret = sys.stdin.readline().strip()
    if not secret:
        raise ValueError("pipe the client secret on stdin")
    cfg = SSOConfig(args.provider, args.client_id, args.tenant or "", args.domain or "", args.issuer or "")
    cfg.save(reg.org_dir(args.org), secret, reg.secret_path("sso.secret", args.org))
    print(f"single sign-on with {cfg.label} is on for {args.org}.")
    print("Redirect URI to register with the provider: <public origin>/auth/sso/callback")
    print(f"Sign-in link for your people: <public origin>/?org={args.org}")
    return 0


def cmd_remove_sso(args) -> int:
    reg = _registry(args)
    d = reg.org_dir(args.org)
    for path in {os.path.join(d, "sso.json"), os.path.join(d, "sso.secret"), reg.secret_path("sso.secret", args.org)}:
        if os.path.exists(path):
            os.remove(path)
    print(f"single sign-on turned off for {args.org}")
    return 0


def cmd_set_mode(args) -> int:
    reg = _registry(args)
    reg.change_policy(args.org, lambda p: replace(p, mode=args.mode))
    print(f"{args.org} is now in {args.mode} mode")
    return 0


def cmd_import(args, which) -> int:
    store = _registry(args).gateway(args.org).org.store
    with open(args.file, encoding="utf-8-sig") as f:
        text = f.read()
    if which == "history":
        added, already, errors = import_history(store, text, args.date_order)
        print(f"added {added} past payments, {already} already there")
    else:
        n, errors = (import_vendors if which == "vendors" else import_pos)(store, text)
        print(f"imported {n} {which}")
    for e in errors[:20]:
        print("  " + e, file=sys.stderr)
    if len(errors) > 20:
        print(f"  ... {len(errors) - 20} more", file=sys.stderr)
    return 1 if errors else 0


def cmd_serve(args) -> int:
    from .server import ServerConfig, make_server
    tls = (args.tls_cert, args.tls_key) if args.tls_cert else None
    if args.tls_cert and not args.tls_key:
        raise ValueError("--tls-cert needs --tls-key")
    if not (tls or args.force_https or args.dev):
        raise ValueError("choose --tls-cert/--tls-key, --force-https (behind a TLS proxy), or --dev (localhost only)")
    if args.dev and args.host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("--dev serves plain HTTP and is only allowed on localhost")
    cfg = ServerConfig(secure_cookies=not args.dev, force_https=args.force_https,
                       trusted_proxies=tuple(args.trusted_proxy or ("127.0.0.1", "::1")), public_origin=args.public_origin or "")
    srv = make_server(_registry(args), args.host, args.port, cfg, tls)
    scheme = "https" if tls else "http"
    print(f"agent-checkpoint listening on {scheme}://{args.host}:{args.port}", file=sys.stderr)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


def cmd_mcp(args) -> int:
    from .mcp_server import main
    main(args.home or os.environ.get("CHECKPOINT_HOME"), args.url or os.environ.get("CHECKPOINT_URL"), None)
    return 0


def cmd_tickets(args) -> int:
    gw = _registry(args).gateway(args.org)
    gw.expire()
    for t in gw.org.store.tickets("open"):
        r = t["request"]
        print(f"{t['ticket_id']}  {r['action']} {r['vendor_id']} {r['amount_cents'] / 100:,.2f}  "
              f"needs {t['needed'] - len(t['approvals'])} more  expires {t['expires_at'][:16]}")
        for f in t["findings"]:
            print(f"    - {f['message']}")
    return 0


def cmd_resolve(args, approve: bool) -> int:
    gw = _registry(args).gateway(args.org)
    out = gw.resolve(args.ticket, args.as_, approve, args.note or "",
                     callback_verified=getattr(args, "callback_verified", False), fraud=getattr(args, "fraud", False),
                     called_number=getattr(args, "called_number", "") or "")
    print(json.dumps(out, indent=2))
    return 0


def _two_people(out: dict) -> int:
    print(json.dumps(out, indent=2))
    if out["status"] == "needs_second_person":
        print("Recorded. A second approver has to say the same before anything changes.", file=sys.stderr)
    elif out["status"] == "answers_differ":
        print("The two answers differ, so nothing changed. Check with the bank and both answer again.", file=sys.stderr)
    return 0


def cmd_unconfirmed(args) -> int:
    from .views import unconfirmed
    for p in unconfirmed(_registry(args).gateway(args.org)):
        first = p["first_answer"]
        print(f"{p['request_id']}  {p['action']} {p['vendor_name']} {p['invoice_number']} {p['amount_cents'] / 100:,.2f}  "
              f"sent {p['at'][:16]}" + (f"  {first['by']} says {first['answer'].replace('_', ' ')}" if first else ""))
    return 0


def cmd_confirm_payment(args) -> int:
    return _two_people(_registry(args).gateway(args.org).confirm_with_bank(args.request, args.as_, args.answer == "paid",
                                                                           args.note))


def cmd_releases(args) -> int:
    from .views import releases
    for r in releases(_registry(args).gateway(args.org)):
        first = r["first_answer"]
        print(f"{r['run_id']}  {len(r['lines'])} lines  {r['amount_cents'] / 100:,.2f}  signed by {r['issued_by']}  "
              f"{'expired' if r['expired'] else 'usable until'} {r['expires_at'][:16]}"
              + (f"  {r['lines_void']} void" if r["lines_void"] else "")
              + (f"  {first['by']} says it was never sent" if first else ""))
    return 0


def cmd_void_release(args) -> int:
    lines = [int(n) for n in args.lines.split(",")] if args.lines else None
    return _two_people(_registry(args).gateway(args.org).void_release(args.run, args.as_, lines, args.note))


def _write_out(path: str, doc: dict) -> None:
    text = json.dumps(doc, indent=2)
    if path in ("", "-"):
        print(text)
    else:
        with open(path, "w", encoding="utf-8") as f:
            f.write(text + "\n")
        print(f"wrote {path}", file=sys.stderr)


def cmd_check_run(args) -> int:
    gw = _registry(args).gateway(args.org)
    with open(args.file, "rb") as f:
        raw = f.read()
    text = raw.decode("utf-8-sig")
    rows, errors = read_payment_run(gw.org.store, text)
    out = gw.check_run(rows, args.as_, hashlib.sha256(text.encode()).hexdigest())
    p = out["pilot"]
    names = {"go": "Ready", "pause": "Review", "block": "Don't pay"}
    for r in out["rows"]:
        print(f"line {r['line']:>4}  {names[r['verdict']]:<9}  {r['vendor_name'][:30]:<30} {r['amount_cents'] / 100:>12,.2f}  "
              + "; ".join(r["reasons"][:2]))
    print(f"\n{out['run_id']}: {p['not_ready']} of {p['lines']} lines not ready ({p['not_ready_pct']}%)."
          + (f" Over the {p['limit_pct']}% limit: the checks don't fit these books yet." if p["over_limit"] else ""))
    for e in errors[:20]:
        print("  " + e, file=sys.stderr)
    return 0


def cmd_release(args) -> int:
    _write_out(args.out, _registry(args).gateway(args.org).release_run(args.run, args.as_))
    return 0


def cmd_allowed_accounts(args) -> int:
    _write_out(args.out, _registry(args).gateway(args.org).allowed_accounts(args.as_))
    return 0


def cmd_verify_release(args) -> int:
    """What a bank or payment system runs. Needs only the file, the release, and the company's public key."""
    from datetime import UTC, datetime

    from .release import ReleaseError, check_allowed, check_release, instructions_from_csv, verify
    with open(args.public_key, encoding="utf-8") as f:
        pub = f.read()
    with open(args.document, encoding="utf-8") as f:
        doc = json.load(f)
    try:
        if doc.get("kind") == "allowed_accounts":
            body = verify(pub, doc, "allowed_accounts", datetime.now(UTC))
            if not args.instructions:
                raise ReleaseError("an allowed-accounts list is checked against --instructions (amount, account)")
            with open(args.instructions, encoding="utf-8-sig") as f:
                out = check_allowed(body, instructions_from_csv(f.read()), args.min_version)
        else:
            body = verify(pub, doc, "release", datetime.now(UTC))
            data = None
            if args.file:
                with open(args.file, "rb") as f:
                    data = f.read().decode("utf-8-sig").encode()
            ins = None
            if args.instructions:
                with open(args.instructions, encoding="utf-8-sig") as f:
                    ins = instructions_from_csv(f.read())
            used = set()
            if args.used and os.path.exists(args.used):
                with open(args.used, encoding="utf-8") as f:
                    used = {line.strip() for line in f if line.strip()}
            out = check_release(body, data, ins, used)
            if args.used and out["release_lines"]:  # any line released uses it up, even if others didn't match
                with open(args.used, "a", encoding="utf-8") as f:
                    f.write(body["release_id"] + "\n")
    except ReleaseError as exc:
        print("REFUSE: " + str(exc))
        return 1
    print(json.dumps(out, indent=2))
    return 0 if out["ok"] else 1


def cmd_mark_line(args) -> int:
    print(json.dumps(_registry(args).gateway(args.org).mark_line(args.run, args.line, args.outcome, args.as_,
                                                                  args.note), indent=2))
    return 0


def cmd_report_miss(args) -> int:
    gw = _registry(args).gateway(args.org)
    print(json.dumps(gw.report_miss(args.as_, parse_amount(args.amount), args.vendor, args.run, args.line, args.note),
                     indent=2))
    return 0


def cmd_evidence(args) -> int:
    from .evidence import evidence, render_evidence, usage
    gw = _registry(args).gateway(args.org)
    ev = evidence(gw.org.ledger, args.since or "", args.until or "", gw.org.policy.pilot_hold_limit_pct)
    if args.json:
        print(json.dumps({**ev, "usage": usage(gw.org.ledger, args.since or "", args.until or "")}, indent=2))
    else:
        print(render_evidence(gw.org.name, ev))
    return 0


def cmd_usage(args) -> int:
    from .evidence import usage
    print(json.dumps(usage(_registry(args).gateway(args.org).org.ledger, args.since or "", args.until or ""), indent=2))
    return 0


def cmd_contact_change(args) -> int:
    gw = _registry(args).gateway(args.org)
    domains = tuple(d.strip() for d in args.domains.split(",") if d.strip()) if args.domains is not None else None
    print(json.dumps(gw.request_contact_change(args.vendor, args.as_, phone=args.phone, email_domains=domains,
                                               note=args.note), indent=2))
    return 0


def cmd_decide_contact(args) -> int:
    gw = _registry(args).gateway(args.org)
    print(json.dumps(gw.decide_contact_change(args.change, args.as_, args.approve, args.note), indent=2))
    return 0


def cmd_move_keys(args) -> int:
    for path in _registry(args).move_secrets():
        print("moved", path)
    return 0


def cmd_doctor(args) -> int:
    """Plain checks someone can run before a pilot. Exit 1 if anything needs fixing."""
    reg, problems = _registry(args), 0
    beside = reg.secrets_beside_data()
    if beside:
        problems += 1
        print(f"FIX  {len(beside)} secret(s) are inside the data folder, so a copy of it can be read. "
              "Set AGENT_CHECKPOINT_KEYS to a folder elsewhere and run move-keys.")
    else:
        print("ok   secrets are kept apart from the data")
    orgs_dir = os.path.join(reg.home, "orgs")
    for org in sorted(os.listdir(orgs_dir)) if os.path.isdir(orgs_dir) else []:
        gw = reg.gateway(org)
        ok, why = gw.org.ledger.verify()
        print(("ok  " if ok else "FIX ") + f" {org}: audit log {why}")
        problems += not ok
        waiting = len(gw.unconfirmed())
        if waiting:
            problems += 1
            print(f"FIX  {org}: {waiting} payment(s) the bank never confirmed. Ask the bank, then confirm-payment.")
        silent = [v.name for v in gw.org.store.vendors() if v.bank_changed_on and not gw.org.store.confirmed_by_call(v)]
        if silent:
            problems += 1
            print(f"FIX  {org}: bank account changed with no recorded call (an older version did this in shadow mode). "
                  "Check these with the vendor: " + ", ".join(silent[:10]))
        print(f"ok   {org}: mode {gw.org.policy.mode}" if gw.org.policy.mode == "shadow" else
              f"note {org}: mode enforce. Agents' actions are stopped, not only reported.")
        pending = [u["email"] for u in reg.accounts().users(org) if u["role"] == "admin" and not u["disabled"]
                   and not u["two_step"]]
        if pending:
            print(f"note {org}: admin(s) who haven't set up two-step yet, so they can only set it up: "
                  + ", ".join(pending))
    return 1 if problems else 0


def cmd_withdraw_report(args) -> int:
    print(json.dumps(_registry(args).gateway(args.org).withdraw_report(args.request, args.as_, args.reason), indent=2))
    return 0


def cmd_report(args) -> int:
    rep = shadow_report(_registry(args).gateway(args.org).org.ledger, args.since or "", args.until or "")
    print(json.dumps(rep, indent=2) if args.json else render_text(rep))
    return 0


def cmd_verify(args) -> int:
    led = _registry(args).gateway(args.org).org.ledger
    head = json.loads(args.expect) if args.expect else None
    ok, why = led.verify(head)
    print(("OK: " if ok else "FAILED: ") + why)
    return 0 if ok else 1


def cmd_fraud_reports(args) -> int:
    for r in _registry(args).intel().reports(args.org):
        print(f"{r['at'][:10]}  {r['org_id']:<20} {r['kind']:<8} {r['value']}{'  (lapsed)' if r['lapsed'] else ''}")
    return 0


def cmd_withdraw_fraud_report(args) -> int:
    if not (args.account or args.domain):
        raise ValueError("give --account or --domain")
    n = _registry(args).gateway(args.org).withdraw_listing(account=args.account or "", domain=args.domain or "",
                                                           by="operator (command line)")
    print(f"withdrew {n} report{'s' if n != 1 else ''} made by {args.org}")
    return 0 if n else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="agent-checkpoint", description="Independent checkpoint for AI agents and money")
    p.add_argument("--home", help="data folder (default: $CHECKPOINT_HOME or ./checkpoint-data)")
    p.add_argument("--keys", help="secrets folder, kept apart from the data (default: $AGENT_CHECKPOINT_KEYS)")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo").set_defaults(fn=cmd_demo)
    s = sub.add_parser("create-org"); s.add_argument("org"); s.add_argument("--name", required=True)
    s.set_defaults(fn=cmd_create_org)
    s = sub.add_parser("add-agent"); s.add_argument("org"); s.add_argument("agent")
    s.add_argument("--actions", required=True, help="comma list of pay,change_bank,refund,edit_record")
    s.add_argument("--max", help="per-action limit, e.g. 100000"); s.add_argument("--daily", help="daily cap")
    s.add_argument("--vendor", help="who makes the agent"); s.set_defaults(fn=cmd_add_agent)
    s = sub.add_parser("add-approver"); s.add_argument("org"); s.add_argument("email"); s.set_defaults(fn=cmd_add_approver)
    s = sub.add_parser("add-user", help="someone who signs in to the web app")
    s.add_argument("org"); s.add_argument("email")
    s.add_argument("--role", choices=["admin", "approver", "auditor"], required=True)
    s.add_argument("--password-stdin", action="store_true", help="read the password from stdin instead of generating one")
    s.set_defaults(fn=cmd_add_user)
    s = sub.add_parser("set-password"); s.add_argument("email"); s.add_argument("--password-stdin", action="store_true")
    s.set_defaults(fn=cmd_set_password)
    s = sub.add_parser("reset-two-step", help="for someone who lost their phone and recovery codes")
    s.add_argument("email"); s.set_defaults(fn=cmd_reset_two_step)
    s = sub.add_parser("set-sso", help="single sign-on; reads the client secret from stdin")
    s.add_argument("org"); s.add_argument("--provider", choices=["microsoft", "google", "oidc"], required=True)
    s.add_argument("--client-id", required=True); s.add_argument("--tenant", help="Microsoft tenant id")
    s.add_argument("--domain", help="only allow emails at this domain"); s.add_argument("--issuer", help="oidc issuer URL")
    s.set_defaults(fn=cmd_set_sso)
    s = sub.add_parser("remove-sso"); s.add_argument("org"); s.set_defaults(fn=cmd_remove_sso)
    for name, dis in (("disable-user", True), ("enable-user", False)):
        s = sub.add_parser(name); s.add_argument("email"); s.set_defaults(fn=lambda a, d=dis: cmd_user_state(a, d))
    s = sub.add_parser("set-mode"); s.add_argument("org"); s.add_argument("mode", choices=["shadow", "enforce"])
    s.set_defaults(fn=cmd_set_mode)
    for which in ("vendors", "pos", "history"):
        s = sub.add_parser(f"import-{which}"); s.add_argument("org"); s.add_argument("file")
        if which == "history":
            s.add_argument("--date-order", choices=["mdy", "dmy"], default="mdy")
        s.set_defaults(fn=lambda a, w=which: cmd_import(a, w))
    s = sub.add_parser("serve"); s.add_argument("--host", default="127.0.0.1"); s.add_argument("--port", type=int, default=8077)
    s.add_argument("--tls-cert"); s.add_argument("--tls-key")
    s.add_argument("--force-https", action="store_true", help="behind a TLS proxy: redirect http and send HSTS")
    s.add_argument("--trusted-proxy", action="append", help="address whose X-Forwarded-* headers are believed")
    s.add_argument("--public-origin", help="e.g. https://checkpoint.acme.com")
    s.add_argument("--dev", action="store_true", help="plain HTTP on localhost, cookies without Secure")
    s.set_defaults(fn=cmd_serve)
    s = sub.add_parser("mcp", help="MCP server over stdio for an agent")
    s.add_argument("--url", help="remote checkpoint URL (otherwise uses the local home folder)")
    s.set_defaults(fn=cmd_mcp)
    s = sub.add_parser("tickets"); s.add_argument("org"); s.set_defaults(fn=cmd_tickets)
    for name, approve in (("approve", True), ("reject", False)):
        s = sub.add_parser(name); s.add_argument("org"); s.add_argument("ticket")
        s.add_argument("--as", dest="as_", required=True, help="approver email"); s.add_argument("--note")
        if approve:
            s.add_argument("--callback-verified", action="store_true", help="you phoned the number on file")
            s.add_argument("--called-number", default="", help="the number you dialled; must match the one on file")
        else:
            s.add_argument("--fraud", action="store_true", help="report to the shared fraud network")
        s.set_defaults(fn=lambda a, ap=approve: cmd_resolve(a, ap))
    s = sub.add_parser("check-run", help="check a payment file before it is released; nothing is paid")
    s.add_argument("org"); s.add_argument("file"); s.add_argument("--as", dest="as_", required=True)
    s.set_defaults(fn=cmd_check_run)
    s = sub.add_parser("release", help="sign which lines of a checked payment file may be released")
    s.add_argument("org"); s.add_argument("run"); s.add_argument("--as", dest="as_", required=True)
    s.add_argument("--out", default="-"); s.set_defaults(fn=cmd_release)
    s = sub.add_parser("releases", help="signed releases that count as paid in the books")
    s.add_argument("org"); s.set_defaults(fn=cmd_releases)
    s = sub.add_parser("void-release", help="an expired release was never sent; two approvers have to say so")
    s.add_argument("org"); s.add_argument("run"); s.add_argument("--as", dest="as_", required=True)
    s.add_argument("--lines", default="", help="only these lines, e.g. 2,5 (default: all)")
    s.add_argument("--note", default=""); s.set_defaults(fn=cmd_void_release)
    s = sub.add_parser("unconfirmed", help="payments the bank never answered for")
    s.add_argument("org"); s.set_defaults(fn=cmd_unconfirmed)
    s = sub.add_parser("confirm-payment", help="what the bank says about an unconfirmed payment; two approvers have to agree")
    s.add_argument("org"); s.add_argument("request"); s.add_argument("answer", choices=["paid", "not-paid"])
    s.add_argument("--as", dest="as_", required=True); s.add_argument("--note", default="")
    s.set_defaults(fn=cmd_confirm_payment)
    s = sub.add_parser("allowed-accounts", help="sign the locked list of vendor accounts, for a bank to check")
    s.add_argument("org"); s.add_argument("--as", dest="as_", required=True); s.add_argument("--out", default="-")
    s.set_defaults(fn=cmd_allowed_accounts)
    s = sub.add_parser("verify-release", help="partner side: check a release or allowed-accounts list (no data folder)")
    s.add_argument("document"); s.add_argument("--public-key", required=True)
    s.add_argument("--file", help="the payment file that was checked"); s.add_argument("--instructions",
                   help="CSV of what will be sent: amount, account[, vendor_id]")
    s.add_argument("--used", help="file of release ids already used (added to when any line is released)")
    s.add_argument("--min-version", type=int, default=0, help="newest allowed-accounts version already seen")
    s.set_defaults(fn=cmd_verify_release)
    s = sub.add_parser("mark-line", help="record what a line really was: fraud, error or fine")
    s.add_argument("org"); s.add_argument("run"); s.add_argument("line", type=int)
    s.add_argument("outcome", choices=["fraud", "error", "fine"]); s.add_argument("--as", dest="as_", required=True)
    s.add_argument("--note", default=""); s.set_defaults(fn=cmd_mark_line)
    s = sub.add_parser("report-miss", help="fraud that got through: the checkpoint said Ready, or never saw it")
    s.add_argument("org"); s.add_argument("amount"); s.add_argument("--as", dest="as_", required=True)
    s.add_argument("--vendor", default=""); s.add_argument("--run", default=""); s.add_argument("--line", type=int, default=0)
    s.add_argument("--note", default=""); s.set_defaults(fn=cmd_report_miss)
    for name, fn in (("evidence", cmd_evidence), ("usage", cmd_usage)):
        s = sub.add_parser(name); s.add_argument("org"); s.add_argument("--since"); s.add_argument("--until")
        if name == "evidence":
            s.add_argument("--json", action="store_true")
        s.set_defaults(fn=fn)
    s = sub.add_parser("contact-change", help="ask to change a vendor's phone or email domains (someone else approves)")
    s.add_argument("org"); s.add_argument("vendor"); s.add_argument("--as", dest="as_", required=True)
    s.add_argument("--phone"); s.add_argument("--domains", help="comma-separated"); s.add_argument("--note", default="")
    s.set_defaults(fn=cmd_contact_change)
    for name, approve in (("approve-contact", True), ("reject-contact", False)):
        s = sub.add_parser(name); s.add_argument("org"); s.add_argument("change")
        s.add_argument("--as", dest="as_", required=True); s.add_argument("--note", default="")
        s.set_defaults(fn=cmd_decide_contact, approve=approve)
    sub.add_parser("move-keys", help="move every secret out of the data folder into --keys").set_defaults(fn=cmd_move_keys)
    sub.add_parser("doctor", help="checks before a pilot: keys, mode, ledger").set_defaults(fn=cmd_doctor)
    s = sub.add_parser("withdraw-report", help="take back your company's fraud report for a request")
    s.add_argument("org"); s.add_argument("request"); s.add_argument("--as", dest="as_", required=True)
    s.add_argument("--reason", default=""); s.set_defaults(fn=cmd_withdraw_report)
    s = sub.add_parser("report"); s.add_argument("org"); s.add_argument("--since"); s.add_argument("--until")
    s.add_argument("--json", action="store_true"); s.set_defaults(fn=cmd_report)
    s = sub.add_parser("verify"); s.add_argument("org"); s.add_argument("--expect", help='published head JSON')
    s.set_defaults(fn=cmd_verify)
    s = sub.add_parser("publish-head", help="send the ledger head to the webhook now (notify.json publish_head)")
    s.add_argument("org")
    s.set_defaults(fn=lambda a: print(json.dumps(_registry(a).gateway(a.org).publish_head(force=True))) or 0)
    s = sub.add_parser("head"); s.add_argument("org")
    s.set_defaults(fn=lambda a: print(json.dumps(_registry(a).gateway(a.org).org.ledger.head())) or 0)
    s = sub.add_parser("fraud-reports", help="review the shared fraud network (accounts appear only as a keyed hash)")
    s.add_argument("--org"); s.set_defaults(fn=cmd_fraud_reports)
    s = sub.add_parser("withdraw-fraud-report"); s.add_argument("org"); s.add_argument("--account"); s.add_argument("--domain")
    s.set_defaults(fn=cmd_withdraw_fraud_report)
    s = sub.add_parser("public-key"); s.add_argument("org")
    s.set_defaults(fn=lambda a: print(_registry(a).gateway(a.org).org.signer.public_pem(), end="") or 0)
    s = sub.add_parser("simulate"); s.add_argument("--seeds", type=int, default=1)
    s.set_defaults(fn=lambda a: __import__("agent_checkpoint.simulate", fromlist=["main"]).main(a.seeds) or 0)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    for out in (sys.stdout, sys.stderr):  # a Windows console that can't show "→" must not stop a command half-way
        if hasattr(out, "reconfigure"):
            out.reconfigure(errors="replace")
    try:
        return args.fn(args)
    except CheckpointError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except AuthError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (ValueError, KeyError, FileExistsError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
