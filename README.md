# Agent Checkpoint

**An independent checkpoint between AI agents and a company's money.**

Before any AI agent pays an invoice, issues a refund, changes a supplier's bank details or edits
a financial record, it has to show the checkpoint **what** it wants to do, **why** (the invoice,
PO, email or ticket) and **who asked**. In about a millisecond the checkpoint checks this against
the company's own books and returns **go**, **pause** (a human approves from their phone) or
**block**. Every decision goes into a tamper-evident log, which is what you show auditors and insurers.

What it does *not* do on its own is stop a payment your bank or payment system sends anyway. The
included sandbox rail pays only with a signed, single-use receipt, but a real bank, Bill.com, Ramp
or ERP enforces that only once it is set to check the checkpoint's signed releases or its list of
allowed accounts (see [docs/PARTNER.md](docs/PARTNER.md)). Until then this is a review before money
moves, not a gate.

It works with any agent from any vendor. The agent connects over **MCP** (or HTTP) and gets six
tools. None of them lets the agent choose where money goes.

```
  Agents from any vendor              Agent Checkpoint                         Company systems
 ┌──────────────────────┐   MCP   ┌───────────────────────────────┐  receipt  ┌──────────────────┐
 │ AP agent (Claude)    │────────▶│ 22 checks (a few ms)           │─────────▶│ Payment rail     │
 │ CRM refund agent     │  HTTP   │ go / pause / block             │          │ (bank, ERP pay)  │
 │ Ops agent            │────────▶│ approvals: phone, 2-person     │          └──────────────────┘
 └──────────────────────┘         │ signed receipts (Ed25519)      │  read    ┌──────────────────┐
                                  │ tamper-evident ledger          │◀─────────│ Vendor master,   │
          approvers ◀── notify ───│ shared fraud network           │          │ POs, payments    │
                                  └───────────────────────────────┘          └──────────────────┘
```

> Sibling project to the Invoice Anomaly Detector: the detector reviews invoices *after* they
> arrive; the checkpoint stops actions *before* they happen. Same habits: pure check functions,
> strictest verdict wins, a noisy-OR risk score, honest evaluation on planted problems.

## Try it in two minutes

```bash
pip install -e ".[dev]"                     # Python 3.11+; one dependency: cryptography
agent-checkpoint simulate --seeds 10        # a quarter of synthetic agent traffic, shadow then enforce
agent-checkpoint demo                       # sandbox company + an agent key + an approver key (enforce mode)
```

Then connect an agent to it. **Claude Desktop** (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "agent-checkpoint": {
      "command": "agent-checkpoint",
      "args": ["--home", "/absolute/path/to/checkpoint-data", "mcp"],
      "env": { "CHECKPOINT_AGENT_KEY": "ack_demo_..." }
    }
  }
}
```

**Claude Code:**

```bash
claude mcp add agent-checkpoint -e CHECKPOINT_AGENT_KEY=ack_demo_... -- agent-checkpoint --home "$PWD/checkpoint-data" mcp
```

Ask it: *"Pay Contoso invoice INV-77 for $4,800 against PO-1001."* Then try $48,000 on PO-1003,
or the same invoice twice, or a bank change "from" `billing@northwind-supp1ies.com`. See
[docs/MCP.md](docs/MCP.md) for the tools and for running the MCP server against a remote checkpoint.

Approve or reject from the command line (a phone app would call the same API):

```bash
agent-checkpoint tickets demo
agent-checkpoint approve demo T-... --as controller@demo.example            # add --callback-verified for bank changes
agent-checkpoint reject  demo T-... --as controller@demo.example --fraud    # reports it to the shared network
agent-checkpoint withdraw-report demo REQUEST-ID --as controller@demo.example --reason "it was the real vendor"
```

Bank changes need `--callback-verified --called-number "+1 415 555 0100"` (the number on file).

The shared fraud list is cautious by design: your own company's report blocks for you; one report from
another company only pauses; two or more block. Free-mail domains are never listed, accounts and domains
are stored as keyed hashes, and a company can withdraw its own report.

## In the path: what a bank or payment system can check

```bash
agent-checkpoint check-run acme thursday.csv --as cfo@acme.com        # Ready / Review / Don't pay; nothing is paid
agent-checkpoint release acme run-20261119T150000-1a2b3c4d5e --as cfo@acme.com --out release.json
agent-checkpoint allowed-accounts acme --as cfo@acme.com --out allowed.json
agent-checkpoint public-key acme > checkpoint.pem

# On the partner's side, with no data folder: refuse the file unless it is the one that was checked
agent-checkpoint verify-release release.json --public-key checkpoint.pem --file thursday.csv --used used.txt
agent-checkpoint verify-release allowed.json --public-key checkpoint.pem --instructions outgoing.csv

agent-checkpoint evidence acme         # hold rate, precision, misses: for an insurer or the bank's risk team
agent-checkpoint usage acme --since 2026-11-01   # files checked, lines released: what a fee is charged on
agent-checkpoint mark-line acme RUN 7 fraud --as cfo@acme.com    # what a held line really was
agent-checkpoint report-miss acme 12000.00 --as cfo@acme.com --note "paid outside the file"
```

A **release** names the checked file by SHA-256 and lists the lines that may go and the accounts they may
go to; it is single-use and expires. The **allowed-accounts list** is every account currently on file.
`confirmed_by_call` is true only after a bank change that a second person approved and that recorded the
number on file. An import or a new vendor is on the list with that flag false. Both documents are signed
with the company's Ed25519 key and carry account tags, not account numbers. They become a control the day a
partner refuses payments without them. [docs/PARTNER.md](docs/PARTNER.md) is the spec to hand them, and
[docs/PILOT.md](docs/PILOT.md) is the first-week runbook.

Keep secrets apart from the data: `AGENT_CHECKPOINT_KEYS=/secure/keys agent-checkpoint move-keys`, then
`agent-checkpoint doctor`.

## The web app

`agent-checkpoint serve` also serves a private web app for the people who approve. It works on
a phone (add it to the home screen) and on a desktop:

- **Approvals.** Each paused request as a hold slip: the amount, why it was paused, the account
  on file against the one on the invoice, the evidence, and Approve / Reject / Report as fraud.
  Bank changes can't be approved until you tick that you phoned the number on file and type the number
  you dialled, which must be that number. If something new comes up when the last person approves (a split
  that wasn't visible before, say), the request is not paid: it goes back for approval with the new reason.
- **Overview.** What was checked, sent to a person and stopped, with amounts.
- **Activity.** Every agent action, filterable, with the reasons, and CSV export for auditors.
- **Audit log.** The integrity check and the fingerprint to hand to your auditor, plus what a bank or
  insurer asks for: hold rate on real files, how many held lines were real, fraud that got through, the
  signed allowed-accounts list and the public key.
- **Payment run.** Upload the bills you're about to pay (CSV from Excel or your accounting system) and get
  Ready to pay / Review first / Don't pay for each one: duplicates in the file and against past payments,
  bank accounts that differ from the vendor list, unknown vendors, splits, unusual amounts. A line is not
  held only because it is over the approval limit, so a normal weekly file does not bury the real problems.
  "Contoso Packaging, LLC" matches "Contoso Packaging". Any column that holds bank accounts is compared
  with the vendor list, whatever it is called (Account, Acct No, Beneficiary a/c); two such columns that
  disagree refuse the file. A column named Account that holds short codes like 6000 is read as ledger
  accounts, and the page says so. Nothing is paid or changed. Every line is kept on the audit log,
  and `agent-checkpoint report` prints the ones that were not ready. This works for companies that don't
  use AI agents yet. The page says what share of the file was not ready: on an ordinary file, more than
  about 15% means the checks don't fit those books yet. An approver can then **sign a release** for the
  ready lines, for whoever releases the payments (see below).
- **Vendors.** Add and edit vendors; request a bank change (a different person approves it after phoning
  the vendor on the number on file).
- **Setup.** A getting-started checklist and data-health warnings; rules; importing your vendor list,
  purchase orders and **past payments** (so duplicate and unusual-amount checks work from day one);
  connecting agents (key and MCP config shown once); adding people and roles; two-step and SSO.

Column names in uploads are matched by meaning ("Supplier", "Invoice #", "Payment date" all work), and
an import can never change an existing vendor's bank account. An amount like `24,99` is refused, in files and
in requests: a comma may only separate thousands (`4,800.00`). Values that are too long, or that hold control
characters, are reported by line and never cut to fit.

```bash
agent-checkpoint add-user acme cfo@acme.com --role admin           # prints a password once
agent-checkpoint serve --tls-cert cert.pem --tls-key key.pem       # or --force-https behind deploy/Caddyfile
agent-checkpoint serve --dev                                       # localhost only, for trying it
```

Sign-in supports **two-step codes** from any authenticator app (with recovery codes; a company can
require it) and **single sign-on** with Microsoft Entra ID, Google Workspace or any OpenID Connect
provider. See [deploy/DEPLOY.md](deploy/DEPLOY.md) for TLS, Cloudflare bot protection and SSO set-up.

Security: [SECURITY.md](SECURITY.md) and the [pen test report](docs/PENTEST.md).

A clickable demo with sample data builds with `python scripts/build_demo.py --out dist/demo`.
The web app meets a 20-point pre-launch security checklist (see [SECURITY.md](SECURITY.md)), and
its design rules (no gradients, glass, emoji, icon kits, em dashes, opacity hovers, low contrast)
are enforced by `tests/test_web_rules.py`.

## Results on the simulated quarter

Three months at a synthetic company with eight suppliers and three agents from different
"vendors", plus 12 planted incidents: the $48,000 look-alike-domain bank change and invoice, a
$4,800 invoice read as $48,000, one invoice paid from two inboxes, a split to dodge the approval
limit, an amount 3x the vendor's norm, a **prompt injection** inside a real vendor's invoice, a
look-alike vendor added last week, a CRM agent refunding to a new account, an ops agent editing
a paid invoice, and a payment to a vendor that doesn't exist.

| 10 random seeds | Shadow mode | Enforce mode |
|---|---|---|
| Incidents stopped | 113 / 120 | 113 / 120 |
| Over-limit / bank-change actions sent to a human | 68 / 68 | 68 / 68 |
| Clean actions interrupted | 32 / 536 (6.0%)\* | **3 / 536 (0.6%)** |
| Money lost to incidents | $1,378,500 (it only watches) | $45,900 |
| Slowest decision | about 3 ms | about 3 ms |

These are **same-author numbers**: the person who wrote the checks wrote the incidents. Next to them, two
generators written separately, with other companies, billing rhythms and frauds (enforce mode, 60 seeds each,
bills over the approval limit not counted as clean):

| | Written by | Fraud and errors caught, before → after | Clean bills interrupted, before → after |
|---|---|---|---|
| Holdout 1 | The red team, to hit known weaknesses | 502 / 960 (52%) → 880 / 960 (92%) | 14.6% → 2.2% |
| Holdout 2 | The fixer, before changing any check | 534 / 954 (56%) → 847 / 954 (89%) | 19.8% → 1.6% |

"Before" and "after" are the third security test's fixes. Holdout 2 was not used to choose any setting, but its first
run after the fixes (841 / 954) showed a weekly bill sent again after five days getting through; that was closed and
the holdout run again. The holdouts are synthetic too, and their mix was chosen
to be hard, so neither figure is a real-world catch rate. "Caught" means at least one step was stopped, not
that no money left. What still gets through, by type (holdout 1, then holdout 2):

- **A bill split into parts 4 to 9 days apart:** caught 34 / 60 and 42 / 60.
- **Invented small bills under the purchase-order limit:** 34 / 60 and 20 / 60, usually after several were paid.
- **Bills that grow 15 to 20% each time:** 32 / 60 and 28 / 54, also late.

These come from the real vendor's address, with its account, at ordinary amounts. One bill at a time they look like
business. The `spend_rise` check pauses the bill that takes a vendor past 3 times its highest 30 days; stricter
settings caught little more and stopped too many real bills. Treat this as a limit of checking bills one at a
time: purchase orders and someone who knows the vendor are the control.

\*Shadow still tells the agent to proceed. A block is recorded and is not written into the books:
not the vendor's account, not the payment, and not the purchase order. In shadow mode 26 of the 32 are one
vendor's bills after its genuine bank change: shadow never moves the account on file on an agent's word, so each
later bill shows a different account until a person records the change. The rest, and the 3 in enforce mode, are
splits that look like a normal second bill.

**The 7 misses are honest misses.** Six are the *first* half of a split payment, which looks
normal on its own (the second half is always caught). One is a 3x amount at a vendor whose
history was too noisy that quarter. **Read all of these numbers as an upper bound:** the same
person wrote the incidents and the checks. The real test is shadow mode on a company's own
traffic.

Then a second company on the same installation shares that list. Two weeks later the same fraudster
tries the same bank account there from a *new* look-alike domain, and it is blocked because the
first company marked it as fraud. Companies on two separate servers do not share reports unless an
operator points both at one network database.

## How it works

| Piece | What it does |
|---|---|
| `models.py` | The request: what, why, who. Validated strictly. Agents can't set the payee, the date or their own identity. Money is integer cents |
| `checks.py` | 22 pure checks. Strictest verdict wins; noisy-OR risk; **fails closed** if a check errors; learning from approvals changes ranking, never verdicts |
| `gateway.py` | `submit` / `resolve`. Shadow vs enforce, tickets, two-person approval, expiry, a **re-check at approval time**, idempotent retries, serialized check-then-record, rail called outside the lock |
| `receipts.py` · `rails.py` | Ed25519-signed, 10-minute, single-use receipts. The rail pays only what a receipt says, to the account it names. Partners can verify with the public key |
| `ledger.py` | Append-only, hash-chained, HMAC-signed log; publish `head` to make truncation detectable |
| `intel.py` | Shared fraud network: blind-indexed accounts and domains reported by any company |
| `tenancy.py` | One folder and one set of databases per company; keys stored as hashes |
| `server.py` · `mcp_server.py` | HTTP API and MCP server (stdio, local or remote) |
| `simulate.py` | The quarter above, with labels the checkpoint never sees |

### The checks

| Check | Verdict | Catches |
|---|---|---|
| `agent_scope`, `daily_cap`, `burst` | block / pause | Agent outside its licence, spending too fast, or stuck in a loop |
| `sender_unreadable`, `sender_missing` | pause / block | An email whose From address is malformed (`"ar@vendor.com"@evil.example`, two @s) or not given. Payments pause; bank changes are blocked |
| `provenance`, `currency` | block | No evidence, nobody who asked, wrong currency |
| `unknown_vendor`, `lookalike_vendor`, `new_vendor`, `new_vendor_large` | block / pause | Fake, hallucinated or look-alike payees, and any payment to a vendor added in the last 30 days (which the person who added it can't approve). Vendors new to an existing list are dated the day they are imported |
| `known_fraud`, `network_report` | block / pause | The account the money would go to, or an account or domain named in the request, was reported as fraud. Your own company's report blocks. Another company's single report pauses, and two or more block, except that an account or domain in your own vendor list is only ever paused by other companies' reports. Reports lapse after a year |
| `display_name_spoof` | block | The sender's name shows one address and the message came from another |
| `lookalike_domain`, `unknown_sender` | block / pause | Invoices and requests from domains that aren't the vendor's. A punycode name counts only when the decoded name is close. A vendor's own sub-domains (`mail.vendor.com`) are the vendor, except under shared endings such as `co.uk` or `github.io` |
| `invoice_account_differs`, `payment_file_account`, `bad_account_on_file` | pause / block | Invoice prints a different account (redirection, prompt injection). Payment still goes to the account on file. In a payment file a different account is blocked, and so is an account on file with characters that are not plain letters and digits |
| `recent_bank_change` | pause | Paying an account changed in the last 14 days |
| `bank_change`, `shared_account` | pause / block | Any bank change needs a phone call to the number on file; another vendor's account is blocked |
| `amount_magnitude`, `po_*`, `no_po` | block / pause | Decimal slips, overruns, wrong or exhausted POs |
| `duplicate_payment`, `duplicate_pending`, `near_duplicate` | block / pause | Same invoice twice (`INV-0042` = `inv 42`), even while the first is awaiting approval. Numbers that read the same (`1O42`, `1042R`) within 5% of the amount pause however long ago, also across vendor records with the same bank account. The same amount within 10 days pauses unless it is the next bill of a fixed fee: two earlier payments set the rhythm, and a bill that comes early still pauses |
| `approval_limit`, `split_payment`, `amount_outlier`, `spend_rise` | pause | Over the limit, split under it (within 3 days, or over 30 days when the bills are close to the limit), or far from the vendor's own history (robust z-score), or a 30-day total over 3 times the vendor's highest so far. Refunds count towards a split |
| `refund_*`, `edit_paid_record` | block / pause | Refunds to new accounts, over the original, or of a payment the bank hasn't confirmed are blocked. Refunds over half of what was paid, of an invoice paid more than once, or of a payment the checkpoint did not make itself (imported, released or only observed), pause. A refund goes only to the account the original was paid to. Editing paid records is blocked |

### What "tamper-evident" means here

Triggers refuse UPDATE and DELETE. Every entry chains to the previous one and is HMAC-signed, so a
rewrite fails `verify()` even if someone with file access drops the triggers, **as long as they
can't read the signing key**. By default that key sits next to the ledger in the data folder, and
someone who can write that folder can rewrite and re-sign the whole log. So, for a log you rely on:
set `CHECKPOINT_LEDGER_KEY_DIR` to keep each company's key outside the data folder (the server warns
while a key is still next to its ledger), and turn on `"publish_head": true` in `notify.json` to
send the latest hash to your webhook's channel. Check a saved head with
`agent-checkpoint verify acme --expect '{"seq": 120, "hash": "..."}'` or
`GET /v1/ledger/verify?seq=120&hash=...`; that also catches deleted newest entries. Claim
**tamper-evident against people who can't reach the key or the published heads**, not "impossible
to edit".

## Running it for a real pilot

```bash
agent-checkpoint create-org acme --name "Acme Manufacturing"
agent-checkpoint add-agent acme ap-agent --actions pay,change_bank --max 100000 --daily 150000 --vendor "Claude"
agent-checkpoint add-approver acme controller@acme.com
agent-checkpoint import-vendors acme examples/vendors.csv
agent-checkpoint import-pos acme examples/pos.csv
agent-checkpoint import-history acme payments.csv --date-order mdy
agent-checkpoint serve --port 8077                # behind TLS; agents use HTTP or `mcp --url`
agent-checkpoint report acme --since 2026-11-01   # the shadow-mode report for the CFO
```

Edit `orgs/acme/policy.json` for limits. Add `orgs/acme/notify.json` with `{"webhook_url": ...}`
for Slack or phone push (ntfy). Start in **shadow** mode. Switch with `set-mode acme enforce` once
the report has earned it.

Payments the bank never answered for stay `unknown` and block their invoice: `unconfirmed acme` lists
them, and two approvers settle each with `confirm-payment` (paid / not paid) after asking the bank.
A signed release counts as paid in the books (`releases acme`); one that expired unsent is taken back
out by two approvers with `void-release`. If the audit log can't be written, the checkpoint refuses
new actions (503) until `verify` passes again.

## Not built yet (and what each would take)

- **Live connectors.** QuickBooks/Xero/NetSuite read sync (vendor master, POs) and bill-payment
  write-back. CSV import works today.
- **A real rail.** Implement `Rail.execute` for a bank or ERP payment API. Not before the books commit
  before any outside call (an outbox, so a crash between the two can't pay twice or lose the record).
- **A partner that checks.** Releases and the allowed-accounts list are signed and verifiable today. No
  bank or payment system refuses a payment without them yet; that is a partnership, not code.
- **Bank-ownership verification.** Partner with an account-validation provider for "does this
  account belong to this company?"
- **Approver app.** Passkey step-up on approve, and push. The API and the phone-sized web app are there.
- **PostgreSQL.** Each company is one SQLite file. A shared database server is not built.
- **A fraud list across separate deployments.** Companies on one installation share `network/intel.db`.
  Nothing syncs that file between customers who install separately.
- **Bypass through other tools.** An agent that still has *other* payment tools can go around the
  checkpoint. Deployment has to remove them, and only a partner that checks releases makes that
  enforceable at the bank.

Bank details are encrypted at rest (AES-256-GCM, one key per company). Sign-in can be a password
plus an authenticator code, or Microsoft Entra ID, Google Workspace, or any OpenID Connect provider.
Both are in the product today. See [SECURITY.md](SECURITY.md).

See [docs/MARKET.md](docs/MARKET.md) for the market case and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
for the design.

## Development

```bash
pip install -e ".[dev]"
pytest -q          # about 520 tests, plus a real browser when Playwright is installed: checks, approvals, receipts,
                   # ledger tampering, network, MCP (incl. a real stdio process), HTTP, CLI, quality bar,
                   # the security checklist, and design rules
ruff check src tests scripts
```
