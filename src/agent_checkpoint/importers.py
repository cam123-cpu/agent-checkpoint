"""Bring a company's own records in: vendors, purchase orders, payment history, and payment runs to check.

Every accounting system exports with its own column names, so columns are matched by meaning:
"Supplier", "Vendor name" and "Payee" all mean the vendor; "Invoice #", "Bill no" and "Reference"
mean the invoice number. In Excel, save the sheet as "CSV UTF-8" and upload it.

Rules that keep imports from becoming a way around the checkpoint:
- An import never changes an existing vendor's bank account, phone number, or email domains.
  The bank account changes only through a bank-change request that a person approves after a phone
  call (pen test PT-16). The phone and the domains are what that call and the sender check trust.
  A file that omits those columns leaves them as they are.
- Bad rows are reported by line number and skipped; good rows go in together, in one transaction.
- A column that looks like bank accounts is never ignored without a word. In a payment file that account is
  where the bank will send the money, whatever the column is called: it is compared with the account on
  file, and a file with two different account columns is refused.
- Nothing is cut to fit. A value that is too long or holds control characters is reported by line.
- Dates like 03/04/2026 are ambiguous. The person picks month-first or day-first; anything that
  doesn't parse is reported, never guessed.
"""

from __future__ import annotations

import csv
import hashlib
import io
import re
from datetime import date, datetime

from .checks import _norm_name
from .models import MAX_LENGTH, check_account, check_text, parse_amount
from .store import Payment, PurchaseOrder, Store, Vendor, norm_account, norm_invoice

MAX_ROWS = 5000

FIELDS = {
    "vendor_id": ["vendor id", "vendor_id", "supplier id", "vendor no", "vendor number", "vendor code", "supplier code",
                  "payee id", "id"],
    "name": ["name", "vendor name", "supplier name", "vendor", "supplier", "payee", "company"],
    "bank_account": ["bank account", "bank_account", "account number", "iban", "account no", "bank account number",
                     "beneficiary account", "payee account", "pay to account", "account #", "account num", "acct no", "acct #",
                     "acct number", "acct num", "bank acct", "bank a/c", "beneficiary a/c", "beneficiary acct",
                     "beneficiary iban", "a/c no", "a/c number", "credit account", "credit acct", "credit a/c",
                     "creditor account", "creditor iban", "recipient account", "receiving account", "destination account",
                     "to account", "vendor account", "supplier account", "vendor bank account", "supplier bank account",
                     "vendor iban", "supplier iban", "iban number", "clabe", "bban"],
    "email_domains": ["email domains", "email_domains", "email domain", "domain", "domains", "email", "remittance email",
                      "contact email"],
    "created_on": ["created on", "created_on", "created", "date added", "vendor since", "added"],
    "phone": ["phone", "phone number", "telephone", "tel", "contact phone"],
    "number": ["po number", "po", "purchase order", "purchase order number", "order number", "number", "po no"],
    "amount": ["amount", "total", "payment amount", "amount paid", "paid", "value", "po amount", "invoice amount",
               "amount due", "net amount"],
    "billed": ["billed", "invoiced", "billed amount", "amount billed"],
    "invoice_number": ["invoice number", "invoice_number", "invoice", "invoice #", "invoice no", "inv", "bill number",
                       "bill no", "reference", "ref", "document number", "num", "no"],
    "paid_on": ["paid on", "paid_on", "payment date", "date paid", "paid date", "date", "value date"],
    "po_number": ["po number", "po_number", "po", "purchase order"],
    "currency": ["currency", "currency code", "ccy", "cur", "curr"],
}


def _key(s: str) -> str:
    s = (s or "").lower()
    return re.sub(r"[^a-z0-9]", "", s.replace("#", " no ") if re.search(r"[a-z0-9]", s) else s)


# Columns about accounts that aren't the payee's bank account. They are still looked at: see _account_column.
_LEDGER = re.compile(r"^gl|glac|glcode|ledger|expense|costcent|chartof|accounttype|accountname|accountholder|accountmanager|"
                     r"accountowner|accountdesc|accountcurrency|accountcode|accountcategory|accountsp|accountant|accountref|accountnote|customeraccount")
_PAYING = re.compile(r"^(from|debit|debitor|debtor|funding|source|ordering|originator|originating|payer|payfrom|our)"
                     r"(bank)?(account|acct|ac|iban)")
_ACCOUNTISH = re.compile(r"account|acct|iban|bban|clabe|beneficiary|^acn|^ac$|payto|creditto|destination|bankdetail")
_BANK_CODE = re.compile(r"routing|sortcode|bankcode|swift|^bic|^aba|bsb")
_DATE = re.compile(r"\s*\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4}\s*")


def _is_iban(value: str) -> bool:
    """A real IBAN by its check digits, so an order number is never taken for one."""
    s = re.sub(r"[\s\-]", "", value).upper()
    if not re.fullmatch(r"[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}", s):
        return False
    return int("".join(str(int(ch, 36)) for ch in s[4:] + s[:4])) % 97 == 1


def _like_account(value: str) -> bool:
    """Could this cell be a bank account? Seven or more digits and nothing but letters, digits and separators, or a long
    number a spreadsheet turned into 1.23E+11. Ledger codes (1000, 6000-10) are shorter."""
    if _DATE.fullmatch(value):
        return False
    if re.fullmatch(r"\s*[0-9]+([.,][0-9]+)?E\+?[0-9]+\s*", value, re.I):
        return True
    return (sum(ch.isdigit() for ch in value) >= 7 and len(value) <= 64
            and re.fullmatch(r"[A-Za-z]{0,4}[\w\s./\-]*", value) is not None and not re.search(r"[^\W\d_]{9,}", value))


def _account_column(headers: list[str], rows, cols: dict[str, int]) -> list[str]:
    """Find a bank-account column that the names alone didn't, and refuse a file with two that disagree. Adds
    `bank_account` to `cols` when one is found. Returns notes about columns that were read as something else."""
    notes, found = [], []
    main = cols.get("bank_account")
    taken = set(cols.values())
    for i, head in enumerate(headers):
        if i in taken:
            continue
        cells = [r[i] for _, r in rows if i < len(r) and r[i]]
        k, named = _key(head), head or f"column {i + 1} (no name)"
        if not cells:
            continue
        if _PAYING.search(k) and len({norm_account(c) for c in cells}) == 1:
            continue  # the one account the company pays from
        ledger = _LEDGER.search(k)
        accountish = (_ACCOUNTISH.search(k) or not k) and not ledger
        if _BANK_CODE.search(k) and not any(_is_iban(c) for c in cells):
            notes.append(f"The column \"{named}\" is not checked: the vendor list holds account numbers, not bank codes. "
                         "Compare it by hand if it has changed.")
            continue
        if any(_is_iban(c) for c in cells) or (accountish and any(_like_account(c) for c in cells)):
            found.append((i, named))
        elif accountish and main is None and re.search(r"account|acct|^ac$", k):
            notes.append(f"The column \"{named}\" was read as ledger codes, not bank accounts, and was not checked. If it is "
                         "where the bank will send the money, name it \"Bank account\" and upload the file again.")
    if main is None and found:
        main = cols["bank_account"] = found.pop(0)[0]
    for i, named in found:
        for n, r in rows:
            a, b = (r[j] if j < len(r) else "" for j in (main, i))
            if norm_account(a) != norm_account(b):
                raise ValueError(f"The file has two columns that look like the account to pay: \"{headers[main]}\" and "
                                 f"\"{named}\", and they differ on line {n}. Keep only the one your bank will use, so that "
                                 "the account that is checked is the account that is paid.")
    return notes


def map_headers(headers: list[str], wanted: list[str]) -> dict[str, int]:
    """Match each wanted field to a column: exact names first, then 'contains', longest names first."""
    keys = [_key(h) for h in headers]
    found: dict[str, int] = {}
    used: set[int] = set()
    for pass_ in ("exact", "contains"):
        for field in wanted:
            if field in found:
                continue
            for syn in sorted(FIELDS[field], key=len, reverse=True):
                k = _key(syn)
                hit = next((i for i, h in enumerate(keys) if i not in used and
                            not (field == "bank_account" and (_LEDGER.search(h) or _PAYING.search(h))) and
                            (h == k if pass_ == "exact" else (len(k) >= 4 and k in h))), None)
                if hit is not None:
                    found[field] = hit
                    used.add(hit)
                    break
    return found


def read_table(text: str) -> tuple[list[str], list[tuple[int, list[str]]]]:
    text = text.lstrip("﻿")
    try:
        dialect = csv.Sniffer().sniff(text[:4096], delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    rows = list(csv.reader(io.StringIO(text), dialect))
    if not rows:
        raise ValueError("The file is empty.")
    if len(rows) > MAX_ROWS + 1:
        raise ValueError(f"The file has more than {MAX_ROWS} rows. Split it into smaller files.")
    header, body = rows[0], rows[1:]
    for h in header:
        check_text("a column name", h, 200)
    out = [(n, [c.strip() for c in r]) for n, r in enumerate(body, start=2) if any(c.strip() for c in r)]
    return [h.strip() for h in header], out


_CELL_LIMIT = {"name": 200, "phone": 40, "number": 64, "email_domains": 1000,
               **{k: MAX_LENGTH[k] for k in ("vendor_id", "invoice_number", "po_number", "bank_account")}}


def _records(text: str, required: list[str], optional: list[str]) -> tuple[list[tuple[int, dict]], list[str]]:
    """→ (rows as {field: text}, problems). A row with a value that can't be used is a problem, never a shortened row."""
    headers, rows = read_table(text)
    cols = map_headers(headers, required + optional)
    missing = [f for f in required if f not in cols]
    if missing:
        raise ValueError(f"Couldn't find a column for: {', '.join(m.replace('_', ' ') for m in missing)}. "
                         f"Columns found: {', '.join(headers) or 'none'}.")
    problems, out, whole = [], [], []
    for n, r in rows:
        if any(r[len(headers):]):
            problems.append(f"line {n}: it has more values than there are column names. If an amount has a comma in it, "
                            "put the amount in quotes")
        else:
            whole.append((n, r))
    if "bank_account" in (*required, *optional):
        problems = _account_column(headers, whole, cols) + problems
    for n, r in whole:
        rec = {f: (r[i] if i < len(r) else "") for f, i in cols.items()}
        try:
            for f, value in rec.items():
                check_text(f"the {f.replace('_', ' ')}", value, _CELL_LIMIT.get(f, 100))
            if rec.get("bank_account"):
                rec["bank_account"] = check_account("the bank account", rec["bank_account"])
            out.append((n, rec))
        except ValueError as exc:
            problems.append(f"line {n}: {exc}")
    return out, problems


def parse_date(s: str, order: str = "mdy") -> date:
    s = (s or "").strip()
    if not s:
        raise ValueError("date is missing")
    for fmt in ("%Y-%m-%d", "%Y/%m/%d", "%d %b %Y", "%d %B %Y", "%b %d %Y", "%B %d %Y", "%b %d, %Y", "%B %d, %Y",
                "%d-%b-%Y", "%d-%b-%y"):
        try:
            return datetime.strptime(s, fmt).date()
        except ValueError:
            pass
    m = re.fullmatch(r"(\d{1,2})[/.\-](\d{1,2})[/.\-](\d{2,4})", s)
    if m:
        a, b, y = int(m.group(1)), int(m.group(2)), int(m.group(3))
        y += 2000 if y < 100 else 0
        month, day = (a, b) if order == "mdy" else (b, a)
        return date(y, month, day)
    raise ValueError(f"can't read the date {s!r}")


def _vendor_indexes(vendors: list[Vendor]) -> tuple[dict, dict, dict]:
    """Id, exact name, and legal-suffix-stripped name. A stripped name shared by two vendors is not used."""
    by_id = {v.vendor_id: v for v in vendors}
    by_exact: dict[str, Vendor] = {}
    by_norm: dict[str, Vendor] = {}
    shared: set[str] = set()
    for v in vendors:
        by_exact.setdefault(v.name.strip().lower(), v)
        key = _norm_name(v.name)
        if not key:
            continue
        if key in by_norm and by_norm[key].vendor_id != v.vendor_id:
            shared.add(key)
        else:
            by_norm[key] = v
    for key in shared:
        by_norm.pop(key, None)
    return by_id, by_exact, by_norm


def _match_vendor(by_id, by_exact, by_norm, rec: dict) -> Vendor | None:
    key = (rec.get("vendor_id") or "").strip()
    name = (rec.get("name") or "").strip()
    found = by_id.get(key) or by_exact.get(name.lower()) or by_exact.get(key.lower())
    if found:
        return found
    for candidate in (name, key):
        norm = _norm_name(candidate)
        if norm and norm in by_norm:
            return by_norm[norm]
    return None


def _vendor_lookup(store: Store):
    by_id, by_exact, by_norm = _vendor_indexes(store.vendors())

    def find(rec: dict) -> Vendor:
        found = _match_vendor(by_id, by_exact, by_norm, rec)
        if not found:
            key = (rec.get("vendor_id") or rec.get("name") or "").strip()
            raise ValueError(f"unknown vendor {key!r}: import your vendor list first")
        return found
    return find


def _domains(raw: str) -> tuple[str, ...]:
    out = []
    for part in re.split(r"[;,\s]+", raw or ""):
        part = part.strip().lower().strip("<>")
        if "@" in part:
            part = part.rsplit("@", 1)[1]
        if part and re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", part) and part not in out:
            out.append(part)
    return tuple(out)


# --- vendors and purchase orders -----------------------------------------------------------

def import_vendors(store: Store, text: str, today: date | None = None, by: str = "") -> tuple[int, list[str]]:
    """The first import into an empty vendor list is the company's existing master (from its ERP), so its
    created_on dates are kept. After that, a vendor new to the list is dated today, whatever the file says:
    a backdated vendor would skip the new-vendor pause and make the real vendor look like the copy."""
    today = today or date.today()
    onboarding = not store.counts()["vendors"]
    vendors, added = [], []
    records, errors = _records(text, ["name", "bank_account"], ["vendor_id", "email_domains", "created_on", "phone"])
    for n, r in records:
        try:
            vid = (r.get("vendor_id") or "V-" + re.sub(r"[^A-Z0-9]", "", r["name"].upper())[:20])
            if not r["name"] or not norm_account(r["bank_account"]):
                raise ValueError("name and bank account are required")
            if onboarding:
                created = parse_date(r["created_on"]) if r.get("created_on") else date(2000, 1, 1)
            else:
                created = today
            existing = store.vendor(vid)
            if existing and norm_account(existing.bank_account) != norm_account(r["bank_account"]):
                raise ValueError(f"{vid}: the bank account differs from the one on file. Bank details "
                                 "only change through a bank-change request that a person approves after a phone call")
            if existing:
                domains, phone = existing.email_domains, existing.phone
                new_domains = _domains(r["email_domains"]) if r.get("email_domains", "").strip() else domains
                new_phone = r["phone"].strip() if r.get("phone", "").strip() else phone
                if set(new_domains) != set(domains):
                    raise ValueError(f"{vid}: email domains differ from the ones on file. Change them in the "
                                     "vendor screen, not by importing a file")
                if new_phone != phone:
                    raise ValueError(f"{vid}: the phone number differs from the one on file. Change it in the "
                                     "vendor screen, not by importing a file")
            else:
                domains, phone = _domains(r.get("email_domains", "")), r.get("phone", "").strip()
                added.append(vid)
            vendors.append(Vendor(vid, r["name"], r["bank_account"], domains,
                                  existing.created_on if existing else created,
                                  existing.bank_changed_on if existing else None, phone,
                                  existing.contact_changed_on if existing else None))
        except ValueError as exc:
            errors.append(f"line {n}: {exc}")
    with store.tx():
        for v in vendors:
            store.upsert_vendor(v)
        if by and not onboarding:
            for vid in added:
                store.note_vendor_added(vid, by, today)
    return len(vendors), errors


def import_pos(store: Store, text: str) -> tuple[int, list[str]]:
    pos = []
    find = _vendor_lookup(store)
    records, errors = _records(text, ["number", "amount"], ["vendor_id", "name", "billed"])
    for n, r in records:
        try:
            v = find(r)
            billed = parse_amount(r["billed"]) if r.get("billed") not in (None, "", "0", "0.00") else 0
            po = PurchaseOrder(r["number"], v.vendor_id, parse_amount(r["amount"]), billed)
            existing = store.po(po.number)
            if existing and existing.vendor_id != po.vendor_id:
                raise ValueError(f"PO {po.number} is for another vendor on file. A file can't move a purchase order")
            if existing and po.amount_cents > existing.amount_cents:
                raise ValueError(f"PO {po.number} would go up from {existing.amount_cents / 100:,.2f}. Raise it in "
                                 "the purchasing system and have it approved there, not by importing a file")
            if existing and po.billed_cents > existing.billed_cents:
                raise ValueError(f"PO {po.number}: a file can't raise how much is already billed. That would shrink "
                                 "what is left to pay without anyone approving it")
            if existing:
                po = PurchaseOrder(po.number, po.vendor_id, po.amount_cents, existing.billed_cents)
            pos.append(po)
        except ValueError as exc:
            errors.append(f"line {n}: {exc}")
    with store.tx():
        for po in pos:
            store.upsert_po(po)
    return len(pos), errors


# --- payment history --------------------------------------------------------------------

def import_history(store: Store, text: str, date_order: str = "mdy") -> tuple[int, int, list[str]]:
    """Past payments: so duplicate checks know what's already paid and the 'unusual amount' check has a baseline
    from day one. Re-importing the same file adds nothing twice. Returns (added, already there, errors)."""
    rows = []
    find = _vendor_lookup(store)
    records, errors = _records(text, ["invoice_number", "amount", "paid_on"], ["vendor_id", "name", "bank_account"])
    for n, r in records:
        try:
            v = find(r)
            paid = parse_date(r["paid_on"], date_order)
            if paid > date.today():
                raise ValueError("payment date is in the future")
            cents = parse_amount(r["amount"])
            # A refund pays the account stored on the original payment. History must not be able to
            # name a different one. A blank column uses the account on file.
            named = (r.get("bank_account") or "").strip()
            if named and norm_account(named) != norm_account(v.bank_account):
                raise ValueError(f"{v.vendor_id}: the account in the history file is not the account on file. "
                                 "That file records what was paid, and it cannot choose where a later refund goes")
            ident = hashlib.sha256(f"{v.vendor_id}|{norm_invoice(r['invoice_number'])}|{paid}|{cents}".encode()).hexdigest()
            rows.append(Payment(f"hist-{ident[:24]}", "history", v.vendor_id, norm_invoice(r["invoice_number"]), cents,
                                norm_account(v.bank_account), paid, "pay", "imported"))
        except ValueError as exc:
            errors.append(f"line {n}: {exc}")
    added = 0
    with store.tx():
        for p in rows:
            added += store.record_payment(p, ignore_existing=True)
    return added, len(rows) - added, errors


# --- payment runs -------------------------------------------------------------------------

def read_payment_run(store: Store, text: str) -> tuple[list[dict], list[str]]:
    """The bills about to be paid, as rows the checkpoint can check. Unknown vendors are kept (they're a finding)."""
    rows = []
    by_id, by_exact, by_norm = _vendor_indexes(store.vendors())
    records, errors = _records(text, ["amount"], ["vendor_id", "name", "invoice_number", "bank_account", "po_number",
                                                  "currency"])
    for n, r in records:
        try:
            key = (r.get("vendor_id") or r.get("name") or "").strip()
            if not key:
                raise ValueError("no vendor")
            v = _match_vendor(by_id, by_exact, by_norm, r)
            if v is None and len(key) > 64:
                raise ValueError(f"unknown vendor {key[:40]!r}...: import your vendor list first")
            rows.append({"line": n, "vendor_id": v.vendor_id if v else key, "vendor_name": v.name if v else key,
                         "invoice_number": (r.get("invoice_number") or "").strip() or f"line {n}",
                         "invoice_missing": not (r.get("invoice_number") or "").strip(),
                         "amount_cents": parse_amount(r["amount"]), "bank_account": r.get("bank_account") or "",
                         "po_number": r.get("po_number") or "",
                         "currency": (r.get("currency") or "").strip().upper()})
        except ValueError as exc:
            errors.append(f"line {n}: {exc}")
    return rows, errors
