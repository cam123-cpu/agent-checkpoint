"""Companies, keys, and where everything lives on disk.

    <home>/
      keys.json                 sha256(key) → {org, kind: agent|approver, name}. Keys are never stored.
      web.db, web.key           people who sign in to the web app (two-step secrets encrypted with web.key),
                                their sessions and sign-in limits
      network/intel.db, intel.key   the shared fraud network
      orgs/<org_id>/
        policy.json             the company's rules (edit this)
        notify.json             optional: {"webhook_url": "...", "approve_url": "...",
                                "publish_head": true, "publish_head_minutes": 60}
        books.db                vendors, POs, payments, tickets, transfers
        ledger.db               the hash-chained, signed log (see ledger.py for what that does and doesn't prove)
        ledger.key, data.key, signing.pem   secrets, mode 600

Every company is its own folder and its own databases, so no query can cross companies.

The ledger key signs the audit log. Kept next to `ledger.db`, it lets anyone who can write the
data folder rewrite history and re-sign it. Set `CHECKPOINT_LEDGER_KEY_DIR` to a folder outside
the data folder (another volume, a secrets mount) and each company's key lives there as
`<org_id>.key`. `AGENT_CHECKPOINT_KEYS` (or `--keys`) moves every secret, the ledger key included, to
`<keys>/<org_id>/`; if both are set, the ledger key folder wins for the ledger key. A warning is
printed while a key is still next to its ledger.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import replace

from .accounts import Accounts, User
from .filelock import FileLock, read_text, write_atomic
from .gateway import CheckpointError, Gateway, Org
from .intel import Intel
from .journal import Journal
from .ledger import Ledger
from .notify import ConsoleNotifier, WebhookNotifier
from .policy import AgentScope, Policy, norm_person
from .rails import SandboxRail
from .receipts import Signer, Verifier
from .store import Store

_ORG = re.compile(r"^[a-z0-9][a-z0-9-]{1,40}$")
LEDGER_KEY_DIR = "CHECKPOINT_LEDGER_KEY_DIR"


def _hash(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def _write_secret(path: str, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def _copy_secret(src: str, dest: str) -> None:
    with open(src, "rb") as f:
        data = f.read()
    _write_secret(dest, data)
    os.remove(src)


class Registry:
    """`keys_home` (or the AGENT_CHECKPOINT_KEYS environment variable) puts every secret in another folder:
    a mounted secret, an encrypted volume, a different disk. A copy of the data folder alone then can't be
    decrypted or re-signed. Without it, secrets sit beside the databases, which `doctor` reports."""

    def __init__(self, home: str, keys_home: str | None = None):
        self.home = os.path.abspath(home)
        kh = keys_home if keys_home is not None else os.environ.get("AGENT_CHECKPOINT_KEYS", "")
        self.keys_home = os.path.abspath(kh) if kh else ""
        self._lock = threading.Lock()
        self._settings_lock = FileLock(os.path.join(self.home, "settings.lock"))
        self._orgs: dict[str, Gateway] = {}
        self._intel: Intel | None = None
        self._accounts: Accounts | None = None
        self._keys_cache: tuple[tuple, dict] | None = None  # (file stamp, keys): keys.json is read once per change

    # --- setup ----------------------------------------------------------------------

    def init(self) -> None:
        os.makedirs(os.path.join(self.home, "orgs"), exist_ok=True)
        os.makedirs(os.path.join(self.home, "network"), exist_ok=True)
        kp = self.secret_path("intel.key")
        if not os.path.exists(kp):
            _write_secret(kp, secrets.token_bytes(32))
        with self._settings():
            if not os.path.exists(self._keys_path):
                self._save_keys({})

    @contextmanager
    def _settings(self):
        """Hold this across read, change and write of keys.json or policy.json. It keeps out other threads and
        other processes (the command line beside a running server), so no change can undo another."""
        os.makedirs(self.home, exist_ok=True)
        with self._settings_lock():
            yield

    @property
    def _keys_path(self) -> str:
        return os.path.join(self.home, "keys.json")

    def _load_keys(self) -> dict:
        return json.loads(read_text(self._keys_path))

    def _save_keys(self, keys: dict) -> None:
        """Call only inside `_settings()`, with keys read inside the same block."""
        write_atomic(self._keys_path, json.dumps(keys, indent=2))
        self._keys_cache = None

    def secret_path(self, name: str, org_id: str = "") -> str:
        """Where a secret lives. Separate keys folder if configured (falling back to an existing copy beside
        the data, from before it was configured); otherwise beside the data."""
        beside = (os.path.join(self.org_dir(org_id), name) if org_id
                  else os.path.join(self.home, "network", name) if name == "intel.key" else os.path.join(self.home, name))
        if not self.keys_home:
            return beside
        apart = os.path.join(self.keys_home, org_id or "_", name)
        if os.path.exists(apart) or not os.path.exists(beside):
            os.makedirs(os.path.dirname(apart), mode=0o700, exist_ok=True)
            return apart
        return beside

    def secrets_beside_data(self) -> list[str]:
        """Secrets that sit in the data folder: a backup or copy of it carries what's needed to read it."""
        found = []
        for root, _dirs, files in os.walk(self.home):
            found += [os.path.join(root, f) for f in files if f.endswith(".key") or f in ("signing.pem", "sso.secret")]
        return sorted(found)

    def move_secrets(self) -> list[str]:
        """Move every secret into keys_home. Run once after setting AGENT_CHECKPOINT_KEYS."""
        if not self.keys_home:
            raise ValueError("set AGENT_CHECKPOINT_KEYS (or --keys) to a folder outside the data folder first")
        if os.path.commonpath([self.keys_home, self.home]) == self.home:
            raise ValueError("the keys folder must be outside the data folder")
        moved = []
        for path in self.secrets_beside_data():
            rel = os.path.relpath(path, self.home).split(os.sep)
            org = rel[1] if rel[0] == "orgs" else ""
            dest = os.path.join(self.keys_home, org or "_", rel[-1])
            os.makedirs(os.path.dirname(dest), mode=0o700, exist_ok=True)
            if os.path.exists(dest):
                raise ValueError(f"{dest} already exists; not overwriting a key")
            os.replace(path, dest) if os.stat(path).st_dev == os.stat(os.path.dirname(dest)).st_dev else _copy_secret(path, dest)
            moved.append(dest)
        return moved

    def org_dir(self, org_id: str) -> str:
        if not _ORG.match(org_id):
            raise ValueError("org id: lowercase letters, digits and dashes")
        return os.path.join(self.home, "orgs", org_id)

    def create_org(self, org_id: str, name: str, policy: Policy | None = None) -> None:
        self.init()
        d = self.org_dir(org_id)
        os.makedirs(d, exist_ok=False)
        with open(os.path.join(d, "policy.json"), "w") as f:
            f.write((policy or Policy()).to_json())
        with open(os.path.join(d, "org.json"), "w") as f:
            json.dump({"org_id": org_id, "name": name}, f)
        key_dir = os.environ.get(LEDGER_KEY_DIR)
        if key_dir:
            os.makedirs(key_dir, mode=0o700, exist_ok=True)
        _write_secret(os.path.join(key_dir, f"{org_id}.key") if key_dir else self.secret_path("ledger.key", org_id),
                      secrets.token_bytes(32))
        _write_secret(self.secret_path("data.key", org_id), secrets.token_bytes(32))
        Signer.generate(org_id).save(self.secret_path("signing.pem", org_id))

    def save_policy(self, org_id: str, policy: Policy) -> None:
        """Overwrite the whole policy. To change part of it use `change_policy`, which can't lose someone else's change."""
        self.change_policy(org_id, lambda _current: policy)

    def change_policy(self, org_id: str, change: Callable[[Policy], Policy]) -> Policy:
        """Apply `change` to the policy as it is on disk now, and save the result."""
        with self._settings():
            current = self.policy(org_id)
            policy = change(current)
            if policy != current:
                write_atomic(os.path.join(self.org_dir(org_id), "policy.json"), policy.to_json())
            with self._lock:
                gw = self._orgs.get(org_id)
                if gw:
                    gw.org.policy = policy
        return policy

    def policy(self, org_id: str) -> Policy:
        return Policy.from_json(read_text(os.path.join(self.org_dir(org_id), "policy.json")))

    def _new_key(self, prefix: str, org_id: str, kind: str, name: str) -> str:
        key = f"{prefix}_{org_id}_{secrets.token_urlsafe(32)}"
        with self._settings():
            keys = self._load_keys()
            keys[_hash(key)] = {"org": org_id, "kind": kind, "name": name}
            self._save_keys(keys)
        return key

    def add_agent(self, org_id: str, agent_id: str, scope: AgentScope) -> str:
        with self._settings():
            self.change_policy(org_id, lambda p: replace(p, agents={**p.agents, agent_id: scope}))
            return self._new_key("ack", org_id, "agent", agent_id)

    def add_approver(self, org_id: str, email: str) -> str:
        email = norm_person(email)
        if not email:
            raise ValueError("approver email is required")
        with self._settings():
            self._allow_approver(org_id, email)
            return self._new_key("apk", org_id, "approver", email)

    def _allow_approver(self, org_id: str, email: str) -> None:
        self.change_policy(org_id, lambda p: p if email in p.approvers else replace(p, approvers=p.approvers + (email,)))

    def accounts(self) -> Accounts:
        if self._accounts is None:
            self.init()
            kp = self.secret_path("web.key")
            if not os.path.exists(kp):
                _write_secret(kp, secrets.token_bytes(32))
            with open(kp, "rb") as f:
                self._accounts = Accounts(os.path.join(self.home, "web.db"), f.read())
        return self._accounts

    def add_user(self, org_id: str, email: str, role: str, password: str) -> User:
        """A person who signs in to the web app. Admins and approvers can approve tickets."""
        if not os.path.isdir(self.org_dir(org_id)):
            raise KeyError(org_id)
        user = self.accounts().create_user(email, org_id, role, password)
        if role in ("admin", "approver"):
            self._allow_approver(org_id, user.email)
        return user

    def set_person_disabled(self, email: str, disabled: bool) -> int:
        """Disable or re-enable someone. Disabling also takes them off the company's approvers and revokes their
        approver API keys, so a person who has left can't approve through a key either. Returns keys revoked."""
        email = norm_person(email)
        accounts = self.accounts()
        org_id = accounts.org_of(email)
        accounts.set_disabled(email, disabled)
        if org_id is None:
            return 0
        if not disabled:
            user = accounts.user(email)
            if user and user.role in ("admin", "approver"):
                self._allow_approver(org_id, email)
            return 0
        with self._settings():
            self.change_policy(org_id, lambda p: replace(p, approvers=tuple(a for a in p.approvers if a != email)))
            keys = self._load_keys()
            gone = [h for h, who in keys.items()
                    if who["org"] == org_id and who["kind"] == "approver" and norm_person(who["name"]) == email]
            for h in gone:
                del keys[h]
            self._save_keys(keys)
        return len(gone)

    def update_agent(self, org_id: str, agent_id: str, scope: AgentScope) -> None:
        def change(p: Policy) -> Policy:
            if agent_id not in p.agents:
                raise KeyError(agent_id)
            return replace(p, agents={**p.agents, agent_id: scope})
        self.change_policy(org_id, change)

    def remove_agent(self, org_id: str, agent_id: str) -> int:
        """Revoke every key the agent has and take it out of the policy. Returns the number of keys revoked."""
        with self._settings():
            keys = self._load_keys()
            gone = [h for h, who in keys.items() if who == {"org": org_id, "kind": "agent", "name": agent_id}]
            for h in gone:
                del keys[h]
            self._save_keys(keys)
            self.change_policy(org_id, lambda p: replace(p, agents={k: v for k, v in p.agents.items() if k != agent_id}))
        return len(gone)

    def agent_key_count(self, org_id: str) -> dict[str, int]:
        out: dict[str, int] = {}
        for who in self._load_keys().values():
            if who["org"] == org_id and who["kind"] == "agent":
                out[who["name"]] = out.get(who["name"], 0) + 1
        return out

    def revoke(self, key: str) -> bool:
        with self._settings():
            keys = self._load_keys()
            found = keys.pop(_hash(key), None)
            self._save_keys(keys)
        return found is not None

    # --- use ------------------------------------------------------------------------

    def lookup(self, key: str) -> dict | None:
        """Match a presented key's SHA-256 against the stored hashes, from an in-memory copy of keys.json that is
        re-read whenever the file changes (a key revoked by another process stops working on its next use)."""
        if not key:
            return None
        try:
            st = os.stat(self._keys_path)
        except OSError:
            return None
        stamp = (st.st_mtime_ns, st.st_size, st.st_ino)
        cached = self._keys_cache
        if cached is None or cached[0] != stamp:
            cached = (stamp, self._load_keys())
            self._keys_cache = cached
        who = cached[1].get(_hash(key))  # a dict lookup on a hash of the key: reveals nothing about stored keys
        return dict(who) if who else None

    def _ledger_key(self, org_id: str) -> bytes:
        """The company's ledger key: from CHECKPOINT_LEDGER_KEY_DIR, else the separate keys folder, else (with a
        warning) the data folder. Two different keys for one company is refused rather than guessed between."""
        local = os.path.join(self.org_dir(org_id), "ledger.key")
        key_dir = os.environ.get(LEDGER_KEY_DIR)
        places = [os.path.join(key_dir, f"{org_id}.key")] if key_dir else []
        if self.keys_home:
            places.append(os.path.join(self.keys_home, org_id, "ledger.key"))
        found = [p for p in [*places, local] if os.path.exists(p)]
        if not found:
            raise ValueError(f"{org_id}: no ledger key found" + (f" at {places[0]}" if places else ""))
        keys = []
        for path in found:
            with open(path, "rb") as f:
                keys.append(f.read())
        for path, key in zip(found[1:], keys[1:], strict=True):
            if not hmac.compare_digest(key, keys[0]):
                where = "ledger.key in the data folder" if path == local else path
                raise ValueError(f"{org_id}: {where} differs from {found[0]}; remove the one that is not in use")
        if found == [local]:
            print(f"warning: {org_id}: the ledger key is stored next to the ledger ({local}). Anyone who can write the "
                  f"data folder can rewrite the audit log and re-sign it. Move it to ${LEDGER_KEY_DIR}/{org_id}.key "
                  "(or run move-keys with AGENT_CHECKPOINT_KEYS set) and publish the ledger head (notify.json "
                  "publish_head).", file=sys.stderr)
        elif local in found:
            print(f"warning: {org_id}: a copy of the ledger key is still in the data folder ({local}); "
                  "delete it, or anyone who can write that folder can rewrite the audit log", file=sys.stderr)
        return keys[0]

    @staticmethod
    def _policy_watcher(path: str, gw: Gateway):
        """A running server must follow policy.json when another process (the CLI, an editor) changes it: a limit
        cut or a switch of mode must not wait for a restart. If the file can't be read, nothing is done."""
        def stamp():
            st = os.stat(path)
            return st.st_mtime_ns, st.st_size, st.st_ino
        seen: list = [None]  # read it on first use: it may have changed since this company was opened

        def refresh() -> None:
            try:
                now = stamp()
                if now == seen[0]:
                    return
                policy = Policy.from_json(read_text(path))
            except (OSError, ValueError, KeyError, TypeError) as exc:
                raise CheckpointError(503, f"The company's policy.json can't be read ({type(exc).__name__}). "
                                           "Nothing was done; fix the file and try again.") from exc
            gw.org.policy, seen[0] = policy, now
        return refresh

    def intel(self) -> Intel:
        if self._intel is None:
            with open(self.secret_path("intel.key"), "rb") as f:
                self._intel = Intel(os.path.join(self.home, "network", "intel.db"), f.read())
        return self._intel

    def gateway(self, org_id: str) -> Gateway:
        with self._lock:
            gw = self._orgs.get(org_id)
        if gw is not None:
            gw.refresh()
            return gw
        with self._lock:
            if org_id in self._orgs:
                return self._orgs[org_id]
            d = self.org_dir(org_id)
            if not os.path.isdir(d):
                raise KeyError(org_id)
            with open(os.path.join(d, "org.json")) as f:
                meta = json.load(f)
            ledger_key = self._ledger_key(org_id)
            with open(self.secret_path("data.key", org_id), "rb") as f:
                data_key = f.read()
            store = Store(os.path.join(d, "books.db"), data_key)
            signer = Signer.load(self.secret_path("signing.pem", org_id), org_id)
            notifier = ConsoleNotifier()
            np = os.path.join(d, "notify.json")
            cfg = {}
            if os.path.exists(np):
                with open(np) as f:
                    cfg = json.load(f)
                if cfg.get("webhook_url"):
                    notifier = WebhookNotifier(cfg["webhook_url"], cfg.get("approve_url", ""))
            with open(os.path.join(d, "policy.json")) as f:
                policy = Policy.from_json(f.read())
            org = Org(org_id, meta["name"], store, Journal(Ledger(os.path.join(d, "ledger.db"), ledger_key), store), policy,
                      signer, SandboxRail(store, Verifier(signer.public_pem())), notifier, None)
        org.intel = self.intel()
        gw = Gateway(org)
        gw.person_disabled = self.accounts().is_disabled
        gw.refresh = self._policy_watcher(os.path.join(self.org_dir(org_id), "policy.json"), gw)
        if cfg.get("publish_head") and isinstance(notifier, WebhookNotifier):
            gw.head_publisher = notifier.publish_head
            gw.publish_head_seconds = 60 * float(cfg.get("publish_head_minutes", 60))
        try:
            gw.recover()  # payments a crash left between the books and the bank
        except (CheckpointError, sqlite3.Error) as exc:  # still opens, so it can be looked at and repaired
            print(f"warning: {org_id}: {exc}", file=sys.stderr)
        with self._lock:
            self._orgs[org_id] = gw
        return gw
