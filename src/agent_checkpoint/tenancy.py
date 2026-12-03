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
`<org_id>.key`; a warning is printed while a key is still next to its ledger.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import threading
from dataclasses import replace

from .accounts import Accounts, User
from .gateway import CheckpointError, Gateway, Org
from .intel import Intel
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


class Registry:
    def __init__(self, home: str):
        self.home = os.path.abspath(home)
        self._lock = threading.Lock()
        self._orgs: dict[str, Gateway] = {}
        self._intel: Intel | None = None
        self._accounts: Accounts | None = None
        self._keys_cache: tuple[tuple, dict] | None = None  # (file stamp, keys): keys.json is read once per change

    # --- setup ----------------------------------------------------------------------

    def init(self) -> None:
        os.makedirs(os.path.join(self.home, "orgs"), exist_ok=True)
        os.makedirs(os.path.join(self.home, "network"), exist_ok=True)
        kp = os.path.join(self.home, "network", "intel.key")
        if not os.path.exists(kp):
            _write_secret(kp, secrets.token_bytes(32))
        if not os.path.exists(self._keys_path):
            self._save_keys({})

    @property
    def _keys_path(self) -> str:
        return os.path.join(self.home, "keys.json")

    def _load_keys(self) -> dict:
        with open(self._keys_path) as f:
            return json.load(f)

    def _save_keys(self, keys: dict) -> None:
        self._keys_cache = None
        tmp = self._keys_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(keys, f, indent=2)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self._keys_path)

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
            os.makedirs(key_dir, exist_ok=True)
        _write_secret(os.path.join(key_dir, f"{org_id}.key") if key_dir else os.path.join(d, "ledger.key"),
                      secrets.token_bytes(32))
        _write_secret(os.path.join(d, "data.key"), secrets.token_bytes(32))
        Signer.generate(org_id).save(os.path.join(d, "signing.pem"))

    def save_policy(self, org_id: str, policy: Policy) -> None:
        path = os.path.join(self.org_dir(org_id), "policy.json")
        with open(path + ".tmp", "w") as f:
            f.write(policy.to_json())
        os.replace(path + ".tmp", path)
        with self._lock:
            gw = self._orgs.get(org_id)
            if gw:
                gw.org.policy = policy

    def policy(self, org_id: str) -> Policy:
        with open(os.path.join(self.org_dir(org_id), "policy.json")) as f:
            return Policy.from_json(f.read())

    def _new_key(self, prefix: str, org_id: str, kind: str, name: str) -> str:
        key = f"{prefix}_{org_id}_{secrets.token_urlsafe(32)}"
        with self._lock:
            keys = self._load_keys()
            keys[_hash(key)] = {"org": org_id, "kind": kind, "name": name}
            self._save_keys(keys)
        return key

    def add_agent(self, org_id: str, agent_id: str, scope: AgentScope) -> str:
        p = self.policy(org_id)
        self.save_policy(org_id, replace(p, agents={**p.agents, agent_id: scope}))
        return self._new_key("ack", org_id, "agent", agent_id)

    def add_approver(self, org_id: str, email: str) -> str:
        email = norm_person(email)
        if not email:
            raise ValueError("approver email is required")
        p = self.policy(org_id)
        if email not in p.approvers:
            self.save_policy(org_id, replace(p, approvers=p.approvers + (email,)))
        return self._new_key("apk", org_id, "approver", email)

    def accounts(self) -> Accounts:
        if self._accounts is None:
            self.init()
            kp = os.path.join(self.home, "web.key")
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
            p = self.policy(org_id)
            if user.email not in p.approvers:
                self.save_policy(org_id, replace(p, approvers=p.approvers + (user.email,)))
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
        p = self.policy(org_id)
        if not disabled:
            user = accounts.user(email)
            if user and user.role in ("admin", "approver") and email not in p.approvers:
                self.save_policy(org_id, replace(p, approvers=p.approvers + (email,)))
            return 0
        if email in p.approvers:
            self.save_policy(org_id, replace(p, approvers=tuple(a for a in p.approvers if a != email)))
        with self._lock:
            keys = self._load_keys()
            gone = [h for h, who in keys.items()
                    if who["org"] == org_id and who["kind"] == "approver" and norm_person(who["name"]) == email]
            for h in gone:
                del keys[h]
            self._save_keys(keys)
        return len(gone)

    def update_agent(self, org_id: str, agent_id: str, scope: AgentScope) -> None:
        p = self.policy(org_id)
        if agent_id not in p.agents:
            raise KeyError(agent_id)
        self.save_policy(org_id, replace(p, agents={**p.agents, agent_id: scope}))

    def remove_agent(self, org_id: str, agent_id: str) -> int:
        """Revoke every key the agent has and take it out of the policy. Returns the number of keys revoked."""
        with self._lock:
            keys = self._load_keys()
            gone = [h for h, who in keys.items() if who == {"org": org_id, "kind": "agent", "name": agent_id}]
            for h in gone:
                del keys[h]
            self._save_keys(keys)
        p = self.policy(org_id)
        self.save_policy(org_id, replace(p, agents={k: v for k, v in p.agents.items() if k != agent_id}))
        return len(gone)

    def agent_key_count(self, org_id: str) -> dict[str, int]:
        out: dict[str, int] = {}
        for who in self._load_keys().values():
            if who["org"] == org_id and who["kind"] == "agent":
                out[who["name"]] = out.get(who["name"], 0) + 1
        return out

    def revoke(self, key: str) -> bool:
        with self._lock:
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

    def _ledger_key(self, org_id: str, org_dir: str) -> bytes:
        """The company's ledger key: from CHECKPOINT_LEDGER_KEY_DIR if set, else (with a warning) the data folder.
        Two different keys for one company is refused rather than guessed between."""
        local = os.path.join(org_dir, "ledger.key")
        key_dir = os.environ.get(LEDGER_KEY_DIR)
        outside = os.path.join(key_dir, f"{org_id}.key") if key_dir else ""
        if outside and os.path.exists(outside):
            with open(outside, "rb") as f:
                key = f.read()
            if os.path.exists(local):
                with open(local, "rb") as f:
                    if not hmac.compare_digest(f.read(), key):
                        raise ValueError(f"{org_id}: ledger.key in the data folder differs from {outside}; "
                                         "remove the one that is not in use")
                print(f"warning: {org_id}: a copy of the ledger key is still in the data folder ({local}); "
                      "delete it, or anyone who can write that folder can rewrite the audit log", file=sys.stderr)
            return key
        if not os.path.exists(local):
            raise ValueError(f"{org_id}: no ledger key found" + (f" at {outside}" if outside else ""))
        print(f"warning: {org_id}: the ledger key is stored next to the ledger ({local}). Anyone who can write the "
              f"data folder can rewrite the audit log and re-sign it. Move it to ${LEDGER_KEY_DIR}/{org_id}.key "
              "and publish the ledger head (notify.json publish_head).", file=sys.stderr)
        with open(local, "rb") as f:
            return f.read()

    @staticmethod
    def _policy_watcher(path: str, gw: Gateway):
        """A running server must follow policy.json when another process (the CLI, an editor) changes it: a limit
        cut or a switch of mode must not wait for a restart. If the file can't be read, nothing is done."""
        def stamp():
            st = os.stat(path)
            return st.st_mtime_ns, st.st_size, st.st_ino
        seen = [stamp()]

        def refresh() -> None:
            try:
                now = stamp()
                if now == seen[0]:
                    return
                with open(path) as f:
                    policy = Policy.from_json(f.read())
            except (OSError, ValueError, KeyError, TypeError) as exc:
                raise CheckpointError(503, f"The company's policy.json can't be read ({type(exc).__name__}). "
                                           "Nothing was done; fix the file and try again.") from exc
            gw.org.policy, seen[0] = policy, now
        return refresh

    def intel(self) -> Intel:
        if self._intel is None:
            with open(os.path.join(self.home, "network", "intel.key"), "rb") as f:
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
            ledger_key = self._ledger_key(org_id, d)
            with open(os.path.join(d, "data.key"), "rb") as f:
                data_key = f.read()
            store = Store(os.path.join(d, "books.db"), data_key)
            signer = Signer.load(os.path.join(d, "signing.pem"), org_id)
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
            org = Org(org_id, meta["name"], store, Ledger(os.path.join(d, "ledger.db"), ledger_key), policy,
                      signer, SandboxRail(store, Verifier(signer.public_pem())), notifier, None)
        org.intel = self.intel()
        gw = Gateway(org)
        gw.person_disabled = self.accounts().is_disabled
        gw.refresh = self._policy_watcher(os.path.join(self.org_dir(org_id), "policy.json"), gw)
        if cfg.get("publish_head") and isinstance(notifier, WebhookNotifier):
            gw.head_publisher = notifier.publish_head
            gw.publish_head_seconds = 60 * float(cfg.get("publish_head_minutes", 60))
        with self._lock:
            self._orgs[org_id] = gw
        return gw
