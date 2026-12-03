"""Passkey step-up: biometric verification (Face ID, Touch ID, Android fingerprint, Windows Hello)
through WebAuthn, with Duo Security's open-source py_webauthn library on the server.

The biometric check happens on the customer's own device. The server never receives a face or a
fingerprint, only a signature from the device's passkey, plus a flag saying the device verified the
user (user verification). We require that flag, so a passkey used without Face ID / Touch ID / PIN is
refused.

Why it matters for account takeover: a code sent by SMS or to the 2FA on file goes to whoever controls
the phone number, which a SIM swapper does. A passkey is bound to the customer's own devices (and
synced between them), so a SIM swap or a 2FA reset doesn't move it.

Every outcome is written to Meko: a trace per challenge, and a failed challenge also becomes a RISK
SIGNAL that every channel agent and the guardian read on the account's next sensitive action.
"""
from __future__ import annotations

import json
import secrets
import sqlite3
import time

from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

CHALLENGE_TTL = 300  # seconds


class PasskeyError(Exception):
    pass


class Passkeys:
    def __init__(self, db: sqlite3.Connection, rp_id: str = "localhost", rp_name: str = "Tripwire",
                 origin: str = "http://localhost:8003"):
        self.db, self.rp_id, self.rp_name, self.origin = db, rp_id, rp_name, origin
        db.execute("""CREATE TABLE IF NOT EXISTS passkeys(account TEXT, credential_id TEXT PRIMARY KEY, public_key TEXT,
                      sign_count INTEGER, transports TEXT, created REAL)""")
        db.execute("CREATE TABLE IF NOT EXISTS passkey_challenges(id TEXT PRIMARY KEY, account TEXT, kind TEXT, challenge TEXT, decision TEXT, created REAL)")
        db.execute("""CREATE TABLE IF NOT EXISTS passkey_results(id TEXT PRIMARY KEY, account TEXT, decision TEXT, ok INTEGER,
                      user_verified INTEGER, reason TEXT, at REAL)""")
        db.commit()

    # -- helpers --------------------------------------------------------------------------
    def _save_challenge(self, account: str, kind: str, challenge: bytes, decision: str = "") -> str:
        cid = secrets.token_urlsafe(12)
        self.db.execute("INSERT INTO passkey_challenges VALUES(?,?,?,?,?,?)",
                        (cid, account, kind, bytes_to_base64url(challenge), decision, time.time()))
        self.db.commit()
        return cid

    def _take_challenge(self, cid: str, kind: str) -> sqlite3.Row:
        row = self.db.execute("SELECT * FROM passkey_challenges WHERE id=? AND kind=?", (cid, kind)).fetchone()
        self.db.execute("DELETE FROM passkey_challenges WHERE id=?", (cid,))  # single use
        self.db.commit()
        if not row:
            raise PasskeyError("unknown or already used challenge")
        if time.time() - row["created"] > CHALLENGE_TTL:
            raise PasskeyError("challenge expired")
        return row

    def credentials(self, account: str) -> list[sqlite3.Row]:
        return self.db.execute("SELECT * FROM passkeys WHERE account=?", (account,)).fetchall()

    # -- enrolment --------------------------------------------------------------------------
    def begin_registration(self, account: str) -> dict:
        opts = generate_registration_options(
            rp_id=self.rp_id, rp_name=self.rp_name, user_name=account, user_display_name=account,
            user_id=account.encode(),
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.PREFERRED,
                user_verification=UserVerificationRequirement.REQUIRED),
            exclude_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(r["credential_id"]))
                                 for r in self.credentials(account)],
        )
        cid = self._save_challenge(account, "register", opts.challenge)
        return {"challenge_id": cid, "options": json.loads(options_to_json(opts))}

    def finish_registration(self, challenge_id: str, credential: dict) -> dict:
        row = self._take_challenge(challenge_id, "register")
        try:
            v = verify_registration_response(credential=credential, expected_challenge=base64url_to_bytes(row["challenge"]),
                                             expected_rp_id=self.rp_id, expected_origin=self.origin,
                                             require_user_verification=True)
        except Exception as ex:  # py_webauthn raises InvalidRegistrationResponse and friends
            raise PasskeyError(f"registration rejected: {ex}") from ex
        cred_id = bytes_to_base64url(v.credential_id)
        self.db.execute("INSERT OR REPLACE INTO passkeys VALUES(?,?,?,?,?,?)",
                        (row["account"], cred_id, bytes_to_base64url(v.credential_public_key), v.sign_count,
                         json.dumps(credential.get("response", {}).get("transports", [])), time.time()))
        self.db.commit()
        return {"account": row["account"], "credential_id": cred_id, "user_verified": True}

    # -- step-up --------------------------------------------------------------------------
    def begin_stepup(self, account: str, decision: str = "") -> dict:
        creds = self.credentials(account)
        if not creds:
            raise PasskeyError(f"{account} has no passkey enrolled")
        opts = generate_authentication_options(
            rp_id=self.rp_id, user_verification=UserVerificationRequirement.REQUIRED,
            allow_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(r["credential_id"])) for r in creds])
        cid = self._save_challenge(account, "stepup", opts.challenge, decision)
        return {"challenge_id": cid, "options": json.loads(options_to_json(opts))}

    def finish_stepup(self, challenge_id: str, credential: dict) -> dict:
        """Returns the outcome; never raises for a failed check (a failure is a result, and a risk signal)."""
        row = self._take_challenge(challenge_id, "stepup")
        account, decision = row["account"], row["decision"]
        stored = self.db.execute("SELECT * FROM passkeys WHERE credential_id=? AND account=?",
                                 (credential.get("id", ""), account)).fetchone()
        ok, reason, uv = False, "", False
        if not stored:
            reason = "passkey not enrolled on this account"
        else:
            try:
                v = verify_authentication_response(
                    credential=credential, expected_challenge=base64url_to_bytes(row["challenge"]),
                    expected_rp_id=self.rp_id, expected_origin=self.origin,
                    credential_public_key=base64url_to_bytes(stored["public_key"]),
                    credential_current_sign_count=stored["sign_count"], require_user_verification=True)
                self.db.execute("UPDATE passkeys SET sign_count=? WHERE credential_id=?", (v.new_sign_count, stored["credential_id"]))
                ok, uv, reason = True, bool(v.user_verified), "passkey verified with Face ID / Touch ID / device PIN"
            except Exception as ex:
                reason = f"rejected: {ex}"
        rid = secrets.token_urlsafe(8)
        self.db.execute("INSERT INTO passkey_results VALUES(?,?,?,?,?,?,?)", (rid, account, decision, int(ok), int(uv), reason, time.time()))
        self.db.commit()
        return {"id": rid, "account": account, "decision": decision, "ok": ok, "user_verified": uv, "reason": reason}

    def abandon_stepup(self, challenge_id: str, reason: str) -> dict:
        """The device never produced a passkey answer: no passkey for this account on it, the user
        cancelled, or the biometric check failed on the device. Recorded as a failed step-up."""
        row = self._take_challenge(challenge_id, "stepup")
        rid = secrets.token_urlsafe(8)
        why = "not completed on the device: " + (reason or "no answer")[:120]
        self.db.execute("INSERT INTO passkey_results VALUES(?,?,?,?,?,?,?)", (rid, row["account"], row["decision"], 0, 0, why, time.time()))
        self.db.commit()
        return {"id": rid, "account": row["account"], "decision": row["decision"], "ok": False, "user_verified": False,
                "reason": why, "abandoned": True}

    def results(self, limit: int = 20) -> list[dict]:
        return [dict(r) for r in self.db.execute("SELECT * FROM passkey_results ORDER BY at DESC LIMIT ?", (limit,))]
