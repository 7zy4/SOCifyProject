"""Finishing an MFA enrollment: one time only, with a code that is consumed, and wrong codes count toward the same
re-check limit as passwords. A session alone (no password, no fresh code) can never replace the recovery codes."""

import hashlib
import time

from socify.security import totp_code
from tests.conftest import DEMO_LOGIN_VALUE

CREDENTIALS = {"email": "analyst@socify.local", "password": DEMO_LOGIN_VALUE}


def _enroll(client):
    enrolled = client.post("/api/auth/mfa/enroll", json={"current_password": DEMO_LOGIN_VALUE})
    assert enrolled.status_code == 200, enrolled.json
    return enrolled.json["secret"]


def _codes(database, user_id):
    return sorted(row[0] for row in database.execute("SELECT code_hash FROM mfa_backup_codes WHERE user_id = ?", (user_id,)))


def test_verify_with_mfa_already_on_never_replaces_the_recovery_codes(client, login_as, database, user_ids):
    login_as("analyst")
    secret = _enroll(client)
    first = client.post("/api/auth/mfa/verify", json={"code": totp_code(secret, int(time.time()) - 30)})
    assert first.status_code == 200 and len(first.json["backup_codes"]) == 10
    issued = _codes(database, user_ids["analyst"])
    # A fresh, valid code and no password: still refused, and the issued recovery codes stay exactly as they were.
    again = client.post("/api/auth/mfa/verify", json={"code": totp_code(secret)})
    assert again.status_code == 409 and again.json["error"]["code"] == "MFA_ALREADY_ENABLED"
    assert "backup_codes" not in again.json
    assert _codes(database, user_ids["analyst"]) == issued
    assert client.get("/api/auth/mfa/status").json["recovery_codes_remaining"] == 10


def test_the_enrollment_code_is_consumed_and_cannot_be_replayed(app, client, login_as, database, user_ids):
    login_as("analyst")
    secret = _enroll(client)
    code = totp_code(secret, int(time.time()) - 30)
    assert client.post("/api/auth/mfa/verify", json={"code": code}).status_code == 200
    counter = database.execute("SELECT last_totp_counter FROM mfa_enrollments WHERE user_id = ?", (user_ids["analyst"],)).fetchone()[0]
    assert counter is not None and totp_code(secret, counter * 30) == code
    assert client.post("/api/auth/mfa/verify", json={"code": code}).json["error"]["code"] == "MFA_ALREADY_ENABLED"
    replay = app.test_client().post("/api/auth/login", json={**CREDENTIALS, "mfa_code": code})
    assert replay.status_code == 401 and replay.json["error"]["code"] == "INVALID_MFA_CODE"
    assert app.test_client().post("/api/auth/login", json={**CREDENTIALS, "mfa_code": totp_code(secret)}).status_code == 200


def test_a_pending_enrollment_with_a_used_counter_cannot_be_enabled_by_that_code(client, login_as, database, user_ids):
    # Two verifications racing: the second finds the counter already consumed and issues nothing.
    login_as("analyst")
    secret = _enroll(client)
    moment = int(time.time())
    database.execute("UPDATE mfa_enrollments SET last_totp_counter = ? WHERE user_id = ?", (moment // 30, user_ids["analyst"]))
    refused = client.post("/api/auth/mfa/verify", json={"code": totp_code(secret, moment)})
    assert refused.status_code == 409 and _codes(database, user_ids["analyst"]) == []
    assert client.get("/api/auth/mfa/status").json["enabled"] is False


def test_wrong_codes_use_up_the_re_check_limit_and_end_the_session(app, client, login_as, database):
    app.config.update(RATE_LIMIT_LOGIN_ATTEMPTS=50)
    login_as("analyst")
    _enroll(client)
    with client.session_transaction() as state:
        digest = hashlib.sha256(state["session_id"].encode()).hexdigest()
    for _ in range(4):
        wrong = client.post("/api/auth/mfa/verify", json={"code": "000000"})
        assert wrong.status_code == 422 and wrong.json["error"]["code"] == "INVALID_MFA_CODE"
    limited = client.post("/api/auth/mfa/verify", json={"code": "000000"})
    assert limited.status_code == 429 and limited.json["error"]["code"] == "REAUTH_RATE_LIMITED"
    assert database.execute("SELECT revoked_reason FROM auth_sessions WHERE session_hash = ?", (digest,)).fetchone()[0] == "reauthentication_limit"


def test_a_blocked_account_cannot_verify_even_with_a_valid_code(app, client, login_as, database, user_ids):
    app.config.update(RATE_LIMIT_LOGIN_ATTEMPTS=50, REAUTH_REVOKE_SESSION=False)
    login_as("analyst")
    secret = _enroll(client)
    for _ in range(5):
        client.post("/api/auth/mfa/verify", json={"code": "000000"})
    blocked = client.post("/api/auth/mfa/verify", json={"code": totp_code(secret)})
    assert blocked.status_code == 429 and blocked.json["error"]["code"] == "REAUTH_RATE_LIMITED"
    assert client.get("/api/auth/mfa/status").json["enabled"] is False


# A code typed on an Arabic keyboard (Arabic-Indic digits) crashed MFA set-up with a 500 and was
# refused at sign-in even when correct. Every code entry now reads it as the same code.

EASTERN = str.maketrans("0123456789", "٠١٢٣٤٥٦٧٨٩")
PERSIAN = str.maketrans("0123456789", "۰۱۲۳۴۵۶۷۸۹")


def test_codes_typed_with_arabic_indic_digits_work_everywhere(client, login_as, database, user_ids):
    login_as("analyst")
    secret = _enroll(client)
    wrong = client.post("/api/auth/mfa/verify", json={"code": "١٢٣٤٥٦" if totp_code(secret) != "123456" else "٦٥٤٣٢١"})
    assert (wrong.status_code, wrong.json["error"]["code"]) == (422, "INVALID_MFA_CODE")
    enabled = client.post("/api/auth/mfa/verify", json={"code": totp_code(secret, int(time.time()) - 30).translate(EASTERN)})
    assert enabled.status_code == 200, enabled.json
    backup = enabled.json["backup_codes"]
    client.post("/api/auth/logout")
    signed_in = client.post("/api/auth/login", json={**CREDENTIALS, "mfa_code": " ".join(totp_code(secret).translate(PERSIAN))})
    assert signed_in.status_code == 200, signed_in.json
    client.post("/api/auth/logout")
    # A recovery code (hexadecimal) typed with Arabic-Indic digits and grouped with spaces.
    grouped = backup[0][:16].translate(EASTERN) + " " + backup[0][16:].lower()
    assert client.post("/api/auth/login", json={**CREDENTIALS, "mfa_code": grouped}).status_code == 200
    # The code that signed in above is used up; the next one turns MFA off.
    removed = client.delete("/api/auth/mfa", json={"current_password": DEMO_LOGIN_VALUE, "code": totp_code(secret, int(time.time()) + 30).translate(EASTERN)})
    assert removed.status_code == 204


def test_no_code_shape_ever_crashes(client, login_as):
    login_as("analyst")
    _enroll(client)
    # Each shape is refused as a wrong code, until the verification limit answers instead; never a server error.
    for code in ("١٢٣", "²²²²²²", "１２３４５６", "٠" * 7):
        answer = client.post("/api/auth/mfa/verify", json={"code": code})
        assert (answer.status_code, answer.json["error"]["code"]) in {(422, "INVALID_MFA_CODE"), (429, "RATE_LIMITED")}, code


# Turning MFA off accepted a code that had already opened a session, and a
# recovery code it was given was used up outside the removal's own write.


def _enabled_with_codes(client):
    secret = _enroll(client)
    verified = client.post("/api/auth/mfa/verify", json={"code": totp_code(secret, int(time.time()) - 30)})
    assert verified.status_code == 200
    return secret, verified.json["backup_codes"]


def test_a_code_that_opened_a_session_cannot_turn_mfa_off(client, login_as, database, user_ids):
    login_as("analyst")
    secret, _backup = _enabled_with_codes(client)
    client.post("/api/auth/logout")
    code = totp_code(secret)
    assert client.post("/api/auth/login", json={**CREDENTIALS, "mfa_code": code}).status_code == 200
    replay = client.delete("/api/auth/mfa", json={"current_password": DEMO_LOGIN_VALUE, "code": code})
    assert (replay.status_code, replay.json["error"]["code"]) == (403, "REAUTHENTICATION_FAILED")
    assert client.get("/api/auth/mfa/status").json["enabled"] is True
    fresh = client.delete("/api/auth/mfa", json={"current_password": DEMO_LOGIN_VALUE, "code": totp_code(secret, int(time.time()) + 30)})
    assert fresh.status_code == 204
    assert database.execute("SELECT COUNT(*) FROM mfa_enrollments WHERE user_id = ?", (user_ids["analyst"],)).fetchone()[0] == 0


def test_a_recovery_code_is_used_only_by_a_removal_that_happens(client, login_as, database, user_ids, monkeypatch):
    from socify import auth

    login_as("analyst")
    _secret, backup = _enabled_with_codes(client)

    def failing(*_args, **_kwargs):
        raise RuntimeError("the removal fails after the code was checked")

    monkeypatch.setattr(auth, "end_person_sessions", failing)
    try:
        answer = client.delete("/api/auth/mfa", json={"current_password": DEMO_LOGIN_VALUE, "code": backup[0]})
    except RuntimeError:
        pass
    else:
        assert answer.status_code == 500
    unused = "SELECT COUNT(*) FROM mfa_backup_codes WHERE user_id = ? AND consumed_at IS NULL"
    assert database.execute(unused, (user_ids["analyst"],)).fetchone()[0] == 10
    monkeypatch.undo()
    assert client.delete("/api/auth/mfa", json={"current_password": DEMO_LOGIN_VALUE, "code": backup[0]}).status_code == 204
