"""Public smoke tests for the 802.1X access control pipeline."""

from __future__ import annotations

import hashlib

import pytest

from nac8021x import (
    SESSION_ORDER,
    STAGES,
    assign_vlan,
    canonical_attempt,
    check_identity,
    choose_method,
    digest_of,
    nac_profile,
    parse_attempt,
    run_nac,
)

SESSION = list(SESSION_ORDER)


def attempt(
    port="sw07-p03",
    mac="02-00-5a-11-3c-91",
    method="dot1x",
    identity=None,
    domain="corp",
    session=None,
):
    return {
        "port": port,
        "mac": mac,
        "method": method,
        "identity": {"type": "user", "value": "jdoe"} if identity is None else dict(identity),
        "domain": domain,
        "session": list(SESSION) if session is None else list(session),
    }


def identified(raw):
    return check_identity(parse_attempt(raw))


def settled(raw):
    return choose_method(identified(raw))


def test_profile_table_and_canonical_digest():
    front = nac_profile()
    assert front["policy"] == "closed"
    assert front["vlans"] == {
        "corp/dot1x": 120,
        "corp/mab": 130,
        "guest/dot1x": 1002,
        "guest/mab": 200,
        "iot/mab": 300,
    }
    assert front["reserved"] == [1, 1002, 1003, 1004, 1005]
    assert front["quarantine"] == 999
    assert front["session"] == SESSION
    assert front["stages"] == list(STAGES)
    with pytest.raises(ValueError):
        nac_profile("half")

    assert canonical_attempt({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    raw = attempt()
    assert digest_of(raw) == hashlib.sha256(canonical_attempt(raw)).hexdigest()
    parsed = parse_attempt(raw)
    assert parsed["state"] == "attempt" and parsed["stages"] == ["attempt"]
    assert parsed["attempt"]["port"] == "sw07-p03"
    assert parsed["attempt"]["session"] == SESSION


def test_attempt_port_mac_and_method():
    for bad in ("SW07-P03", "-sw07-p03", "sw07-p03-", "sw07_p03", "sw0"):
        with pytest.raises(ValueError):
            parse_attempt(attempt(port=bad))
    for bad in ("02-00-5a-11-3c-9", "02:00:5a:11:3c:91", "02-00-5A-11-3C-91", "03-00-5a-11-3c-91"):
        with pytest.raises(ValueError):
            parse_attempt(attempt(mac=bad))
    with pytest.raises(ValueError):
        parse_attempt(attempt(method="eap"))
    with pytest.raises(ValueError):
        parse_attempt(attempt(domain="dmz"))
    with pytest.raises(ValueError):
        parse_attempt(dict(attempt(), extra=1))
    with pytest.raises(ValueError):
        parse_attempt(attempt(session=["authorized", "eapol-start"]))

    assert parse_attempt(attempt(session=["eapol-start"]))["attempt"]["session"] == ["eapol-start"]
    assert parse_attempt(attempt(mac="02-00-5a-11-3c-91"))["attempt"]["mac"] == "02-00-5a-11-3c-91"
    mixed = run_nac(
        attempt(method="both", domain="guest", identity={"type": "user", "value": "jdoe"})
    )
    assert mixed["stage"] == "method" and mixed["stages"] == list(STAGES[:3])


def test_session_and_identity_shapes():
    with pytest.raises(ValueError):
        parse_attempt(attempt(session=["eapol-start", "eap-response"]))
    with pytest.raises(ValueError):
        parse_attempt(attempt(session=["eapol-start", "eapol-start"]))
    with pytest.raises(ValueError):
        parse_attempt(attempt(session=["eapol-start", "eap-authenticate"]))
    with pytest.raises(ValueError):
        parse_attempt(attempt(session=[]))
    with pytest.raises(ValueError):
        parse_attempt(attempt(session=["eap-request", "eapol-start"]))
    with pytest.raises(ValueError):
        identified(attempt(identity={"type": "cert", "value": "0123456"}))
    with pytest.raises(ValueError):
        identified(attempt(identity={"type": "cert", "value": "012345678"}))
    with pytest.raises(ValueError):
        identified(attempt(identity={"type": "user", "value": "Jdoe"}))
    with pytest.raises(ValueError):
        identified(attempt(identity={"type": "user", "value": "jd"}))
    with pytest.raises(ValueError):
        identified(attempt(identity={"type": "badge", "value": "X-1"}))
    with pytest.raises(ValueError):
        identified(attempt(identity={"type": "user", "value": "jdoe", "extra": 1}))

    ok = identified(attempt())
    assert ok["identity"] == {"type": "user", "value": "jdoe"}
    assert ok["stages"] == list(STAGES[:2])


def test_identity_fit_with_method_and_domain():
    with pytest.raises(ValueError):
        identified(attempt(method="dot1x", identity={"type": "device", "value": "AP-17A9"}))
    with pytest.raises(ValueError):
        identified(attempt(method="mab", identity={"type": "user", "value": "jdoe"}))
    with pytest.raises(ValueError):
        identified(attempt(domain="iot", identity={"type": "user", "value": "jdoe"}))
    with pytest.raises(ValueError):
        identified(attempt(domain="guest", identity={"type": "cert", "value": "01234567"}))
    with pytest.raises(ValueError):
        identified(attempt(method="mab", identity={"type": "device", "value": "ap-17a9"}))

    allowed = identified(
        attempt(method="mab", domain="iot", identity={"type": "device", "value": "AP-17A9"})
    )
    assert allowed["identity"]["type"] == "device"
    refused = run_nac(attempt(domain="iot", identity={"type": "user", "value": "jdoe"}))
    assert refused["stage"] == "identity" and refused["stages"] == list(STAGES[:2])
    reserved = run_nac(
        attempt(method="dot1x", domain="guest", identity={"type": "user", "value": "guest01"})
    )
    assert reserved["state"] == "rejected" and reserved["stages"] == list(STAGES[:4])


def test_method_choice_vlan_and_policy():
    both_corp = run_nac(
        attempt(method="both", domain="corp", identity={"type": "device", "value": "AP-17A9"})
    )
    assert both_corp["method"] == "dot1x" and both_corp["vlan"] == 120
    both_iot = run_nac(
        attempt(method="both", domain="iot", identity={"type": "device", "value": "AP-17A9"})
    )
    assert both_iot["method"] == "mab" and both_iot["vlan"] == 300

    short = attempt(session=["eapol-start", "eap-request"])
    closed = run_nac(short)
    assert closed["state"] == "rejected" and closed["stage"] == "authorization"
    loose = run_nac(short, "open")
    assert loose["vlan"] == 999 and loose["decision"] == "restricted"

    with pytest.raises(ValueError):
        run_nac(attempt(), "half")
    published = run_nac(attempt())
    assert published["stages"] == list(STAGES)
    assert published["vlan"] == 120 and published["decision"] == "permit"
    assert published["digest"] == digest_of(attempt())
    assert assign_vlan(settled(attempt()), "open")["vlan"] == 120