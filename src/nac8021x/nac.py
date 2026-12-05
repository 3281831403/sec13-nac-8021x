"""802.1X network access control: attempt validation, method choice and vlan grant."""

from __future__ import annotations

import hashlib
import json

ERROR = "invalid nac attempt"
STAGES = ("attempt", "identity", "method", "authorization", "verdict")
POLICIES = ("closed", "open")
DEFAULT_POLICY = "closed"
DOMAINS = ("corp", "guest", "iot")
METHODS = ("both", "dot1x", "mab")
IDENTITY_TYPES = ("cert", "device", "user")
SESSION_ORDER = ("eapol-start", "eap-request", "eap-response", "eap-success", "authorized")
MAX_SESSION = 5
VLANMAP = {
    ("corp", "dot1x"): 120,
    ("corp", "mab"): 130,
    ("guest", "dot1x"): 1002,
    ("guest", "mab"): 200,
    ("iot", "mab"): 300,
}
RESERVED = (1, 1002, 1003, 1004, 1005)
QUARANTINE = 999
MAX_VLAN = 4094
PORT_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789-"
USER_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789.-_"
DEVICE_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-"


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _port(value):
    text = _text(value, 16)
    if len(text) < 4:
        raise ValueError(ERROR)
    if any(char not in PORT_CHARS for char in text):
        raise ValueError(ERROR)
    if not any(char.isdigit() for char in text) or not any(char.isalpha() for char in text):
        raise ValueError(ERROR)
    if text.startswith("-") or text.endswith("-"):
        raise ValueError(ERROR)
    return text


def _mac(value):
    text = _text(value, 17)
    if len(text) != 17:
        raise ValueError(ERROR)
    parts = text.split("-")
    if len(parts) != 6:
        raise ValueError(ERROR)
    for part in parts:
        if len(part) != 2:
            raise ValueError(ERROR)
        if any(char not in "0123456789abcdef" for char in part):
            raise ValueError(ERROR)
    return text


def _session(value):
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_SESSION:
        raise ValueError(ERROR)
    steps = []
    for item in value:
        step = _text(item, 16)
        if step not in SESSION_ORDER:
            raise ValueError(ERROR)
        if step in steps:
            raise ValueError(ERROR)
        steps.append(step)
    if sorted(steps) != sorted(SESSION_ORDER[: len(steps)]):
        raise ValueError(ERROR)
    return steps


def _identity(value):
    if not isinstance(value, dict) or set(value) != {"type", "value"}:
        raise ValueError(ERROR)
    kind = _text(value["type"], 16)
    if kind not in IDENTITY_TYPES:
        raise ValueError(ERROR)
    text = value["value"]
    if kind == "user":
        if not isinstance(text, str) or not 3 <= len(text) <= 32:
            raise ValueError(ERROR)
        if not text[0].isalpha() or not text[0].islower():
            raise ValueError(ERROR)
        if any(char not in USER_CHARS for char in text):
            raise ValueError(ERROR)
    elif kind == "cert":
        if not isinstance(text, str) or not 8 <= len(text) <= 64:
            raise ValueError(ERROR)
        if any(char not in "0123456789abcdef" for char in text):
            raise ValueError(ERROR)
    else:
        if not isinstance(text, str) or not 4 <= len(text) <= 24:
            raise ValueError(ERROR)
        if not text[0].isalpha() or not text[0].isupper():
            raise ValueError(ERROR)
        if any(char not in DEVICE_CHARS for char in text):
            raise ValueError(ERROR)
    return {"type": kind, "value": text}


def canonical_attempt(attempt):
    """Serialize a submitted attempt into comparable canonical bytes."""
    return json.dumps(attempt, ensure_ascii=True).encode("ascii")


def digest_of(attempt):
    """Derive the lowercase hexadecimal digest of a submitted attempt."""
    return hashlib.sha256(canonical_attempt(attempt)).hexdigest()


def nac_profile(policy=DEFAULT_POLICY):
    """Report the vocabulary, the vlan table and the reserved numbers."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "domains": list(DOMAINS),
        "methods": list(METHODS),
        "identity_types": list(IDENTITY_TYPES),
        "session": list(SESSION_ORDER),
        "vlans": {"%s/%s" % pair: number for pair, number in VLANMAP.items()},
        "reserved": list(RESERVED),
        "quarantine": QUARANTINE,
        "stages": list(STAGES),
    }


def parse_attempt(raw):
    """Check the envelope, the port, the mac, the domain and the session."""
    if not isinstance(raw, dict):
        raise ValueError(ERROR)
    if set(raw) != {"port", "mac", "method", "identity", "domain", "session"}:
        raise ValueError(ERROR)
    method = _text(raw["method"], 16)
    if method not in METHODS:
        raise ValueError(ERROR)
    domain = _text(raw["domain"], 16)
    if domain not in DOMAINS:
        raise ValueError(ERROR)
    return {
        "state": "attempt",
        "stage": "attempt",
        "stages": list(STAGES[:1]),
        "source": raw,
        "attempt": {
            "port": _port(raw["port"]),
            "mac": _mac(raw["mac"]),
            "method": method,
            "domain": domain,
            "session": _session(raw["session"]),
        },
        "identity": {},
        "method_used": "",
        "vlan": 0,
        "decision": "",
        "policy": DEFAULT_POLICY,
    }


def check_identity(state):
    """Check the identity shape and its fit with the method and the domain."""
    if state.get("state") != "attempt":
        return state
    identity = _identity(state["source"]["identity"])
    method = state["attempt"]["method"]
    domain = state["attempt"]["domain"]
    if method == "dot1x" and identity["type"] not in ("cert", "user"):
        raise ValueError(ERROR)
    if method == "mab" and identity["type"] != "device":
        raise ValueError(ERROR)
    if domain == "guest" and identity["type"] == "cert":
        raise ValueError(ERROR)
    out = dict(state)
    out["identity"] = identity
    out["state"] = "identity"
    out["stage"] = "identity"
    out["stages"] = list(STAGES[:2])
    return out


def choose_method(state):
    """Settle the effective method from the request and the domain."""
    if state.get("state") != "identity":
        return state
    method = state["attempt"]["method"]
    domain = state["attempt"]["domain"]
    if method == "both":
        effective = "dot1x"
    else:
        effective = method
    out = dict(state)
    out["method_used"] = effective
    out["state"] = "method"
    out["stage"] = "method"
    out["stages"] = list(STAGES[:3])
    return out


def assign_vlan(state, policy=DEFAULT_POLICY):
    """Assign the vlan for the domain and method pair, honouring the policy."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "method":
        return state
    session = state["attempt"]["session"]
    if session[-1:] != ["authorized"]:
        vlan, decision = QUARANTINE, "restricted"
    else:
        pair = (state["attempt"]["domain"], state["method_used"])
        if pair not in VLANMAP:
            raise ValueError(ERROR)
        vlan, decision = VLANMAP[pair], "permit"
    if not 1 <= vlan <= MAX_VLAN:
        raise ValueError(ERROR)
    out = dict(state)
    out["vlan"] = vlan
    out["decision"] = decision
    out["policy"] = policy
    out["state"] = "granted"
    out["stage"] = "authorization"
    out["stages"] = list(STAGES[:4])
    return out


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES),
        "vlan": 0,
        "method": "",
        "domain": "",
        "decision": "",
        "digest": "",
    }


def run_nac(raw, policy=DEFAULT_POLICY):
    """Walk attempt, identity, method, authorization and verdict."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(raw, dict):
        return _reject("attempt", "malformed_attempt")
    try:
        parsed = parse_attempt(raw)
    except ValueError:
        return _reject("attempt", "malformed_attempt")
    try:
        identified = check_identity(parsed)
    except ValueError:
        return _reject("identity", "identity_refused")
    try:
        settled = choose_method(identified)
    except ValueError:
        return _reject("method", "method_refused")
    try:
        granted = assign_vlan(settled, policy)
    except ValueError:
        return _reject("authorization", "vlan_denied")
    return {
        "state": "published",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "vlan": granted["vlan"],
        "method": granted["method_used"],
        "domain": granted["attempt"]["domain"],
        "decision": granted["decision"],
        "policy": policy,
        "port": granted["attempt"]["port"],
        "digest": digest_of(raw),
    }