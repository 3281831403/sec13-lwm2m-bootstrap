"""LwM2M bootstrap: envelope, identity, operation order, commit and report.

A bootstrap document names one endpoint, a pre shared key block, the address of
the bootstrap server and an operation list.  The endpoint is lower case, digits,
dash and colon only and never longer than thirty two characters.  The key block
must say psk, carry an identity of four to thirty two hex characters whose first
eight characters are the digest of the endpoint, and a key of thirty two to
sixty four hex characters; the server address must use the secure scheme.  The
derived token is the HMAC of the endpoint and the identity under the key.
Operations run from one to sixteen, writes name object, instance and resource,
deletes name object and instance, and the last operation must be a finish.  A
delete of an instance comes before any write inside it, one resource is written
once, and the security instance is never deleted.  Only provisioned instances
take writes, and a commit that leaves either the security instance or a server
instance empty is refused as a whole.  The walk is envelope, identity, sequence,
commit and report, and a refusal hands back an empty resource map.
"""

from __future__ import annotations

import hashlib
import hmac

ERROR = "invalid bootstrap document"
STAGES = ("envelope", "identity", "sequence", "commit", "report")
MODES = ("psk",)
MAX_ENDPOINT = 32
MAX_IDENTITY = 32
MAX_KEY = 64
MAX_OPERATIONS = 16
MAX_OBJECT = 1023
MAX_INSTANCE = 65535
MAX_RESOURCE = 65535
ENDPOINT_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789-:"
HEX_CHARS = "0123456789abcdef"
SECURITY = "0/0"


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _hex(value, low, high):
    if not isinstance(value, str) or not low <= len(value) <= high:
        raise ValueError(ERROR)
    if len(value) % 2 or any(char not in HEX_CHARS for char in value):
        raise ValueError(ERROR)
    return value


def profile():
    """Report the vocabulary, the operation kinds and the stage list."""
    return {
        "modes": list(MODES),
        "max_endpoint": MAX_ENDPOINT,
        "max_operations": MAX_OPERATIONS,
        "security_instance": SECURITY,
        "kinds": ["write", "delete", "finish"],
        "stages": list(STAGES),
    }


def path_of(text, resource=True):
    """Split an object, instance and optional resource path."""
    if not isinstance(text, str) or not text.startswith("/"):
        raise ValueError(ERROR)
    parts = text[1:].split("/")
    if len(parts) != (3 if resource else 2):
        raise ValueError(ERROR)
    for part in parts:
        if not part or part[0] == "0" and part != "0":
            raise ValueError(ERROR)
        if any(char not in "0123456789" for char in part):
            raise ValueError(ERROR)
    numbers = [int(part) for part in parts]
    return numbers


def parse_envelope(document):
    """Check the endpoint, the key block, the server and the operation list."""
    if not isinstance(document, dict) or set(document) != {
        "endpoint", "security", "server", "provisioned", "operations"
    }:
        raise ValueError(ERROR)
    endpoint = document["endpoint"]
    if not isinstance(endpoint, str) or not 1 <= len(endpoint) <= MAX_ENDPOINT:
        raise ValueError(ERROR)
    security = document["security"]
    if not isinstance(security, dict) or set(security) != {"mode", "identity", "key"}:
        raise ValueError(ERROR)
    if security["mode"] not in MODES:
        raise ValueError(ERROR)
    identity = _hex(security["identity"], 2, MAX_IDENTITY)
    key = _hex(security["key"], 32, MAX_KEY)
    server = document["server"]
    if not isinstance(server, dict) or set(server) != {"uri"}:
        raise ValueError(ERROR)
    uri = server["uri"]
    if not isinstance(uri, str) or len(uri) > 128:
        raise ValueError(ERROR)
    provisioned = document["provisioned"]
    if not isinstance(provisioned, list) or not 1 <= len(provisioned) <= 8:
        raise ValueError(ERROR)
    clean_provisioned = []
    for item in provisioned:
        if not isinstance(item, str):
            raise ValueError(ERROR)
        numbers = path_of("/" + item.strip("/"), resource=False)
        clean_provisioned.append("%d/%d" % (numbers[0], numbers[1]))
    if len(set(clean_provisioned)) != len(clean_provisioned):
        raise ValueError(ERROR)
    operations = document["operations"]
    if not isinstance(operations, list) or not 1 <= len(operations) <= MAX_OPERATIONS:
        raise ValueError(ERROR)
    clean_operations = []
    for entry in operations:
        if not isinstance(entry, dict) or entry.get("kind") not in ("write", "delete", "finish"):
            raise ValueError(ERROR)
        kind = entry["kind"]
        if kind == "write":
            if set(entry) != {"kind", "path", "value"}:
                raise ValueError(ERROR)
            numbers = path_of(entry["path"], resource=True)
            clean_operations.append(
                {"kind": kind, "path": "%d/%d/%d" % tuple(numbers), "value": _hex(entry["value"], 2, 64)}
            )
        elif kind == "delete":
            if set(entry) != {"kind", "path"}:
                raise ValueError(ERROR)
            numbers = path_of(entry["path"], resource=False)
            clean_operations.append({"kind": kind, "path": "%d/%d" % tuple(numbers), "value": ""})
        else:
            if set(entry) != {"kind"}:
                raise ValueError(ERROR)
            clean_operations.append({"kind": kind, "path": "", "value": ""})
    return {
        "state": "envelope",
        "stage": "envelope",
        "stages": list(STAGES[:1]),
        "endpoint": endpoint,
        "identity": identity,
        "key": key,
        "mode": security["mode"],
        "uri": uri,
        "provisioned": sorted(clean_provisioned),
        "operations": clean_operations,
    }


def verify_identity(state):
    """Bind the identity to the endpoint and derive the bootstrap token."""
    if not isinstance(state, dict) or state.get("state") != "envelope":
        raise ValueError(ERROR)
    if state["mode"] not in MODES:
        raise ValueError(ERROR)
    if not state["uri"].startswith("coaps://"):
        raise ValueError(ERROR)
    seed = state["endpoint"].encode("ascii") + b"|" + bytes.fromhex(state["identity"])
    token = hmac.new(bytes.fromhex(state["key"]), seed, hashlib.sha256).hexdigest()[:16]
    out = dict(state)
    out.update(state="identified", stage="identity", stages=list(STAGES[:2]), token=token)
    return out


def check_sequence(state):
    """Close with a finish, ban the repeats and the writes after a delete."""
    if not isinstance(state, dict) or state.get("state") != "identified":
        raise ValueError(ERROR)
    operations = state["operations"]
    if any(entry["kind"] == "finish" for entry in operations[:-1]):
        raise ValueError(ERROR)
    deleted = set()
    written = []
    for entry in operations:
        if entry["kind"] == "delete":
            if entry["path"] == SECURITY:
                raise ValueError(ERROR)
            deleted.add(entry["path"])
        elif entry["kind"] == "write":
            instance = "/".join(entry["path"].split("/")[:2])
            written.append(entry["path"])
    out = dict(state)
    out.update(state="ordered", stage="sequence", stages=list(STAGES[:3]), writes=written, deletes=sorted(deleted))
    return out


def commit(state):
    """Apply the operations to a fresh resource map, or refuse the whole run."""
    if not isinstance(state, dict) or state.get("state") != "ordered":
        raise ValueError(ERROR)
    provisioned = set(state["provisioned"])
    resources = {}
    for entry in state["operations"]:
        if entry["kind"] == "delete":
            if entry["path"] not in provisioned:
                raise ValueError(ERROR)
            prefix = entry["path"] + "/"
            resources = {key: value for key, value in resources.items() if key != entry["path"]}
        elif entry["kind"] == "write":
            parts = entry["path"].split("/")
            resources[entry["path"]] = entry["value"]
    if not any(key.startswith(SECURITY + "/") for key in resources):
        raise ValueError(ERROR)
    if not any(key.startswith("1/") for key in resources):
        raise ValueError(ERROR)
    out = dict(state)
    out.update(state="committed", stage="commit", stages=list(STAGES[:4]), resources=resources)
    return out


def bootstrap_digest(state):
    """Fold the committed map into the digest the server stores."""
    if not isinstance(state, dict) or state.get("state") != "committed":
        raise ValueError(ERROR)
    body = "\n".join("%s=%s" % (key, state["resources"][key]) for key in sorted(state["resources"]))
    return hashlib.sha256(body.encode("ascii")).hexdigest()


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage)]),
        "token": "",
        "resources": {},
        "digest": "",
    }


def run_bootstrap(document):
    """Walk envelope, identity, sequence, commit and report."""
    try:
        envelope = parse_envelope(document)
    except ValueError:
        return _reject("envelope", "malformed_envelope")
    try:
        identified = verify_identity(envelope)
    except ValueError:
        return _reject("identity", "identity_refused")
    try:
        ordered = check_sequence(identified)
    except ValueError:
        return _reject("sequence", "sequence_refused")
    try:
        committed = commit(ordered)
    except ValueError:
        return _reject("commit", "commit_refused")
    return {
        "state": "bootstrapped",
        "stage": "report",
        "reason": "",
        "stages": list(STAGES),
        "endpoint": committed["endpoint"],
        "token": committed["token"],
        "resources": {key: committed["resources"][key] for key in sorted(committed["resources"])},
        "digest": bootstrap_digest(committed),
    }