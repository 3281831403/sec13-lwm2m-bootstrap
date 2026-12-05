"""LwM2M bootstrap walk for the migrated bootstrap service.

A bootstrap document carries exactly five keys: the endpoint name, the
pre-shared-key block, the bootstrap server address, the provisioned instance
table and the operation table.  The endpoint is restricted to lower case
letters, digits, dash and colon and is one to thirty two characters long.
The key block declares the ``psk`` mode; the identity is four to thirty two
lower case hex characters whose first eight characters are the first eight
characters of the SHA-256 digest of the endpoint; the key is thirty two to
sixty four lower case hex characters.  The server address must use the secure
``coaps://`` scheme and be at most one hundred and twenty eight characters.

The token is the first sixteen hex characters of the HMAC-SHA256 of
``endpoint|identity-bytes`` keyed by the key bytes, so changing either the
endpoint or the identity changes the token.

The provisioned table holds one to eight ``object/instance`` pairs without
duplicates.  Operations number one to sixteen: writes name an object, an
instance and a resource together with an even length hex value; deletes name
an object and an instance only; the final operation must be ``finish``.
Sequence rules: a finish may only close the list, the security instance
``0/0`` can never be deleted, an instance cannot be written after it has been
deleted and the same resource can never be written twice.  Only provisioned
instances accept writes (checked at commit time), and deleting an instance
cascades to every resource below it.  A commit survives only when the security
instance and at least one Server object (object ``1``) instance still hold
resources; otherwise the whole bootstrap is void and the resource map is
discarded.

The walk is envelope -> identity -> sequence -> commit -> report.  Every
refusal is reported as ``rejected`` with an empty token, an empty resource
map and an empty digest.
"""

from __future__ import annotations

import hashlib
import hmac

ERROR = "invalid bootstrap document"
STAGES = ("envelope", "identity", "sequence", "commit", "report")
MODES = ("psk",)

MIN_ENDPOINT = 1
MAX_ENDPOINT = 32
MIN_IDENTITY = 4
MAX_IDENTITY = 32
MIN_KEY = 32
MAX_KEY = 64
MAX_URI = 128
MIN_PROVISIONED = 1
MAX_PROVISIONED = 8
MIN_OPERATIONS = 1
MAX_OPERATIONS = 16
MIN_VALUE = 2
MAX_VALUE = 64

MAX_OBJECT = 1023
MAX_INSTANCE = 65535
MAX_RESOURCE = 65535

ENDPOINT_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789-:"
DIGIT_CHARS = "0123456789"
HEX_CHARS = "0123456789abcdef"
SECURE_SCHEME = "coaps://"
SECURITY = "0/0"
SERVER_OBJECT = "1"


def _fail():
    raise ValueError(ERROR)


def _bounded_int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _hex(value, low, high, *, even=False):
    """Validate a lower case hex string whose length lies in ``[low, high]``."""
    if not isinstance(value, str) or not low <= len(value) <= high:
        _fail()
    if any(char not in HEX_CHARS for char in value):
        _fail()
    if even and len(value) % 2:
        _fail()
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
    """Split a ``/object/instance[/resource]`` path into bounded integers.

    Object ids range from zero to ``MAX_OBJECT`` and instance/resource ids
    from zero to ``MAX_INSTANCE``/``MAX_RESOURCE``.  Decimal parts may not
    carry leading zeroes (apart from the single digit ``0``).
    """
    if not isinstance(text, str) or not text.startswith("/"):
        _fail()
    parts = text[1:].split("/")
    expected = 3 if resource else 2
    if len(parts) != expected:
        _fail()
    limits = ((0, MAX_OBJECT), (0, MAX_INSTANCE), (0, MAX_RESOURCE))[:expected]
    numbers = []
    for part, (low, high) in zip(parts, limits):
        if not part or (part[0] == "0" and part != "0"):
            _fail()
        if any(char not in DIGIT_CHARS for char in part):
            _fail()
        numbers.append(_bounded_int(int(part), low, high))
    return numbers


def _instance_of(path):
    """Return the normalized ``object/instance`` prefix of a resource path."""
    return "/".join(path.split("/")[:2])


def parse_envelope(document):
    """Validate the five document keys and every syntactic field rule."""
    if not isinstance(document, dict) or set(document) != {
        "endpoint",
        "security",
        "server",
        "provisioned",
        "operations",
    }:
        _fail()

    endpoint = document["endpoint"]
    if (
        not isinstance(endpoint, str)
        or not MIN_ENDPOINT <= len(endpoint) <= MAX_ENDPOINT
        or any(char not in ENDPOINT_CHARS for char in endpoint)
    ):
        _fail()

    security = document["security"]
    if not isinstance(security, dict) or set(security) != {"mode", "identity", "key"}:
        _fail()
    if security["mode"] not in MODES:
        _fail()
    identity = _hex(security["identity"], MIN_IDENTITY, MAX_IDENTITY, even=True)
    key = _hex(security["key"], MIN_KEY, MAX_KEY, even=True)

    server = document["server"]
    if not isinstance(server, dict) or set(server) != {"uri"}:
        _fail()
    uri = server["uri"]
    if (
        not isinstance(uri, str)
        or not 1 <= len(uri) <= MAX_URI
        or not uri.startswith(SECURE_SCHEME)
    ):
        _fail()

    provisioned = document["provisioned"]
    if not isinstance(provisioned, list) or not MIN_PROVISIONED <= len(provisioned) <= MAX_PROVISIONED:
        _fail()
    clean_provisioned = []
    seen_instances = set()
    for item in provisioned:
        if not isinstance(item, str):
            _fail()
        numbers = path_of(item if item.startswith("/") else "/" + item, resource=False)
        instance = "%d/%d" % (numbers[0], numbers[1])
        if instance in seen_instances:
            _fail()
        seen_instances.add(instance)
        clean_provisioned.append(instance)
    clean_provisioned.sort()

    operations = document["operations"]
    if not isinstance(operations, list) or not MIN_OPERATIONS <= len(operations) <= MAX_OPERATIONS:
        _fail()
    clean_operations = []
    for entry in operations:
        if not isinstance(entry, dict):
            _fail()
        kind = entry.get("kind")
        if kind == "write":
            if set(entry) != {"kind", "path", "value"}:
                _fail()
            numbers = path_of(entry["path"], resource=True)
            value = _hex(entry["value"], MIN_VALUE, MAX_VALUE, even=True)
            clean_operations.append(
                {
                    "kind": "write",
                    "path": "%d/%d/%d" % tuple(numbers),
                    "value": value,
                }
            )
        elif kind == "delete":
            if set(entry) != {"kind", "path"}:
                _fail()
            numbers = path_of(entry["path"], resource=False)
            clean_operations.append(
                {
                    "kind": "delete",
                    "path": "%d/%d" % tuple(numbers),
                    "value": "",
                }
            )
        elif kind == "finish":
            if set(entry) != {"kind"}:
                _fail()
            clean_operations.append({"kind": "finish", "path": "", "value": ""})
        else:
            _fail()

    return {
        "state": "envelope",
        "stage": "envelope",
        "stages": list(STAGES[:1]),
        "endpoint": endpoint,
        "identity": identity,
        "key": key,
        "mode": security["mode"],
        "uri": uri,
        "provisioned": clean_provisioned,
        "operations": clean_operations,
    }


def endpoint_digest_prefix(endpoint):
    """First eight hex characters of the endpoint name's SHA-256 digest."""
    return hashlib.sha256(endpoint.encode("ascii")).hexdigest()[:8]


def derive_token(endpoint, identity, key):
    """Derive the bootstrap token from endpoint, identity and key."""
    seed = endpoint.encode("ascii") + b"|" + bytes.fromhex(identity)
    return hmac.new(bytes.fromhex(key), seed, hashlib.sha256).hexdigest()[:16]


def verify_identity(state):
    """Bind the identity to the endpoint digest and derive the token."""
    if not isinstance(state, dict) or state.get("state") != "envelope":
        _fail()
    if state.get("mode") not in MODES:
        _fail()
    uri = state.get("uri")
    if not isinstance(uri, str) or not uri.startswith(SECURE_SCHEME):
        _fail()
    endpoint = state.get("endpoint")
    identity = state.get("identity")
    key = state.get("key")
    if not isinstance(endpoint, str) or not isinstance(identity, str) or not isinstance(key, str):
        _fail()
    # The identity must be derived from the endpoint name: its first eight
    # characters have to match the first eight of the endpoint digest.
    if identity[:8] != endpoint_digest_prefix(endpoint):
        _fail()
    try:
        token = derive_token(endpoint, identity, key)
    except ValueError:
        _fail()
    out = dict(state)
    out.update(state="identified", stage="identity", stages=list(STAGES[:2]), token=token)
    return out


def check_sequence(state):
    """Enforce finish placement, delete protection and write uniqueness/order."""
    if not isinstance(state, dict) or state.get("state") != "identified":
        _fail()
    operations = state.get("operations")
    if not isinstance(operations, list) or not operations:
        _fail()
    if not all(isinstance(entry, dict) for entry in operations):
        _fail()
    if operations[-1].get("kind") != "finish":
        _fail()
    if any(entry.get("kind") == "finish" for entry in operations[:-1]):
        _fail()

    deleted_instances = set()
    written_resources = set()
    writes = []
    deletes = []
    for entry in operations:
        kind = entry.get("kind")
        if kind == "delete":
            path = entry.get("path")
            if not isinstance(path, str):
                _fail()
            if path == SECURITY:
                # The security instance is never deletable.
                _fail()
            deleted_instances.add(path)
            deletes.append(path)
        elif kind == "write":
            path = entry.get("path")
            if not isinstance(path, str):
                _fail()
            instance = _instance_of(path)
            if instance in deleted_instances:
                # Nothing may be written inside an instance after its delete.
                _fail()
            if path in written_resources:
                # One resource is written at most once.
                _fail()
            written_resources.add(path)
            writes.append(path)
        elif kind == "finish":
            continue
        else:
            _fail()

    out = dict(state)
    out.update(
        state="ordered",
        stage="sequence",
        stages=list(STAGES[:3]),
        writes=writes,
        deletes=sorted(set(deletes)),
    )
    return out


def commit(state):
    """Apply the operation table to a fresh resource map or void the run."""
    if not isinstance(state, dict) or state.get("state") != "ordered":
        _fail()
    provisioned = state.get("provisioned")
    operations = state.get("operations")
    if (
        not isinstance(provisioned, list)
        or not all(isinstance(item, str) for item in provisioned)
        or not isinstance(operations, list)
        or not all(isinstance(entry, dict) for entry in operations)
    ):
        _fail()
    provisioned_set = set(provisioned)
    resources = {}
    for entry in operations:
        kind = entry.get("kind")
        if kind == "delete":
            path = entry.get("path")
            if not isinstance(path, str) or path not in provisioned_set:
                _fail()
            # Cascade: removing an instance removes every resource below it.
            prefix = path + "/"
            resources = {
                key: value
                for key, value in resources.items()
                if key != path and not key.startswith(prefix)
            }
        elif kind == "write":
            path = entry.get("path")
            value = entry.get("value")
            if not isinstance(path, str) or not isinstance(value, str):
                _fail()
            if _instance_of(path) not in provisioned_set:
                # Only configured instances may receive writes.
                _fail()
            resources[path] = value
        elif kind == "finish":
            continue
        else:
            _fail()

    # The security instance and at least one Server object (object 1)
    # instance must each still hold a resource, otherwise the whole
    # bootstrap is void and the resource table is discarded.
    if not any(key.startswith(SECURITY + "/") for key in resources):
        _fail()
    if not any(key.split("/", 1)[0] == SERVER_OBJECT for key in resources):
        _fail()

    out = dict(state)
    out.update(
        state="committed",
        stage="commit",
        stages=list(STAGES[:4]),
        resources=resources,
    )
    return out


def bootstrap_digest(state):
    """Fold the committed map into the digest the server stores."""
    if not isinstance(state, dict) or state.get("state") != "committed":
        _fail()
    resources = state.get("resources")
    if not isinstance(resources, dict):
        _fail()
    body = "\n".join(
        "%s=%s" % (key, resources[key]) for key in sorted(resources)
    )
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
    """Walk envelope, identity, sequence, commit and report.

    Any failure at a stage produces a rejected report pinned to that stage
    with an empty token, resource map and digest.
    """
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
