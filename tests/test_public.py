"""Public checks for the LwM2M bootstrap walk."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from lwm2mboot import (
    STAGES,
    bootstrap_digest,
    check_sequence,
    commit,
    parse_envelope,
    path_of,
    profile,
    run_bootstrap,
    verify_identity,
)

ENDPOINT = "urn:imei:3529"
IDENT = hashlib.sha256(ENDPOINT.encode("ascii")).hexdigest()[:8] + "aabb"
KEY = "aa" * 32
URI = "coaps://bs.example:5684"


def bootstrap(endpoint=ENDPOINT, identity=None, key=KEY, uri=URI, provisioned=("0/0", "1/0"), operations=None):
    return {
        "endpoint": endpoint,
        "security": {"mode": "psk", "identity": IDENT if identity is None else identity, "key": key},
        "server": {"uri": uri},
        "provisioned": list(provisioned),
        "operations": [
            {"kind": "write", "path": "/0/0/0", "value": "00"},
            {"kind": "write", "path": "/1/0/1", "value": "003c"},
            {"kind": "finish"},
        ]
        if operations is None
        else list(operations),
    }


def ordered(document=None):
    return check_sequence(verify_identity(parse_envelope(document or bootstrap())))


def test_envelope_fields_and_limits():
    front = profile()
    assert front["modes"] == ["psk"] and front["security_instance"] == "0/0"
    assert front["max_operations"] == 16 and front["stages"] == list(STAGES)

    envelope = parse_envelope(bootstrap())
    assert envelope["state"] == "envelope" and envelope["stages"] == ["envelope"]
    assert envelope["endpoint"] == ENDPOINT and envelope["identity"] == IDENT
    assert envelope["uri"] == URI and envelope["provisioned"] == ["0/0", "1/0"]
    assert envelope["operations"][0] == {"kind": "write", "path": "0/0/0", "value": "00"}
    assert envelope["operations"][-1] == {"kind": "finish", "path": "", "value": ""}

    for bad in (
        bootstrap(endpoint="URN:IMEI:3529"),
        bootstrap(endpoint="urn imei 3529"),
        bootstrap(endpoint="u" * 33),
        bootstrap(endpoint=""),
        bootstrap(identity="aa"),
        bootstrap(identity="AA" * 6),
        bootstrap(key="aa"),
        bootstrap(uri="http://bs.example:5684"),
        bootstrap(provisioned=("0/0", "0/0")),
        bootstrap(provisioned=()),
        bootstrap(operations=[{"kind": "finish"}] * 17),
        bootstrap(operations=[{"kind": "write", "path": "/0/0/0", "value": "0"}]),
        bootstrap(operations=[{"kind": "write", "path": "/0/0/0"}]),
        bootstrap(operations=[{"kind": "delete", "path": "/1/0", "value": ""}]),
        bootstrap(operations=[{"kind": "reboot"}]),
    ):
        with pytest.raises(ValueError):
            parse_envelope(bad)


def test_identity_binds_endpoint_and_key():
    identified = verify_identity(parse_envelope(bootstrap()))
    assert identified["state"] == "identified" and identified["stages"] == list(STAGES[:2])
    seed = ENDPOINT.encode("ascii") + b"|" + bytes.fromhex(IDENT)
    assert identified["token"] == hmac.new(bytes.fromhex(KEY), seed, hashlib.sha256).hexdigest()[:16]
    assert len(identified["token"]) == 16

    for bad in (
        bootstrap(identity="ffffffff" + "aabb"),
        bootstrap(identity=IDENT[2:] + "aabb"),
        bootstrap(uri="coap://bs.example:5684"),
    ):
        with pytest.raises(ValueError):
            verify_identity(parse_envelope(bad))
    with pytest.raises(ValueError):
        verify_identity({"state": "other"})


def test_path_parsing_and_bounds():
    assert path_of("/0/0/0") == [0, 0, 0]
    assert path_of("/1023/65535/65535") == [1023, 65535, 65535]
    assert path_of("/1/0", resource=False) == [1, 0]
    for bad in ("0/0/0", "/0/0", "/1024/0/0", "/0/65536/0", "/0/0/65536", "/01/0/0", "/0/0/", "//0/0", "/a/0/0"):
        with pytest.raises(ValueError):
            path_of(bad)
    with pytest.raises(ValueError):
        path_of("/0/0", resource=True)
    with pytest.raises(ValueError):
        path_of("/0/0/0", resource=False)


def test_sequence_order_and_repeats():
    ordered_state = ordered()
    assert ordered_state["state"] == "ordered" and ordered_state["stages"] == list(STAGES[:3])
    assert ordered_state["writes"] == ["0/0/0", "1/0/1"]
    assert ordered_state["deletes"] == []

    deleted = ordered(bootstrap(operations=[
        {"kind": "delete", "path": "/1/0"},
        {"kind": "write", "path": "/1/1/1", "value": "003c"},
        {"kind": "finish"},
    ]))
    assert deleted["deletes"] == ["1/0"] and deleted["writes"] == ["1/1/1"]

    for bad in (
        [{"kind": "write", "path": "/0/0/0", "value": "00"}],
        [{"kind": "finish"}, {"kind": "write", "path": "/0/0/0", "value": "00"}],
        [{"kind": "write", "path": "/0/0/0", "value": "00"}, {"kind": "write", "path": "/0/0/0", "value": "01"}, {"kind": "finish"}],
        [{"kind": "delete", "path": "/1/0"}, {"kind": "write", "path": "/1/0/1", "value": "003c"}, {"kind": "finish"}],
        [{"kind": "delete", "path": "/0/0"}, {"kind": "finish"}],
        [{"kind": "write", "path": "/0/0/0", "value": "00"}, {"kind": "delete", "path": "/0/0"}, {"kind": "finish"}],
    ):
        with pytest.raises(ValueError):
            ordered(bootstrap(provisioned=("0/0", "1/0"), operations=bad))
    with pytest.raises(ValueError):
        check_sequence(verify_identity(parse_envelope(bootstrap())) | {"state": "envelope"})


def test_commit_report_and_refusals():
    committed = commit(ordered())
    assert committed["state"] == "committed" and committed["stages"] == list(STAGES[:4])
    assert committed["resources"] == {"0/0/0": "00", "1/0/1": "003c"}
    body = "0/0/0=00\n1/0/1=003c"
    assert bootstrap_digest(committed) == hashlib.sha256(body.encode("ascii")).hexdigest()

    report = run_bootstrap(bootstrap())
    assert report["state"] == "bootstrapped" and report["stages"] == list(STAGES)
    assert report["endpoint"] == ENDPOINT and report["resources"] == {"0/0/0": "00", "1/0/1": "003c"}
    assert report["digest"] == bootstrap_digest(committed)
    assert run_bootstrap(bootstrap()) == report

    wiped = commit(ordered(bootstrap(provisioned=("0/0", "1/0", "1/1"), operations=[
        {"kind": "write", "path": "/1/0/1", "value": "003c"},
        {"kind": "write", "path": "/1/1/1", "value": "aa"},
        {"kind": "delete", "path": "/1/0"},
        {"kind": "write", "path": "/0/0/0", "value": "00"},
        {"kind": "finish"},
    ])))
    assert wiped["resources"] == {"1/1/1": "aa", "0/0/0": "00"}

    for bad, stage in (
        (bootstrap(endpoint="URN"), "envelope"),
        (bootstrap(identity="ffffffffaabb"), "identity"),
        (bootstrap(operations=[{"kind": "write", "path": "/0/0/0", "value": "00"}]), "sequence"),
        (bootstrap(provisioned=("0/0", "1/0"), operations=[
            {"kind": "write", "path": "/0/0/0", "value": "00"},
            {"kind": "write", "path": "/2/0/0", "value": "00"},
            {"kind": "finish"},
        ]), "commit"),
    ):
        refused = run_bootstrap(bad)
        assert refused["state"] == "rejected" and refused["stage"] == stage
        assert refused["resources"] == {} and refused["digest"] == "" and refused["token"] == ""