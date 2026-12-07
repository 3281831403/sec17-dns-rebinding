"""Public smoke tests for the DNS rebinding guard."""

from __future__ import annotations

import pytest

from dnsrb import (
    STAGES,
    check_chain,
    clamp_ttl,
    guard_query,
    parse_policy,
    profile,
    rebind_status,
)

ZONE = "lab.internal"


def pin(host="admin.lab.internal", network="10.8.0.0/16", addresses=None):
    return {
        "host": host,
        "network": network,
        "addresses": list(["10.8.0.11", "10.8.0.12"] if addresses is None else addresses),
    }


def doc(zone=ZONE, pins=None, floor=60, ceiling=3600):
    table = [pin(), pin("repo.lab.internal", "10.8.1.0/24", ["10.8.1.7"])]
    return {
        "zone": zone,
        "limits": {"ttl_floor": floor, "ttl_ceiling": ceiling},
        "pins": list(table if pins is None else pins),
    }


def rec(address="10.8.0.11", ttl=120):
    return {"address": address, "ttl": ttl}


def request(owner="admin.lab.internal", chain=None, records=None, prior=None, server="203.0.113.9"):
    return {
        "owner": owner,
        "chain": [owner] if chain is None else chain,
        "records": [rec()] if records is None else records,
        "prior": [] if prior is None else prior,
        "server": server,
    }


def test_policy_shape_and_zone_bounds():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["max_chain"] == 4 and prof["max_addresses"] == 4
    assert prof["statuses"] == ["unseen", "stable", "rebound"]
    state = parse_policy(doc())
    assert state["zone"] == ZONE
    assert state["limits"] == {"ttl_floor": 60, "ttl_ceiling": 3600}
    assert [entry["host"] for entry in state["pins"]] == [
        "admin.lab.internal",
        "repo.lab.internal",
    ]
    deep = parse_policy(doc(zone="svc.lab.corp.internal", pins=[pin("admin.svc.lab.corp.internal")]))
    assert deep["zone"] == "svc.lab.corp.internal"
    for broken in (
        doc(zone="lab"),
        doc(zone="lab.internal.example.corp.zz"),
        doc(zone="Lab.internal"),
        doc(pins=[pin(host="adminlab.internal")]),
        doc(pins=[pin(addresses=["10.8.0.011"])]),
        doc(pins=[pin(addresses=["10.9.0.11"])]),
        doc(floor=60, ceiling=60),
        doc(pins=[pin(), pin()]),
        dict(doc(), extra=1),
    ):
        with pytest.raises(ValueError):
            parse_policy(broken)


def test_chain_bailiwick_and_shape():
    state = parse_policy(doc())
    assert check_chain(state, ["admin.lab.internal"]) == ["admin.lab.internal"]
    hop = ["admin.lab.internal", "relay.evil.example", "repo.lab.internal"]
    out = guard_query(doc(), request(chain=hop))
    assert out["state"] == "rejected" and out["stage"] == "chain"
    assert out["reason"] == "chain_bailiwick" and out["stages"] == list(STAGES[:3])
    five = ["admin.lab.internal", "r1.lab.internal", "r2.lab.internal", "r3.lab.internal", "repo.lab.internal"]
    assert guard_query(doc(), request(chain=five))["reason"] == "chain_shape"
    loop = ["admin.lab.internal", "repo.lab.internal", "repo.lab.internal"]
    assert guard_query(doc(), request(chain=loop))["reason"] == "chain_loop"
    ghost = ["admin.lab.internal", "ghost.lab.internal"]
    assert guard_query(doc(), request(chain=ghost))["reason"] == "unknown_alias"


def test_address_allowlist_and_format():
    assert guard_query(doc(), request())["state"] == "installed"
    stray = guard_query(doc(), request(records=[rec("10.8.0.11", 120), rec("10.8.9.9", 120)]))
    assert stray["state"] == "rejected" and stray["stage"] == "address"
    assert stray["reason"] == "address_not_pinned"
    dup = guard_query(doc(), request(records=[rec("10.8.0.11", 120), rec("10.8.0.11", 300)]))
    assert dup["reason"] == "address_duplicate"
    off = guard_query(doc(), request(records=[rec("10.9.0.11", 120)]))
    assert off["reason"] == "address_off_network"
    for bad in ("10.08.0.11", "10.8.0.256", "010.8.0.11"):
        with pytest.raises(ValueError):
            parse_policy(doc(pins=[pin(addresses=[bad])]))


def test_ttl_clamp_boundaries():
    state = parse_policy(doc(floor=60, ceiling=3600))
    assert clamp_ttl(state, 60) == 60
    assert clamp_ttl(state, 59) == 60
    assert clamp_ttl(state, 3600) == 3600
    assert clamp_ttl(state, 3601) == 3600
    with pytest.raises(ValueError):
        clamp_ttl(state, 0)
    zero = guard_query(doc(), request(records=[rec("10.8.0.11", 0)]))
    assert zero["state"] == "rejected" and zero["stage"] == "freshness"
    assert zero["reason"] == "no_cache" and zero["ttl"] == 0
    edge = guard_query(doc(), request(records=[rec("10.8.0.11", 60)]))
    assert edge["state"] == "installed" and edge["ttl"] == 60
    high = guard_query(doc(), request(records=[rec("10.8.0.11", 5000)]))
    assert high["ttl"] == 3600


def test_rebind_status_and_full_walk():
    assert rebind_status([], ["10.8.0.11"]) == "unseen"
    assert rebind_status(["10.8.0.12", "10.8.0.11"], ["10.8.0.11", "10.8.0.12"]) == "stable"
    assert rebind_status(["10.8.0.11"], ["10.8.0.11", "10.8.0.12"]) == "rebound"
    grew = guard_query(
        doc(),
        request(records=[rec("10.8.0.11", 120), rec("10.8.0.12", 120)], prior=["10.8.0.11"]),
    )
    assert grew["state"] == "rejected" and grew["stage"] == "freshness"
    assert grew["reason"] == "rebind_detected" and grew["stages"] == list(STAGES[:5])
    shrunk = guard_query(doc(), request(records=[rec("10.8.0.11", 120)],
                                        prior=["10.8.0.11", "10.8.0.12"]))
    assert shrunk["reason"] == "rebind_detected"
    loose = guard_query(doc(), request(records=[rec("10.8.0.11", 120)], prior=["10.8.0.12"]),
                        mode="loose")
    assert loose["state"] == "installed" and loose["reason"] == "rebind_allowed"
    assert loose["status"] == "rebound" and loose["mode"] == "loose"
    walk = guard_query(
        doc(),
        request(records=[rec("10.8.0.12", 300), rec("10.8.0.11", 120)],
                prior=["10.8.0.12", "10.8.0.11"]),
    )
    assert walk["state"] == "installed" and walk["stages"] == list(STAGES)
    assert walk["host"] == "admin.lab.internal" and walk["ttl"] == 120
    assert walk["addresses"] == ["10.8.0.11", "10.8.0.12"]
    assert walk["status"] == "stable" and walk["server"] == "203.0.113.9" and walk["reason"] == ""
    with pytest.raises(ValueError):
        guard_query(doc(), request(), mode="open")
