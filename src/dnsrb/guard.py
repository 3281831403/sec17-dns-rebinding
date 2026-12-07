"""Answer vetting for pinned intranet hosts behind a rebinding guard."""

from __future__ import annotations

ERROR = "invalid dns guard request"
STAGES = ("document", "request", "chain", "address", "freshness", "emit")
MODES = ("strict", "loose")
DEFAULT_MODE = "strict"
STATUSES = ("unseen", "stable", "rebound")
MAX_LABELS = 4
MIN_LABEL = 3
MAX_LABEL = 63
MAX_NAME = 253
MAX_HOSTS = 8
MAX_ADDRESSES = 4
MAX_CHAIN = 4
MIN_TTL = 1
MAX_TTL = 86400
MIN_FLOOR = 10
MAX_FLOOR = 3600
MIN_CEILING = 60
MAX_CEILING = 86400
LDH = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
LOOPBACK = 127


def _fail():
    raise ValueError(ERROR)


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _text(value, low, high):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= high:
        _fail()
    return value


def _label(value):
    text = _text(value, MIN_LABEL, MAX_LABEL)
    if text[0] == "-" or text[-1] == "-":
        _fail()
    if any(char not in LDH for char in text):
        _fail()
    return text


def _zone(value):
    text = _text(value, MIN_LABEL * 2 + 1, MAX_NAME)
    labels = text.split(".")
    if not 2 <= len(labels) <= MAX_LABELS:
        _fail()
    for label in labels:
        _label(label)
    return text


def _host(value, zone):
    text = _text(value, MIN_LABEL * 3 + 2, MAX_NAME)
    if not text.endswith("." + zone):
        _fail()
    head = text[: -(len(zone) + 1)]
    if "." in head:
        _fail()
    _label(head)
    return text


def _ipv4(value):
    text = _text(value, 7, 15)
    parts = text.split(".")
    if len(parts) != 4:
        _fail()
    numbers = []
    for part in parts:
        if not 1 <= len(part) <= 3 or not part.isdigit():
            _fail()
        if len(part) > 1 and part[0] == "0":
            _fail()
        number = int(part)
        if number > 255:
            _fail()
        numbers.append(number)
    if not 1 <= numbers[0] <= 223:
        _fail()
    if numbers[0] == LOOPBACK:
        _fail()
    return text


def _prefix(value):
    if not isinstance(value, str) or not value.isascii() or not value.isdigit():
        _fail()
    if len(value) > 1 and value[0] == "0":
        _fail()
    return _count(int(value), 8, 32)


def _network(value):
    text = _text(value, 9, 18)
    if text.count("/") != 1:
        _fail()
    base, _, width = text.partition("/")
    _ipv4(base)
    _prefix(width)
    return text


def _value(address):
    number = 0
    for part in address.split("."):
        number = (number << 8) | int(part)
    return number


def _in_network(address, network):
    base, _, width = network.partition("/")
    shift = 32 - int(width)
    return _value(address) >> shift == _value(base) >> shift


def profile(mode=DEFAULT_MODE):
    """Report the vocabulary, the stage order and the answer budgets."""
    if mode not in MODES:
        _fail()
    return {
        "mode": mode,
        "modes": list(MODES),
        "stages": list(STAGES),
        "statuses": list(STATUSES),
        "min_ttl": MIN_TTL,
        "max_ttl": MAX_TTL,
        "max_chain": MAX_CHAIN,
        "max_addresses": MAX_ADDRESSES,
    }


def parse_policy(document):
    """Validate the pin table of one protected zone and freeze it."""
    if not isinstance(document, dict):
        _fail()
    if set(document) != {"zone", "limits", "pins"}:
        _fail()
    zone = _zone(document["zone"])
    limits = document["limits"]
    if not isinstance(limits, dict) or set(limits) != {"ttl_floor", "ttl_ceiling"}:
        _fail()
    floor = _count(limits["ttl_floor"], MIN_FLOOR, MAX_FLOOR)
    ceiling = _count(limits["ttl_ceiling"], MIN_CEILING, MAX_CEILING)
    if not floor < ceiling:
        _fail()
    pins = document["pins"]
    if not isinstance(pins, list) or not 1 <= len(pins) <= MAX_HOSTS:
        _fail()
    frozen = []
    hosts = set()
    for entry in pins:
        if not isinstance(entry, dict) or set(entry) != {"host", "network", "addresses"}:
            _fail()
        host = _host(entry["host"], zone)
        network = _network(entry["network"])
        if host in hosts:
            _fail()
        hosts.add(host)
        addresses = entry["addresses"]
        if not isinstance(addresses, list) or not 1 <= len(addresses) <= MAX_ADDRESSES:
            _fail()
        seen = set()
        allowed = []
        for address in addresses:
            value = _ipv4(address)
            if not _in_network(value, network):
                _fail()
            if value in seen:
                _fail()
            seen.add(value)
            allowed.append(value)
        frozen.append({"host": host, "network": network, "addresses": allowed})
    return {
        "zone": zone,
        "limits": {"ttl_floor": floor, "ttl_ceiling": ceiling},
        "pins": frozen,
    }


def lookup_host(state, host):
    """Return one frozen pin together with a copy of its allowlist."""
    if not isinstance(host, str):
        _fail()
    for entry in state["pins"]:
        if entry["host"] == host:
            return {
                "host": entry["host"],
                "network": entry["network"],
                "addresses": list(entry["addresses"]),
            }
    _fail()


def clamp_ttl(state, ttl):
    """Clamp one record lifetime into the configured floor and ceiling."""
    value = _count(ttl, MIN_TTL, MAX_TTL)
    floor = state["limits"]["ttl_floor"]
    ceiling = state["limits"]["ttl_ceiling"]
    if value < floor:
        return floor
    if value > ceiling:
        return ceiling
    return value


def _sort(address):
    return tuple(int(part) for part in address.split("."))


def rebind_status(prior, addresses):
    """Classify one answer against the addresses the client saw before."""
    if not isinstance(prior, list) or not isinstance(addresses, list):
        _fail()
    if not prior:
        return "unseen"
    if set(prior) == set(addresses):
        return "stable"
    return "rebound"


def _chain_reason(state, owner, names):
    if not isinstance(names, list) or not 1 <= len(names) <= MAX_CHAIN:
        return "chain_shape"
    suffix = "." + state["zone"]
    for name in names:
        if not isinstance(name, str) or not name.isascii():
            return "chain_shape"
        if not MIN_LABEL <= len(name) <= MAX_NAME:
            return "chain_shape"
    if names[0] != owner:
        return "chain_shape"
    if len(set(names)) != len(names):
        return "chain_loop"
    for name in names:
        if not name.endswith(suffix):
            return "chain_bailiwick"
    if names[-1] != owner:
        known = {entry["host"] for entry in state["pins"]}
        if names[-1] not in known:
            return "unknown_alias"
    return ""


def check_chain(state, names):
    """Validate one CNAME chain and return it unchanged."""
    if not isinstance(names, list):
        _fail()
    owner = names[0] if names else ""
    if _chain_reason(state, owner, names):
        _fail()
    return list(names)


def _request_reason(state, request):
    if not isinstance(request, dict):
        return "bad_request"
    if set(request) != {"owner", "chain", "records", "prior", "server"}:
        return "bad_request"
    if not isinstance(request["owner"], str):
        return "bad_request"
    for key in ("chain", "records", "prior"):
        if not isinstance(request[key], list):
            return "bad_request"
    if len(request["prior"]) > MAX_ADDRESSES:
        return "bad_request"
    seen = set()
    for address in request["prior"]:
        try:
            value = _ipv4(address)
        except ValueError:
            return "bad_request"
        if value in seen:
            return "bad_request"
        seen.add(value)
    try:
        _ipv4(request["server"])
    except ValueError:
        return "bad_request"
    try:
        lookup_host(state, request["owner"])
    except ValueError:
        return "unknown_host"
    return ""


def _address_reason(state, pin, records):
    if not isinstance(records, list) or not 1 <= len(records) <= MAX_ADDRESSES:
        return "record_shape"
    values = []
    for entry in records:
        if not isinstance(entry, dict) or set(entry) != {"address", "ttl"}:
            return "record_shape"
        ttl = entry["ttl"]
        if not isinstance(ttl, int) or isinstance(ttl, bool) or not 0 <= ttl <= MAX_TTL:
            return "record_shape"
        try:
            address = _ipv4(entry["address"])
        except ValueError:
            return "record_shape"
        if address in values:
            return "address_duplicate"
        values.append(address)
        if not _in_network(address, pin["network"]):
            return "address_off_network"
        if address not in pin["addresses"]:
            return "address_not_pinned"
    return ""


def _freshness_reason(state, records):
    for entry in records:
        if entry["ttl"] < 1:
            return "no_cache"
    return ""


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "host": "",
        "addresses": [],
        "ttl": 0,
        "status": "",
        "mode": "",
        "server": "",
    }


def guard_query(document, request, mode=DEFAULT_MODE):
    """Walk document, request, chain, address, freshness and emit for one answer."""
    if mode not in MODES:
        _fail()
    try:
        state = parse_policy(document)
    except (ValueError, TypeError):
        return _reject("document", "bad_document")
    reason = _request_reason(state, request)
    if reason:
        return _reject("request", reason)
    owner = request["owner"]
    chain = request["chain"]
    reason = _chain_reason(state, owner, chain)
    if reason:
        return _reject("chain", reason)
    host = chain[-1]
    pin = lookup_host(state, owner)
    if host != owner:
        pin = lookup_host(state, host)
    records = request["records"]
    reason = _address_reason(state, pin, records)
    if reason:
        return _reject("address", reason)
    reason = _freshness_reason(state, records)
    if reason:
        return _reject("freshness", reason)
    addresses = [entry["address"] for entry in records]
    status = rebind_status(request["prior"], addresses)
    if status == "rebound" and mode == "strict":
        return _reject("freshness", "rebind_detected")
    ttl = min(clamp_ttl(state, entry["ttl"]) for entry in records)
    return {
        "state": "installed",
        "stage": "emit",
        "reason": "rebind_allowed" if status == "rebound" else "",
        "stages": list(STAGES),
        "host": host,
        "addresses": sorted(addresses, key=_sort),
        "ttl": ttl,
        "status": status,
        "mode": mode,
        "server": request["server"],
    }
