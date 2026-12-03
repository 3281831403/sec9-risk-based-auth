"""Risk scoring over a small fixed set of signals.

A signal blob is six bytes: a mask of set signals, the second the signals were
observed (four bytes, big endian) and a profile code.  Six signals carry fixed
weights, one of them negative for managed devices.  A signal older than five
minutes has its positive weights halved and rounded down, while the negative
weight is taken as written.  The weighted total is clipped to zero at the
bottom and one hundred at the top.  A decision walks parse, freshness, score,
policy and settle; policy turns the clipped total into allow, challenge or
deny against the thresholds of the chosen profile.
"""

from __future__ import annotations

ERROR = "invalid risk object"

SIGNALS = (
    "new_device",
    "geo_jump",
    "tor_exit",
    "failed_logins",
    "odd_hour",
    "managed",
)
WEIGHTS = {
    "new_device": 30,
    "geo_jump": 35,
    "tor_exit": 45,
    "failed_logins": 20,
    "odd_hour": 10,
    "managed": -25,
}
PROFILES = {
    "consumer": {"threshold": 40, "block": 75, "max_signals": 6},
    "workforce": {"threshold": 25, "block": 50, "max_signals": 4},
}
DEFAULT_PROFILE = "consumer"
PROFILE_CODES = {"consumer": 1, "workforce": 2}
CODES = {1: "consumer", 2: "workforce"}
STAGES = ("parse", "freshness", "score", "policy", "settle")
MAX_SCORE = 100
FRESH = 900
DECAY_AFTER = 300
MAX_TIME = 0xFFFFFFFF
MASK_LIMIT = 0x3F


def _profile(name):
    if name not in PROFILES:
        raise ValueError(ERROR)
    return PROFILES[name]


def _count(mask):
    return bin(int(mask) & MASK_LIMIT).count("1")


def _fail(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage)])
    return result


def profiles(profile=DEFAULT_PROFILE):
    """Report the thresholds and the signal budget of one profile."""
    _profile(profile)
    entry = PROFILES[DEFAULT_PROFILE]
    return {
        "profile": profile,
        "threshold": entry["threshold"],
        "block": entry["block"],
        "max_signals": entry["max_signals"],
        "signals": len(SIGNALS),
    }


def weights():
    """Return a copy of the weight table keyed by signal name."""
    return dict(WEIGHTS)


def encode_signals(signals, profile=DEFAULT_PROFILE):
    """Write the six byte signal blob for one profile."""
    entry = _profile(profile)
    mask = int(signals["mask"])
    if mask & ~MASK_LIMIT:
        raise ValueError(ERROR)
    if _count(mask) > entry["max_signals"]:
        raise ValueError(ERROR)
    observed = int(signals["observed"])
    if not 0 <= observed <= MAX_TIME:
        raise ValueError(ERROR)
    return bytes([mask]) + observed.to_bytes(4, "big") + bytes([PROFILE_CODES[profile]])


def decode_signals(blob):
    """Read the six byte signal blob, refusing bits outside the mask."""
    data = bytes(blob)
    if len(data) != len(SIGNALS):
        raise ValueError(ERROR)
    code = data[5]
    if code not in CODES:
        raise ValueError(ERROR)
    profile = CODES[code]
    mask = data[0]
    if _count(mask) > PROFILES[profile]["max_signals"]:
        raise ValueError(ERROR)
    return {
        "profile": profile,
        "mask": mask,
        "observed": int.from_bytes(data[1:5], "big"),
        "names": [name for bit, name in enumerate(SIGNALS) if mask & (1 << bit)],
    }


def weighted(mask, age):
    """Sum the weights of the set signals, halving stale positive ones."""
    total = 0
    for bit, name in enumerate(SIGNALS):
        if int(mask) & (1 << (bit + 1)):
            weight = int(WEIGHTS[name])
            if int(age) > DECAY_AFTER:
                weight = weight // 2
            total += weight
    return total


def score(signals, now):
    """Return the clipped total for a mask observed at a fixed second."""
    mask = int(signals["mask"])
    if mask & ~MASK_LIMIT:
        raise ValueError(ERROR)
    age = int(now) - int(signals["observed"])
    if age < 0:
        raise ValueError(ERROR)
    return weighted(mask, age)


def decide(signals, now, profile=DEFAULT_PROFILE):
    """Turn one observed mask into allow, challenge or deny."""
    entry = _profile(profile)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "score": None,
        "decision": None,
        "profile": profile,
    }
    try:
        mask = int(signals["mask"])
        observed = int(signals["observed"])
        stamp = int(now)
    except (KeyError, TypeError, ValueError):
        return _fail(result, "parse", "malformed_signals")
    if mask & ~MASK_LIMIT or not 0 <= observed <= MAX_TIME or not 0 <= stamp <= MAX_TIME:
        return _fail(result, "parse", "malformed_signals")
    if _count(mask) > entry["max_signals"]:
        return _fail(result, "parse", "malformed_signals")
    result["score"] = score({"mask": mask, "observed": observed}, stamp)
    if stamp - observed > FRESH:
        return _fail(result, "freshness", "stale_signals")
    total = score({"mask": mask, "observed": observed}, stamp)
    if total > entry["block"]:
        decision = "deny"
    elif total > entry["threshold"]:
        decision = "challenge"
    else:
        decision = "allow"
    result["state"] = decision
    result["stage"] = "settle"
    result["stages"] = list(STAGES)
    result["score"] = total
    result["decision"] = decision
    return result