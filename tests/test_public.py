"""Public smoke tests for risk based authentication."""

from __future__ import annotations

import pytest

from riskb import (
    SIGNALS,
    STAGES,
    decide,
    decode_signals,
    encode_signals,
    profiles,
    score,
    weighted,
    weights,
)


def test_profiles_keep_their_own_thresholds() -> None:
    consumer = profiles()
    assert (consumer["threshold"], consumer["block"]) == (40, 75)
    assert consumer["max_signals"] == 6
    assert consumer["signals"] == 6
    workforce = profiles("workforce")
    assert (workforce["threshold"], workforce["block"]) == (25, 50)
    assert workforce["max_signals"] == 4
    with pytest.raises(ValueError):
        profiles("partner")


def test_signal_blob_is_six_bytes_and_bounded() -> None:
    signals = {"mask": 0b100001, "observed": 1000}
    blob = encode_signals(signals)
    assert len(blob) == 6
    decoded = decode_signals(blob)
    assert decoded["mask"] == 0b100001
    assert decoded["names"] == ["new_device", "managed"]
    assert decoded["observed"] == 1000
    assert decoded["profile"] == "consumer"
    assert encode_signals(decoded) == blob
    with pytest.raises(ValueError):
        decode_signals(bytes([0x40, 0, 0, 0, 0, 1]))
    with pytest.raises(ValueError):
        encode_signals({"mask": 0b11111, "observed": 0}, "workforce")
    with pytest.raises(ValueError):
        decode_signals(blob[:-1])
    with pytest.raises(ValueError):
        decode_signals(bytes([1, 0, 0, 0, 0, 9]))


def test_score_sums_weights_and_clips_the_total() -> None:
    table = weights()
    assert table == {
        "new_device": 30,
        "geo_jump": 35,
        "tor_exit": 45,
        "failed_logins": 20,
        "odd_hour": 10,
        "managed": -25,
    }
    assert weighted(0b1, 0) == 30
    assert weighted(0b111111, 0) == 115
    assert score({"mask": 0b111111, "observed": 0}, 0) == 100
    assert score({"mask": 0b100000, "observed": 0}, 0) == 0
    assert score({"mask": 0b10001, "observed": 0}, 0) == 40


def test_stale_weights_decay_but_the_negative_does_not() -> None:
    assert weighted(0b100, 300) == 45
    assert weighted(0b100, 301) == 22
    assert weighted(0b100000, 400) == -25
    assert weighted(0b100001, 301) == 15 + (-25)
    assert score({"mask": 0b100, "observed": 0}, 301) == 22
    assert weighted(0b10000, 900) == 5


def test_decisions_use_the_thresholds_in_order() -> None:
    at_threshold = decide({"mask": 0b10001, "observed": 1000}, 1000)
    assert at_threshold["state"] == "challenge"
    assert at_threshold["decision"] == "challenge"
    assert at_threshold["score"] == 40
    assert at_threshold["stages"] == list(STAGES)
    at_block = decide({"mask": 0b101, "observed": 1000}, 1000)
    assert at_block["state"] == "deny"
    assert at_block["score"] == 75
    low = decide({"mask": 0b10000, "observed": 1000}, 1000)
    assert low["state"] == "allow"
    assert low["score"] == 10
    stale = decide({"mask": 0b10001, "observed": 0}, 901)
    assert stale["state"] == "rejected"
    assert stale["stage"] == "freshness"
    assert stale["stages"] == ["parse", "freshness"]
    assert stale["score"] is None and stale["decision"] is None
    assert SIGNALS[0] == "new_device"