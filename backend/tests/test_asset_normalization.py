"""
Regression tests for asset identity normalization (app/assets.py).

The bug this protects against: a single real target (Juice Shop)
fragmented into four unrelated-looking "assets" in the dashboard
(localhost, 127.0.0.1, 172.27.0.1, host.docker.internal) purely
because different scanners/environments addressed the same machine
differently -- inflating apparent attack-surface diversity and making
genuinely duplicate findings across those addresses invisible to dedup.

Normalization must collapse KNOWN local-machine aliases to one
canonical name, while leaving anything it doesn't recognize (a real
external hostname, or some future alias nobody's added yet) untouched
rather than guessing.
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from app.assets import normalize_asset, CANONICAL_LOCAL_NAME


def test_known_local_aliases_collapse_to_canonical_name():
    for alias in ["localhost", "127.0.0.1", "172.27.0.1", "host.docker.internal"]:
        assert normalize_asset(alias) == CANONICAL_LOCAL_NAME


def test_case_insensitive():
    assert normalize_asset("LOCALHOST") == CANONICAL_LOCAL_NAME
    assert normalize_asset("Host.Docker.Internal") == CANONICAL_LOCAL_NAME


def test_unknown_external_hostname_passes_through_unchanged():
    # This is the core safety property: normalization must NEVER invent a
    # mapping for something it doesn't recognize. A real external target
    # is never silently relabeled.
    assert normalize_asset("demo.testfire.net") == "demo.testfire.net"
    assert normalize_asset("some-future-target.example.com") == "some-future-target.example.com"


def test_empty_or_none_passes_through():
    assert normalize_asset("") == ""
    assert normalize_asset(None) is None


def test_different_ports_on_same_normalized_asset_stay_distinguishable():
    # Normalization only touches the hostname -- port stays a separate
    # field, so Juice Shop (:3000) and some future app (:9080) on the
    # same machine are still two different findings, not merged into one.
    a = normalize_asset("localhost")
    b = normalize_asset("host.docker.internal")
    assert a == b == "localhost"
    # (port is asserted at the finding-schema level in the parser tests,
    # not here -- this module only owns hostname normalization.)
