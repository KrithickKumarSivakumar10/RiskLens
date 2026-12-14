"""
Asset identity normalization.

The problem this solves: different scanners (and the same scanner run
from different environments -- native Windows, WSL2, inside a Docker
container) address the SAME physical machine using different hostnames
or IPs. Without normalization, one real target fragments into several
unrelated-looking "assets" in the dashboard purely because of how each
tool happened to reach it -- observed in practice: a single Juice Shop
instance showed up as `localhost`, `127.0.0.1`, `172.27.0.1` (WSL2's
view of the Windows host), and `host.docker.internal` (Docker's name
for the host) -- four "assets" that were really one machine.

Design principle -- alias by MACHINE IDENTITY, never by APP IDENTITY:
  "localhost/127.0.0.1/host.docker.internal all mean THIS machine" is a
  network-topology fact that stays true forever, regardless of what's
  running on it. "localhost means Juice Shop" is an app-identity GUESS
  that becomes wrong the moment anything else runs locally. This module
  only encodes the former. The `port` field (already a separate column)
  is what actually distinguishes different apps on the same machine --
  Juice Shop on :3000 and some future app on :9080 both normalize to
  the same asset name but stay distinguishable by port, exactly as they
  should.
"""

# Every one of these is a different name for "this same local machine" --
# not a specific application. 172.27.0.1 is WSL2's gateway IP on this
# particular machine's network config; it's included because Nuclei runs
# from inside WSL2 and addresses the Windows host that way.
_LOCAL_MACHINE_ALIASES = {
    "localhost",
    "127.0.0.1",
    "::1",
    "172.27.0.1",
    "host.docker.internal",
}

CANONICAL_LOCAL_NAME = "localhost"


def normalize_asset(raw_hostname: str) -> str:
    """Map any known "this machine" alias to one canonical name. Anything
    not in the alias set (a real external hostname like
    demo.testfire.net, or an asset we haven't seen before) passes through
    unchanged -- normalization only ever collapses KNOWN local aliases,
    it never invents a mapping for something it doesn't recognize."""
    if not raw_hostname:
        return raw_hostname
    if raw_hostname.strip().lower() in _LOCAL_MACHINE_ALIASES:
        return CANONICAL_LOCAL_NAME
    return raw_hostname
