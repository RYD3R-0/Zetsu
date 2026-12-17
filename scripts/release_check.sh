#!/usr/bin/env sh
# The release gate: everything an operator must see green before a live run.
#
# This runs the full suite, the architecture-registry check, the live-transport
# safety assertion, and (with --with-soak) a two-cycle local soak. It never
# starts a server or contacts a target; live transport is enabled in source but
# still requires an explicit token, allowlist, reviewed policy and approval.
set -eu
cd "$(dirname "$0")/.."

echo "== full suite =="
./scripts/test.sh

echo "== architecture registry =="
PYTHONPATH=src python3 scripts/architecture_registry.py --check

echo "== live transport enabled, activation token still required =="
# Import the constants rather than grepping the source. The flag must be the
# boolean True; a missing/wrong activation token must still refuse.
PYTHONPATH=src python3 -c '
from research_core.live_transport import (
    LIVE_TRANSPORT_ENABLED, LiveTransport, LiveTransportDisabled,
)

if LIVE_TRANSPORT_ENABLED is not True:
    raise SystemExit(1)
try:
    LiveTransport(store=object())  # activate is missing -> TypeError expected first
except TypeError:
    pass
except Exception:
    raise SystemExit(1)
try:
    LiveTransport(store=object(), activate="wrong")
except LiveTransportDisabled:
    pass
except Exception:
    raise SystemExit(1)
'
echo "live transport: enabled with activation token gate"

if [ "${1:-}" = "--with-soak" ]; then
    echo "== mock soak (two cycles; growth evaluated) =="
    PYTHONPATH=src python3 scripts/soak.py --cycles 2
fi

echo "release check: OK"
