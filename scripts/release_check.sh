#!/usr/bin/env sh
# The release gate: everything an operator must see green before a live run.
#
# This runs the full suite, the architecture-registry check, the live-transport
# assertion, and (with --with-soak) a two-cycle mock soak. It never starts a
# server, enables the live transport, or contacts a target.
set -eu
cd "$(dirname "$0")/.."

echo "== full suite =="
PYTHONPATH=src python3 -m unittest discover -s tests -v

echo "== architecture registry =="
PYTHONPATH=src python3 scripts/architecture_registry.py --check

echo "== live transport must be disabled =="
# Import the constant rather than grepping the source: this fails on a second
# assignment, a type annotation, or a matching line inside a docstring.
PYTHONPATH=src python3 -c '
from research_core.live_transport import LIVE_TRANSPORT_ENABLED

raise SystemExit(0 if LIVE_TRANSPORT_ENABLED is False else 1)
'
echo "live transport: disabled"

if [ "${1:-}" = "--with-soak" ]; then
    echo "== mock soak (two cycles; growth evaluated) =="
    PYTHONPATH=src python3 scripts/soak.py --cycles 2
fi

echo "release check: OK"
