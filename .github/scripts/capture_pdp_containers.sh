#!/usr/bin/env bash
# Print the state and the last 200 log lines of every PDP container the pdp-tester job started,
# for the job log when the job fails. Never fails the step: a missing container is information,
# not an error.
set -euo pipefail

filter="label=pdp-tester.permit.io/managed-by=pdp-tester"
echo "=== PDP containers (all states) ==="
docker ps -a --filter "$filter" --format '{{.Names}}\t{{.Status}}' || true
echo ""
echo "=== PDP container logs ==="
names=$(docker ps -a --filter "$filter" --format '{{.Names}}' || true)
for name in $names; do
  echo "--- ${name} ---"
  docker logs --tail 200 "$name" 2>&1 || true
done
