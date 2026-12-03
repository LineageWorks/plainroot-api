#!/usr/bin/env bash
set -euo pipefail

fixture=$1
client=$2
for scenario in bad-url denied expired slow accepted; do
  LD_PRELOAD="$fixture" PLAINROOT_AUTH_DEVICE_SCENARIO="$scenario" "$client"
done
