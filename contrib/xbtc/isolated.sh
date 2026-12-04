#!/usr/bin/env bash
# Copyright (c) 2026-present The XBTC Core developers
# Distributed under the MIT software license, see the accompanying file COPYING.
set -eu
exec unshare --user --map-current-user --net --keep-caps sh -ec '
   ip link set lo up
   test "$(id -u)" != 0
   test "$(ls /proc/sys/net/ipv4/conf | sort | xargs)" = "all default lo"
   test -z "$(ip route)"
   exec "$@"
' sh "$@"
