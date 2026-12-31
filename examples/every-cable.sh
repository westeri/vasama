#!/bin/sh
# SPDX-License-Identifier: MIT
# Tests the link with each cable that is connected to the switch:
#
#   examples/every-cable.sh SWITCH HOST PORT 1 2 3 4

cd "$(dirname "$0")/.." || exit 2
switch=$1 host=$2 link=$3
shift 3
status=0

for port in "$@"; do
	echo "Switch port $port"
	python3 -m vasama switch "$switch" "$port" > /dev/null || exit 2
	sleep 30	# It takes a while before everything is connected and read
	python3 -m vasama test link "$host" "$link" --quiet || status=1
done

exit $status
