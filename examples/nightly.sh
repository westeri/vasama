#!/bin/sh
# SPDX-License-Identifier: MIT
# Runs tests one after another, for example from cron. Change these to what "test list" shows.

cd "$(dirname "$0")/.." || exit 2
status=0

run() {
	python3 -m vasama test "$@" --quiet --keep-going || status=1
}

run link host1 0-0:1 --trainings 10
run data host1 0-0:3 --time 60
run suspend host1 host2 --count 10

exit $status
