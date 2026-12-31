#!/bin/sh
# SPDX-License-Identifier: MIT
# Runs tests one after another, for example from cron. Change these to what "test list" shows.
# If a test fails there will be a report of it in the directory where this was started.

reports=$PWD
cd "$(dirname "$0")/.." || exit 2
status=0

run() {
	python3 -m vasama test "$@" --quiet --keep-going && return
	[ $? -eq 1 ] && python3 -m vasama report --output "$reports"
	status=1
}

run link host1 0-0:1 --trainings 10
run data host1 0-0:3 --time 60
run suspend host1 host2 --count 10

exit $status
