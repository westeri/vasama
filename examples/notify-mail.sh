#!/bin/sh
# SPDX-License-Identifier: MIT
# Sends mail when a test has failed or a kernel has crashed:
#
#   make run NOTIFY=examples/notify-mail.sh

[ "$1" = passed ] || mail -s "$2" me@example.com
