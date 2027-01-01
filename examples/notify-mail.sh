#!/bin/sh
# SPDX-License-Identifier: MIT
# Sends mail when a test has failed, a kernel has crashed or an error was found:
#
#   make run NOTIFY=examples/notify-mail.sh

[ "$1" = passed ] || mail -s "$2" me@example.com
