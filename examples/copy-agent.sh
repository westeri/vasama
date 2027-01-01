#!/bin/sh
# SPDX-License-Identifier: MIT
# Copies the agent and the Python module of tbtools to hosts that were installed with "make install"
# and starts the agent again. If the hosts run from an image the earlier ones are back after a reboot:
#
#   examples/copy-agent.sh root@host1 root@host2

cd "$(dirname "$0")/.." || exit 2
[ $# -gt 0 ] || { echo "Usage: $0 root@HOST..." 1>&2; exit 2; }
module=${TBTOOLS:-$HOME/devel/tbtools/target/release}/tbtools.abi3.so
files=$(mktemp -d) || exit 2
trap 'rm -rf "$files"' EXIT
status=0

python3 -B -m vasama collector install "$files" > /dev/null || exit 2
mkdir "$files/new" && mv "$files/usr/share/vasama/vasama" "$files/new" || exit 2
if [ -e "$module" ]; then
	cp -L "$module" "$files/new/tbtools.abi3.so" || exit 2
else
	echo "No $module, copying only the agent"
fi

# Nothing is replaced if the new ones do not work on the host.
# shellcheck disable=SC2016
install='set -e
new=$(mktemp -d)
trap "rm -rf $new" EXIT
tar x -C "$new"
cd "$new"
python3 -B -c "import tbtools, vasama.agent"
if [ -e tbtools.abi3.so ]; then
	module=$(cd / && python3 -B -c "import tbtools; print(tbtools.__file__)")
	# The one that is in use must not be written over
	cp tbtools.abi3.so "$module.new"
	mv "$module.new" "$module"
fi
cp vasama/* /usr/share/vasama/vasama/
/etc/init.d/S70vasama restart > /dev/null
sleep 3
kill -0 "$(cat /var/run/vasama.pid)"
cd /usr/share/vasama
python3 -B -m vasama --version'

for host in "$@"; do
	if shown=$(tar c -C "$files/new" . | ssh -o ConnectTimeout=10 "$host" "$install"); then
		echo "$host: $shown"
	else
		echo "$host: failed" 1>&2
		status=1
	fi
done

exit $status
