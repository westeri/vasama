# SPDX-License-Identifier: MIT
"""Creates files that start the agent when a system boots from an image."""

import pathlib
import shlex

from . import version

PACKAGE = pathlib.Path(__file__).parent

INIT = """\
#!/bin/sh
#
# Start vasama agent
#

PIDFILE="/var/run/vasama.pid"
LOGFILE="/var/log/vasama.log"

[ -r "/etc/default/vasama" ] && . "/etc/default/vasama"

# The agent ends if it does not work any more, for example if reading the hardware gets stuck.
run() {
	delay=5
	while :; do
		begin=$(date +%s)
		# shellcheck disable=SC2086
		python3 -m vasama agent -c "$COLLECTOR" \\
			--ca /etc/vasama/collector.pem --secret /etc/vasama/secret \\
			$VASAMA_ARGS </dev/null
		status=$?
		[ $(($(date +%s) - begin)) -gt 60 ] && delay=5
		echo "Agent ended with status $status, starting it again in $delay s"
		sleep $delay
		delay=$((delay * 2))
		[ $delay -gt 60 ] && delay=60
	done
}

start() {
	printf "Starting vasama agent: "
	if [ -e "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
		echo "already running"
		return
	fi
	# The kernel log of a crash is there after the boot
	if [ -d /sys/fs/pstore ] && ! grep -q " /sys/fs/pstore " /proc/mounts; then
		mount -t pstore pstore /sys/fs/pstore 2>/dev/null
	fi
	PYTHONPATH=/usr/share/vasama PYTHONDONTWRITEBYTECODE=1 \\
		setsid "$0" run >>"$LOGFILE" 2>&1 </dev/null &
	echo $! >"$PIDFILE"
	echo "OK"
}

stop() {
	printf "Stopping vasama agent: "
	# All the processes are in the same group. A change that is going on is still completed.
	if [ -e "$PIDFILE" ] && kill -- "-$(cat "$PIDFILE")" 2>/dev/null; then
		echo "OK"
	else
		echo "not running"
	fi
	rm -f "$PIDFILE"
}

case "$1" in
	start|stop|run)
		"$1"
		;;
	restart)
		stop
		sleep 1
		start
		;;
	*)
		echo "Usage: $0 {start|stop|restart}"
		exit 1
esac
"""


def create(directory, collector, certificate, secret, allow_changes=False, allow_writes=False):
    """Creates the files under the directory, the ones that are there already are replaced."""
    directory = pathlib.Path(directory)

    def write(path, contents, mode=0o644):
        path = directory / path
        path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        path.unlink(missing_ok=True)
        path.touch(mode=0o600)
        path.write_text(contents, encoding="utf-8")
        path.chmod(mode)

    for source in sorted(PACKAGE.iterdir()):
        if source.suffix in (".py", ".html"):
            write(f"usr/share/vasama/vasama/{source.name}",
                  source.read_text(encoding="utf-8").replace(version.ARCHIVE, version.version()))
    arguments = " ".join(["--allow-changes"] * allow_changes
                         + ["--allow-register-writes"] * allow_writes)
    write("etc/default/vasama",
          f"COLLECTOR={shlex.quote(collector)}\nVASAMA_ARGS={shlex.quote(arguments)}\n")
    write("etc/vasama/collector.pem", pathlib.Path(certificate).read_text(encoding="ascii"))
    write("etc/vasama/secret", pathlib.Path(secret).read_text(encoding="ascii"), 0o600)
    write("etc/init.d/S70vasama", INIT, 0o755)
