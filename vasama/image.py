"""Creates files that start the agent when a system boots from an image."""

import pathlib
import shlex

PACKAGE = pathlib.Path(__file__).parent

INIT = """\
#!/bin/sh
#
# Start vasama agent
#

PIDFILE="/var/run/vasama.pid"
LOGFILE="/var/log/vasama.log"

[ -r "/etc/default/vasama" ] && . "/etc/default/vasama"

start() {
	printf "Starting vasama agent: "
	if [ -e "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
		echo "already running"
		return
	fi
	# shellcheck disable=SC2086
	PYTHONPATH=/usr/share/vasama PYTHONDONTWRITEBYTECODE=1 \\
		setsid python3 -m vasama agent -c "$COLLECTOR" \\
		--ca /etc/vasama/collector.pem --secret /etc/vasama/secret \\
		$VASAMA_ARGS >>"$LOGFILE" 2>&1 </dev/null &
	echo $! >"$PIDFILE"
	echo "OK"
}

stop() {
	printf "Stopping vasama agent: "
	if [ -e "$PIDFILE" ] && kill "$(cat "$PIDFILE")" 2>/dev/null; then
		echo "OK"
	else
		echo "not running"
	fi
	rm -f "$PIDFILE"
}

case "$1" in
	start|stop)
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
            write(f"usr/share/vasama/vasama/{source.name}", source.read_text(encoding="utf-8"))
    arguments = " ".join(["--allow-changes"] * allow_changes
                         + ["--allow-register-writes"] * allow_writes)
    write("etc/default/vasama",
          f"COLLECTOR={shlex.quote(collector)}\nVASAMA_ARGS={shlex.quote(arguments)}\n")
    write("etc/vasama/collector.pem", pathlib.Path(certificate).read_text(encoding="ascii"))
    write("etc/vasama/secret", pathlib.Path(secret).read_text(encoding="ascii"), 0o600)
    write("etc/init.d/S70vasama", INIT, 0o755)
