# vasama

Shows USB4/Thunderbolt topologies of one or more hosts.

Needs Python 3.9 or later. The agent and `view` also need the Python module of
[tbtools](https://github.com/intel/tbtools).

## Live view

The collector runs on one system and shows all the hosts:

```
$ make run
```

The collector works on any Unix that has Python and the `openssl` command. The
agent needs Linux.

The first time this creates the certificate and the passwords. The certificate is for the current address of the system. If the
agents or browsers use something else, create it before with all the addresses:

```
$ python3 -m vasama collector init 192.168.1.10 lab.example.com
```

To get rid of the warning in the browsers of the same system, run this once and
restart the browser. On other systems than macOS it needs `certutil`:

```
$ make trust
```

Run it again if the certificate changes, it removes the previous one. `make
untrust` only removes it.

On other systems open `https://192.168.1.10:8443/collector.crt`. Firefox asks to
import it, select that it can identify websites. In other browsers import the
file as an authority. Compare the SHA-256 fingerprint to the one that the
collector shows when it is started. The key that signed the certificate of the
server is not kept, so this one cannot be used for any other site.

Copy `~/.local/share/vasama/collector.pem` to each host and run the agent there
as root:

```
# python3 -m vasama agent -c https://192.168.1.10:8443 --ca collector.pem
```

The agent shows its ID. Check that it is the same in the collector, then approve
it and give the host a name:

```
$ python3 -m vasama collector agents
$ python3 -m vasama collector approve 0123456789abcdef myhost
```

Then open `https://192.168.1.10:8443` with a browser. The password is in
`~/.local/share/vasama/password`, user name can be anything.

The page also shows what has been connected, removed or changed, and the kernel
logs of the hosts. Select a host or anything in it to see its log.

The topology is saved each time it changes. Select a line in the history to see how
everything was after it, or give any other time. The kernel log starts from the same
time then, and Log on the line opens it directly.

Everything `tbdump --export` reads is saved at the same time, and also when a test or
any other change fails. Registers of that moment can be seen in the page, two states compared to each other, and state of
the host downloaded for `tbdump --input` and `tbman --input`. It can be saved at any
other time too, with the sideband registers, trace and kernel log if needed. Last 5000
of the automatic ones are kept, that is around 150 MB, and all the others. To show the
registers the collector needs the Python module of tbtools, `make run` finds it from
`~/devel/tbtools/target/release`, use `TBTOOLS` if it is somewhere else.

These are kept in `~/.local/share/vasama/vasama.db`, that is a SQLite database.
To start from scratch stop the collector and run `make reset`. The certificate,
passwords and approved agents are kept.

DisplayPort adapters are at the bottom of each router. DP OUT is filled if a monitor
is connected, and all of them are blue when a tunnel uses them. If a monitor is
connected but there is no DP IN left for it, this is seen when the topology changes
the next time.

Only messages about USB4, and warnings and worse are sent from the kernel log.
Use `--full-log` in the agent to send all of it.

The agent only reads unless changes are allowed, see below. It does not listen on any port, and the process that uses
the network does not run as root. If `/var/lib/vasama/agent.key` is not kept over
reboot the host needs to be approved again. For images see below.

## States of the adapters

Topology is read again when something is connected, disconnected or changed. The
states of the links and adapters change also without that, so the details of a router
tell when they were read. Use Update to read them again. This wakes up the
hardware, so it is not done all the time, and a link that was in a low power state
can be shown as active because of that.

## Registers

Select a router, a retimer or a link, or one of the adapters in the list of a
router, and open the Registers tab. It has the config spaces, counters and
sideband registers. Reading them works without allowing changes.

What was read is kept in the database, and is compared to the previous one by
default. Use "Compare to this" and then select something else to compare two
adapters, routers or hosts.

Registers can be written too if the agent was started with `--allow-register-writes`.
This is not part of `--allow-changes` because the driver does not know about the
writes, and a wrong value can break the connections or hang the host. Click a value
in the list to change the whole register or some of its fields. The other fields are
kept as they are in the hardware at that time. Writing something the USB4 spec does
not allow, such as a read-only field, needs to be selected separately. Counters
cannot be written. This needs the password for changes, and is in the history like
the other changes. The kernel needs `CONFIG_USB4_DEBUGFS_WRITE=y`, and it is tainted
by the first write.

## Trace

Select a host, or a link between two hosts, and open the Trace tab to record
control packets of the driver. The hosts need to allow changes for this. With two
hosts the packets of both are in the same list, differences between their clocks
are corrected.

The packets are shown after the tracing is stopped. Up to 20000 of the newest ones
are kept from each host. Devices and tunnels on the page are updated during
tracing, but details of them such as bandwidth and states of the adapters are not,
because reading those would fill the trace.

Select a packet to see the contents. Requests are shown with the answer and how long
it took, and answers with what was asked.

Download gives the trace as it was in the kernel, use `tbtrace dump --input` to
see it. Only trace on a system where nobody else uses the trace buffer of the
kernel.

## Images

This installs the agent to Buildroot in `~/devel/buildroot/output/target` so that
it starts when a host boots from the image:

```
$ make install
```

Use `BR_HOME` if Buildroot is somewhere else, or `DESTDIR` for any other image.
Address of the collector is the first one given to `collector init`, set
`COLLECTOR=https://HOST:PORT` to use another. Changes are allowed on these hosts,
use `make install CHANGES=` if they should not be. Writing registers is not, use
`make install WRITES=1` for that. The image needs Python with SSL support and the
Python module of tbtools.

The same image can be used on many hosts. The ID comes from a secret in the image
and UUID of the system, so each host needs to be approved only once. Anyone who
has the image can pretend to be one of the hosts, so do not publish it.

The agent is started again if it ends or stops responding, see `/var/log/vasama.log`
for the reason. Details of a host tell if the agent is not the same as the one the
collector has.

## Changes

By default nothing can be changed from the page. Start the agent with
`--allow-changes` to allow these on that host:

- Reset of a USB4 port
- Retraining of a link, with a lower speed if wanted
- Disable and enable the lanes of a port, either lane 1 or both of them
- Start and stop tracing
- Authorize and de-authorize PCIe tunnel of a router
- Receiver margining of a link or a retimer, in hardware if it is supported.
  Software margining takes longer. Needs a kernel with
  `CONFIG_USB4_DEBUGFS_MARGINING=y`. The results are drawn with what the receiver
  can measure, and with the earlier results of the same receiver at the same speed.
  The USB4 spec does not tell what is enough. Margins can depend on how the link was
  trained, so it is also possible to train it many times and see how much they vary.
  The whole link can be tested at once from port to port with the retimers in between.
  Results that are more than the receiver can measure are not real, and are run again
- Sending data through a link between two hosts, or a loop from the host back to
  itself. This uses USB4STREAM, and needs `CONFIG_USB4_STREAM` on both hosts. All the
  data is checked. The CPU or the host controller can limit the speed. Latency is
  measured first, that is the round trip of a 4 kB message. It depends mostly on the
  hosts, so compare it to the earlier ones

Select a router or a link on the page to see them. Changes need another password
that is in `~/.local/share/vasama/change-password`. The browser tab remembers it
until it is closed.

Retraining and changing the lanes reset the port, so what is behind it is
disconnected for a while. This is done from the end that is closer to the host. The
speed and the disabled lanes stay until they are changed again or the host router
is reset. Links behind a hub can follow its speed.
Gen 4 needs both lanes, and the driver enables lane 1 by itself if there
is another host.

All changes are in the history on the page and in the database, with the user name given to the browser
and the address. The name is not checked.

The agent still does not listen on any port. It asks the changes from the
collector, and checks that the device is still the same one before doing
anything.

## Saved states

Take the states with `tbdump --export` on each host and create a page of them:

```
$ python3 -m vasama view lab2=lab2.json lab3=lab3.json.gz -o lab.html
```

The page has the registers too, and the kernel log, sideband registers and trace if
they are in the state (`tbdump --export --all`).
This works without the collector, also on other systems than Linux.

Use `--json` to get the same data for scripts.

## Tests

```
$ python3 -m unittest discover -s tests -t .
```
