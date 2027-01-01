# Vasama

Vasama shows the USB4 and Thunderbolt devices of one or more Linux hosts on a
single web page, and helps to find out what happened when something does not work.
It is meant for labs and testing where the hosts are connected to many different
devices, or to each other.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/topology-dark.png">
  <img src="docs/topology.png" alt="Topology of two hosts, adapters of a router with their states and the history">
</picture>

- Topology of all the hosts with links, retimers, tunnels, adapters and credits,
  updated when something is connected or changed
- Paths of the tunnels through the routers with the adapters, HopIDs, credits and packets,
  and how much bandwidth of each link is allocated
- History of everything that has changed. Any earlier moment can be opened again with
  its topology, registers and kernel log, and compared to another one
- Registers of the routers, adapters and sideband with names from the USB4 spec
- Trace of the control packets, also from two hosts at the same time
- Common problems are found from the registers and the trace, for example a link that is
  slower than it could be. Too much allocated bandwidth, what the agent could not read, and crashes and
  warnings of the kernel are there too
- Tests of the links: receiver margining, retraining, port reset and sending data between hosts.
  Tests of the hosts: suspend, hibernation, reboot, power cut, and disks and monitors behind tunnels. Tests of the
  switches: unplug and plug, and other devices during suspend
- How fast and how often each link comes up with different devices and cables
- Cables can be changed from the page if there is a switch for them, and the power of a host
  can be cut if it is in a power strip that is controlled through USB
- PCIe and USB devices of the hosts, which of them are behind a USB4 tunnel, and which do
  not have a driver
- Report of a problem as one page that can be given to others
- Everything is in one SQLite database, and states of the hosts can be downloaded for
  the tools in [tbtools](https://github.com/intel/tbtools)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/tunnels-dark.png">
  <img src="docs/tunnels.png" alt="Tunnels with their paths, adapters, HopIDs and credits">
</picture>

There are two parts. The *agent* runs on each host as root, reads the hardware with
tbtools and sends what it finds to the *collector*. The collector keeps the database
and shows the page. The connections are encrypted, and each agent has to be approved
before anything from it is accepted. An agent only reads unless changes are allowed on
that host.

Vasama is Finnish for a bolt or an arrow.

## Requirements

- Collector: any Unix with Python 3.9 or later and the `openssl` command. Python needs to
  support TLS 1.3. The one that comes with macOS does not, so install a newer one there
- Agent: Linux with Python 3.9 or later, debugfs and the Python module of tbtools
- Registers of the saved states and finding of the problems: the Python module of tbtools
  in the collector too

Nothing else is needed from outside of the Python standard library, except for the
switches of the cables. Some of the features depend on the kernel version and
configuration, these are told below.

## Getting started

Run the collector on one system:

```
$ make run
```

The first time this creates the certificate and the passwords. The certificate is for
the current address of the system. If the agents or browsers use something else,
create it before that with all the addresses:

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

## History and saved states

The history has everything that has been connected, removed or changed, boots of the
hosts, crashes and warnings of the kernel, when the problems in the Problems tab were found
and when they were gone, and notes that can be added to it. Select a
line to see how everything was after it, or give any other time. The filter finds for example when a
device was connected. The kernel log and
the trace, if there is one, start from the same time then. Log on the line opens the log directly.

Full state of the host, the same as from `tbdump --export`, is saved when the topology
changes and when a test or any other change fails. Use Save in the details of a host to
do it at any other time, also with the sideband registers, trace and kernel log. The details
of the host have Compare and Download for the last one. When an earlier moment is open
these are for the state of that time, and its registers are in the Registers tab. The
file is for `tbdump --input`, `tbman --input` and the other tools. Last 5000 of the
automatic states are kept, that is around 150 MB, and all the others.

The collector needs the Python module of tbtools to show registers of these. `make run`
finds it from `~/devel/tbtools/target/release`, use `TBTOOLS` if it is somewhere else.

Everything is in `~/.local/share/vasama/vasama.db`. To start from scratch stop the
collector and run `make reset`. The certificate, passwords and approved agents are
kept. The tables are described in `vasama/database.py`, but they can change in any version
so scripts should use the downloaded states instead.

The states have UUIDs and other details that identify the devices, and the kernel log
and trace can have even more. Check them before giving them to anyone else.

## Notifications

The collector can run a program when a test has ended, the kernel of a host has crashed or
a new problem that is an error was found:

```
$ make run NOTIFY=~/bin/notify-lab
```

It gets `passed`, `failed`, `crash` or `problem` and a title as arguments, and the details
from the standard input. `examples/notify-mail.sh` sends mail, but only about the problems.

Nothing is sent about tests that were stopped from the page. The details have names of
the hosts and lines from the kernel log, so take that into account if they are sent
outside.

## Expected topology

When everything that should be connected to a host is there, use Save on the "Expected
topology" row in its details. After that the Problems tab tells if any of the devices or
tunnels is missing, or if a link is slower than it was. Devices that were not there are
fine, and the DMA tunnels between the hosts are not checked. Save it again after
changing the setup. This is kept when the database is reset.

## Reports

To tell others about a problem use "Report for others" in the details of a host, or
"Create report" in the results of a test. It is one page that has the topology, problems, registers,
kernel log, trace, history and tests, and it can be opened in any browser without the collector. To
get it from an earlier moment, open that first.

Nothing is hidden, so check it before giving it to anyone else. It has names of the
hosts and users, UUIDs, network addresses and serial numbers. The kernel log is there
from the boot because the command line can tell what is wrong, and it can have anything.

## Kernel log

Select a host or anything in it to see its kernel log. Use `--short-log` in the agent
to send only messages about USB4 and PCI, and warnings and worse.

If the kernel crashes the last messages usually do not get to the collector. The agent
sends them after the next boot if the kernel saved them with pstore, for example
`CONFIG_EFI_VARS_PSTORE`. It needs to be mounted to `/sys/fs/pstore`, the init script
of the images does that. The files are not removed from there.

## Security

The agent does not listen on any port, and the process that uses the network does not
run as root. What is asked from it is checked again by the part that runs as root. If
`/var/lib/vasama/agent.key` is not kept over reboot the host needs to be approved
again, for images see below.

Anyone who has the password can see everything on the page. Changes need another
password, and have to be allowed in the agent.

If there are more people, each of them can have their own password. Then the history tells
who did what, and one of them can be removed without telling a new password to the others:

```
$ python3 -m vasama collector add-user alice --allow-changes
$ python3 -m vasama collector add-user bob
$ python3 -m vasama collector users
$ python3 -m vasama collector remove-user alice
```

Bob cannot change anything on the hosts. The password is shown once, and Alice gives the same one for the
changes too. Use `add-user` again to get a new one. The shared passwords are replaced when
the first user is added, and after that they are for the command line on this system. There
is no need to restart the collector.

## Topology

Topology is read again when something is connected, disconnected or changed. The
states of the links and adapters change also without that, so the details of a router
tell when they were read. Use Update to read them again. This wakes up the
hardware, so it is not done all the time, and a link that was in a low power state
can be shown as active because of that.

The Links tab and the details of a link have the low power states (CL states) that are
enabled. The link can use these when it is idle, it is not in them all the time.

The Counters tab has how many packets the ports have dropped because of errors. Some are
normal when something is disconnected or a tunnel is removed, but they should not grow
when the link is only used. The tests of the link and data tell if they did, unless the
link went down. It also has how many packets each path has received and dropped, if the
driver counts them. Use the start button there or in the details of the host to turn
this on. Only the tunnels that are created after that are counted. Clear
starts the counts from zero. The host needs to allow changes, the kernel needs
`CONFIG_USB4_BPF=y`, and tbtools must be built with BPF support.

DisplayPort adapters are at the bottom of each router. DP OUT is filled if a monitor
is connected, and all of them are blue when a tunnel uses them. If a monitor is
connected but there is no DP IN left for it, this is seen when the topology changes
the next time.

The Tunnels tab shows how much of the bandwidth of each link is allocated to DisplayPort and USB 3.
The connection manager always leaves 10% of it free, that is the guard band. It is told if more
than that is allocated, or if the graphics driver asks for more than is available for it. PCIe and
the connections between the hosts use what is left. Select a tunnel to mark it in the bars.

Some routers tell more about the adapters in their DROM. The rank below a DP IN is the performance
rank of the graphics behind it, 0 is the highest. A link inside a product is drawn as a double line.
The rest is in the list of the adapters.

## PCIe and USB devices

The PCIe and USB tab has the devices of each host as a tree. The ones marked with USB4 are
behind a tunnel. The list can be limited to them, or to the devices that do not have a
driver. Reading these does not wake up the devices.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/devices-dark.png">
  <img src="docs/devices.png" alt="PCIe and USB devices of a host, with the ones that are behind a tunnel marked">
</picture>

## Registers

Select a router, a retimer or a link, or one of the adapters in the list of a
router, and open the Registers tab. It has the config spaces, counters and
sideband registers, and the DROM of the routers. Reading them works without allowing changes.

What was read is kept in the database, and is compared to the previous one by
default. Use "Compare to this" and then select something else to compare two
adapters, routers or hosts.

"Find saved" finds a register or a field by name, such as `Max Counter Sets`, from
everything that has been connected. The values are from the newest saved state of each
router, and a line opens the registers of that time.

Registers can be written too if the agent was started with `--allow-register-writes`.
This is not part of `--allow-changes` because the driver does not know about the
writes, and a wrong value can break the connections or hang the host. Click a value
in the list to change the whole register or some of its fields. The other fields are
kept as they are in the hardware at that time. Writing something the USB4 spec does
not allow, such as a read-only field, needs to be selected separately. Counters
and the DROM cannot be written. This needs the password for changes, and is in the history like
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

Open in tbtrace makes a page of the trace with `tbtrace dump --html` and opens it in a new
tab. It has the kernel log at that time, names of the registers if a state was saved then, and
more ways to look at the packets. The collector needs `tbtrace` for this, either next to the
Python module of tbtools or in `PATH`.

To get the trace as a file use Save in the details of the host before starting a new one, and
select the contents of the trace buffer, then Download. Older ones are in
`/api/trace?id=1&raw=full` of the collector, the same address as Open in tbtrace has but
with `full`. Only trace on a system where nobody else uses the trace buffer of the kernel.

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
and UUID of the system, so each host needs to be approved only once. Chromebooks
do not have the UUID, there the serial number is used if the kernel has
`CONFIG_GOOGLE_VPD`. Otherwise the key is stored on the host. Anyone who has the
image can pretend to be one of the hosts, so do not publish it.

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
- Reading disks that are behind PCIe and USB 3 tunnels. Everything is read twice and
  compared. Nothing is written, and disks that are mounted are not read
- Monitors that are behind the links. The links are reset, or the host is suspended or
  hibernated, and all the monitors must have a DisplayPort tunnel again with at least the
  same bandwidth as before. In the bandwidth allocation mode this is what the graphics
  driver has allocated. They must also be on and have the same mode, this needs debugfs.
  What is on the screen is not checked, and it can be blank if nobody has used the host
- Suspend of the host. The real time clock wakes it up, so that needs to work. If it
  does not, somebody has to go there
- Hibernation of the host (S4). This is woken up by the clock too. The host needs a swap
  partition and `resume=` in the kernel command line, nothing is done if these are missing.
  Everything must be on the disk before the clock wakes it up, so use a longer time if
  the disk is slow
- Reboot of the host. It must start the same system and the agent without anybody there
- Power off. The host cannot be turned on again from the page

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/link-test-dark.png">
  <img src="docs/link-test.png" alt="Margins of all the receivers of a link">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/data-test-dark.png">
  <img src="docs/data-test.png" alt="Speed and latency of a link between two hosts">
</picture>

Select a host, a router or a link on the page to see them. Changes need another password
that is in `~/.local/share/vasama/change-password`. The browser tab remembers it
until it is closed.

Retraining and changing the lanes reset the port, so what is behind it is
disconnected for a while. This is done from the end that is closer to the host. The
speed and the disabled lanes stay until they are changed again or the host router is
reset. Links behind a hub can follow its speed. Gen 4 needs both lanes, and the driver
enables lane 1 by itself if there is another host.

All changes are in the history with the user name given to the browser and the address.
The name is not checked. The agent checks that the device is still the same one before
doing anything.

If the collector is stopped with Ctrl-C or SIGTERM when a test is running, it stops the test
first and waits until the power and the cables are back. Another Ctrl-C quits right away.

## Switches

A switch connects its plug to one of the receptacles, so cables can be changed without
going there. Connect it to the system with the collector, and tell about it in
`~/.local/share/vasama/switches.json`:

```json
[{
  "type": "ft2232h", "name": "switch1",
  "serial": "SERIAL", "channel": "A",
  "off": ["0x00", "0x00"],
  "ports": {"1": ["0x01", "0x00"], "2": ["0x02", "0x00"]}
}]
```

What is needed depends on the type. `ft2232h` is for the ones that have FT2232H from FTDI. It
needs libftdi 1.x and permission to use the USB device. What the pins do depends on the board.
The values are for the low and high byte of the channel, and all of the pins are outputs. Off
is when nothing is connected. **Wrong values can break something** because the pins can control
the power too.

Then start the collector again. The switches are above the topology, each port can be turned on
and off there. A switch can be anywhere, also behind a hub, and it can be moved. Where it is is
found from the link that comes and goes when it is used. If the switch has been without power,
what is connected is not known until it is used again. The same from the command line:

```
$ python3 -m vasama switch switch1 2
$ python3 -m vasama test plug switch1 --count 50
$ python3 -m vasama test swap switch1 --ports 1,2
```

Each type is one file in `vasama/switches`. To support another one, for example a switch
that is controlled through a serial port:

```python
class MySwitch(Switch):
    type = "mine"
    settings = {"device": str}
    ports = ("1", "2")

    def __init__(self, settings):
        super().__init__(settings)
        self.path = settings["device"]

    def open(self):
        self.port = ...  # Raise Error if it does not work

    def select(self, port):
        ...  # Nothing is connected if port is None

    def close(self):
        self.port.close()
```

Then add it to `TYPES` in `vasama/switches/__init__.py`. Everything is always disconnected
between two ports, so `select()` does not need to do that. If there is a way to tell that the
switch has been without power, add `identity()` too.

## Power strips

A host that does not answer any more can be started again from the page if it is in a power
strip that can be controlled. Connect the strip to the system with the collector, and tell
what is in each outlet in `~/.local/share/vasama/strips.json`:

```json
[{
  "type": "sispm", "name": "strip1", "serial": "",
  "outlets": {"1": "lab1", "2": "lab2", "3": "hub"}
}]
```

If the name is the same as the name of a host, the buttons are in the details of the host
too. It can be anything else that needs power. **Do not put the system with the collector there.**

`sispm` is for the ones with four outlets from Energenie and Gembird, such as EG-PMS2 and
SIS-PM. The serial number is needed only if there are many of them, the collector tells what
they have if it is wrong. They need permission to use the USB device, for example with this
in `/etc/udev/rules.d/60-sispm.rules`:

```
SUBSYSTEM=="usb", ATTR{idVendor}=="04b4", ATTR{idProduct}=="fd1[135]", GROUP="plugdev", MODE="0660"
```

Set the firmware of the hosts to start when the power comes back. It is often called
"Restore on AC power loss". Then start the collector again. The same from the command line:

```
$ python3 -m vasama outlet lab1 cycle
$ python3 -m vasama test power-cut lab1 --count 20
```

Each type is one file in `vasama/strips`, and it is added to `TYPES` in
`vasama/strips/__init__.py`. It needs `is_on(outlet)` and `turn(outlet, on)`.

## USB4 specification

Registers that are against the USB4 specification are shown with the other problems. The rules are
in `vasama/spec`, and the page has a list of them after the problems. Nothing is changed in the
hardware, so these find only what can be seen from the registers.

The DROM is checked against the USB4 DROM specification too, see `vasama/drom.py`.

To add a rule, write a function to the file where it belongs. It gets each target of the routers, and
yields what is wrong:

```python
@rule(Adapter, "8.2.2.1")
def adapter_number(adapter):
    """Adapter Number matches the adapter."""
    number = adapter["ADP_CS_3"]["Adapter Number"]
    if number != adapter.number:
        yield f"Adapter Number in ADP_CS_3 is {number} but this is adapter {adapter.number}"
```

The target is `Router`, `Adapter`, `Port` (USB4 port), `Link` (USB4 port that has the
link up) or `Path` (enabled path), and then comes the section of the specification. If
it is only for some of them, add for example `when=lambda a: a.is_lane`. The rule is not
run if the router does not have the register, or if it is a TBT3 router and `tbt3=True`
is not given. With `lasting=True` it is reported only if nothing changes in 30 seconds,
for rules that compare the routers. The docstring is what must be true, and it is shown
in the page. Add also a case to `CASES` in `tests/test_spec.py` that breaks the
register, the tests fail if there is none.

Some of the registers are changed by the driver right after a port is reset or the host
resumes, so these can be seen only from the control packets. The reset and suspend tests
check them if the host can be traced, use `--no-spec` or the setting in the page to
leave that out. The result has a list of what was checked, and the traces that have
something wrong are kept. The rules are in `vasama/spec/packets.py`.

## Tests from the command line

The collector runs the tests of the links, hosts and switches, so the page can be closed
in the meantime. All of them are in the Tests tab. They can be started from scripts too,
on the same system with the collector:

```
$ python3 -m vasama test link host1 0-0:3 --trainings 20
$ python3 -m vasama test data host1 0-3 --time 600 --json
$ python3 -m vasama test suspend host1 host2 --count 10
$ python3 -m vasama test disk host1 --time 600
```

The states of the hosts are saved also when a test passes. If the same test fails later, its
results in the page have what is different in the registers from the last time it passed.

`test list` shows the hosts, links and switches and what can be run on them, and `test results` what has been
run. The link is given as a port of a router, or as the device it goes to. Exit status is 0 if
the test passed, 1 if it failed and 2 if it could not be run or was stopped. The test ends
when something fails, use `--keep-going` to count the failures instead. A kernel crash
always fails the test. Warnings, such as the ones from the kernel or data that is much slower
in one direction, fail it only with `--strict`.

These are for scripts too:

```
$ python3 -m vasama problems host1
$ python3 -m vasama state host1 --all -o state.json
$ python3 -m vasama report --test 12
$ python3 -m vasama report host1 host2 --before 3600
```

`problems` shows the same as the Problems tab, and its exit status is 1 if there are any. `state` saves
the full state to the collector, and to a file if there is `-o`. `report` is about the latest test if
nothing is given.

There are some short scripts in `examples` that can be used as a start:

- `nightly.sh` runs tests one after another
- `every-cable.sh` tests the link with each cable that is connected to a switch
- `margins.py` writes margins of a link test as CSV
- `check-state.py` shows problems of a saved state, this does not need the collector
- `copy-agent.sh` updates the agent on hosts that are running, so that there is no need to create
  the image again

Each test is one file in `vasama/tests`. It tells what can be set and what it does, and the
page and the command line are made from that. To add one:

```python
class MyTest(Run):
    name, title, button = "mine", "Test something of link", "Something"
    help = text = "What this does"
    settings = (Number("count", "Times", 10, ("-n", "--count"), "how many times", 1, 1000),)

    def execute(self):
        for number in self.repeat(self.settings["count"]):
            with self.attempt(f"time {number}"):
                result = self.change(host, command)
                if not result["done"]:
                    raise Failure(result["message"])
                self.add_value("Something", value, "ms")
```

Then add it to `TESTS` in `vasama/tests/__init__.py`. The values are drawn in the page. The base
class tells what is tested:

- `Run` is for a link
- `HostRun` is for hosts, `self.names` has the names of them
- `SwitchRun` is for a switch, `self.names` has the host where it is

These can be used to make longer sequences:

- `self.change(host, command)` does one change. The agent does only what it knows, see `COMMANDS`
  in `vasama/changes.py`
- `self.suspend(state, seconds, during)` suspends the hosts, and calls `during` in the middle of
  the sleep
- `self.use_switch(name, port)` connects a port of any switch, or nothing if it is `None`
- `self.wait_settled(seconds)` waits until nothing changes anymore and returns what is connected
- `self.wait_connected(expected)` waits until exactly that is connected, and fails if it is not
- `self.read_again(time)` waits until the hosts have told what they have after the given time

For example, this changes the devices when the host is suspended. The real one is in
`vasama/tests/swap.py`:

```python
class MySwap(SwitchRun):
    name, title, button = "myswap", "Test my swap of", "My swap"
    help = text = "Changes from port 1 to 2 during suspend"

    def execute(self):
        self.select("2")
        second = self.wait_settled(10)
        self.select("1")
        self.wait_settled(10)
        self.suspend("s2idle", 20, during=lambda: self.select("2"))
        self.read_again(time.time())
        self.wait_connected(second)
```

"Compare kernels" in the Tests tab shows what each test has measured with the latest
kernels. Two builds of the same release are different kernels. A value is marked if it
is clearly worse than with the kernel before it, but only if both were measured at least
three times.

"How links come up" is made from the history, so it does not need any tests. It tells for
each port and device how many times the link has come up and how fast it was, how long it
took after the port was reset or a switch connected it, and how many times the link went
down and came back in a few seconds without a reason. If the cable is behind a switch each
port of the switch is on its own line, so the cables can be compared. The bars show the
latest 30 times, a lower bar is a slower link and a dot below it means that the link dropped.

"Over time" shows how everything that has been measured in the tests has changed, for
example if the margin of a receiver gets lower week by week. Each point is one test and
opens it. A value is marked if the last three tests are clearly worse than all the ones before them.

## Without the collector

Take the state with `tbdump --export` and open it in the browser. This needs the Python
module of tbtools:

```
$ make view STATE=state.json
```

This creates `view.html`, use `PAGE` for another name. There can be states of several
hosts too, and each can be given a name:

```
$ make view STATE="host1=host1.json host2=host2.json.gz"
```

The same without `make` is `python3 -m vasama view state.json -o view.html`.

The page has the problems and registers too, and the kernel log, sideband registers and trace if
they are in the state (`tbdump --export --all`). This works also on other systems than
Linux.

Use `--json` to get the same data for scripts.

## Adding new things

The collector does everything, and both the page and the command line only ask it. Most of the
new things need a file or a function, and a line in a table:

| What | Where |
|---|---|
| Test | file in `vasama/tests`, and `TESTS` there |
| Check of a problem | function in `vasama/checks.py`, and `CHECKS` |
| Rule of the USB4 specification | function with `@rule` in `vasama/spec` |
| Entry of the DROM | `ENTRIES` in `vasama/drom.py` |
| Type of a switch or power strip | file in `vasama/switches` or `vasama/strips`, and `TYPES` there |
| Change on a host | `COMMANDS` in `vasama/changes.py`, and `NEEDED` in `vasama/collector.py` if the earlier agents do not know it |
| Something that can be asked from the collector | `VIEWS`, `READERS` or `CHANGERS` in `vasama/collector.py` |
| Table in the database | `ADDED` in `vasama/database.py` |

## Tests

```
$ python3 -m unittest discover -s tests -t .
```

The page is tested with Firefox if it and `geckodriver` are installed.

## License

MIT, see [LICENSE](LICENSE).
