# vasama

Shows USB4/Thunderbolt topologies of one or more hosts.

Needs Python 3.9 or later. The agent and `view` also need the Python module of
[tbtools](https://github.com/intel/tbtools).

## Live view

The collector runs on one system and shows all the hosts. Creating the
certificate needs OpenSSL 3.4 or later. Give all the addresses that are used to
connect to it:

```
$ python3 -m vasama collector init 192.168.1.10 lab.example.com
$ python3 -m vasama collector run
```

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

The page also shows what has been connected, removed or changed. This is kept in
`~/.local/share/vasama/history.jsonl`.

The agent only reads. It does not listen on any port, and the process that uses
the network does not run as root. If `/var/lib/vasama/agent.key` is not kept over
reboot, such as when booting from an image, the host needs to be approved again.

## Saved states

Take the states with `tbdump --export` on each host and create a page of them:

```
$ python3 -m vasama view lab2=lab2.json lab3=lab3.json.gz -o lab.html
```

Use `--json` to get the same data for scripts.

## Tests

```
$ python3 -m unittest discover -s tests -t .
```
