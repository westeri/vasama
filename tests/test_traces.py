# SPDX-License-Identifier: MIT
"""Decoding of the traces."""

import io
import json
import os
import pathlib
import socket
import tempfile
import unittest
import unittest.mock

import tbtools

from vasama import agent, changes, lab, traces

HEADER = "# tracer: nop\n#\n# entries-in-buffer/entries-written: 3/5   #P:4\n#\n"
RAW = HEADER + """\
          tbdump-11371   [003] .....  8172.591443: tb_tx: type=TB_CFG_PKG_WRITE, size=4, domain=0, route=701, offset=0x91, len=1, port=7, config=0x1, seq=0, data=[0x00000000, 0x00000701, 0x02382091, 0x80320400]
     kworker/1:1-50      [001] .....  8172.591826: tb_rx: type=TB_CFG_PKG_WRITE, dropped=0, size=3, domain=0, route=701, offset=0x91, len=1, port=7, config=0x1, seq=0, data=[0x80000000, 0x00000701, 0x02382091]
          tbdump-11371   [003] .....  8172.591849: tb_tx: type=TB_CFG_PKG_READ, size=3, domain=0, route=0, offset=0x0, len=1, port=0, config=0x2, seq=0, data=[0x00000000, 0x00000000, 0x04002000]
     kworker/1:1-50      [001] .....  8172.592214: tb_rx: type=TB_CFG_PKG_READ, dropped=0, size=4, domain=0, route=0, offset=0x0, len=1, port=0, config=0x2, seq=0, data=[0x80000000, 0x00000000, 0x04002000, 0x57868087]
"""


def entries(raw=RAW):
    with tempfile.TemporaryDirectory() as directory:
        path = pathlib.Path(directory, "trace")
        path.write_text(raw, encoding="utf-8")
        return tbtools.trace.read(path)


class Traces(unittest.TestCase):
    def test_decode(self):
        trace = traces.decode(entries(), [], 1000, RAW)
        self.assertTrue(lab.matches(trace, traces.TRACE))
        traces.check(trace)
        self.assertEqual(trace["lost"], 2)
        first, _, request, last = trace["entries"]
        self.assertEqual((first["time"], first["sent"], first["type"], first["route"], first["adapter"]),
                         (9172.591443, True, "Write Request", "701", 7))
        self.assertEqual([trace["registers"][i]["value"] for _, i in first["registers"]], [0x80320400])
        self.assertEqual(request["registers"], [])
        self.assertEqual((last["sent"], last["space"], last["adapter"]), (False, "Router", None))
        self.assertEqual(trace["registers"][last["registers"][0][1]]["name"], "ROUTER_CS_0")

    def test_inter_domain(self):
        header = "0x00000703, {}, 0x0ed738b6, 0xbb40ff42, 0xe290c297, 0x07ffb2c0"
        line = ("     kworker/1:1-50      [001] .....  {}: {}: type=TB_CFG_PKG_XDOMAIN_{}, size=8, domain=0, "
                "route=703, data=[{}, " + header + ", {}]\n")
        raw = HEADER + (
            line.format("1.000001", "tb_tx", "REQ", "0x00000000", "0x10000005", "0x0000000f") +
            line.format("1.000400", "tb_rx", "RESP, dropped=1", "0x80000000", "0x18000005", "0x00000010"))
        trace = traces.decode(entries(raw), [], 0, raw)
        self.assertTrue(lab.matches(trace, traces.TRACE))
        found = [{f["name"]: f["value"] for _, i in e["registers"] for f in trace["registers"][i]["fields"]}
                 for e in trace["entries"]]
        self.assertEqual([(f["CM"], f["SN"], f["Packet Type"]) for f in found], [(0, 2, 0xf), (1, 3, 0x10)])

    def test_limits(self):
        with (unittest.mock.patch.object(traces, "MAX_ENTRIES", 1),
              unittest.mock.patch.object(traces, "MAX_RAW", 300)):
            trace = traces.decode(entries(), [], 0, RAW)
        self.assertEqual((len(trace["entries"]), trace["lost"]), (1, 5))
        self.assertEqual(trace["entries"][0]["type"], "Read Response")
        self.assertTrue(RAW.endswith(trace["raw"]))
        self.assertLess(len(trace["raw"]), 300)

    def test_invalid(self):
        good = traces.decode(entries(), [], 0, RAW)
        for values in ({"route": "x"}, {"registers": [[0, 99]]}, {"registers": [[0]]},
                       {"registers": [[0, -1]]}):
            with self.assertRaises(ValueError):
                traces.check({**good, "entries": [{**good["entries"][0], **values}]})

    def test_check(self):
        changes.check({"operation": "trace", "enabled": True})
        for command in ({"operation": "trace"}, {"operation": "trace", "enabled": 1}):
            with self.assertRaises(ValueError):
                changes.check(command)

    def test_not_read_when_enabled(self):
        with unittest.mock.patch.object(traces, "is_enabled", return_value=True):
            result = agent.answer({"id": "1", "command": traces.READ}, False)
        self.assertEqual((result["done"], result["trace"]), (False, None))
        self.assertTrue(lab.matches(result, traces.RESULT))

    def test_state_of_tracing_is_sent(self):
        output = io.BytesIO()
        reader = agent.Reader(output, "")
        host = {"time": 1, "nodes": []}
        reader.send(host)
        for enabled in (True, True, False):
            with unittest.mock.patch.object(traces, "is_enabled", return_value=enabled):
                reader.update_tracing()
        self.assertEqual([b"tracing" in line for line in output.getvalue().splitlines()],
                         [False, True, False])

    def test_refresh(self):
        output = io.BytesIO()
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with ours, theirs:
            reader = agent.Reader(output, "", ours)
            reader.changed = False
            host = {"time": 1, "nodes": []}
            reader.send(host)

            def ask():
                theirs.send(json.dumps({"id": "1", "command": lab.REFRESH}).encode())
                reader.start_change()
                return json.loads(agent.receive_answer(theirs, {"id": "1"}))

            def finish():
                read_end, write_end = os.pipe()
                pid = os.fork()
                if pid == 0:
                    os._exit(0)
                os.write(write_end, json.dumps({**host, "time": 2}).encode())
                os.close(write_end)
                reader.pipe, reader.contents, reader.reader, reader.changed = read_end, b"", pid, False
                reader.continue_full()
                reader.continue_full()

            finish()
            self.assertEqual(len(output.getvalue().splitlines()), 1)  # Only the time is different
            result = ask()
            self.assertTrue(result["done"])
            self.assertTrue(lab.matches(result, changes.RESULT))
            self.assertTrue(reader.changed)
            finish()
            finish()
            self.assertEqual(len(output.getvalue().splitlines()), 2)

            reader.tracing = True
            self.assertIn("tracing", ask()["message"])
            self.assertFalse(reader.changed)


if __name__ == "__main__":
    unittest.main()
