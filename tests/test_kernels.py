# SPDX-License-Identifier: MIT
import unittest

from vasama import kernels


def run(number, build, values=(), title="Test reset of alpha", outcome="passed", **results):
    return {
        "id": number, "test": "reset", "title": title, "link": None, "outcome": outcome,
        "settings": {"count": 10, **results.pop("settings", {})},
        "results": {"kernels": {"alpha": "7.4.0+"}, "builds": {"alpha": build},
                    "values": [{"label": "Back", "unit": "s", "value": v} for v in values], **results}}


class Kernels(unittest.TestCase):
    def compare(self, *runs):
        """The runs are given from the oldest to the newest."""
        return kernels.compare(list(reversed(runs)))

    def test_compare(self):
        found = self.compare(run(1, "#1", [2, 2.1]), run(2, "#1", [2.2]), run(3, "#2", [3, 3.1, 3.2], outcome="failed"))
        self.assertEqual(found["kernels"], [[{"release": "7.4.0+", "build": "#2"}], [{"release": "7.4.0+", "build": "#1"}]])
        (test,) = found["tests"]
        new, old = test["kernels"]
        self.assertEqual((new["runs"], new["passed"], new["failed"]), ([3], 0, 1))
        self.assertEqual((old["runs"], old["passed"], old["failed"]), ([2, 1], 2, 0))
        self.assertEqual(old["measured"], [{"label": "Back", "unit": "s", "count": 3, "lowest": 2, "usual": 2.1,
                                            "highest": 2.2, "worse": False}])
        self.assertTrue(new["measured"][0]["worse"])

    def worse(self, before, now, unit="s"):
        runs = run(1, "#1", before), run(2, "#2", now)
        for r in runs:
            for v in r["results"]["values"]:
                v["unit"] = unit
        return self.compare(*runs)["tests"][0]["kernels"][0]["measured"][0]["worse"]

    def test_worse(self):
        self.assertFalse(self.worse([2, 2, 2], [2.2, 2.2, 2.2]))
        self.assertFalse(self.worse([3, 3, 3], [2, 2, 2]))
        self.assertFalse(self.worse([2, 2, 2], [9, 9]))  # Not enough of them
        self.assertFalse(self.worse([2, 2, 9], [4, 4, 4]))  # It was like this earlier too
        self.assertTrue(self.worse([50, 50, 50], [30, 30, 30], "mV"))
        self.assertFalse(self.worse([30, 30, 30], [50, 50, 50], "mV"))

    def test_not_the_same(self):
        link = {"peers": [], "device": {"uuid": "1"}}
        found = self.compare(run(1, "#1"), run(2, "#2", title="Test reset of beta"), {**run(3, "#2"), "link": link},
                             run(4, "#2", settings={"count": 3}), run(5, "#2", settings={"state": "deep"}),
                             run(6, "#2", settings={"after": "deep"}))
        self.assertEqual(sorted([c and c["runs"] for c in t["kernels"]] for t in found["tests"] if None not in t["kernels"]),
                         [[[4], [1]]])
        self.assertEqual(len(found["tests"]), 5)

    def test_earlier_run(self):
        """The first tests did not save the build, nor all of the results."""
        old = run(1, None)
        del old["results"]["builds"], old["results"]["values"]
        found = self.compare(old, run(2, "#1", outcome="running"))
        self.assertEqual(found["kernels"], [[{"release": "7.4.0+", "build": ""}]])

    def test_many_kernels(self):
        found = self.compare(*(run(i, f"#{i}") for i in range(10)))
        self.assertEqual([k["build"] for k, in found["kernels"]], ["#9", "#8", "#7", "#6", "#5", "#4"])

    def test_measured(self):
        margins = [{"value": 60, "unit": "mV"}, {"value": 50, "unit": "mV"}, {"value": .3, "unit": "UI"}]
        self.assertEqual(list(kernels.measured({
            "ends": [{"name": "a", "rates": [1e9, 3e9]}, {"name": "b", "rates": []}], "latency": {"typical": 9},
            "receivers": [{"runs": [{"margins": margins}, {"training": 1, "margins": margins[:1]}]},
                          {"runs": [{"training": 1, "margins": [{"value": 55, "unit": "mV"}]}]}]})),
            [("b → a", "Gb/s", 2), ("Round trip", "µs", 9), ("Lowest margin", "mV", 50), ("Lowest margin", "UI", .3),
             ("Lowest margin", "mV", 55)])


if __name__ == "__main__":
    unittest.main()
