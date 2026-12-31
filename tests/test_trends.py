# SPDX-License-Identifier: MIT
import unittest

from vasama import trends

from .test_kernels import run


def tests(*values, **more):
    return [{**run(i, "#1", v if isinstance(v, list) else [v], **more), "time": 100 + i} for i, v in enumerate(values, 1)]


class Trends(unittest.TestCase):
    @staticmethod
    def find(runs):
        """The runs are given from the oldest to the newest."""
        return trends.find(list(reversed(runs)))

    def test_points(self):
        (found,) = self.find(tests([2, 4, 3], [5]) + tests(1, title="Test reset of beta"))
        self.assertEqual((found["title"], found["label"], found["unit"], found["worse"]), ("Test reset of alpha", "Back", "s", False))
        first, second = found["points"]
        self.assertEqual(first, {"run": 1, "time": 101, "count": 3, "lowest": 2, "usual": 3, "highest": 4,
                                 "kernels": [{"release": "7.4.0+", "build": "#1"}]})
        self.assertEqual((second["run"], second["usual"]), (2, 5))
        self.assertEqual(self.find(tests(1, 2, outcome="running")), [])

    def test_worse(self):
        for values, worse in (((2, 2, 2, 3, 3, 3), True), ((2, 2, 2, 3, 2, 3), True), ((2, 2, 2, 2, 2, 9), False),
                              ((2, 2, 3, 3, 3), False), ((2, 4, 2, 3, 3, 3), False), ((3, 3, 3, 2, 2, 2), False)):
            (found,) = self.find(tests(*values))
            self.assertEqual(found["worse"], worse, values)
        found = self.find(tests(1, 1) + tests(*[2] * 3, *[4] * 3, title="Test reset of beta"))
        self.assertEqual([f["title"] for f in found], ["Test reset of beta", "Test reset of alpha"])

    def test_receivers(self):
        def receiver(name, *values):
            return {"name": name, "runs": [{"training": 1, "margins": [{"unit": "mV", "value": v} for v in values]}]}
        runs = [{**run(i, "#1", receivers=[receiver("a", 50, 40), receiver("b", 60)]), "time": i} for i in (1, 2)]
        self.assertEqual([(f["label"], f["points"][0]["usual"]) for f in self.find(runs)],
                         [("Lowest margin of a", 40), ("Lowest margin of b", 60)])
