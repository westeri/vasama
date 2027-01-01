# SPDX-License-Identifier: MIT
import pathlib
import tempfile
import unittest
import unittest.mock

from vasama import displays

STATE = """plane[34]: plane 1A
\tcrtc=pipe A
\tfb=0
crtc[10]: pipe A
\tenable=1
\tactive=1
\tmode: "1920x1080": 240 606500 1920 1968 2000 2080 1080 1083 1088 1215 0x40 0x9
crtc[20]: pipe B
\tenable=1
\tactive=0
\tmode: "1920x1200": 60 154000 1920 1968 2000 2080 1200 1203 1209 1235 0x48 0x9
crtc[25]: pipe C
\tenable=0
\tactive=0
\tmode: "": 0 0 0 0 0 0 0 0 0 0 0x0 0x0
connector[30]: DP-1
\tcrtc=pipe A
\tcolorspace=Default
connector[40]: DP-2
\tcrtc=pipe B
connector[50]: HDMI-A-1
\tcrtc=(null)
connector[60]: DP-4
\tcrtc=pipe C
"""


def edid(name=None):
    data = bytearray(128)
    data[8:12] = b"\x22\xf0\x34\x12"
    data[72:77] = b"\0\0\0\xff\0"  # Serial number
    data[77:83] = b"SECRET"
    if name:
        data[90:108] = (b"\0\0\0\xfc\0" + name + b"\n").ljust(18)
    return bytes(data)


class Displays(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name)
        for name in ("DRM", "DEBUGFS"):
            (self.root / name).mkdir()
            patcher = unittest.mock.patch.object(displays, name, self.root / name)
            patcher.start()
            self.addCleanup(patcher.stop)

    def add(self, name, status="connected", contents=b""):
        path = self.root / "DRM" / name
        path.mkdir(parents=True)
        (path / "status").write_text(f"{status}\n")
        (path / "edid").write_bytes(contents)

    def test_read(self):
        self.assertEqual(displays.read(), [])
        (self.root / "DRM" / "card0").mkdir()
        (self.root / "DRM" / "version").write_text("")
        self.add("card0-DP-1", contents=edid(b"Screen 27"))
        self.add("card0-DP-2", contents=edid())
        self.add("card0-DP-3")
        self.add("card0-DP-4")
        self.add("card0-HDMI-A-1", "disconnected")
        self.assertIsNone(displays.read())  # There is no debugfs
        (self.root / "DEBUGFS" / "0").mkdir()
        (self.root / "DEBUGFS" / "0" / "state").write_text(STATE)
        self.assertEqual([tuple(d.values()) for d in displays.read()], [
            ("card0", "DP-1", "Screen 27", "1920x1080@240"), ("card0", "DP-2", "HWP 1234", "1920x1200@60"),  # Blank
            ("card0", "DP-3", None, None), ("card0", "DP-4", None, None)])

    def test_names(self):
        self.assertEqual(displays.monitor_name(edid(b"Exactly 13 ch")), "Exactly 13 ch")
        self.assertEqual(displays.monitor_name(edid(b"\x01\x02")), "HWP 1234")
        self.assertIsNone(displays.monitor_name(b""))


if __name__ == "__main__":
    unittest.main()
