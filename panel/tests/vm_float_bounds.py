"""离线运行 python -B tests/vm_float_bounds.py。用内存对象模拟显示器、窗口与位置记录。"""

import json
import sys
import unittest
from collections import namedtuple
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import MagicMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from guardline_vm_float import VMFloatMixin


Size = namedtuple("Size", "Width Height")


class Rect(namedtuple("Rect", "X Y Width Height")):
    def Contains(self, x, y):
        return self.X <= x < self.X + self.Width and self.Y <= y < self.Y + self.Height


class FloatBoundsTests(unittest.TestCase):
    def setUp(self):
        self.main = NS(DeviceDpi=96, Icon=None)
        self.window = MagicMock(IsDisposed=False, WindowState="normal", DeviceDpi=96)
        self.screen = NS(FromControl=lambda _: self.screen.AllScreens[0])
        self.primary = Rect(0, 0, 1920, 1040)
        self.displays(self.primary)
        forms = NS(Screen=self.screen, Form=Mock(return_value=self.window),
                   FormWindowState=NS(Normal="normal"), FormStartPosition=NS(Manual=0),
                   DockStyle=NS(Fill=1))
        fake = patch.dict(sys.modules, {
            "System.Drawing": NS(Rectangle=Rect, Size=Size),
            "System.Windows.Forms": forms,
        })
        fake.start()
        self.addCleanup(fake.stop)
        self.vm = VMFloatMixin()
        self.vm._main_win = NS(native=self.main)
        self.vm._float_win = None
        self.vm._float_file = Mock()
        self.vm._ui_float_paint = Mock()
        self.vm._host_panel = NS()
        self.vm._wv = Mock()

    def displays(self, *areas):
        self.screen.AllScreens = [NS(WorkingArea=a) for a in areas]

    def open_at(self, saved=None):
        data = dict(zip("xywh", saved)) if saved else {}
        self.vm._float_file.return_value.read_text.return_value = json.dumps(data)
        self.vm._ui_float_open_win()
        return self.window.Bounds

    def test_restore_clamps_position_after_resolution_change(self):
        self.assertEqual(self.open_at((550, 170, 1700, 1240)), Rect(220, 0, 1700, 1040))
        self.assertEqual(self.open_at((200, 50, 1200, 800)), Rect(200, 50, 1200, 800))

    def test_high_dpi_minimum_fits_small_work_area(self):
        area = Rect(40, 12, 1280, 680)
        self.displays(area)
        self.main.DeviceDpi = self.window.DeviceDpi = 144
        self.assertEqual(self.open_at(), area)
        self.assertEqual(self.window.MinimumSize, Size(area.Width, area.Height))

    def test_negative_origin_and_different_dpi(self):
        self.displays(self.primary, Rect(-1600, -200, 1600, 864))
        self.main.DeviceDpi = 144
        self.assertEqual(self.open_at((-900, 80, 1000, 680)), Rect(-1000, -16, 1000, 680))
        self.assertEqual(self.window.MinimumSize, Size(860, 560))
        self.assertEqual(self.open_at((-1700, -50, 1000, 680)), Rect(-1600, -50, 1000, 680))

    def test_reopen_after_monitor_removed_and_keep_maximized(self):
        self.displays(self.primary, Rect(1920, 0, 1920, 1040))
        saved = Rect(2200, 100, 1000, 680)
        self.assertEqual(self.open_at(saved), saved)
        self.displays(self.primary)
        self.assertEqual(self.open_at(saved), Rect(320, 100, 1280, 840))
        self.window.WindowState = "maximized"
        self.window.Bounds = self.primary
        self.assertEqual(self.open_at(saved), self.primary)


if __name__ == "__main__":
    unittest.main()
