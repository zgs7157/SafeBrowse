# -*- coding: utf-8 -*-
"""起始页本机功能入口：路由到对话框（offscreen）"""
import os
import sys

os.environ["QT_QPA_PLATFORM"] = "offscreen"
sys.path.insert(0, r"D:\SafeBrowse")

from PySide6.QtWidgets import QApplication  # noqa: E402

app = QApplication([])
from browser.app import MainWindow  # noqa: E402

w = MainWindow()
opened = []
w._open_userscripts = lambda: opened.append("userscripts")
w._open_extensions = lambda: opened.append("extensions")

print("userscripts:", w.handle_pseudo_nav("safe-browse://userscripts/"))
print("extensions:", w.handle_pseudo_nav("safe-browse://extensions/"))
print("unknown:", w.handle_pseudo_nav("safe-browse://nope/"))
print("http:", w.handle_pseudo_nav("https://example.com/"))
for _ in range(20):
    app.processEvents()
print("opened:", opened)
print("RESULT:", "PASS" if opened == ["userscripts", "extensions"] else "FAIL")
w.close()