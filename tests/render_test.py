# -*- coding: utf-8 -*-
"""离屏渲染诊断：加载起始页并截图，确认渲染是否正常"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from browser import settings  # noqa: E402

os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] = " ".join(settings.CHROMIUM_FLAGS)
os.environ["QTWEBENGINE_CHROMIUM_SANDBOX"] = "1"

from PySide6.QtCore import QUrl  # noqa: E402
from PySide6.QtWebEngineWidgets import QWebEngineView  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from browser import ui  # noqa: E402

app = QApplication(sys.argv)
view = QWebEngineView()
view.resize(1000, 700)
view.setHtml(ui.start_page_html(), QUrl("safe-browse://start/"))
view.show()

t0 = time.time()
while time.time() - t0 < 10:
    app.processEvents()
    time.sleep(0.2)

pix = view.grab()
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "render_test.png")
pix.save(out)
print("SAVED", out)
# 检查像素是否全黑
from PySide6.QtGui import QImage  # noqa: E402
img = pix.toImage()
w, h = img.width(), img.height()
cnt = 0
samples = 0
for x in range(0, w, 40):
    for y in range(0, h, 40):
        c = img.pixelColor(x, y)
        if c.red() + c.green() + c.blue() > 60:
            cnt += 1
        samples += 1
print(f"SAMPLES={samples} BRIGHT_PIXELS={cnt} (非黑像素占比 {cnt/samples:.1%})")
