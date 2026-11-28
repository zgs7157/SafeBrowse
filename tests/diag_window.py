# -*- coding: utf-8 -*-
"""真实窗口诊断：完整启动浏览器主窗口，检查渲染是否黑屏，8秒后自动退出"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from browser import settings  # noqa: E402

os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] = " ".join(settings.CHROMIUM_FLAGS)
os.environ["QTWEBENGINE_CHROMIUM_SANDBOX"] = "1"

from PySide6.QtCore import QTimer  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from browser.app import MainWindow  # noqa: E402

app = QApplication(sys.argv)
win = MainWindow()
win.show()


def check():
    state = {
        "ts": time.strftime("%H:%M:%S"),
        "visible": win.isVisible(),
        "win_title": win.windowTitle(),
        "tab_count": win.tabs.count(),
        "view_url": win.current_view().url().toString(),
    }
    # 页面加载状态：查看当前 view 页面 URL 是否已是起始页
    try:
        state["load_progress"] = win.current_view().page().loadProgress()
    except Exception as e:  # noqa: BLE001
        state["load_progress"] = f"err:{e!r}"

    # 真实窗口内容抽样：统计非黑像素占比
    pix = win.grab()
    img = pix.toImage()
    w, h = img.width(), img.height()
    cnt = tot = 0
    for x in range(0, w, 30):
        for y in range(0, h, 30):
            c = img.pixelColor(x, y)
            if c.red() + c.green() + c.blue() > 60:
                cnt += 1
            tot += 1
    state["window_size"] = f"{w}x{h}"
    state["bright_ratio"] = f"{cnt / tot:.1%}"
    pix.save(os.path.join(os.path.dirname(os.path.abspath(__file__)), "win_grab.png"))
    print(json.dumps(state, ensure_ascii=False), flush=True)


QTimer.singleShot(6000, check)
QTimer.singleShot(8000, app.quit)
app.exec()
print("DONE", flush=True)
