# -*- coding: utf-8 -*-
"""验证拦截流程修复：依次加载自测危险链接，检查警告页显示与进程存活"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from browser import settings  # noqa: E402

os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] = " ".join(settings.CHROMIUM_FLAGS)
os.environ["QTWEBENGINE_CHROMIUM_SANDBOX"] = "1"

from PySide6.QtCore import QTimer, QUrl  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from browser.app import MainWindow  # noqa: E402

app = QApplication(sys.argv)
win = MainWindow()
win.show()

TEST_URLS = [
    "http://malware.testing.google.test/",   # 黑名单
    "http://secure-bank-login.xyz/",          # 启发式仿冒
    "http://61.135.169.125/",                 # IP 直连
]
results = []


def measure(i):
    view = win.current_view()
    url = view.url().toString()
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
    bright = cnt / tot
    results.append({"url": url, "bright": f"{bright:.1%}"})
    print(f"[{i}] 当前页面 -> {url}  亮度={bright:.1%}", flush=True)


def step(i):
    if i >= len(TEST_URLS):
        print("ALL_DONE " + json.dumps(results, ensure_ascii=False), flush=True)
        app.quit()
        return
    print(f"[{i}] 加载 {TEST_URLS[i]}", flush=True)
    win.current_view().load(QUrl(TEST_URLS[i]))
    QTimer.singleShot(2500, lambda: measure(i))
    QTimer.singleShot(3000, lambda: step(i + 1))


QTimer.singleShot(1500, lambda: step(0))
QTimer.singleShot(25000, lambda: (print("TIMEOUT_GUARD", flush=True), app.quit()))
rc = app.exec()
print("EXIT_NORMAL", flush=True)
sys.exit(0)
