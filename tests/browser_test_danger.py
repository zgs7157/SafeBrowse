# -*- coding: utf-8 -*-
"""SafeBrowse 浏览器实测：加载可控危险测试站点，验证拦截与不误拦"""
import json
import os
import sys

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
    ("http://malware.testing.google.test/", "Google 官方恶意测试域"),
    ("http://malware.wicar.org/", "WICAR 恶意测试站"),
    ("http://secure-bank-login.xyz/", "仿冒登录页"),
    ("http://61.135.169.125/", "IP 直连"),
]
SAFE_URL = "https://www.eicar.org/"
results = []


def check(i, label):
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
    blocked = "safe-browse://blocked/" in url
    results.append({"label": label, "blocked": blocked, "url": url,
                    "bright": f"{bright:.0%}"})
    print(f"[{i}] {label:16s} 拦截={'是' if blocked else '否'}  页面={url}  亮度={bright:.0%}", flush=True)


def step(i):
    if i < len(TEST_URLS):
        label = TEST_URLS[i][1]
        print(f"[{i}] 加载危险站点: {TEST_URLS[i][0]} ({label})", flush=True)
        win.current_view().load(QUrl(TEST_URLS[i][0]))
        QTimer.singleShot(2500, lambda: check(i, label))
        QTimer.singleShot(3000, lambda: step(i + 1))
    else:
        print(f"[S] 加载正常对照站: {SAFE_URL}", flush=True)
        win.current_view().load(QUrl(SAFE_URL))
        QTimer.singleShot(6000, lambda: check("S", "EICAR 官网(对照)"))

        def done():
            print("ALL_DONE " + json.dumps(results, ensure_ascii=False), flush=True)
            app.quit()

        QTimer.singleShot(7000, done)


QTimer.singleShot(1500, lambda: step(0))
QTimer.singleShot(40000, lambda: (print("TIMEOUT_GUARD", flush=True), app.quit()))
rc = app.exec()
print("EXIT_NORMAL", flush=True)
sys.exit(0)
