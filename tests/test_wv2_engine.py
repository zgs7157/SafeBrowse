# -*- coding: utf-8 -*-
"""WebView2 内核回归（需真实桌面会话，非 offscreen）。

覆盖：初始化、事件钩子、导航拦截改跳封禁页、常驻注入脚本、
JS 执行回传、抓帧通道、前进后退状态。
结果写入 _wv2_result.log，最后一行 RESULT: ALL PASS / FAIL。
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

LOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_wv2_result.log")
log = open(LOG, "w", encoding="utf-8")
FAILS = []


def check(cond, msg):
    log.write(("[PASS] " if cond else "[FAIL] ") + msg + "\n")
    log.flush()
    if not cond:
        FAILS.append(msg)


os.environ.pop("QT_QPA_PLATFORM", None)
os.environ["SBX_ENGINE"] = "wv2"

from browser import wv2  # noqa: E402

wv2.ensure_sta()

from PySide6.QtCore import QTimer, QUrl  # noqa: E402
from PySide6.QtWidgets import QApplication, QMainWindow, QWidget, QVBoxLayout  # noqa: E402

app = QApplication([])

host = QWidget()
lay = QVBoxLayout(host)
lay.setContentsMargins(0, 0, 0, 0)
view = wv2.Wv2View()
lay.addWidget(view)
host.resize(1000, 700)
host.show()

state = {"urls": [], "titles": [], "finished": [], "started": 0}
view.urlChanged.connect(lambda u: state["urls"].append(u.toString()))
view.titleChanged.connect(lambda t: state["titles"].append(t))
view.loadFinished.connect(lambda ok: state["finished"].append(ok))
view.loadStarted.connect(lambda: state.__setitem__("started", state["started"] + 1))


def step1():
    check(view._ready, "控制器初始化成功 ready=%s" % view._ready)
    view.add_init_script("window.__sbx_probe = 42;", at_document_ready=False)
    view.setHtml("<html><head><title>SB 测试页</title></head>"
                 "<body>hello-wv2</body></html>", QUrl("https://probe.local/"))


def step2():
    check(any("probe.local" in u for u in state["urls"]), "urlChanged 已上报 %s" % state["urls"][-3:])
    check("SB 测试页" in (state["titles"] or [""])[-1:][0] or any("SB 测试页" in t for t in state["titles"]),
          "titleChanged 收到标题 %s" % (state["titles"][-1:] or []))
    view.run_javascript("window.__sbx_probe", lambda v: check(v == 42, "常驻注入脚本生效 probe=%r" % v))
    view.run_javascript("document.body.innerText", lambda v: check("hello-wv2" in str(v),
                                                                  "页面文本可读 %r" % v))


def step3():
    view.set_blocker(lambda u: (True, "<html><title>已拦截</title><body>BLOCKED-PAGE</body></html>",
                                "safe-browse://blocked/")
                     if "bad.test" in u else (False, "", ""))
    view.load(QUrl("http://bad.test/danger"))


def step4():
    check(view.url().toString().startswith("safe-browse://blocked/"),
          "命中黑名单后 URL 标记为封禁页 %s" % view.url().toString())
    view.run_javascript("document.body.innerText",
                        lambda v: check("BLOCKED-PAGE" in str(v), "封禁页已渲染 %r" % v))
    view.set_blocker(lambda u: (False, "", ""))
    view.load(QUrl("https://example.com/"))


def step5():
    pix = view.capture_png()
    check(not pix.isNull() and pix.width() > 200, "抓帧通道可用 %dx%d" % (pix.width(), pix.height()))
    view.load(QUrl("https://example.com/?p=2"))


def step6():
    check(view.can_back(), "前进后退状态可读 can_back=%s" % view.can_back())


def finish():
    log.write("RESULT: %s\n" % ("ALL PASS" if not FAILS else "FAIL(%d)" % len(FAILS)))
    log.flush()
    app.quit()


QTimer.singleShot(600, step1)
QTimer.singleShot(2600, step2)
QTimer.singleShot(3600, step3)
QTimer.singleShot(5200, step4)
QTimer.singleShot(9000, step5)
QTimer.singleShot(12000, step6)
QTimer.singleShot(13500, finish)
app.exec()
sys.exit(0 if not FAILS else 1)