# -*- coding: utf-8 -*-
"""内置广告拦截引擎真机回归：走 WebView2 的真实请求通道，不显示窗口。

在真实页面上统计被 403 掉的广告/追踪请求数，结果写 _adblock_live.log。
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

LOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_adblock_live.log")
log = open(LOG, "w", encoding="utf-8")


def say(msg):
    log.write(msg + "\n")
    log.flush()


os.environ.pop("QT_QPA_PLATFORM", None)
os.environ["SBX_ENGINE"] = "wv2"

from browser import adblock, wv2  # noqa: E402

wv2.ensure_sta()

from PySide6.QtCore import QTimer, QUrl  # noqa: E402
from PySide6.QtWidgets import QApplication, QWidget, QVBoxLayout  # noqa: E402

eng = adblock.engine()
say("规则包：%s" % eng.reason)

TARGET = sys.argv[1] if len(sys.argv) > 1 else "https://www.163.com/"
say("目标页面：%s" % TARGET)

app = QApplication([])
host = QWidget()
lay = QVBoxLayout(host)
lay.setContentsMargins(0, 0, 0, 0)
view = wv2.Wv2View()
lay.addWidget(view)
host.resize(1100, 760)
# 故意不 show()：只看请求层行为，不抢桌面

hits = {"n": 0}


def filt(url, is_main):
    if is_main:
        return True
    if eng.should_block(url):
        eng.note_block(url)
        hits["n"] += 1
        return False
    return True


view.set_resource_filter(filt)

state = {"title": "", "ok": None, "done": False}
view.titleChanged.connect(lambda t: state.__setitem__("title", t))


def on_fin(ok):
    state["ok"] = ok
    state["done"] = True


view.loadFinished.connect(on_fin)


def go():
    view.load(QUrl(TARGET))


def report():
    st = eng.stats()
    say("页面标题：%s" % (state["title"] or "(空)"))
    say("导航成功：%s" % state["ok"])
    say("拦截回调触发 %d 次，引擎计数 %d，弹窗 %d" % (hits["n"], st["blocked"], st["popups"]))
    say("命中前几名：%s" % st["top"])
    ok = hits["n"] > 0
    say("RESULT: %s" % ("ALL PASS" if ok else "FAIL(页面没有发出可拦的广告请求)"))
    app.quit()


QTimer.singleShot(400, go)
QTimer.singleShot(22000, report)
app.exec()
sys.exit(0)
