# -*- coding: utf-8 -*-
"""
情报功能界面冒烟测试（离屏，不联网）
  1. 主窗口状态栏有 Google 情报指示，未配置时显示"未启用"
  2. 设置对话框出现"威胁情报"页，控件与配置一致
  3. 保存后 config.json 落盘 gsb 字段
  4. 状态信号能正常刷新状态栏
"""
import json
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("QTWEBENGINE_CHROMIUM_FLAGS", "--disable-gpu --no-sandbox")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from PySide6.QtWidgets import QApplication  # noqa: E402

from browser import settings  # noqa: E402
from browser.settings_dialog import SettingsDialog  # noqa: E402
from shield.detector import ThreatDetector  # noqa: E402

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond), detail))
    print(("PASS " if cond else "FAIL ") + name + (f"  {detail}" if detail and not cond else ""))


def main():
    tmp = tempfile.mkdtemp(prefix="gsb_ui_")
    settings.USER_CONFIG_FILE = os.path.join(tmp, "config.json")
    settings.ENABLE_GSB = False
    settings.GSB_API_KEY = ""
    settings.ENABLE_FEED = False

    app = QApplication.instance() or QApplication(sys.argv)

    # 1. 主窗口
    from browser.app import MainWindow
    win = MainWindow()
    check("状态栏有情报指示", hasattr(win, "gsb_label"))
    check("未配置时显示未启用", "未启用" in win.gsb_label.text(), win.gsb_label.text())
    check("未启用时无同步器", win.gsb is None)
    check("情报源标签存在", hasattr(win, "feed_label"))
    check("情报源关闭时提示", "已关闭" in win.feed_label.text(), win.feed_label.text())
    check("情报源关闭时无同步器", win.feed is None)

    # 2. 状态信号刷新界面
    win._on_gsb_status({"state": "ok", "last_sync": 1700000000, "checked": 5,
                        "hits": 1, "offline_hits": 2, "error": ""})
    app.processEvents()
    check("状态栏显示命中数", "命中 2" in win.gsb_label.text(), win.gsb_label.text())
    win._on_gsb_status({"state": "error", "error": "API Key 无效", "offline_hits": 2})
    app.processEvents()
    check("错误时提示失败", "失败" in win.gsb_label.text(), win.gsb_label.text())

    # 3. 导航收集
    win._on_gsb_status({"state": "disabled"})
    win.gsb = type("Fake", (), {"note_visit": lambda self, u: setattr(self, "seen", u),
                                "seen": ""})()
    from PySide6.QtCore import QUrl
    win._on_url_changed(win.current_view(), QUrl("https://github.com/zgs7157"))
    check("导航会把网址交给情报队列",
          getattr(win.gsb, "seen", "") == "https://github.com/zgs7157",
          str(getattr(win.gsb, "seen", "")))
    win.gsb = None

    # 4. 设置对话框
    dlg = SettingsDialog(ThreatDetector())
    from PySide6.QtWidgets import QTabWidget
    tabs = dlg.findChild(QTabWidget)
    names = [tabs.tabText(i) for i in range(tabs.count())]
    check("出现威胁情报页", "威胁情报" in names, str(names))
    check("有启用开关", hasattr(dlg, "cb_gsb"))
    check("有 API Key 输入", hasattr(dlg, "edit_key"))
    check("Key 以密码形式显示", dlg.edit_key.echoMode() == dlg.edit_key.EchoMode.Password)
    check("有代理输入", hasattr(dlg, "edit_gsb_proxy"))
    check("有同步间隔", dlg.spin_gsb_interval.value() == int(settings.GSB_INTERVAL_MINUTES))

    # 5. 保存落盘
    dlg.cb_gsb.setChecked(True)
    dlg.edit_key.setText("TEST_KEY_123")
    dlg.edit_gsb_proxy.setText("http://127.0.0.1:7897")
    dlg.spin_gsb_interval.setValue(45)
    dlg._save()
    with open(settings.USER_CONFIG_FILE, encoding="utf-8") as f:
        cfg = json.load(f)
    check("保存启用状态", cfg.get("enable_gsb") is True, str(cfg.get("enable_gsb")))
    check("保存 API Key", cfg.get("gsb_api_key") == "TEST_KEY_123")
    check("保存代理", cfg.get("gsb_proxy") == "http://127.0.0.1:7897")
    check("保存间隔", cfg.get("gsb_interval_minutes") == 45)
    check("内存配置同步", settings.ENABLE_GSB and settings.GSB_API_KEY == "TEST_KEY_123")

    # 6. 启用后能建出同步器（Key 是假的，只验证装配不发请求）
    settings.GSB_INTERVAL_MINUTES = 45
    win._setup_gsb()
    check("启用后创建同步器", win.gsb is not None)
    check("同步器带检测器", getattr(win.gsb, "detector", None) is win.detector)
    win.gsb.stop()

    # 收尾：还原内存配置，避免影响真实使用
    settings.ENABLE_GSB = False
    settings.GSB_API_KEY = ""
    win.close()

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    total = len(RESULTS)
    print(f"\n=== {passed}/{total} 通过 ===")
    for name, ok, detail in RESULTS:
        if not ok:
            print("  FAILED:", name, detail)
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
