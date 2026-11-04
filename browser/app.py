# -*- coding: utf-8 -*-
"""
SafeBrowse 浏览器主程序：多标签、导航拦截、下载检疫、心跳上报
"""
import json
import os
import time

from PySide6.QtCore import QUrl, QTimer
from PySide6.QtWidgets import (QLineEdit, QMainWindow, QMessageBox, QTabWidget,
                               QToolBar, QLabel, QVBoxLayout, QWidget, QPushButton)

from PySide6.QtWebEngineCore import (QWebEngineDownloadRequest, QWebEnginePage,
                                     QWebEngineProfile)
from PySide6.QtWebEngineWidgets import QWebEngineView

from browser import settings, ui
from browser.settings_dialog import SettingsDialog
from shield.detector import ThreatDetector
from shield import quarantine

FORCE_FRAGMENT = "#__safebrowse_force__"


class SafePage(QWebEnginePage):
    """安全页面：每次导航前调用威胁检测"""

    def __init__(self, profile, detector, window, parent=None):
        super().__init__(profile, parent)
        self._detector = detector
        self._window = window
        self._force_once = None      # 用户确认后放行一次的真实 URL
        self.last_result = None
        # 渲染进程异常终止时自动恢复，避免浏览器直接闪退
        self.renderProcessTerminated.connect(self._on_render_killed)

    def _on_render_killed(self, status, exit_code):
        self._window.on_render_killed(status, exit_code)

    def acceptNavigationRequest(self, url, _type, is_main_frame):
        url_str = url.toString()

        # 1) 用户点击"仍然访问"后的放行（仅一次）
        if self._force_once and url_str == self._force_once:
            self._force_once = None
            return super().acceptNavigationRequest(url, _type, is_main_frame)

        # 2) 警告页"仍然访问"按钮触发：URL 带强制标记 -> 解析真实地址并放行
        if FORCE_FRAGMENT in url_str:
            real = url_str.replace(FORCE_FRAGMENT, "")
            self._force_once = real
            QTimer.singleShot(0, lambda: self.load(QUrl(real)))
            return False

        # 3) 常规导航 -> 威胁检测
        result = self._detector.check_url(url_str)
        self.last_result = result

        if result.level >= 2:
            if is_main_frame:
                self._block_and_warn(url_str, result)
            return False   # 主/子框架一律阻止

        if result.level == 1 and is_main_frame:
            self._window.notify_suspicious(url_str, result)

        return super().acceptNavigationRequest(url, _type, is_main_frame)

    def _block_and_warn(self, url_str, result):
        self._window.on_blocked(url_str, result)
        html = ui.warning_page_html(url_str, result.domain, result.reason,
                                    result.category, result.score, "危险")
        # 关键：必须在当前导航请求处理完成后再切换页面。
        # 在 acceptNavigationRequest 内直接 setHtml 会让 QtWebEngine
        # 主进程死锁（卡住），随后被看门狗判为心跳超时而强杀（闪退）。
        QTimer.singleShot(0, lambda: self.setHtml(html, QUrl("safe-browse://blocked/")))


class SafeWebView(QWebEngineView):
    """带安全页面的视图；target=_blank 新窗口 -> 新标签页"""

    def __init__(self, detector, window, profile):
        super().__init__()
        self._window = window
        self.setPage(SafePage(profile, detector, window, self))

    def createWindow(self, wtype):
        return self._window.add_new_tab()

    def navigate_start(self):
        self.page().setHtml(ui.start_page_html(), QUrl("safe-browse://start/"))


class MainWindow(QMainWindow):

    def __init__(self):
        super().__init__()
        self.setWindowTitle("SafeBrowse - 沙箱防护浏览器")
        self.resize(1280, 820)
        self.detector = ThreatDetector()

        self._make_profile()
        self._build_ui()
        self._add_tab()          # 起始页
        self._update_tab_buttons()

        # 心跳上报（看门狗据此判断浏览器存活）
        self._write_browser_pid()
        self._heartbeat = QTimer(self)
        self._heartbeat.timeout.connect(self._write_heartbeat)
        self._heartbeat.start(2000)
        self._write_heartbeat()

        self._blocked_count = 0
        self._suspicious_count = 0

    # ---------------- 初始化 ----------------
    def _make_profile(self):
        os.makedirs(settings.PROFILE_DIR, exist_ok=True)
        self.profile = QWebEngineProfile("SafeBrowseProfile", self)
        self.profile.setCachePath(os.path.join(settings.PROFILE_DIR, "Cache"))
        self.profile.setPersistentStoragePath(
            os.path.join(settings.PROFILE_DIR, "Storage"))
        # 不持久化 Cookie：浏览不留痕，也更安全
        self.profile.setPersistentCookiesPolicy(
            QWebEngineProfile.PersistentCookiesPolicy.NoPersistentCookies)
        self.profile.downloadRequested.connect(self._on_download_requested)

    def _build_ui(self):
        # 工具栏
        tb = QToolBar("导航")
        tb.setMovable(False)
        self.addToolBar(tb)

        act_back = tb.addAction("◀")
        act_back.setToolTip("后退")
        act_back.triggered.connect(lambda: self.current_view().back())
        act_fwd = tb.addAction("▶")
        act_fwd.setToolTip("前进")
        act_fwd.triggered.connect(lambda: self.current_view().forward())
        act_rel = tb.addAction("↻")
        act_rel.setToolTip("刷新")
        act_rel.triggered.connect(lambda: self.current_view().reload())
        act_home = tb.addAction("⌂")
        act_home.setToolTip("起始页")
        act_home.triggered.connect(lambda: self.current_view().navigate_start())

        self.address = QLineEdit()
        self.address.setPlaceholderText("输入网址，按回车访问（危险站点将被自动拦截）")
        self.address.returnPressed.connect(self._navigate)
        tb.addWidget(self.address)

        act_new = tb.addAction("＋")
        act_new.setToolTip("新建标签页")
        act_new.triggered.connect(lambda: self._add_tab())

        act_reload_rules = tb.addAction("⟳规则")
        act_reload_rules.setToolTip("重新加载黑名单/白名单")
        act_reload_rules.triggered.connect(self._reload_rules)

        act_settings = tb.addAction("⚙设置")
        act_settings.setToolTip("设置：黑名单/白名单/阈值/开关")
        act_settings.triggered.connect(self._open_settings)

        # 安全状态指示
        self.shield_label = QLabel(" 安全 ")
        self.shield_label.setStyleSheet(
            "color:#ffffff;background:#2e9e63;border-radius:4px;padding:2px 8px;")
        tb.addWidget(self.shield_label)

        # 标签页
        self.tabs = QTabWidget()
        self.tabs.setTabsClosable(True)
        self.tabs.setDocumentMode(True)
        self.tabs.tabCloseRequested.connect(self.close_tab)
        self.tabs.currentChanged.connect(self._on_tab_changed)
        self.setCentralWidget(self.tabs)

        # 状态栏
        sb = self.statusBar()
        self.status_label = QLabel("SafeBrowse 防护已就绪")
        self.count_label = QLabel("拦截 0 · 可疑 0")
        sb.addWidget(self.status_label, 1)
        sb.addPermanentWidget(self.count_label)

    # ---------------- 标签页管理 ----------------
    def current_view(self) -> SafeWebView:
        return self.tabs.currentWidget()

    def add_new_tab(self):
        return self._add_tab()

    def _add_tab(self, url: QUrl = None) -> SafeWebView:
        view = SafeWebView(self.detector, self, self.profile)
        index = self.tabs.addTab(view, "新标签")
        self.tabs.setCurrentIndex(index)
        view.titleChanged.connect(lambda t, v=view: self._update_tab_title(v, t))
        view.urlChanged.connect(lambda u, v=view: self._on_url_changed(v, u))
        if url is not None and not url.isEmpty():
            view.load(url)
        else:
            view.navigate_start()
        self._update_tab_buttons()
        return view

    def close_tab(self, index):
        if self.tabs.count() <= 1:
            self._add_tab()          # 保留至少一个标签
        w = self.tabs.widget(index)
        self.tabs.removeTab(index)
        w.deleteLater()
        self._update_tab_buttons()

    def _update_tab_title(self, view, title):
        idx = self.tabs.indexOf(view)
        if idx >= 0:
            t = (title or "新标签").strip()[:18]
            self.tabs.setTabText(idx, t)

    def _update_tab_buttons(self):
        pass

    def _on_tab_changed(self, index):
        view = self.current_view()
        if view is None:
            return
        s = view.url().toString()
        if s.startswith("safe-browse://blocked/"):
            self.address.setText("访问已拦截")
            self._set_shield_state(2)
        elif s.startswith("safe-browse://start/"):
            self.address.clear()
            self._set_shield_state(0)
        else:
            self.address.setText(s)
            self._set_shield_state(self.detector.check_url(s).level)

    def _on_url_changed(self, view, url):
        if view is not self.tabs.currentWidget():
            return
        s = url.toString()
        if s.startswith("safe-browse://blocked/"):
            self.address.setText("访问已拦截")
            self._set_shield_state(2)
        elif s.startswith("safe-browse://start/"):
            self.address.clear()
            self._set_shield_state(0)
        else:
            self.address.setText(s)
            self._set_shield_state(self.detector.check_url(s).level)

    # ---------------- 导航 ----------------
    def _navigate(self):
        text = self.address.text().strip()
        if not text:
            return
        if "://" not in text:
            text = "https://" + text
        self.current_view().load(QUrl(text))

    def _reload_rules(self):
        self.detector.reload()
        self.statusBar().showMessage("黑名单/白名单已重新加载", 3000)

    def _open_settings(self):
        dlg = SettingsDialog(self.detector, self)
        if dlg.exec():
            self.statusBar().showMessage(
                "设置已保存：规则已热加载，阈值/开关立即生效", 5000)

    # ---------------- 安全状态展示 ----------------
    def _set_shield_state(self, level):
        if level >= 2:
            self.shield_label.setText(" 已拦截 ")
            self.shield_label.setStyleSheet(
                "color:#ffffff;background:#d03b3b;border-radius:4px;padding:2px 8px;")
        elif level == 1:
            self.shield_label.setText(" 可疑 ")
            self.shield_label.setStyleSheet(
                "color:#000000;background:#e8b53a;border-radius:4px;padding:2px 8px;")
        else:
            self.shield_label.setText(" 安全 ")
            self.shield_label.setStyleSheet(
                "color:#ffffff;background:#2e9e63;border-radius:4px;padding:2px 8px;")

    def notify_suspicious(self, url_str, result):
        self._suspicious_count += 1
        self._set_shield_state(1)
        self.status_label.setText(f"可疑站点：{result.domain}（{result.reason}）")
        self._update_counts()

    def on_blocked(self, url_str, result):
        self._blocked_count += 1
        self._set_shield_state(2)
        self.status_label.setText(f"已拦截危险访问：{result.domain}")
        self._update_counts()
        self._log_blocked(url_str, result)

    def on_render_killed(self, status, exit_code):
        """渲染进程异常终止：提示并自动恢复，避免整个浏览器闪退"""
        self._set_shield_state(1)
        self.status_label.setText(
            f"网页渲染进程异常终止（状态码 {status}），正在自动恢复…")
        QTimer.singleShot(1200, lambda: self.current_view().reload())

    def _log_blocked(self, url_str, result):
        try:
            os.makedirs(settings.INCIDENT_DIR, exist_ok=True)
            with open(os.path.join(settings.INCIDENT_DIR, "blocked.log.jsonl"),
                      "a", encoding="utf-8") as f:
                f.write(json.dumps({
                    "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "url": url_str, "domain": result.domain,
                    "reason": result.reason, "category": result.category,
                    "score": result.score,
                }, ensure_ascii=False) + "\n")
        except OSError:
            pass

    def _update_counts(self):
        self.count_label.setText(
            f"拦截 {self._blocked_count} · 可疑 {self._suspicious_count}")

    # ---------------- 下载检疫 ----------------
    def _on_download_requested(self, download):
        url = download.url().toString()
        name = download.suggestedFileName() or "download"
        action, reason = self.detector.check_download(url, name)

        if action == "block":
            download.cancel()
            self.status_label.setText(f"已阻止下载：{name}")
            QMessageBox.warning(self, "下载被拦截",
                                f"{reason}\n\n来源：{url}")
            return

        os.makedirs(settings.QUARANTINE_DIR, exist_ok=True)
        download.setDownloadDirectory(settings.QUARANTINE_DIR)
        download.setDownloadFileName(name)
        download.accept()
        self.status_label.setText(f"文件已进入隔离区扫描：{name}")
        download.stateChanged.connect(
            lambda st, d=download: self._on_download_state(d, st))

    def _on_download_state(self, download, state):
        try:
            if state == QWebEngineDownloadRequest.DownloadState.DownloadCompleted:
                path = download.path()
                action, target = quarantine.quarantine_file(path)
                if action == "blocked":
                    self._blocked_count += 1
                    self._update_counts()
                    QMessageBox.warning(
                        self, "检疫结果：已封锁",
                        f"文件含威胁特征，已封锁在隔离区：\n{target}\n\n"
                        f"（文件已加 .blocked 后缀并设为只读）")
                else:
                    QMessageBox.information(
                        self, "检疫结果：放行",
                        f"扫描未见明显威胁，已放行到：\n{target}")
        except Exception as e:  # noqa: BLE001
            self.status_label.setText(f"下载检疫异常：{e}")

    # ---------------- 心跳 / 退出 ----------------
    def _write_browser_pid(self):
        try:
            os.makedirs(settings.LOG_DIR, exist_ok=True)
            with open(settings.BROWSER_PID_FILE, "w", encoding="utf-8") as f:
                json.dump({"pid": os.getpid()}, f)
        except OSError:
            pass

    def _write_heartbeat(self):
        try:
            os.makedirs(settings.LOG_DIR, exist_ok=True)
            with open(settings.HEARTBEAT_FILE, "w", encoding="utf-8") as f:
                json.dump({"pid": os.getpid(), "ts": time.time()}, f)
        except OSError:
            pass

    def closeEvent(self, event):
        # 正常退出标记：看门狗据此结束自己，而不是触发应急
        try:
            os.makedirs(settings.LOG_DIR, exist_ok=True)
            with open(settings.SHUTDOWN_FILE, "w", encoding="utf-8") as f:
                f.write(time.strftime("%Y-%m-%d %H:%M:%S"))
            if os.path.exists(settings.HEARTBEAT_FILE):
                os.remove(settings.HEARTBEAT_FILE)
        except OSError:
            pass
        event.accept()
