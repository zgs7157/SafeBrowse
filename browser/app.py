# -*- coding: utf-8 -*-
"""
SafeBrowse 浏览器主程序：多标签、导航拦截、下载检疫、心跳上报
"""
import json
import os
import threading
import time

from PySide6.QtCore import QUrl, QTimer, Qt, Signal
from PySide6.QtGui import QImage, QDesktopServices
from PySide6.QtWidgets import (QApplication, QLineEdit, QMainWindow, QMessageBox,
                               QTabWidget, QToolBar, QLabel, QVBoxLayout, QWidget,
                               QPushButton, QMenu, QDialog)

from PySide6.QtWebEngineCore import (QWebEngineDownloadRequest, QWebEnginePage,
                                     QWebEngineProfile, QWebEngineScript,
                                     QWebEngineSettings)
from PySide6.QtWebEngineWidgets import QWebEngineView

from browser import (adblock, extensions, netdisk, network_status, settings,
                    store_inject, ui, userscripts, video_fallback, wv2)
from browser.extension_dialog import VERDICT_STYLE, ExtensionDialog
from browser.netdisk_dialog import NetDiskDialog
from browser.settings_dialog import SettingsDialog
from browser.userscript_dialog import UserScriptDialog
from shield.detector import ThreatDetector, ThreatResult
from shield import (dnsguard, feeds, gsb_sync, quarantine, rules, safebrowsing,
                    vision_guard)

FORCE_FRAGMENT = "#__safebrowse_force__"

# 渲染内核：Edge WebView2（自带 H.264/AAC）优先，不可用时回退 QtWebEngine
USE_WV2 = wv2.available()

# 商店注入器 → 宿主：把页面上的待办队列读空（读完即清，避免重复导入）
# DOM 节点是主通道（跨 JS 世界共享），window 变量作兼容备用
_STORE_DRAIN_JS = (
    "(function(){"
    "var out=[];"
    "var n=document.getElementById('__sbx_store_q');"
    "if(n){try{out=out.concat(JSON.parse(n.getAttribute('data-q')||'[]')||[]);}"
    "catch(e){}n.setAttribute('data-q','[]');}"
    "var q=window.__sbx_store_queue||[];"
    "if(q.length){out=out.concat(q.splice(0,q.length));}"
    "return JSON.stringify(out.slice(0,5));"
    "})()")

# 「流畅优先」档位注入的 CSS：压制动画、过渡、模糊（视频播放不受影响）
PERF_SMOOTH_CSS = """
*, *::before, *::after {
  animation: none !important;
  transition: none !important;
  backdrop-filter: none !important;
  -webkit-backdrop-filter: none !important;
}
html, body { scroll-behavior: auto !important; }
""".strip()

# 结构指纹：主文档可见文字长度 + 内嵌 iframe 地址（识别空壳跳板页）
_STRUCT_JS = r"""
(function(){try{
  var t = document.body ? (document.body.innerText || '') : '';
  var f = [], l = document.querySelectorAll('iframe');
  for (var i = 0; i < l.length && f.length < 8; i++) { if (l[i].src) f.push(l[i].src); }
  // v1.6.5：blob: 内存文档识别（没有域名可查的那种页面）
  var b = (location.protocol === 'blob:') ? 1 : 0;
  var bf = 0, m = document.querySelectorAll('iframe[src^="blob:"],embed[src^="blob:"],object[data^="blob:"]');
  bf = m.length;
  var bl = [], mp4 = document.querySelectorAll('video[src^="blob:"], source[src^="blob:"]');
  for (var k = 0; k < mp4.length && bl.length < 4; k++) bl.push(mp4[k].src.slice(0, 200));
  // v1.6.7：视口内大图数量（图片墙靠它与局部裸色块配合判定）
  var vw = window.innerWidth || 1280, vh = window.innerHeight || 720;
  var im = document.querySelectorAll('img, canvas');
  var big = 0;
  for (var q = 0; q < im.length && big < 40; q++) {
    var el = im[q];
    var rc = el.getBoundingClientRect ? el.getBoundingClientRect() : null;
    if (!rc) continue;
    if (rc.width < 80 || rc.height < 60) continue;
    if (rc.bottom < 0 || rc.top > vh || rc.right < 0 || rc.left > vw) continue;
    if (rc.width * rc.height >= vw * vh * 0.03) big++;
  }
  return JSON.stringify({n: t.length, f: f, b: b, bf: bf, bl: bl, i: big});
}catch(e){ return '{}'; }})()
""".strip()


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

        # 2) 起始页上的本机功能入口（safe-browse://userscripts/ 等）-> 交回窗口处理
        if url_str.startswith("safe-browse://") and self._window.handle_pseudo_nav(url_str):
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
        # 内容类（色情/赌博域名库、内容管控永久封杀）命中：走封禁页，不给「仍然访问」
        if result.category in ("adult", "gamble", "live", "dns", "blob"):
            html = ui.banned_page_html(url_str, result.domain, result.reason,
                                       kind=result.category)
        else:
            html = ui.warning_page_html(url_str, result.domain, result.reason,
                                        result.category, result.score, "危险")
        # 关键：必须在当前导航请求处理完成后再切换页面。
        # 在 acceptNavigationRequest 内直接 setHtml 会让 QtWebEngine
        # 主进程死锁（卡住），随后被看门狗判为心跳超时而强杀（闪退）。
        QTimer.singleShot(0, lambda: self.setHtml(html, QUrl("safe-browse://blocked/")))


class QtSafeView(QWebEngineView):
    """带安全页面的视图；target=_blank 新窗口 -> 新标签页（QtWebEngine 回退内核）"""

    def __init__(self, detector, window, profile):
        super().__init__()
        self._window = window
        self.setPage(SafePage(profile, detector, window, self))

    def createWindow(self, wtype):
        return self._window.add_new_tab()

    def navigate_start(self):
        self.page().setHtml(ui.start_page_html(settings.SEARCH_URL),
                            QUrl("safe-browse://start/"))

    def contextMenuEvent(self, event):
        # 先把开发者工具页挂上，「检查元素」才能落到 DevTools 窗口
        self._window.ensure_devtools(self)

        req = self.lastContextMenuRequest()
        link = req.linkUrl() if req is not None else QUrl()
        has_link = link is not None and not link.isEmpty()
        target = link if has_link else self.url()
        page = self.page()
        hist = page.history()

        menu = QMenu(self)

        a_back = menu.addAction("后退")
        a_back.setEnabled(hist.canGoBack())
        a_back.triggered.connect(lambda *_: page.triggerAction(QWebEnginePage.Back))

        a_fwd = menu.addAction("前进")
        a_fwd.setEnabled(hist.canGoForward())
        a_fwd.triggered.connect(lambda *_: page.triggerAction(QWebEnginePage.Forward))

        a_reload = menu.addAction("刷新")
        a_reload.triggered.connect(lambda *_: page.triggerAction(QWebEnginePage.Reload))

        menu.addSeparator()

        if has_link:
            a_copy = menu.addAction("复制链接地址")
            a_copy.triggered.connect(
                lambda *_: page.triggerAction(QWebEnginePage.CopyLinkToClipboard))

        a_open = menu.addAction("在外部浏览器打开")
        a_open.setEnabled(target is not None and not target.isEmpty())
        a_open.triggered.connect(lambda *_: QDesktopServices.openUrl(target))

        menu.addSeparator()

        a_inspect = menu.addAction("检查元素")
        a_inspect.triggered.connect(
            lambda *_: (self._window.open_devtools(self),
                        page.triggerAction(QWebEnginePage.InspectElement)))
        a_dev = menu.addAction("开发者工具")
        a_dev.triggered.connect(lambda *_: self._window.open_devtools(self))

        menu.exec(event.globalPos())


class Wv2SafeView(wv2.Wv2View):
    """WebView2 内核的安全视图：导航拦截 + 自绘右键菜单 + 下载检疫。

    与 QtSafeView 行为对齐：命中威胁改跳警告页/封禁页，「仍然访问」走
    FORCE_FRAGMENT 一次性放行；新窗口一律新开标签页。
    """

    def __init__(self, detector, window, profile=None):
        super().__init__()
        self._detector = detector
        self._window = window
        self._force_once = None
        self.last_result = None
        self.set_blocker(self._guard_navigation)
        self.set_resource_filter(self._allow_resource)
        self.newWindowRequested.connect(self._on_new_window_req)
        self.downloadRequested.connect(self._window._on_wv2_download)
        self.rendererFailed.connect(
            lambda kind, code: self._window.on_render_killed(kind, code))
        self.contextMenuRequested.connect(self._show_context_menu)
        self.add_init_script(wv2.CONTEXT_MENU_JS, at_document_ready=False)

    # ---------- 威胁拦截 ----------
    def _on_new_window_req(self, url_str):
        """页面要求开新窗口（target=_blank / window.open）：把目标地址交给新标签页，
        以前这里不带地址，新标签页只会停在起始页，看着像「点了打不开」。

        广告弹窗（v1.8.6）：目标是广告域名 / 带推广参数的弹窗，直接掐掉，
        不占一个标签页给人添麻烦。
        """
        target = (url_str or "").strip()
        if target and not target.lower().startswith(("javascript:", "about:blank")):
            if adblock.enabled() and adblock.engine().popup_should_block(target):
                adblock.engine().note_popup()
                try:
                    self._window.note_ad_blocked(1, popup=True)
                except Exception:  # noqa: BLE001
                    pass
                return
            self._window.add_new_tab(target)
        else:
            self._window.add_new_tab()

    def _guard_navigation(self, url_str):
        """返回 (blocked, html, pseudo_url)。"""
        if self._force_once and url_str.startswith(self._force_once):
            self._force_once = None
            return False, "", ""

        if FORCE_FRAGMENT in url_str:
            real = url_str.replace(FORCE_FRAGMENT, "")
            self._force_once = real
            QTimer.singleShot(0, lambda: self.load(QUrl(real)))
            return True, "", ""

        # 起始页上的本机功能入口：取消导航，交给窗口开对应对话框
        if url_str.startswith("safe-browse://") and self._window.handle_pseudo_nav(url_str):
            return True, "", ""

        result = self._detector.check_url(url_str)
        self.last_result = result
        if result.level >= 2:
            self._window.on_blocked(url_str, result)
            if result.category in ("adult", "gamble", "live", "dns", "blob"):
                html = ui.banned_page_html(url_str, result.domain, result.reason,
                                           kind=result.category)
            else:
                html = ui.warning_page_html(url_str, result.domain, result.reason,
                                            result.category, result.score, "危险")
            return True, html, "safe-browse://blocked/"
        if result.level == 1:
            self._window.notify_suspicious(url_str, result)
        return False, "", ""

    def _allow_resource(self, url, is_main):
        """子资源过滤：内置广告/追踪拦截引擎（v1.8.6）。

        命中规则直接回 403，请求根本不会发出去 —— 广告脚本拿不到响应，
        不会自己补位，也不会把统计打上去。主文档不走这里，交给导航拦截。
        """
        if is_main or not adblock.enabled():
            return True
        if not adblock.engine().should_block(url):
            return True
        adblock.engine().note_block(url)
        try:
            self._window.note_ad_blocked()
        except Exception:  # noqa: BLE001
            pass
        return False

    # ---------- 右键菜单 ----------
    def _show_context_menu(self, pos, link):
        menu = QMenu(self)
        a_back = menu.addAction("后退")
        a_back.setEnabled(self.can_back())
        a_back.triggered.connect(lambda *_: self.back())

        a_fwd = menu.addAction("前进")
        a_fwd.setEnabled(self.can_forward())
        a_fwd.triggered.connect(lambda *_: self.forward())

        a_reload = menu.addAction("刷新")
        a_reload.triggered.connect(lambda *_: self.reload())

        menu.addSeparator()

        if link:
            a_copy = menu.addAction("复制链接地址")
            a_copy.triggered.connect(
                lambda *_: QApplication.clipboard().setText(link))
            a_open = menu.addAction("在外部浏览器打开")
            a_open.triggered.connect(
                lambda *_: QDesktopServices.openUrl(QUrl(link)))

        menu.addSeparator()
        a_dev = menu.addAction("开发者工具")
        a_dev.triggered.connect(lambda *_: self.open_devtools())
        menu.exec(pos)

    # ---------- 其它 ----------
    def navigate_start(self):
        self.setHtml(ui.start_page_html(settings.SEARCH_URL),
                     QUrl("safe-browse://start/"))

    def contextMenuEvent(self, event):
        # 右键由页面脚本 postMessage 回来触发，这里不重复处理
        event.ignore()


SafeWebView = Wv2SafeView if USE_WV2 else QtSafeView


class MainWindow(QMainWindow):

    # 情报同步在后台线程跑，用信号把结果送回主线程再动界面
    gsb_status_signal = Signal(dict)
    gsb_hit_signal = Signal(str, str, object)
    feed_status_signal = Signal(dict)
    content_status_signal = Signal(dict)
    dns_result_signal = Signal(str, dict)   # DNS 核验结果（v1.6.5）
    store_dl_signal = Signal(str, str, str, str)  # 商店下载：id, 名称, 路径, 错误（v1.6.6）

    def __init__(self):
        super().__init__()
        self.setWindowTitle("SafeBrowse - 沙箱防护浏览器")
        # 初始尺寸按可用屏幕折算（resize 收逻辑像素，屏幕高 DPI 时可用区可能是物理像素，
        # 不折算会把窗口撑出屏幕，底部状态栏整条被裁掉看不见）
        self.resize(1280, 820)
        try:
            scr = QApplication.primaryScreen()
            avail = scr.availableGeometry()
            dpr = float(scr.devicePixelRatio() or 1.0)
            # 预留窗口边框（左右约 16px）与标题栏（约 40px），都用物理像素
            max_w = int((avail.width() - 16) / dpr)
            max_h = int((avail.height() - 40) / dpr)
            win_w = max(min(1280, max_w), 900)
            win_h = max(min(820, max_h), 560)
            self.resize(win_w, win_h)
            self.move(max(0, int(avail.width() / dpr - win_w) // 2),
                      max(0, int(avail.height() / dpr - win_h - 32) // 2))
        except Exception:  # noqa: BLE001
            pass
        self.detector = ThreatDetector()
        self.gsb = None          # Google Safe Browsing 同步器（未启用时为 None）
        self.feed = None         # 免费情报源同步器
        self.content = None      # 内容域名库（色情站整表）同步器
        self.vision = None       # 画面守卫独立进程客户端（未启用时为 None）
        self._vision_timer = None
        self._vision_text = {}   # id(view) -> 上一轮取到的页面文字
        self._vision_struct = {}  # id(view) -> (可见文字长度, [iframe 地址]) 识别空壳跳板页
        self._vision_banned = set()   # 已被内容管控封杀的域名（避免重复上报）
        self._dns_last = {}           # host -> 最近一次 DNS 核验结果（v1.6.5）
        self._vision_ignored = set()  # 受保护平台命中但已忽略的域名（避免刷日志）
        self._vision_thumb = {}       # id(view) -> (rgb, w, h) 上一轮抓帧缓存
        self._store_busy = set()      # 正在下载的商店扩展 id（v1.6.6）
        self._store_polling = False   # 队列轮询是否在飞行中

        # 开发者工具弹窗（懒创建，复用同一个 devtools page）
        self._devtools_dlg = None
        self._devtools_view = None

        # cookieStore 累积：domain -> [QNetworkCookie]，供网盘提取扩展读取当前域会话
        self._cookie_jar = {}

        # 网络加载状态（按标签页记录计时，用 id(view) 作键避免持有对象）
        self._net_state = {}
        self._net_current = {"state": network_status.STATE_IDLE,
                             "elapsed": 0.0, "stalled": 0.0, "percent": 0}

        self._make_profile()
        self._build_ui()
        self._userscript_js = ""
        self._apply_userscripts()         # 启用的 .user.js -> document-start 注入代码
        self._setup_extension_scripts()   # 启用中的扩展 -> profile 常驻注入脚本
        self._setup_perf_script()         # 流畅优先档位的 CSS 注入
        self._add_tab()          # 起始页
        self._update_tab_buttons()

        # 每秒检查一次加载是否偏慢/卡住
        self._net_timer = QTimer(self)
        self._net_timer.timeout.connect(self._check_network)
        self._net_timer.start(1000)

        # 心跳上报（看门狗据此判断浏览器存活）
        self._write_browser_pid()
        self._heartbeat = QTimer(self)
        self._heartbeat.timeout.connect(self._write_heartbeat)
        self._heartbeat.start(2000)
        self._write_heartbeat()

        # Edge 商店「下载并导入」：注入脚本把 id 丢进页面全局队列，这里定时取
        self.store_dl_signal.connect(self._on_store_downloaded)
        self._store_timer = QTimer(self)
        self._store_timer.timeout.connect(self._store_poll)
        self._store_timer.start(700)

        self._blocked_count = 0
        self._suspicious_count = 0
        self._ad_blocked = 0          # 内置广告拦截引擎拦下的请求数
        self._ad_shown = 0
        self._vf_tick = 0

        # 广告规则包一百多万行，先在后台线程读进来，别卡住首屏
        if adblock.enabled():
            threading.Thread(target=adblock.engine, daemon=True).start()

        # Google 情报：信号回主线程 + 按配置启动同步
        self.gsb_status_signal.connect(self._apply_gsb_status)
        self.gsb_hit_signal.connect(self._apply_gsb_hit)
        self.feed_status_signal.connect(self._apply_feed_status)
        self.content_status_signal.connect(self._apply_content_status)
        self.dns_result_signal.connect(self._on_dns_result)
        self._setup_gsb()
        self._setup_feed()
        self._setup_content_db()
        self._setup_live_guard()
        self._setup_page_watch()

    # ---------------- 初始化 ----------------
    def _make_profile(self):
        os.makedirs(settings.PROFILE_DIR, exist_ok=True)
        if USE_WV2:
            # WebView2 用自有用户数据目录（见 browser/wv2.py），不再建 Qt profile
            self.profile = None
            return
        self.profile = QWebEngineProfile("SafeBrowseProfile", self)
        self.profile.setCachePath(os.path.join(settings.PROFILE_DIR, "Cache"))
        self.profile.setPersistentStoragePath(
            os.path.join(settings.PROFILE_DIR, "Storage"))
        # 不持久化 Cookie：浏览不留痕，也更安全
        self.profile.setPersistentCookiesPolicy(
            QWebEngineProfile.PersistentCookiesPolicy.NoPersistentCookies)
        self.profile.downloadRequested.connect(self._on_download_requested)
        # 累积当前会话 cookie，供网盘提取扩展读取（仅本机，不外传）
        try:
            self.profile.cookieStore().cookieAdded.connect(self._on_cookie_added)
        except Exception:  # noqa: BLE001
            pass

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
        # 封顶：否则地址栏会吃掉全部余量，把右侧「规则/设置/扩展」挤进溢出菜单
        self.address.setMaximumWidth(760)
        self.address.setMinimumWidth(140)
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

        act_ext = tb.addAction("扩展")
        act_ext.setToolTip("扩展库：广告拦截 / 深色模式 / 护眼 / 阅读模式 / 截图 / 划词翻译")
        act_ext.triggered.connect(self._open_extensions)

        act_us = tb.addAction("脚本")
        act_us.setToolTip("用户脚本（油猴兼容）：导入 .user.js，自己按 @match 注入，不用装扩展")
        act_us.triggered.connect(self._open_userscripts)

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

        # 网络状态指示（点击给建议，像 QQ 浏览器的弱网提示）
        self.net_label = QLabel("网络正常")
        self.net_label.setStyleSheet("color:#2e9e63;padding:2px 8px;font-weight:600;")
        self.net_label.setToolTip("点一下查看网络建议")
        self.net_label.setCursor(Qt.PointingHandCursor)
        self.net_label.mousePressEvent = lambda _e: self._show_network_hint()
        sb.addPermanentWidget(self.net_label)

        # 内容管控状态（点击立即抽查一次画面）
        self.live_label = QLabel("直播监控 关")
        self.live_label.setStyleSheet("color:#8a949e;padding:2px 8px;")
        self.live_label.setToolTip("内容管控：色情/赌博直播自动封杀")
        self.live_label.setCursor(Qt.PointingHandCursor)
        self.live_label.mousePressEvent = lambda _e: self._show_vision_diag()
        sb.addPermanentWidget(self.live_label)

        # 情报源状态（点击手动更新）
        self.feed_label = QLabel("情报源 未同步")
        self.feed_label.setStyleSheet("color:#8a949e;padding:2px 8px;")
        self.feed_label.setToolTip("点一下立即更新免费情报源（钓鱼/恶意域名台账）")
        self.feed_label.setCursor(Qt.PointingHandCursor)
        self.feed_label.mousePressEvent = lambda _e: self._feed_sync_now()
        sb.addPermanentWidget(self.feed_label)

        self.content_label = QLabel("内容库 未加载")
        self.content_label.setStyleSheet("color:#8a949e;padding:2px 8px;")
        self.content_label.setToolTip("内容域名库：色情/赌博站点整表，见则封杀")
        self.content_label.setCursor(Qt.PointingHandCursor)
        self.content_label.mousePressEvent = lambda _e: self._content_sync_now()
        sb.addPermanentWidget(self.content_label)

        # Google 情报状态（点击手动同步）
        self.gsb_label = QLabel("Google 情报 未启用")
        self.gsb_label.setStyleSheet("color:#8a949e;padding:2px 8px;")
        self.gsb_label.setToolTip("点一下立即同步 Google Safe Browsing 情报")
        self.gsb_label.setCursor(Qt.PointingHandCursor)
        self.gsb_label.mousePressEvent = lambda _e: self._gsb_sync_now()
        sb.addPermanentWidget(self.gsb_label)

    # ---------------- 标签页管理 ----------------
    def current_view(self) -> SafeWebView:
        return self.tabs.currentWidget()

    # ---------------- 开发者工具 ----------------
    def ensure_devtools(self, view):
        """把视图页面挂到复用的 DevTools page（不弹窗，供「检查元素」用）"""
        if view is None or USE_WV2:
            return
        if self._devtools_dlg is None:
            dlg = QDialog(self)
            dlg.setWindowTitle("开发者工具")
            dlg.resize(1100, 720)
            lay = QVBoxLayout(dlg)
            lay.setContentsMargins(0, 0, 0, 0)
            dv = QWebEngineView()
            lay.addWidget(dv)
            self._devtools_dlg = dlg
            self._devtools_view = dv
        view.page().setDevToolsPage(self._devtools_view.page())

    def open_devtools(self, view):
        """打开 DevTools 弹窗并绑定到指定视图"""
        if USE_WV2:
            try:
                view.open_devtools()
            except Exception:  # noqa: BLE001
                pass
            return
        self.ensure_devtools(view)
        host = view.url().host() or "about:blank"
        self._devtools_dlg.setWindowTitle(f"开发者工具 - {host}")
        self._devtools_dlg.show()
        self._devtools_dlg.raise_()
        self._devtools_dlg.activateWindow()

    def add_new_tab(self, url=None):
        if isinstance(url, str):
            u = QUrl(url.strip())
            return self._add_tab(u if not u.isEmpty() else None)
        if isinstance(url, QUrl):
            return self._add_tab(url)
        return self._add_tab()

    def _add_tab(self, url: QUrl = None) -> SafeWebView:
        view = SafeWebView(self.detector, self, self.profile)
        if USE_WV2:
            self._apply_init_scripts(view)
        index = self.tabs.addTab(view, "新标签")
        self.tabs.setCurrentIndex(index)
        view.titleChanged.connect(lambda t, v=view: self._update_tab_title(v, t))
        view.urlChanged.connect(lambda u, v=view: self._on_url_changed(v, u))
        self._wire_network_status(view)
        if url is not None and not url.isEmpty():
            view.load(url)
        elif settings.START_PAGE_MODE == "url" and settings.START_PAGE_URL:
            view.load(QUrl(settings.START_PAGE_URL))
        else:
            view.navigate_start()
        self._apply_view_prefs(view)
        self._update_tab_buttons()
        if USE_WV2:
            QTimer.singleShot(0, self._sync_wv2_extensions)
        return view

    def close_tab(self, index):
        if self.tabs.count() <= 1:
            self._add_tab()          # 保留至少一个标签
        w = self.tabs.widget(index)
        self.tabs.removeTab(index)
        if hasattr(w, "dispose"):
            try:
                w.dispose()
            except Exception:  # noqa: BLE001
                pass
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
        # DevTools 跟随当前标签页重新绑定
        self.ensure_devtools(view)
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

    # ---------------- DNS 核验（v1.6.5） ----------------
    def _prime_dns(self, url_str):
        """后台解析一次目标域名（不阻塞导航），结果通过信号回主线程"""
        if not getattr(settings, "ENABLE_DNS_GUARD", True):
            return
        try:
            host = (rules.extract_domain(url_str) or "").lower()
        except Exception:  # noqa: BLE001
            return
        if not host or "." not in host or dnsguard.is_ip_literal(host):
            return
        dnsguard.prime(host, lambda res, h=host: self.dns_result_signal.emit(h, res or {}))

    def _on_dns_result(self, host, res):
        """解析结果回到主线程：命中污染 IP 且当前页正是该域名 -> 立即封"""
        self._dns_last[host] = res
        if not res.get("poison"):
            return
        view = self.tabs.currentWidget()
        if view is None:
            return
        cur = (rules.extract_domain(view.url().toString()) or "").lower()
        if not cur:
            return
        if not (cur == host or cur.endswith("." + host) or host.endswith("." + cur)):
            return
        self._ban_dns_site(view, host, res)

    def _ban_dns_site(self, view, host, res):
        """换皮域名：解析到已封杀站点用过的 IP"""
        ips = res.get("poison") or []
        reason = (f"DNS 核验命中：该域名解析到已封杀站点用过的 IP（{'、'.join(ips[:3])}），"
                  f"判定为换皮域名")
        reg = rules.registrable_domain(host) or host
        # 受保护平台不因为 IP 连坐被整站封掉
        for p in getattr(settings, "LIVE_BAN_PROTECTED", ()):
            if reg == p or reg.endswith("." + p):
                self.status_label.setText(f"DNS 核验：{reg} 属受保护平台，已忽略")
                return
        for d in (host, reg):
            if d:
                self._vision_banned.add(d)
        try:
            self.detector.ban_domain(reg, "DNS 核验封杀", reason)
        except Exception:  # noqa: BLE001
            pass
        self._blocked_count += 1
        self._update_counts()
        self._set_shield_state(2)
        self.status_label.setText(f"DNS 核验封杀：{reg}")
        html = ui.banned_page_html(view.url().toString(), reg, reason, ips[:3], 0.0,
                                   kind="dns")
        QTimer.singleShot(0, lambda v=view: v.setHtml(
            html, QUrl("safe-browse://blocked/")))
        self._log_live(view.url().toString(), host,
                       {"reason": reason, "category": "dns", "hits": ips[:3], "skin": 0})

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
            self._prime_dns(s)
            if self.gsb:
                self.gsb.note_visit(s)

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
            self._apply_browser_prefs()
            self._setup_gsb()
            self._setup_feed()
            self._setup_content_db()
            self._setup_live_guard()
            self.statusBar().showMessage(
                "设置已保存：规则已热加载，阈值/开关/浏览偏好立即生效", 5000)

    # ---------------- 免费威胁情报源 ----------------
    def _setup_feed(self):
        """按当前配置创建/重建情报源同步器"""
        if self.feed:
            try:
                self.feed.stop()
            except Exception:  # noqa: BLE001
                pass
            self.feed = None
        if not settings.ENABLE_FEED:
            self.feed_label.setText("情报源 已关闭")
            self.feed_label.setStyleSheet("color:#8a949e;padding:2px 8px;")
            return
        self.feed = feeds.FeedSync(
            interval_hours=settings.FEED_INTERVAL_HOURS,
            timeout=settings.FEED_TIMEOUT,
            on_status=self._on_feed_status,
            hits_file=settings.FEED_HITS_FILE)
        # 启动时先按磁盘上已有快照显示条数
        n = self.detector.feed_count
        self._apply_feed_status({"state": "idle", "domains": n, "last_sync": 0,
                                 "sources": [], "error": ""})
        self.feed.start()

    def _on_feed_status(self, status: dict):
        self.feed_status_signal.emit(dict(status))

    def _apply_feed_status(self, status: dict):
        if not hasattr(self, "feed_label"):
            return
        state = status.get("state")
        self.feed_label.setText(feeds.status_text(status))
        color = {"ok": "#2e9e63", "error": "#c0392b",
                 "syncing": "#2f6fd0"}.get(state, "#8a949e")
        self.feed_label.setStyleSheet(f"color:{color};padding:2px 8px;")
        if state == "ok":
            # 快照换了就热加载，立刻用新名单拦截
            try:
                self.detector.reload()
            except Exception:  # noqa: BLE001
                pass
            src = "、".join(status.get("sources") or [])
            self.feed_label.setToolTip(
                f"已更新：{status.get('domains', 0):,} 条\n{src}\n点一下立即更新")
        elif state == "error":
            self.feed_label.setToolTip(
                f"更新失败：{status.get('error') or ''}\n点一下重试")
        else:
            self.feed_label.setToolTip(
                f"本地已有 {status.get('domains', 0):,} 条\n点一下立即更新")

    def _feed_sync_now(self):
        if not self.feed:
            QMessageBox.information(
                self, "情报源已关闭",
                "请到 设置 → 威胁情报 勾选「启用免费威胁情报源」。\n\n"
                "这个功能不需要任何账号或 Key，直接下载公开的钓鱼/恶意域名台账。")
            return
        self.feed.sync_now(blocking=False)
        self.statusBar().showMessage("正在更新威胁情报源…", 3000)

    # ---------------- 内容域名库（色情 / 赌博 站点） ----------------
    def _setup_content_db(self):
        """按当前配置创建/重建内容域名库同步器"""
        if self.content:
            try:
                self.content.stop()
            except Exception:  # noqa: BLE001
                pass
            self.content = None
        if not settings.ENABLE_CONTENT_DB:
            self.content_label.setText("内容库 已关闭")
            self.content_label.setStyleSheet("color:#8a949e;padding:2px 8px;")
            self.content_label.setToolTip("已关闭：设置 → 内容管控 可开启")
            return
        self.content = feeds.FeedSync(
            sources=feeds.ADULT_SOURCES,
            interval_hours=settings.CONTENT_DB_INTERVAL_HOURS,
            timeout=settings.CONTENT_DB_TIMEOUT,
            on_status=self._on_content_status,
            hits_file=settings.ADULT_HITS_FILE,
            parser=feeds.parse_adult_text,
            label="色情库",
            max_domains=900000)
        self._apply_content_status({"state": "idle",
                                    "domains": self.detector.adult_count,
                                    "last_sync": 0, "sources": [], "error": ""})
        self.content.start()

    def _on_content_status(self, status: dict):
        self.content_status_signal.emit(dict(status))

    def _apply_content_status(self, status: dict):
        if not hasattr(self, "content_label"):
            return
        state = status.get("state")
        n = status.get("domains", 0) or 0
        adult = self.detector.adult_count
        gamble = self.detector.gamble_count
        if state == "syncing":
            self.content_label.setText(
                f"内容库 {adult / 10000:.1f} 万 ↻" if adult >= 10000
                else "内容库 更新中…")
            color = "#2f6fd0"
        elif state == "error" and not adult:
            self.content_label.setText("内容库 更新失败")
            color = "#c0392b"
        elif adult >= 10000:
            self.content_label.setText(f"内容库 {adult / 10000:.1f} 万")
            color = "#2e9e63" if state == "ok" else "#8a949e"
        else:
            self.content_label.setText(f"内容库 {adult:,} 条")
            color = "#2e9e63" if state == "ok" else "#8a949e"
        self.content_label.setStyleSheet(f"color:{color};padding:2px 8px;")
        if state == "ok":
            try:
                self.detector.reload()
            except Exception:  # noqa: BLE001
                pass
            adult = self.detector.adult_count
            gamble = self.detector.gamble_count
            src = "、".join(status.get("sources") or [])
            self.content_label.setToolTip(
                f"色情库已更新 {adult:,} 条，赌博库 {gamble:,} 条\n{src}\n点一下立即更新")
        elif state == "error":
            self.content_label.setToolTip(
                f"更新失败：{status.get('error') or ''}\n"
                f"本地色情库 {adult:,} 条 / 赌博库 {gamble:,} 条\n点一下重试")
        else:
            self.content_label.setToolTip(
                f"色情库 {adult:,} 条 / 赌博库 {gamble:,} 条\n"
                f"命中即封杀，白名单可豁免\n点一下立即更新")

    def _content_sync_now(self):
        if not self.content:
            QMessageBox.information(
                self, "内容域名库已关闭",
                "请到 设置 → 内容管控 勾选「启用内容域名库」。\n\n"
                "色情站点整表来自公开的 oisd nsfw（约 49 万条），"
                "赌博站点库随安装包内置。")
            return
        self.content.sync_now(blocking=False)
        self.statusBar().showMessage("正在更新内容域名库（整表约 9.7 MB，需要一两分钟）…", 6000)

    # ---------------- Google Safe Browsing 情报 ----------------
    def _setup_gsb(self):
        """按当前配置创建/重建情报同步器（保存设置后调用）"""
        if self.gsb:
            try:
                self.gsb.stop()
            except Exception:  # noqa: BLE001
                pass
            self.gsb = None
        if not (settings.ENABLE_GSB and settings.GSB_API_KEY):
            self.gsb_label.setText("Google 情报 未启用")
            self.gsb_label.setStyleSheet("color:#8a949e;padding:2px 8px;")
            self.gsb_label.setToolTip(
                "未启用：设置 → 威胁情报 里填入 API Key 并勾选启用")
            return
        client = safebrowsing.SafeBrowsingClient(
            settings.GSB_API_KEY, settings.GSB_PROXY, settings.GSB_TIMEOUT)
        self.gsb = gsb_sync.GsbSync(
            client, self.detector,
            interval_minutes=settings.GSB_INTERVAL_MINUTES,
            on_status=self._on_gsb_status,
            on_hit=self._on_gsb_hit)
        self.gsb.start()
        self._on_gsb_status(self.gsb.status)

    def _on_gsb_status(self, status: dict):
        """后台线程回调：只转发信号，不在子线程碰界面"""
        self.gsb_status_signal.emit(dict(status))

    def _apply_gsb_status(self, status: dict):
        if not hasattr(self, "gsb_label"):
            return
        self.gsb_label.setText(gsb_sync.status_text(status))
        state = status.get("state")
        color = {"ok": "#2e9e63", "error": "#c0392b",
                 "syncing": "#2f6fd0"}.get(state, "#8a949e")
        self.gsb_label.setStyleSheet(f"color:{color};padding:2px 8px;")
        if state == "error":
            err = status.get("error") or ""
            self.gsb_label.setToolTip(f"同步失败：{err}\n点一下重试")
        elif state == "ok":
            ts = status.get("last_sync") or 0
            self.gsb_label.setToolTip(
                time.strftime("上次同步 %H:%M:%S\n", time.localtime(ts))
                + f"本轮校验 {status.get('checked', 0)} 条，新命中 {status.get('hits', 0)} 条\n"
                + "点一下立即同步")

    def _on_gsb_hit(self, host: str, url: str, threats):
        """后台线程回调：转发信号"""
        self.gsb_hit_signal.emit(host or "", url or "", list(threats or []))

    def _apply_gsb_hit(self, host: str, url: str, threats):
        """情报命中一条：当前页正好是该站点则立即跳拦截页"""
        try:
            view = self.tabs.currentWidget()
            if view and host and host in view.url().toString().lower():
                kinds = "、".join(threats) or "未知类型"
                self._block_and_warn(
                    url,
                    ThreatResult(level=2,
                                 reason=f"Google Safe Browsing 标记为危险站点（{kinds}）",
                                 category="gsb", domain=host, url=url, score=100))
        except Exception:  # noqa: BLE001
            pass
        self.statusBar().showMessage(
            f"Google 情报命中：{host} 已加入本地拦截名单", 6000)

    def _gsb_sync_now(self):
        if not self.gsb:
            QMessageBox.information(
                self, "Google 情报未启用",
                "请到 设置 → 威胁情报 填写 API Key 并勾选启用。\n\n"
                "说明：Google Safe Browsing v5 需要 API Key，"
                "在 Google Cloud Console 启用 “Safe Browsing API” 后创建即可。")
            return
        self.gsb.sync_now(blocking=False)
        self.statusBar().showMessage("正在同步 Google 情报…", 3000)

    # ---------------- 直播内容管控（独立进程看画面） ----------------
    def _setup_live_guard(self):
        """按配置拉起/重建画面守卫进程。保存设置后也会走这里。"""
        if self._vision_timer:
            try:
                self._vision_timer.stop()
            except Exception:  # noqa: BLE001
                pass
            self._vision_timer = None
        if self.vision:
            try:
                self.vision.stop()
            except Exception:  # noqa: BLE001
                pass
            self.vision = None

        if not settings.ENABLE_LIVE_GUARD:
            self.live_label.setText("直播监控 关")
            self.live_label.setStyleSheet("color:#8a949e;padding:2px 8px;")
            self.live_label.setToolTip("已关闭：设置 → 内容管控 可开启")
            return

        guard = vision_guard.VisionGuard(
            project_root=settings.PROJECT_ROOT,
            exempt_words=settings.LIVE_EXEMPT_WORDS,
            skin_threshold=settings.LIVE_SKIN_THRESHOLD)
        if not guard.start():
            self.live_label.setText("直播监控 异常")
            self.live_label.setStyleSheet("color:#c0392b;padding:2px 8px;")
            self.live_label.setToolTip(
                f"守卫进程启动失败：{guard.last_error or '未知原因'}\n点一下重试")
            self.vision = guard
            return

        self.vision = guard
        self.live_label.setText("直播监控 开")
        self.live_label.setStyleSheet("color:#2e9e63;padding:2px 8px;")
        self.live_label.setToolTip(
            f"每 {settings.LIVE_GUARD_INTERVAL:g} 秒抽查一次当前页画面与文字\n"
            f"豁免词：{'、'.join(settings.LIVE_EXEMPT_WORDS) or '无'}\n"
            f"肤色阈值：{settings.LIVE_SKIN_THRESHOLD:.0%}\n点一下立即抽查")

        self._vision_timer = QTimer(self)
        self._vision_timer.timeout.connect(self._vision_tick)
        self._vision_timer.start(max(1, int(settings.LIVE_GUARD_INTERVAL * 1000)))

    # ---------------- 页面未响应检测（v1.6.10） ----------------
    def _setup_page_watch(self):
        """每 2 秒往页面里打一次「1」，连续几次没回声就当页面卡死。

        页面卡死时渲染进程根本不执行 JS，回调永远不会回来——「没有回声」本身
        就是信号，不需要页面配合返回什么内容。判定成立后交给 Agent 子进程，
        由它去把杀软界面的「全盘扫描」点起来。
        """
        self._hang_miss = 0
        self._hang_inflight = False
        self._hang_seq = 0
        self._hang_fired_at = 0.0
        self._hang_timer = QTimer(self)
        self._hang_timer.timeout.connect(self._page_ping)
        self._hang_timer.start(2000)

    def _page_ping(self):
        if not getattr(settings, "ENABLE_AGENT_ON_HANG", True):
            self._hang_miss = 0
            self._hang_inflight = False
            return
        if self._hang_inflight:
            self._hang_miss += 1
            self._maybe_page_hang()
            return
        try:
            view = self.current_view()
            if view is None:
                return
            url = view.url().toString()
        except Exception:  # noqa: BLE001
            return
        if not url or url.startswith("safe-browse://"):
            return
        # 页面还在导航（等 DNS、等首字节、被墙、断网重试）不算卡死。
        # 以前不区分，网慢十几秒就判定"页面无响应"并拉起杀软全盘查杀，
        # 弹窗盖住浏览器，看着就像"点了打不开"。
        try:
            if view.isLoading():
                self._hang_miss = 0
                self._hang_inflight = False
                return
        except Exception:  # noqa: BLE001
            pass
        self._hang_inflight = True
        self._hang_seq += 1
        seq = self._hang_seq
        try:
            view.page().runJavaScript("1", lambda _r, s=seq: self._on_pong(s))
        except Exception:  # noqa: BLE001
            self._hang_inflight = False

    def _on_pong(self, seq):
        if seq != self._hang_seq:
            return          # 迟到的回声，当前的计时已经重置过了
        self._hang_inflight = False
        self._hang_miss = 0

    def _maybe_page_hang(self):
        need = max(1, int(getattr(settings, "AGENT_HANG_SECONDS", 10) / 2))
        if self._hang_miss < need:
            return
        now = time.time()
        if now - self._hang_fired_at < getattr(settings, "AGENT_COOLDOWN", 600):
            return
        self._hang_fired_at = now
        self._hang_miss = 0
        self._hang_inflight = False
        self._hang_seq += 1

        try:
            host = self.current_view().url().host()
        except Exception:  # noqa: BLE001
            host = ""
        tip = f"（{host}）" if host else ""
        try:
            self.statusBar().showMessage(
                f"页面 {settings.AGENT_HANG_SECONDS} 秒无响应{tip}，"
                f"正在拉起安全软件做全盘扫描…", 12000)
        except Exception:  # noqa: BLE001
            pass
        try:
            from shield import agent as agent_mod
            agent_mod.log(f"页面 {settings.AGENT_HANG_SECONDS} 秒无响应{tip}，"
                          f"URL={getattr(self.current_view(), 'url', lambda: '')()}")
        except Exception:  # noqa: BLE001
            pass
        self._spawn_agent_scan()

    def _spawn_agent_scan(self):
        """拉起 Agent 子进程点杀软界面。独立进程，不阻塞这里。"""
        import subprocess
        import sys as _sys
        try:
            from shield import agent as agent_mod
        except Exception:  # noqa: BLE001
            return False
        if getattr(_sys, "frozen", False):
            cmd = [_sys.executable, agent_mod.AGENT_SCAN_FLAG]
        else:
            cmd = [_sys.executable,
                   os.path.join(settings.PROJECT_ROOT, "main.py"),
                   agent_mod.AGENT_SCAN_FLAG]
        try:
            subprocess.Popen(cmd,
                             stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL,
                             creationflags=0x00000008)   # DETACHED_PROCESS
            return True
        except OSError as e:
            try:
                self.statusBar().showMessage(f"拉起安全软件失败：{e}", 8000)
            except Exception:  # noqa: BLE001
                pass
            return False

    @staticmethod
    def _host_of(url_str):
        """取真实承载域名。blob: 页面本身没有域名，取内嵌 origin。"""
        s = url_str or ""
        if s.startswith("blob:"):
            s = s[5:]
        try:
            return (rules.extract_domain(s) or "").lower()
        except Exception:  # noqa: BLE001
            return ""

    @staticmethod
    def _pix_to_rgb(pix, w=96, h=54):
        """QPixmap -> 96×54 RGB888 字节串（守卫进程按肤色统计用）"""
        try:
            if pix is None or pix.isNull():
                return b"", 0, 0
            img = pix.toImage().scaled(w, h, Qt.IgnoreAspectRatio,
                                       Qt.SmoothTransformation)
            img = img.convertToFormat(QImage.Format.Format_RGB888)
            row = w * 3
            buf = bytearray()
            for y in range(h):
                buf += bytes(img.scanLine(y)[:row])
            return bytes(buf), w, h
        except Exception:  # noqa: BLE001
            return b"", 0, 0

    def _capture_thumb_async(self, view):
        """异步抓一帧，结果留给下一轮判定用（WebView2）"""
        def done(pix):
            self._vision_thumb[id(view)] = self._pix_to_rgb(pix)
        try:
            view.capture_async(done)
        except Exception:  # noqa: BLE001
            pass

    @staticmethod
    def _grab_thumb(view, w=96, h=54):
        """把当前页画面缩成 96×54 的 RGB888，供守卫进程统计肤色"""
        try:
            img = view.grab().toImage()
            if img.isNull():
                return b"", 0, 0
            small = img.scaled(w, h, Qt.IgnoreAspectRatio,
                               Qt.SmoothTransformation)
            small = small.convertToFormat(QImage.Format.Format_RGB888)
            row_bytes = w * 3
            buf = bytearray()
            for y in range(h):
                line = small.scanLine(y)
                buf += bytes(line[:row_bytes])
            return bytes(buf), w, h
        except Exception:  # noqa: BLE001
            return b"", 0, 0

    def _vision_tick(self):
        """定时抽查：抓帧 + 取页面文字 -> 交给守卫进程判定"""
        guard = self.vision
        if guard is None or not guard.alive:
            return
        view = self.tabs.currentWidget()
        if view is None:
            return
        url_str = view.url().toString()
        if not url_str or url_str.startswith("safe-browse://"):
            return
        host = self._host_of(url_str)
        if host and host in self._vision_banned:
            return

        # 文字取上一轮的缓存（异步抓取，本轮先把请求发出去，零阻塞）
        text = self._vision_text.get(id(view), "")
        struct = self._vision_struct.get(id(view))
        if struct and len(struct) >= 4:
            text_len, frames, blob_doc, img_count = struct
        elif struct:
            text_len, frames, blob_doc = struct
            img_count = 0
        else:
            text_len, frames, blob_doc, img_count = None, None, False, 0
        title = view.title() or ""
        if USE_WV2:
            # 抓帧走「上一轮缓存 + 本轮异步拉取」，避免每 2 秒卡住主线程
            rgb, w, h = self._vision_thumb.get(id(view), (b"", 0, 0))
            self._capture_thumb_async(view)
        else:
            rgb, w, h = self._grab_thumb(view)
        try:
            view.page().runJavaScript(
                "(document.body?document.body.innerText:'').slice(0,6000)",
                lambda r, v=view: self._vision_text.__setitem__(id(v), r or ""))
        except Exception:  # noqa: BLE001
            pass
        # 结构指纹：可见文字长度 + 内嵌 iframe 地址（识别「正文 0 字、内容全在
        # 第三方 iframe 里」的空壳跳板页）
        try:
            view.page().runJavaScript(_STRUCT_JS, lambda r, v=view: self._on_struct(v, r))
        except Exception:  # noqa: BLE001
            pass

        resp = guard.judge(text, title, url_str, rgb, w, h,
                           frames=frames, text_len=text_len,
                           blob_doc=blob_doc or url_str.startswith("blob:"),
                           img_count=img_count)
        if not resp:
            if guard.last_error:
                self.live_label.setToolTip(f"守卫进程异常：{guard.last_error}")
            return
        # 记住本轮判定依据，供点击状态栏查看「为什么封/为什么没封」
        self._vision_last = {"resp": dict(resp), "url": url_str, "host": host,
                             "title": title, "text_len": len(text or ""),
                             "frames": list(frames or []), "shell_len": text_len,
                             "img_count": img_count}
        if resp.get("blocked"):
            self._ban_live_site(view, url_str, host, resp)
        else:
            self.live_label.setToolTip(
                f"已抽查 {guard.frames} 帧 · 封杀 {guard.blocked} 次\n"
                f"最近一次画面肤色占比 {resp.get('skin', 0):.0%}\n"
                f"豁免词：{'、'.join(settings.LIVE_EXEMPT_WORDS) or '无'}\n"
                f"点一下立即抽查并查看判定依据")

    def _on_struct(self, view, raw):
        """收到结构指纹：记录可见文字长度与 iframe 列表，供下一轮判定用"""
        try:
            obj = json.loads(raw) if isinstance(raw, str) else {}
        except (ValueError, TypeError):
            return
        frames = [str(x) for x in (obj.get("f") or [])]
        blob_doc = bool(obj.get("b")) or int(obj.get("bf") or 0) > 0
        # 主文档虽然还是 https，但整页内容由一个 blob: 播放/渲染节点承载，
        # 也算「内存级伪装」，同样按内容证据判定
        if int(obj.get("bl") or 0) >= 0 and int(obj.get("bf") or 0) > 0:
            blob_doc = True
        self._vision_struct[id(view)] = (int(obj.get("n") or 0), frames, blob_doc,
                                         int(obj.get("i") or 0))

    def _show_vision_diag(self):
        """点状态栏：立即抽查一次，并说明这一轮「为什么封 / 为什么没封」"""
        self._vision_tick()
        d = getattr(self, "_vision_last", None)
        if not d:
            QMessageBox.information(
                self, "内容管控",
                "还没拿到本轮的抽查结果。\n\n"
                "常见原因：当前标签不是普通网页、或守卫进程正在重启。等两秒再点一次。")
            return
        resp = d.get("resp") or {}
        skin = float(resp.get("skin") or 0)
        hits = list(resp.get("hits") or [])
        thr = float(settings.LIVE_SKIN_THRESHOLD)
        lines = [
            f"页面：{d.get('title') or '（无标题）'}",
            f"域名：{d.get('host') or '—'}",
            f"画面肤色占比：{skin:.0%}（判定阈值 {thr:.0%}，超过 55% 直接封）",
        ]
        cells = resp.get("cells") or {}
        if cells:
            lines.append(
                f"局部裸色块：最高单块 {float(cells.get('max') or 0):.0%}，"
                f"≥60% 的块 {int(cells.get('hot') or 0)} 个，"
                f"≥82% 的块 {int(cells.get('white') or 0)} 个")
            lines.append(f"裁掉黑边后占比：{float(cells.get('core') or 0):.0%}")
        lines.append(
            f"视口内大图数量：{int(d.get('img_count') or 0)} 张"
            f"（≥3 张且有两块以上全裸即判定为图库）")
        lines += [
            f"文字命中特征：{'、'.join(hits[:6]) if hits else '无'}",
            f"取到的页面文字：{d.get('text_len', 0)} 字",
        ]
        fr = list(d.get("frames") or [])
        if fr:
            lines.append(f"内嵌第三方框架：{len(fr)} 个（{fr[0][:60]}）")
            if d.get("shell_len") is not None and int(d["shell_len"]) <= 40:
                lines.append("· 正文不足 40 字 → 已按「空壳跳板页」规则判定")
        lines.append("")
        if resp.get("blocked"):
            lines.append(f"结论：应封杀 —— {resp.get('reason')}")
        else:
            lines.append("结论：放行")
            lines.append("")
            lines.append("没封的常见原因：")
            lines.append("· 图片墙整屏平均没到阈值：v1.6.7 起改看局部方块，"
                         "两块以上全裸即封，仍没封说明每张图只露得很小")
            lines.append("· 页面文字里没有可识别关键词：内容全在视频流里，抓不到文字")
            lines.append("· 命中良性场景词（健身/瑜伽/泳装/摄影展等），画面规则整体豁免")
            lines.append("· 命中豁免词（抖音 / douyin）")
            lines.append("· 内容藏在跨域 iframe 里：主文档抓不到文字，只看到外框")
            lines.append("· 首屏是年龄确认 / 登录墙，真实画面还没出来")
            lines.append("· 域名是新站或共享域名（Cloudflare Pages / Vercel / github.io），"
                         "域名库没收录")
            lines.append("· 域名已在色情/赌博域名库里本该直接封 —— 那说明是名单没收录")
        QMessageBox.information(self, "内容管控 · 本次抽查", "\n".join(lines))

    def _ban_live_site(self, view, url_str, host, resp):
        """内容管控命中：永久拉黑域名 + 关掉同域标签 + 换成封禁页（无"仍然访问"）"""
        reason = resp.get("reason") or "命中直播内容管控规则"
        hits = list(resp.get("hits") or [])
        skin = float(resp.get("skin") or 0.0)
        reg = rules.registrable_domain(host) or host

        # 伪主机（about:blank / 空白页 / 本地页）：没有真实域名，不参与封杀
        if not host or "." not in host:
            return

        # 受保护平台（百度、B 站、知乎等）：只记账，不封不关，避免整站被误伤
        for p in getattr(settings, "LIVE_BAN_PROTECTED", ()):
            if reg == p or (reg or "").endswith("." + p):
                key = reg or host
                if key not in self._vision_ignored:
                    self._vision_ignored.add(key)
                    self._log_live(url_str, host,
                                   dict(resp, reason=f"受保护平台，已忽略（{reason}）"))
                self.live_label.setToolTip(
                    f"{key} 属于受保护平台，画面命中也不封杀\n原因：{reason}")
                return

        for d in (host, reg):
            if d:
                self._vision_banned.add(d)
        try:
            self.detector.ban_domain(reg or host, "内容管控封杀", reason)
        except Exception:  # noqa: BLE001
            pass
        # v1.6.5：这个域名用过的 IP 记进污染池，后续换皮域名解析到同 IP 直接封
        try:
            dnsguard.remember(reg or host)
        except Exception:  # noqa: BLE001
            pass

        # 关掉同一域名的其它标签，避免换标签继续播
        others = []
        for i in range(self.tabs.count()):
            w = self.tabs.widget(i)
            if w is None or w is view:
                continue
            try:
                h2 = rules.extract_domain(w.url().toString()) or ""
            except Exception:  # noqa: BLE001
                h2 = ""
            if h2 and (h2 == host or (reg and h2.endswith(reg))):
                others.append(i)
        for i in reversed(others):
            try:
                self.close_tab(i)
            except Exception:  # noqa: BLE001
                pass

        self._blocked_count += 1
        self._update_counts()
        self._set_shield_state(2)
        self.status_label.setText(f"内容管控封杀：{reg or host}（{reason}）")
        self.live_label.setText("直播监控 已封杀")
        self.live_label.setStyleSheet(
            "color:#ffffff;background:#d03b3b;border-radius:4px;padding:2px 8px;")
        self._log_live(url_str, host, resp)

        kind = resp.get("category") if resp.get("category") in ("dns", "blob") else "live"
        html = ui.banned_page_html(url_str, reg or host, reason, hits, skin, kind=kind)
        QTimer.singleShot(0, lambda v=view: v.setHtml(
            html, QUrl("safe-browse://blocked/")))

    def _log_live(self, url_str, host, resp):
        try:
            os.makedirs(settings.INCIDENT_DIR, exist_ok=True)
            with open(os.path.join(settings.INCIDENT_DIR, "live_guard.log.jsonl"),
                      "a", encoding="utf-8") as f:
                f.write(json.dumps({
                    "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "url": url_str, "domain": host,
                    "reason": resp.get("reason"), "category": resp.get("category"),
                    "hits": resp.get("hits"), "skin": resp.get("skin"),
                }, ensure_ascii=False) + "\n")
        except OSError:
            pass

    # ---------------- 浏览偏好（脚本 / 图片 / 缩放） ----------------
    def _apply_view_prefs(self, view):
        """把脚本、图片、缩放偏好应用到单个标签页"""
        if USE_WV2:
            try:
                view.setZoomFactor(settings.PAGE_ZOOM)
            except Exception:  # noqa: BLE001
                pass
            try:
                view.set_web_prefs(js_enabled=bool(settings.ENABLE_JS),
                                   images_enabled=bool(settings.ENABLE_IMAGES))
            except Exception:  # noqa: BLE001
                pass
            return
        try:
            st = view.page().settings()
            st.setAttribute(
                QWebEngineSettings.WebAttribute.JavascriptEnabled,
                settings.ENABLE_JS)
            st.setAttribute(
                QWebEngineSettings.WebAttribute.AutoLoadImages,
                settings.ENABLE_IMAGES)
            # 性能档位：流畅优先关掉 WebGL / 2D 加速 / 平滑滚动
            smooth = settings.PERF_MODE == "smooth"
            qs = QWebEngineSettings.WebAttribute
            st.setAttribute(qs.WebGLEnabled, not smooth)
            st.setAttribute(qs.Accelerated2dCanvasEnabled, not smooth)
            st.setAttribute(qs.ScrollAnimatorEnabled, not smooth)
        except Exception:  # noqa: BLE001
            pass
        try:
            view.setZoomFactor(settings.PAGE_ZOOM)
        except Exception:  # noqa: BLE001
            pass

    def _apply_browser_prefs(self):
        for i in range(self.tabs.count()):
            w = self.tabs.widget(i)
            if w is not None:
                self._apply_view_prefs(w)
        self._apply_perf_mode()

    # ---------------- 起始页上的本机功能入口（v1.8.3） ----------------
    def handle_pseudo_nav(self, url_str):
        """起始页芯片点进来的是 safe-browse:// 伪地址：就地开对话框，不导航。

        返回 True 表示已处理（调用方取消本次导航，页面停在起始页）。
        """
        u = (url_str or "").strip().lower()
        if not u.startswith("safe-browse://"):
            return False
        what = u[len("safe-browse://"):].strip("/").split("?")[0].split("#")[0]
        if what in ("userscripts", "userscript", "scripts"):
            QTimer.singleShot(0, self._open_userscripts)
            return True
        if what in ("extensions", "ext", "porter"):
            QTimer.singleShot(0, self._open_extensions)
            return True
        if what in ("start", ""):
            # 起始页自身：重画一遍，别让内核去"加载"伪地址
            QTimer.singleShot(0, lambda: self.current_view().navigate_start())
            return True
        return False

    # ---------------- 用户脚本（内置油猴兼容引擎，v1.8.2） ----------------
    def _apply_userscripts(self):
        """把启用的 .user.js 编成一段 document-start 代码，挂到所有标签页"""
        try:
            code = userscripts.bootstrap_js()
        except Exception as exc:  # noqa: BLE001
            self.statusBar().showMessage(f"用户脚本编译失败：{exc}", 8000)
            code = ""
        self._userscript_js = code
        if USE_WV2:
            for i in range(self.tabs.count()):
                w = self.tabs.widget(i)
                if isinstance(w, wv2.Wv2View) and w.ready:
                    try:
                        w.add_init_script(code, at_document_ready=False,
                                          key="sbx-userscripts")
                    except Exception:  # noqa: BLE001
                        pass
            return
        try:
            coll = self.profile.scripts()
            for s in list(coll.toList()):
                if s.name() == "sb-userscripts":
                    coll.remove(s)
            if not code:
                return
            s = QWebEngineScript()
            s.setName("sb-userscripts")
            s.setSourceCode(code)
            s.setInjectionPoint(QWebEngineScript.InjectionPoint.DocumentCreation)
            s.setWorldId(QWebEngineScript.ScriptWorldId.MainWorld)
            s.setRunsOnSubFrames(True)
            coll.insert(s)
        except Exception as exc:  # noqa: BLE001
            self.statusBar().showMessage(f"用户脚本注入失败：{exc}", 8000)

    def _open_userscripts(self):
        dlg = UserScriptDialog(self)
        if dlg.exec():
            keep = set(dlg.enabled_ids())
            for it in userscripts.list_scripts():
                userscripts.set_enabled(it["id"], it["id"] in keep)
            self._apply_userscripts()
            st = userscripts.stats()
            self.statusBar().showMessage(
                f"用户脚本已应用（启用 {st['enabled']} / 共 {st['total']}），"
                "已打开的页面刷新后生效", 6000)

    # ---------------- 扩展库（内置注入式扩展） ----------------
    def _setup_extension_scripts(self):
        """启用中的样式类扩展 -> 常驻脚本（新页面自动注入）"""
        if USE_WV2:
            self._init_scripts = self._wv2_scripts()
            for i in range(self.tabs.count()):
                w = self.tabs.widget(i)
                if isinstance(w, wv2.Wv2View):
                    self._apply_init_scripts(w)
            QTimer.singleShot(0, self._sync_wv2_extensions)
            return
        try:
            coll = self.profile.scripts()
        except Exception:  # noqa: BLE001
            return
        # 先移除本应用管理的旧脚本，避免重复或残留
        try:
            for s in list(coll.toList()):
                if s.name().startswith(("sb-ext-", "sb-porter-", "sb-store-")):
                    coll.remove(s)
        except Exception:  # noqa: BLE001
            pass
        # Edge 商店注入器：给商店页插「下载并导入」按钮（v1.6.6）
        try:
            s = QWebEngineScript()
            s.setName("sb-store-inject")
            s.setSourceCode(store_inject.INJECT_JS)
            s.setInjectionPoint(QWebEngineScript.InjectionPoint.DocumentReady)
            s.setWorldId(QWebEngineScript.ScriptWorldId.MainWorld)
            s.setRunsOnSubFrames(False)
            coll.insert(s)
        except Exception:  # noqa: BLE001
            pass
        # 网盘提取注入器：hook XHR/fetch 收集文件直链（v1.7.2）
        try:
            s = QWebEngineScript()
            s.setName("sb-netdisk-inject")
            s.setSourceCode(netdisk.INJECT_JS)
            s.setInjectionPoint(QWebEngineScript.InjectionPoint.DocumentReady)
            s.setWorldId(QWebEngineScript.ScriptWorldId.MainWorld)
            s.setRunsOnSubFrames(False)
            coll.insert(s)
        except Exception:  # noqa: BLE001
            pass
        # H.264 不可解兜底：视频报错/mp4 源时提示并可外部打开（v1.7.3）
        try:
            s = QWebEngineScript()
            s.setName("sb-video-fallback")
            s.setSourceCode(video_fallback.INJECT_JS)
            s.setInjectionPoint(QWebEngineScript.InjectionPoint.DocumentReady)
            s.setWorldId(QWebEngineScript.ScriptWorldId.MainWorld)
            s.setRunsOnSubFrames(False)
            coll.insert(s)
        except Exception:  # noqa: BLE001
            pass
        for ext in extensions.EXTENSIONS:
            if ext["kind"] != "style" or ext["id"] not in settings.ENABLED_EXTENSIONS:
                continue
            try:
                s = QWebEngineScript()
                s.setName(extensions.profile_script_name(ext["id"]))
                s.setSourceCode(extensions.style_script(ext))
                s.setInjectionPoint(QWebEngineScript.InjectionPoint.DocumentReady)
                s.setWorldId(QWebEngineScript.ScriptWorldId.ApplicationWorld)
                s.setRunsOnSubFrames(False)
                coll.insert(s)
            except Exception:  # noqa: BLE001
                pass
        # 扩展搬运器：已导入扩展包的 content_scripts 也做成常驻脚本
        try:
            from browser import porter
            for name, src, run_at in porter.build_all_scripts():
                s = QWebEngineScript()
                s.setName(name)
                s.setSourceCode(src)
                s.setInjectionPoint(
                    QWebEngineScript.InjectionPoint.DocumentCreation
                    if run_at == "start"
                    else QWebEngineScript.InjectionPoint.DocumentReady)
                # 搬运的扩展脚本跑在页面主世界：不少扩展要读页面全局变量
                s.setWorldId(QWebEngineScript.ScriptWorldId.MainWorld)
                s.setRunsOnSubFrames(True)
                coll.insert(s)
        except Exception:  # noqa: BLE001
            pass

    def _wv2_scripts(self):
        """WebView2 常驻注入脚本清单 [(source, at_document_ready)]

        已导入的扩展包改由内核原生加载（见 _sync_wv2_extensions），
        这里不再搬 content_scripts，避免同一段脚本跑两遍重复插 DOM。
        """
        items = [(store_inject.INJECT_JS, True), (netdisk.INJECT_JS, True)]
        for ext in extensions.EXTENSIONS:
            if ext["kind"] == "style" and ext["id"] in settings.ENABLED_EXTENSIONS:
                items.append((extensions.style_script(ext), True))
        return items

    def _apply_init_scripts(self, view):
        for src, ready in getattr(self, "_init_scripts", []):
            try:
                view.add_init_script(src, at_document_ready=ready)
            except Exception:  # noqa: BLE001
                pass
        code = getattr(self, "_userscript_js", "")
        if code:
            try:
                view.add_init_script(code, at_document_ready=False, key="sbx-userscripts")
            except Exception:  # noqa: BLE001
                pass

    def _apply_extensions(self):
        """设置变更后：重建常驻脚本，并立刻作用于已打开的标签页"""
        self._setup_extension_scripts()
        self._apply_userscripts()
        if USE_WV2:
            self._sync_wv2_extensions()
            return
        for i in range(self.tabs.count()):
            view = self.tabs.widget(i)
            if view is None:
                continue
            for ext in extensions.EXTENSIONS:
                if ext["kind"] != "style":
                    continue
                if ext["id"] in settings.ENABLED_EXTENSIONS:
                    code = extensions.style_script(ext)
                else:
                    code = extensions.removal_script(ext["id"])
                try:
                    view.page().runJavaScript(code)
                except Exception:  # noqa: BLE001
                    pass

    # ---------- WebView2 原生扩展（含 background service worker） ----------
    def _sync_wv2_extensions(self):
        """把启用的扩展包按原生扩展加载，未启用的切开关。

        WebView2 的扩展是真扩展：content script、background service worker、
        chrome.storage 等 API 都有宿主，不必再依赖搬运器那层 JS 兼容层。
        """
        if not USE_WV2:
            return
        view = self.current_view()
        if view is None or not isinstance(view, wv2.Wv2View) or not view.ready:
            return
        try:
            from browser import porter
        except Exception:  # noqa: BLE001
            return
        try:
            live = {(e.get("name") or "").strip().lower(): e
                    for e in view.list_extensions()}
        except Exception as exc:  # noqa: BLE001
            self.statusBar().showMessage(f"扩展同步失败：{exc}", 6000)
            return

        enabled = set(settings.ENABLED_PORTER_EXTS or [])
        for ext in porter.list_installed():
            want = ext["id"] in enabled
            key = (ext.get("name") or "").strip().lower()
            cur = live.get(key)
            try:
                if cur is None and want:
                    info = view.add_extension(ext["dir"])
                    live[(info.get("name") or "").strip().lower()] = info
                elif cur is not None and bool(cur["enabled"]) != want:
                    view.set_extension_enabled(cur["id"], want)
                    cur["enabled"] = want
            except Exception as exc:  # noqa: BLE001
                # 原生加载失败（例如 MV2 或用了 WebView2 不认的清单项）→ 退回脚本注入
                src, run_at = None, "ready"
                try:
                    src, run_at = self._porter_fallback_script(ext)
                except Exception:  # noqa: BLE001
                    src = None
                if src:
                    for i in range(self.tabs.count()):
                        w = self.tabs.widget(i)
                        if isinstance(w, wv2.Wv2View):
                            w.add_init_script(src, at_document_ready=(run_at != "start"))
                    self.statusBar().showMessage(
                        f"{ext.get('name')} 原生加载失败，已退回脚本注入（后台能力不可用）", 8000)
                else:
                    self.statusBar().showMessage(
                        f"扩展 {ext.get('name')} 加载失败：{exc}", 8000)

    @staticmethod
    def _porter_fallback_script(ext):
        """为单个扩展生成搬运器注入脚本（仅当原生加载失败时用）"""
        from browser import porter
        man = ext.get("manifest")
        if not man:
            return None, "ready"
        info = porter.analyze(man, ext["dir"])
        src = porter.build_content_script(ext["id"], ext["dir"], man, info)
        run_at = "ready"
        for item in man.get("content_scripts") or []:
            if (item.get("run_at") or "") == "document_start":
                run_at = "start"
                break
        return src, run_at

    def _wv2_remove_extension_by_name(self, name):
        """扩展包被删除时，同步从内核里卸掉（只按名字匹配，内置组件不动）"""
        if not USE_WV2 or not name:
            return
        view = self.current_view()
        if view is None or not isinstance(view, wv2.Wv2View) or not view.ready:
            return
        key = name.strip().lower()
        try:
            for e in view.list_extensions():
                if (e.get("name") or "").strip().lower() == key:
                    view.remove_extension(e["id"])
        except Exception:  # noqa: BLE001
            pass

    def _store_poll(self):
        """轮询页面全局队列：商店注入器把用户点的扩展 id 存在这里"""
        if self._store_polling:
            return
        view = self.current_view()
        if view is None:
            return
        try:
            url = view.url().toString()
        except Exception:  # noqa: BLE001
            return
        if not store_inject.is_store_url(url):
            return
        self._store_polling = True
        try:
            view.page().runJavaScript(_STORE_DRAIN_JS, self._on_store_queue)
        except Exception:  # noqa: BLE001
            self._store_polling = False

    def _on_store_queue(self, raw):
        self._store_polling = False
        if not raw:
            return
        try:
            items = json.loads(raw)
        except (TypeError, ValueError):
            return
        if not isinstance(items, list):
            return
        for it in items[:5]:
            if not isinstance(it, dict):
                continue
            ext_id = str(it.get("id") or "").strip().lower()
            if not store_inject.valid_ext_id(ext_id):
                continue
            self._start_store_import(ext_id, str(it.get("name") or ""))

    def _start_store_import(self, ext_id, name):
        if ext_id in self._store_busy:
            self.statusBar().showMessage("这个扩展正在下载，稍等一下…", 4000)
            return
        self._store_busy.add(ext_id)
        label = name or ext_id
        self.statusBar().showMessage(f"正在下载「{label}」…", 10000)
        t = threading.Thread(target=self._store_worker, args=(ext_id, name),
                             daemon=True)
        t.start()

    def _store_worker(self, ext_id, name):
        """后台线程：取包，不碰界面，结果用信号送回主线程"""
        path = os.path.join(settings.DATA_DIR, "_store", ext_id + ".crx")
        res = store_inject.download_crx(ext_id, path)
        self.store_dl_signal.emit(ext_id, name, res.get("path") or "",
                                  res.get("error") or "")

    def _on_store_downloaded(self, ext_id, name, path, err):
        self._store_busy.discard(ext_id)
        label = name or ext_id
        if err or not path:
            self.statusBar().showMessage(f"「{label}」下载失败", 8000)
            QMessageBox.warning(self, "下载失败",
                                f"没能取到「{label}」的扩展包：\n\n{err or '未知错误'}")
            return
        from browser import porter
        res = porter.import_package(path)
        try:
            os.remove(path)
        except OSError:
            pass
        if not res.get("ok"):
            self.statusBar().showMessage("导入失败", 8000)
            QMessageBox.warning(self, "导入失败",
                                f"扩展包已下载，但解析失败：\n\n{res.get('error') or '未知错误'}")
            return
        eid = res["id"]
        if eid not in settings.ENABLED_PORTER_EXTS:
            settings.ENABLED_PORTER_EXTS.append(eid)
        self._apply_extensions()
        self._persist_extensions()
        color, vlabel = VERDICT_STYLE.get(res.get("verdict"), ("#666", res.get("verdict")))
        self.statusBar().showMessage(
            f"已导入并启用「{res['name']}」v{res.get('version', '?')}（{vlabel}），"
            "刷新页面后生效", 15000)

    def _open_extensions(self):
        dlg = ExtensionDialog(self)
        if dlg.exec():
            settings.ENABLED_EXTENSIONS = dlg.enabled_ids()
            settings.ENABLED_PORTER_EXTS = dlg.porter_enabled_ids()
            self._apply_extensions()
            self._persist_extensions()
            on = len(settings.ENABLED_EXTENSIONS) + len(settings.ENABLED_PORTER_EXTS)
            self.statusBar().showMessage(
                f"扩展已应用（启用 {on} 项），已打开的页面刷新后生效", 5000)

    def _persist_extensions(self):
        """只更新 config.json 里的 enabled_extensions，不影响其它设置"""
        cfg = {}
        try:
            if os.path.exists(settings.USER_CONFIG_FILE):
                with open(settings.USER_CONFIG_FILE, "r", encoding="utf-8") as f:
                    cfg = json.load(f)
        except (OSError, ValueError):
            cfg = {}
        if not isinstance(cfg, dict):
            cfg = {}
        cfg["enabled_extensions"] = settings.ENABLED_EXTENSIONS
        cfg["enabled_porter_exts"] = list(settings.ENABLED_PORTER_EXTS)
        try:
            os.makedirs(settings.DATA_DIR, exist_ok=True)
            with open(settings.USER_CONFIG_FILE, "w", encoding="utf-8") as f:
                json.dump(cfg, f, ensure_ascii=False, indent=2)
        except OSError:
            pass

    # ---------------- 会话 cookie 累积（网盘提取扩展用） ----------------
    def _on_cookie_added(self, cookie):
        try:
            dom = (cookie.domain() or "").lstrip(".").lower()
            if not dom:
                return
            jar = self._cookie_jar.setdefault(dom, [])
            jar[:] = [c for c in jar
                      if not (bytes(c.name()) == bytes(cookie.name())
                              and c.path() == cookie.path())]
            jar.append(cookie)
        except Exception:  # noqa: BLE001
            pass

    def _cookies_for_url(self, url: str) -> str:
        """取当前域（含父域）累积的 cookie，拼成 `k=v; ...` 串"""
        if USE_WV2:
            view = self.current_view()
            pairs = []
            try:
                for c in view.cookies_for(url):
                    pairs.append(f"{c['name']}={c['value']}")
            except Exception:  # noqa: BLE001
                pass
            return "; ".join(pairs)
        try:
            host = QUrl(url).host().lower()
        except Exception:  # noqa: BLE001
            host = ""
        seen, lines = set(), []
        for dom, jars in self._cookie_jar.items():
            if host != dom and not host.endswith("." + dom):
                continue
            for c in jars:
                key = (bytes(c.name()), c.path())
                if key in seen:
                    continue
                seen.add(key)
                try:
                    name = bytes(c.name()).decode("utf-8", "replace")
                    val = bytes(c.value()).decode("utf-8", "replace")
                except Exception:  # noqa: BLE001
                    continue
                lines.append(f"{name}={val}")
        return "; ".join(lines)

    def _run_netdisk_extract(self, view):
        """网盘提取：读页面抓到的直链 + 本地累积的 cookie，弹结果面板"""
        try:
            url = view.url().toString()
        except Exception:  # noqa: BLE001
            url = ""

        def _on_drain(raw):
            items = netdisk.drain_items(raw)
            links, js_cookies = [], []
            for it in items:
                if "url" in it and it.get("url"):
                    links.append({"name": it.get("name", ""), "url": it["url"]})
                if it.get("cookie"):
                    js_cookies.append(it["cookie"])
            # 直链按 URL 去重
            seen, uniq = set(), []
            for lk in links:
                if lk["url"] in seen:
                    continue
                seen.add(lk["url"])
                uniq.append(lk)
            cookie_str = self._cookies_for_url(url)
            if not cookie_str and js_cookies:
                cookie_str = "; ".join(dict.fromkeys(
                    [x for x in "; ".join(js_cookies).split("; ") if x]))
            host = QUrl(url).host() if url else ""
            dlg = NetDiskDialog(host, uniq, cookie_str, self)
            dlg.exec()

        try:
            view.page().runJavaScript(netdisk.DRAIN_JS, _on_drain)
        except Exception:  # noqa: BLE001
            self.statusBar().showMessage("网盘提取：当前页面暂不可用", 4000)

    def _run_extension_action(self, ext_id):
        """执行动作型扩展：网页截图 / 划词翻译 / 网盘提取"""
        view = self.current_view()
        if view is None:
            return
        if ext_id == "netdisk":
            self._run_netdisk_extract(view)
            return
        if ext_id == "screenshot":
            os.makedirs(settings.DOWNLOADS_DIR, exist_ok=True)
            name = "screenshot_" + time.strftime("%Y%m%d_%H%M%S") + ".png"
            path = os.path.join(settings.DOWNLOADS_DIR, name)
            ok = view.grab().save(path)
            self.statusBar().showMessage(
                f"截图已保存：{path}" if ok else "截图失败（页面可能未渲染完成）", 6000)
        elif ext_id == "translate":
            view.page().runJavaScript(
                "window.getSelection().toString()", self._open_translate)

    def _open_translate(self, text):
        text = (text or "").strip()
        if not text:
            self.statusBar().showMessage("请先在网页上选中要翻译的文字，再点「执行」", 5000)
            return
        self._add_tab(QUrl(extensions.translate_url(text[:2000])))

    # ---------------- 网络加载状态（弱网提示） ----------------
    def _wire_network_status(self, view):
        view.loadStarted.connect(lambda v=view: self._on_load_started(v))
        view.loadProgress.connect(lambda p, v=view: self._on_load_progress(v, p))
        view.loadFinished.connect(lambda ok, v=view: self._on_load_finished(v, ok))

    def _on_load_started(self, view):
        self._net_state[id(view)] = {"start": time.time(), "last": time.time(),
                                     "pct": 0, "loading": True}
        if view is self.current_view():
            self._set_net_display(network_status.STATE_LOADING, 0, 0.0, 0.0)

    def _on_load_progress(self, view, pct):
        st = self._net_state.get(id(view))
        if not st or not st.get("loading"):
            return
        st["pct"] = pct
        st["last"] = time.time()
        if view is self.current_view():
            self._set_net_display(network_status.STATE_LOADING, pct,
                                  time.time() - st["start"], 0.0)

    def _on_load_finished(self, view, ok):
        st = self._net_state.get(id(view))
        # 元素隐藏：网络层拦掉的空位 + 拦不住的内联广告位，靠样式补掉
        try:
            if ok:
                self._inject_cosmetic(view, (view.url().host() or "").lower())
        except Exception:  # noqa: BLE001
            pass
        if not st:
            return
        st["loading"] = False
        elapsed = time.time() - st["start"]
        if view is self.current_view():
            state = (network_status.STATE_DONE if ok
                     else network_status.STATE_STALLED)
            self._set_net_display(state, 100, elapsed, 0.0)
            QTimer.singleShot(4000, self._reset_net_display)

    def _reset_net_display(self):
        view = self.current_view()
        st = self._net_state.get(id(view)) if view is not None else None
        if st and st.get("loading"):
            return
        self._set_net_display(network_status.STATE_IDLE)

    def _check_network(self):
        """每秒检查当前标签页：耗时长或进度停滞 -> 提示"""
        # 广告计数攒到下一拍再刷，广告多的页面一秒几十条，别让标签刷新抢帧
        if self._ad_blocked != self._ad_shown:
            self._ad_shown = self._ad_blocked
            self._update_counts()
        # 顺带每 3 秒 drain 一次视频兜底的外部打开请求（低频，避免高频 JS 调用）
        self._vf_tick = getattr(self, "_vf_tick", 0) + 1
        if self._vf_tick % 3 == 0:
            self._drain_video_fallback()
        view = self.current_view()
        st = self._net_state.get(id(view)) if view is not None else None
        if not st or not st.get("loading"):
            return
        elapsed = time.time() - st["start"]
        stalled = time.time() - st["last"]
        state = network_status.judge(elapsed, stalled)
        self._set_net_display(state, st["pct"], elapsed, stalled)

    def _drain_video_fallback(self):
        """读取注入脚本写入的外部打开请求；命中则用系统默认浏览器打开当前页"""
        view = self.current_view()
        if view is None:
            return

        def _on_drain(raw):
            url = video_fallback.external_url(raw)
            if url:
                QDesktopServices.openUrl(QUrl(url))

        try:
            view.page().runJavaScript(video_fallback.DRAIN_JS, _on_drain)
        except Exception:  # noqa: BLE001
            pass

    def _set_net_display(self, state, percent=0, elapsed=0.0, stalled_for=0.0):
        self._net_current = {"state": state, "elapsed": elapsed,
                             "stalled": stalled_for, "percent": percent}
        if not settings.ENABLE_NET_HINT:
            self.net_label.setText("")
            return
        text, color = network_status.label_text(state, percent, elapsed, stalled_for)
        self.net_label.setText(text)
        self.net_label.setStyleSheet(
            f"color:{color};padding:2px 8px;font-weight:600;")
        hint = network_status.need_hint(state)
        self.net_label.setToolTip("点击查看网络建议" if hint else "点一下查看网络建议")
        self.net_label.setCursor(Qt.PointingHandCursor if hint else Qt.ArrowCursor)

    def _show_network_hint(self):
        cur = self._net_current or {}
        state = cur.get("state", network_status.STATE_IDLE)
        title, body, tips = network_status.hint_text(
            state, cur.get("elapsed", 0.0), cur.get("stalled", 0.0))
        box = QMessageBox(self)
        box.setWindowTitle(title)
        box.setIcon(QMessageBox.Warning if network_status.need_hint(state)
                    else QMessageBox.Information)
        box.setText(body)
        box.setInformativeText("建议：\n" + "\n".join(f"· {t}" for t in tips))
        b_speed = box.addButton("测一下网速", QMessageBox.ActionRole)
        b_reload = box.addButton("重新加载", QMessageBox.ActionRole)
        box.addButton("知道了", QMessageBox.RejectRole)
        box.exec()
        clicked = box.clickedButton()
        if clicked is b_speed:
            self._add_tab(QUrl("https://www.speedtest.cn/"))
        elif clicked is b_reload:
            view = self.current_view()
            if view is not None:
                view.reload()

    # ---------------- 页面性能档位 ----------------
    def _setup_perf_script(self):
        """流畅优先 -> profile 常驻 CSS 注入（sb-perf- 前缀，与扩展脚本互不干扰）"""
        if USE_WV2:
            return
        try:
            coll = self.profile.scripts()
        except Exception:  # noqa: BLE001
            return
        try:
            for s in list(coll.toList()):
                if s.name().startswith("sb-perf-"):
                    coll.remove(s)
        except Exception:  # noqa: BLE001
            pass
        if settings.PERF_MODE != "smooth":
            return
        try:
            s = QWebEngineScript()
            s.setName("sb-perf-smooth")
            s.setSourceCode(
                extensions.style_script({"id": "perf", "css": PERF_SMOOTH_CSS}))
            s.setInjectionPoint(QWebEngineScript.InjectionPoint.DocumentReady)
            s.setWorldId(QWebEngineScript.ScriptWorldId.ApplicationWorld)
            s.setRunsOnSubFrames(False)
            coll.insert(s)
        except Exception:  # noqa: BLE001
            pass

    def _apply_perf_mode(self):
        """切档后立即作用于已打开的标签页"""
        self._setup_perf_script()
        code = (extensions.style_script({"id": "perf", "css": PERF_SMOOTH_CSS})
                if settings.PERF_MODE == "smooth"
                else extensions.removal_script("perf"))
        for i in range(self.tabs.count()):
            view = self.tabs.widget(i)
            if view is None:
                continue
            self._apply_view_prefs(view)
            try:
                view.page().runJavaScript(code)
            except Exception:  # noqa: BLE001
                pass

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
        text = f"拦截 {self._blocked_count} · 可疑 {self._suspicious_count}"
        if self._ad_blocked:
            text += f" · 广告 {self._ad_blocked}"
        self.count_label.setText(text)
        self.count_label.setToolTip(
            "拦截=危险站点，可疑=风险提示，广告=内置拦截引擎拦下的广告/追踪请求\n"
            + adblock.engine().reason)

    def note_ad_blocked(self, n=1, popup=False):
        """内置广告拦截引擎命中一条（请求被 403 / 弹窗被掐）"""
        self._ad_blocked += n

    def _inject_cosmetic(self, view, host):
        """把该站点的元素隐藏样式塞进页面（网络层拦不住的内联广告位靠它清掉）"""
        if not adblock.enabled() or not host:
            return
        css = adblock.engine().css_for(host)
        if not css:
            return
        if getattr(view, "_sb_css_sig", None) == hash(css):
            return
        view._sb_css_sig = hash(css)
        js = (
            "(function(){try{"
            "var s=document.getElementById('sb-adblock-css');"
            "if(!s){s=document.createElement('style');s.id='sb-adblock-css';"
            "(document.head||document.documentElement).appendChild(s);}"
            "s.textContent=%s;}catch(e){}})()" % json.dumps(css)
        )
        try:
            view.run_javascript(js)
        except Exception:  # noqa: BLE001
            pass

    # ---------------- 下载检疫 ----------------
    def _on_wv2_download(self, args):
        """WebView2 下载：沿用同一套检疫规则，落地到隔离区"""
        try:
            op = args.DownloadOperation
        except Exception:  # noqa: BLE001
            return
        try:
            url = str(op.Uri)
            name = os.path.basename(str(args.ResultFilePath or "")) or "download"
        except Exception:  # noqa: BLE001
            url, name = "", "download"

        # 用户脚本：不走检疫，直接进安装流程（GreasyFork 的「安装此脚本」靠这个）
        if userscripts.is_userscript_name(name):
            self._take_userscript_download(args, op, name, url)
            return

        action, reason = self.detector.check_download(url, name)

        if action == "block":
            try:
                args.Cancel = True
            except Exception:  # noqa: BLE001
                pass
            self.status_label.setText(f"已阻止下载：{name}")
            QMessageBox.warning(self, "下载被拦截", f"{reason}\n\n来源：{url}")
            return

        os.makedirs(settings.QUARANTINE_DIR, exist_ok=True)
        dest = os.path.join(settings.QUARANTINE_DIR, name)
        if os.path.exists(dest):
            base, ext = os.path.splitext(name)
            idx = 1
            while os.path.exists(dest):
                dest = os.path.join(settings.QUARANTINE_DIR, f"{base} ({idx}){ext}")
                idx += 1
        try:
            args.ResultFilePath = dest
        except Exception as exc:  # noqa: BLE001
            self.status_label.setText(f"隔离区路径设置失败，已取消下载：{exc}")
            try:
                args.Cancel = True
            except Exception:  # noqa: BLE001
                pass
            return
        self.status_label.setText(f"文件已进入隔离区扫描：{name}")

        def poll():
            try:
                st = str(op.State)
            except Exception:  # noqa: BLE001
                return
            if "Completed" in st:
                self._quarantine_done(dest, url)
            elif "Interrupted" in st:
                self.status_label.setText(f"下载中断：{name}")
            else:
                QTimer.singleShot(500, poll)

        QTimer.singleShot(500, poll)

    def _take_userscript_download(self, args, op, name, url):
        """WebView2 下载的用户脚本：落盘到 _incoming，下完就装"""
        os.makedirs(userscripts.incoming_dir(), exist_ok=True)
        dest = os.path.join(userscripts.incoming_dir(), name)
        try:
            args.ResultFilePath = dest
        except Exception as exc:  # noqa: BLE001
            try:
                args.Cancel = True
            except Exception:  # noqa: BLE001
                pass
            self.status_label.setText(f"用户脚本落盘路径设置失败：{exc}")
            return
        self.status_label.setText(f"检测到用户脚本，正在下载：{name}")

        def poll():
            try:
                st = str(op.State)
            except Exception:  # noqa: BLE001
                return
            if "Completed" in st:
                self._install_userscript_file(dest, url)
            elif "Interrupted" in st:
                self.status_label.setText(f"用户脚本下载中断：{name}")
            else:
                QTimer.singleShot(400, poll)

        QTimer.singleShot(400, poll)

    def _install_userscript_file(self, path, source=""):
        """安装一个已落盘的 .user.js，装完立刻生效"""
        res = userscripts.import_file(path)
        if not res.get("ok"):
            QMessageBox.warning(self, "用户脚本安装失败",
                                str(res.get("error") or "未知错误"))
            return
        userscripts.set_enabled(res["id"], True)
        self._apply_userscripts()
        tip = ""
        if res.get("require"):
            tip = "\n\n⚠ 这个脚本声明了 @require，外部依赖不会加载，功能可能不完整。"
        QMessageBox.information(
            self, "用户脚本已安装",
            f"{res['name']}  v{res['version']}\n匹配规则 {res['matches']} 条\n\n"
            "已启用，存放在 data\\userscripts。刷新页面后生效；"
            "要停用或删除，点工具栏「脚本」。" + tip)
        self.status_label.setText(f"用户脚本已安装：{res['name']} v{res['version']}")

    def _quarantine_done(self, path, source=""):
        """下载完成后的检疫判定（两种内核共用）"""
        if userscripts.is_userscript_name(os.path.basename(path)):
            self._install_userscript_file(path, source)
            return
        action, target = quarantine.quarantine_file(path, source)
        if action == "blocked":
            self._blocked_count += 1
            self._update_counts()
            QMessageBox.warning(
                self, "检疫结果：已封锁",
                f"文件含威胁特征，已封锁在隔离区：\n{target}\n\n"
                f"（文件已加 .blocked 后缀并设为只读）")
        else:
            self.status_label.setText(f"检疫通过，已放行：{target}")

    def _on_download_requested(self, download):
        url = download.url().toString()
        name = download.suggestedFileName() or "download"

        if userscripts.is_userscript_name(name):
            os.makedirs(userscripts.incoming_dir(), exist_ok=True)
            download.setDownloadDirectory(userscripts.incoming_dir())
            download.setDownloadFileName(name)
            download.accept()
            self.status_label.setText(f"检测到用户脚本，准备安装：{name}")
            download.stateChanged.connect(
                lambda st, d=download, u=url: self._on_download_state(d, st, u))
            return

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
            lambda st, d=download, u=url: self._on_download_state(d, st, u))

    def _on_download_state(self, download, state, source=""):
        try:
            if state == QWebEngineDownloadRequest.DownloadState.DownloadCompleted:
                self._quarantine_done(download.path(), source)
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
        try:
            if self.gsb:
                self.gsb.stop()
            if self.feed:
                self.feed.stop()
            if self.content:
                self.content.stop()
            if self._vision_timer:
                self._vision_timer.stop()
            if self.vision:
                self.vision.stop()
        except Exception:  # noqa: BLE001
            pass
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








