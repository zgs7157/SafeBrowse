# -*- coding: utf-8 -*-
"""WebView2 渲染内核适配层（v1.8.0 迁移）。

设计目标：把 QtWebEngine 的渲染面换成 Edge WebView2，绕开官方 Qt wheel
未编入 H.264/AAC 的限制；对外暴露与 QWebEngineView 相近的接口，让上层
（browser/app.py）改动尽量小。

关键约束：
- 创建 WebView2 控制器的线程必须是 STA，且必须在 CLR 初始化前设定。
  因此 main.py 需要先 ``import browser.wv2`` 再创建 QApplication。
- 所有 controller / core 调用都必须在 UI 线程完成；这里用 Qt 事件泵等待
  .NET Task 完成，避免阻塞窗口重绘。
"""
import ctypes
import ctypes.wintypes as wt
import json
import os
import sys
import time

from PySide6.QtCore import QEvent, QPoint, QTimer, QUrl, Signal, Qt
from PySide6.QtGui import QPixmap
from PySide6.QtWidgets import QApplication, QWidget

def _vendor_dir():
    """打包后在 _internal/vendor/webview2，源码运行在 <项目>/vendor/webview2。"""
    base = getattr(sys, "_MEIPASS", None)
    if base:
        return os.path.join(base, "vendor", "webview2")
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "vendor", "webview2")


VENDOR = _vendor_dir()

_clr = None
_env = None
_runtime_error = None
_class_registered = False
_wndproc_ref = None

_lib_user32 = ctypes.windll.user32
_lib_kernel32 = ctypes.windll.kernel32
_ole32 = ctypes.windll.ole32

LRESULT = ctypes.c_ssize_t
WPARAM = ctypes.c_size_t
LPARAM = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wt.HWND, ctypes.c_uint, WPARAM, LPARAM)


class _WNDCLASSW(ctypes.Structure):
    _fields_ = [
        ("style", ctypes.c_uint),
        ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wt.HINSTANCE),
        ("hIcon", wt.HICON),
        ("hCursor", wt.HANDLE),
        ("hbrBackground", wt.HBRUSH),
        ("lpszMenuName", wt.LPCWSTR),
        ("lpszClassName", wt.LPCWSTR),
    ]


_lib_user32.DefWindowProcW.argtypes = [wt.HWND, ctypes.c_uint, WPARAM, LPARAM]
_lib_user32.DefWindowProcW.restype = LRESULT
_lib_user32.CreateWindowExW.argtypes = [
    ctypes.c_ulong, wt.LPCWSTR, wt.LPCWSTR, ctypes.c_ulong,
    ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
    wt.HWND, wt.HMENU, wt.HINSTANCE, ctypes.c_void_p]
_lib_user32.CreateWindowExW.restype = wt.HWND
_lib_user32.RegisterClassW.argtypes = [ctypes.POINTER(_WNDCLASSW)]
_lib_user32.RegisterClassW.restype = ctypes.c_ushort
_lib_user32.SetWindowPos.argtypes = [
    wt.HWND, wt.HWND, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_uint]
_lib_user32.SetWindowPos.restype = wt.BOOL
_lib_user32.GetClientRect.argtypes = [wt.HWND, ctypes.POINTER(wt.RECT)]
_lib_user32.GetClientRect.restype = wt.BOOL
_lib_user32.SetFocus.argtypes = [wt.HWND]
_lib_user32.SetFocus.restype = wt.HWND
_lib_kernel32.GetModuleHandleW.argtypes = [wt.LPCWSTR]
_lib_kernel32.GetModuleHandleW.restype = wt.HINSTANCE

C_WS_CHILD = 0x40000000
C_WS_VISIBLE = 0x10000000
C_WS_CLIPCHILDREN = 0x02000000
C_WS_CLIPSIBLINGS = 0x04000000


def ensure_sta():
    """在 CLR/Qt 之前把主线程设为 STA（幂等）。"""
    try:
        _ole32.CoInitializeEx.argtypes = [ctypes.c_void_p, ctypes.c_uint]
        _ole32.CoInitializeEx.restype = ctypes.c_long
        return _ole32.CoInitializeEx(None, 0x2)  # COINIT_APARTMENTTHREADED
    except Exception:  # noqa: BLE001
        return None


# 导入即占位：pythonnet 的 netfx 运行时会把线程定成 MTA，之后再改就晚了
_STA_RESULT = ensure_sta()


def available():
    """WebView2 是否可用：需真实桌面会话（offscreen/minimal 平台下退回 Qt 内核）。"""
    forced = os.environ.get("SBX_ENGINE", "").strip().lower()
    if forced == "qt":
        return False
    if forced != "wv2":
        plat = os.environ.get("QT_QPA_PLATFORM", "").strip().lower()
        if plat in ("offscreen", "minimal"):
            return False
    return load_runtime() is not None


def load_runtime():
    """加载 CLR 与 WebView2 程序集，返回 CLR 模块；失败返回 None 并记录原因。"""
    global _clr, _runtime_error
    if _clr is not None:
        return _clr
    if _runtime_error is not None:
        return None
    try:
        ensure_sta()
        if not os.path.isdir(VENDOR):
            raise RuntimeError("缺少 vendor/webview2 依赖目录")
        os.add_dll_directory(VENDOR)
        if VENDOR not in sys.path:
            sys.path.insert(0, VENDOR)
        import clr  # noqa: F401
        clr.AddReference("System.Drawing")
        clr.AddReference(os.path.join(VENDOR, "Microsoft.Web.WebView2.Core.dll"))
        _clr = clr
        return _clr
    except Exception as exc:  # noqa: BLE001
        _runtime_error = str(exc)
        return None


def last_error():
    return _runtime_error


def _pump(seconds=0.01):
    """没有 QApplication 时用的 Win32 消息泵。"""
    msg = wt.MSG()
    end = time.time() + seconds
    while time.time() < end:
        if _lib_user32.PeekMessageW(ctypes.byref(msg), None, 0, 0, 1):
            _lib_user32.TranslateMessage(ctypes.byref(msg))
            _lib_user32.DispatchMessageW(ctypes.byref(msg))
        else:
            time.sleep(0.002)


def wait_task(task, timeout=30.0):
    """等待 .NET Task 完成，期间保持事件循环转动（避免界面假死）。"""
    app = QApplication.instance()
    end = time.time() + timeout
    while not task.IsCompleted:
        if time.time() > end:
            raise TimeoutError("WebView2 操作超时")
        if app is not None:
            app.processEvents()
        else:
            _pump(0.008)
    return task.Result


def _user_data_dir():
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    path = os.path.join(base, "SafeBrowse", "wv2")
    os.makedirs(path, exist_ok=True)
    return path


def get_environment():
    """全局共享的 CoreWebView2Environment（同一个用户数据目录）。

    创建时打开 AreBrowserExtensionsEnabled，否则 Profile.AddBrowserExtensionAsync
    会直接返回 ERROR_NOT_SUPPORTED（0x80070032）。
    """
    global _env, _runtime_error
    if _env is not None:
        return _env
    if load_runtime() is None:
        raise RuntimeError("WebView2 运行时不可用: %s" % (_runtime_error or "unknown"))
    from Microsoft.Web.WebView2.Core import (CoreWebView2Environment,
                                             CoreWebView2EnvironmentOptions)
    opts = None
    try:
        opts = CoreWebView2EnvironmentOptions()
        opts.AreBrowserExtensionsEnabled = True
    except Exception as exc:  # noqa: BLE001
        _dbg("env options ext flag failed", exc)
    if opts is not None:
        task = CoreWebView2Environment.CreateAsync(None, _user_data_dir(), opts)
    else:
        task = CoreWebView2Environment.CreateAsync(None, _user_data_dir(), None)
    _env = wait_task(task, 60)
    return _env


_DEBUG = bool(os.environ.get("SBX_WV2_DEBUG"))


def _dbg(*args):
    if _DEBUG:
        print("[wv2]", *args, file=sys.stderr, flush=True)


def _register_class():
    global _class_registered, _wndproc_ref
    if _class_registered:
        return True

    def _proc(hwnd, msg, wp, lp):
        return _lib_user32.DefWindowProcW(hwnd, msg, wp, lp)

    _wndproc_ref = WNDPROC(_proc)
    cls = _WNDCLASSW()
    cls.style = 0x0020 | 0x0002
    cls.lpfnWndProc = _wndproc_ref
    cls.hInstance = _lib_kernel32.GetModuleHandleW(None)
    cls.hCursor = _lib_user32.LoadCursorW(None, 32512)
    cls.hbrBackground = ctypes.windll.gdi32.CreateSolidBrush(0xFFFFFF)
    cls.lpszClassName = "SbWv2Host"
    try:
        _lib_user32.RegisterClassW(ctypes.byref(cls))
    except Exception:  # noqa: BLE001
        pass
    _class_registered = True
    return True


class Wv2Page:
    """QWebEnginePage 的替代外壳，只实现上层实际用到的几个方法。"""

    def __init__(self, view):
        self._view = view

    def runJavaScript(self, script, callback=None):
        self._view.run_javascript(script, callback)

    def setHtml(self, html, base_url=None):
        self._view.set_html(html, base_url)

    def settings(self):
        return self._view.wv_settings

    def setDevToolsPage(self, _page):
        return None

    def history(self):
        return None


class WvSettings:
    """极简设置壳：上层按枚举 attribute 写值，这里翻译成 WebView2 settings。"""

    def __init__(self):
        self._values = {}

    def setAttribute(self, attr, value):
        name = getattr(attr, "name", str(attr))
        self._values[name] = bool(value)


class Wv2View(QWidget):
    """单标签页的 WebView2 承载控件（原生子窗口 + Qt 信号适配）。"""

    urlChanged = Signal(QUrl)
    titleChanged = Signal(str)
    loadStarted = Signal()
    loadProgress = Signal(int)
    loadFinished = Signal(bool)
    newWindowRequested = Signal(str)
    downloadRequested = Signal(object)
    contextMenuRequested = Signal(QPoint, str)
    rendererFailed = Signal(int, int)
    historyChanged = Signal(bool, bool)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._hwnd = None
        self._child = None
        self._controller = None
        self._core = None
        self._handlers = []
        self._ready = False
        self._pseudo_url = ""
        self._internal_nav = False
        self._title = ""
        self._nav_blocker = None      # func(url_str) -> (blocked: bool, html, reason)
        self._resource_filter = None  # func(url_str, is_main) -> bool (True=放行)
        self._progress_value = 0
        self._loading = False        # 是否正在导航（网络慢≠页面卡死）
        self._init_ids = {}           # key -> WebView2 注入脚本 id（幂等替换用）
        self.wv_settings = WvSettings()
        self._page = Wv2Page(self)
        self.setAttribute(Qt.WA_NativeWindow, True)
        self.setFocusPolicy(Qt.StrongFocus)
        self._init_native()

    # ---------- 原生窗口与控制器的初始化 ----------
    def _init_native(self):
        if load_runtime() is None:
            raise RuntimeError("WebView2 运行时不可用: %s" % (_runtime_error or "unknown"))
        from System import IntPtr as SysIntPtr
        from System.Drawing import Rectangle

        _register_class()
        self._hwnd = int(self.winId())
        self._child = _lib_user32.CreateWindowExW(
            0, "SbWv2Host", "",
            C_WS_CHILD | C_WS_VISIBLE | C_WS_CLIPCHILDREN | C_WS_CLIPSIBLINGS,
            0, 0, max(1, self.width()), max(1, self.height()),
            self._hwnd, None, _lib_kernel32.GetModuleHandleW(None), None)

        env = get_environment()
        task = env.CreateCoreWebView2ControllerAsync(SysIntPtr(self._child))
        self._controller = wait_task(task, 60)

        dpr = self.devicePixelRatioF() or 1.0
        w = max(1, int(self.width() * dpr))
        h = max(1, int(self.height() * dpr))
        self._controller.Bounds = Rectangle(0, 0, w, h)
        self._controller.IsVisible = True
        self._core = self._controller.CoreWebView2
        try:
            st = self._core.Settings
            st.AreDevToolsEnabled = True
            st.AreDefaultContextMenusEnabled = False   # 用自绘右键菜单
            st.AreBrowserAcceleratorKeysEnabled = True
            st.IsStatusBarEnabled = False
        except Exception as exc:  # noqa: BLE001
            _dbg("settings fail", exc)
        self._wire_events()
        try:
            self._controller.ZoomFactor = 1.0
        except Exception:  # noqa: BLE001
            pass
        self._ready = True

    def _wire_events(self):
        import System
        import Microsoft.Web.WebView2.Core as C

        obj = System.Object
        table = [
            ("add_NavigationStarting", "CoreWebView2NavigationStartingEventArgs"),
            ("add_SourceChanged", "CoreWebView2SourceChangedEventArgs"),
            ("add_DocumentTitleChanged", None),
            ("add_HistoryChanged", None),
            ("add_NavigationCompleted", "CoreWebView2NavigationCompletedEventArgs"),
            ("add_NewWindowRequested", "CoreWebView2NewWindowRequestedEventArgs"),
            ("add_DownloadStarting", "CoreWebView2DownloadStartingEventArgs"),
            ("add_WebResourceRequested", "CoreWebView2WebResourceRequestedEventArgs"),
            ("add_WebMessageReceived", "CoreWebView2WebMessageReceivedEventArgs"),
            ("add_ProcessFailed", "CoreWebView2ProcessFailedEventArgs"),
        ]
        funcs = {
            "add_NavigationStarting": self._on_nav_starting,
            "add_SourceChanged": self._on_source_changed,
            "add_DocumentTitleChanged": self._on_title_changed,
            "add_HistoryChanged": self._on_history_changed,
            "add_NavigationCompleted": self._on_nav_completed,
            "add_NewWindowRequested": self._on_new_window,
            "add_DownloadStarting": self._on_download_starting,
            "add_WebResourceRequested": self._on_web_resource,
            "add_WebMessageReceived": self._on_web_message,
            "add_ProcessFailed": self._on_process_failed,
        }
        for add_name, args_name in table:
            args_type = getattr(C, args_name) if args_name else obj
            try:
                delegate = System.EventHandler[args_type](funcs[add_name])
                getattr(self._core, add_name)(delegate)
                self._handlers.append(delegate)
                _dbg("hooked", add_name)
            except Exception as exc:  # noqa: BLE001
                _dbg("hook FAILED", add_name, type(exc).__name__, exc)

        try:
            ctx = C.CoreWebView2WebResourceContext
            self._core.AddWebResourceRequestedFilter("*", ctx.All)
            _dbg("filter ok")
        except Exception as exc:  # noqa: BLE001
            _dbg("filter fail", exc)

    # ---------- 事件处理 ----------
    def _on_nav_starting(self, _sender, args):
        try:
            url = str(args.Uri or "")
            if self._internal_nav:
                # NavigateToString 自己触发的导航：不参与拦截，也不冲掉伪 URL
                self._internal_nav = False
                self.loadStarted.emit()
                self.loadProgress.emit(5)
                return
            if self._nav_blocker is not None:
                res = self._nav_blocker(url)
                blocked, html, pseudo = (res + ("", "", ""))[:3]
                if blocked:
                    args.Cancel = True
                    self._loading = False
                    if pseudo:
                        self._pseudo_url = pseudo
                        self.urlChanged.emit(QUrl(pseudo))
                    if html:
                        QTimer.singleShot(0, lambda h=html: self._navigate_quiet(h))
                    return
            self._pseudo_url = ""
            self._loading = True
            self._progress_value = 5
            self.loadStarted.emit()
            self.loadProgress.emit(5)
        except Exception as exc:  # noqa: BLE001
            _dbg("nav_starting fail", exc)

    def _navigate_quiet(self, html):
        self._internal_nav = True
        try:
            self._core.NavigateToString(html)
        except Exception:  # noqa: BLE001
            self._internal_nav = False

    def _on_source_changed(self, _sender, _args):
        try:
            self.urlChanged.emit(self.url())
        except Exception:  # noqa: BLE001
            pass

    def _on_title_changed(self, _sender, _args):
        try:
            self._title = str(self._core.DocumentTitle or "")
            self.titleChanged.emit(self._title)
        except Exception:  # noqa: BLE001
            pass

    def _on_nav_completed(self, _sender, args):
        try:
            ok = bool(args.IsSuccess)
            self._loading = False
            self._progress_value = 100
            self.loadProgress.emit(100)
            self.loadFinished.emit(ok)
        except Exception:  # noqa: BLE001
            pass

    def _on_new_window(self, _sender, args):
        uri = ""
        try:
            uri = str(args.Uri or "")
        except Exception:  # noqa: BLE001
            uri = ""
        try:
            args.Handled = True
        except Exception:  # noqa: BLE001
            pass
        self.newWindowRequested.emit(uri)

    def _on_download_starting(self, _sender, args):
        try:
            self.downloadRequested.emit(args)
        except Exception:  # noqa: BLE001
            pass
        # 接管下载：屏蔽 Edge 默认下载流程，落盘路径完全由应用的检疫逻辑决定
        try:
            args.Handled = True
        except Exception:  # noqa: BLE001
            pass

    def _on_web_resource(self, _sender, args):
        # 只做轻量拦截：命中黑名单域名直接返回 403，避免拉取子资源
        try:
            if self._resource_filter is None:
                return
            uri = str(args.Request.Uri or "")
            if self._resource_filter(uri, False):
                return
            env = get_environment()
            mem = _empty_stream()
            args.Response = env.CreateWebResourceResponse(mem, 403, "Blocked", "")
        except Exception:  # noqa: BLE001
            pass

    def _on_web_message(self, _sender, args):
        try:
            raw = str(args.WebMessageAsJson or "")
            data = json.loads(raw)
            if isinstance(data, dict) and data.get("t") == "ctxmenu":
                pos = self.mapToGlobal(QPoint(int(data.get("x", 0)), int(data.get("y", 0))))
                self.contextMenuRequested.emit(pos, str(data.get("link", "")))
        except Exception:  # noqa: BLE001
            pass

    def _on_history_changed(self, _sender, _args):
        try:
            self.historyChanged.emit(bool(self._core.CanGoBack),
                                     bool(self._core.CanGoForward))
        except Exception:  # noqa: BLE001
            pass

    def _on_process_failed(self, _sender, args):
        try:
            self.rendererFailed.emit(int(args.ProcessFailedKind), 0)
        except Exception:  # noqa: BLE001
            pass

    # ---------- 对外 API（贴近 QWebEngineView） ----------
    def page(self):
        return self._page

    def url(self):
        if self._pseudo_url:
            return QUrl(self._pseudo_url)
        try:
            return QUrl(str(self._core.Source or ""))
        except Exception:  # noqa: BLE001
            return QUrl()

    def title(self):
        return self._title

    def isLoading(self):
        """导航中（含等首字节）。网络慢时也是 True —— 不能当成页面卡死。"""
        return bool(self._loading)

    def load(self, url):
        if isinstance(url, QUrl):
            target = url.toString()
        else:
            target = str(url)
        self._pseudo_url = ""
        self._internal_nav = False
        try:
            self._core.Navigate(target)
        except Exception:  # noqa: BLE001
            pass

    def setUrl(self, url):
        self.load(url)

    def setHtml(self, html, baseUrl=None):
        pseudo = baseUrl.toString() if isinstance(baseUrl, QUrl) else str(baseUrl or "")
        if pseudo:
            self._pseudo_url = pseudo
        self._navigate_quiet(html)
        if pseudo:
            self.urlChanged.emit(QUrl(pseudo))

    set_html = setHtml

    def back(self):
        try:
            if self._core.CanGoBack:
                self._core.GoBack()
        except Exception:  # noqa: BLE001
            pass

    def can_back(self):
        try:
            return bool(self._core.CanGoBack)
        except Exception:  # noqa: BLE001
            return False

    def can_forward(self):
        try:
            return bool(self._core.CanGoForward)
        except Exception:  # noqa: BLE001
            return False

    def forward(self):
        try:
            if self._core.CanGoForward:
                self._core.GoForward()
        except Exception:  # noqa: BLE001
            pass

    def reload(self):
        try:
            self._core.Reload()
        except Exception:  # noqa: BLE001
            pass

    def stop(self):
        try:
            self._core.Stop()
        except Exception:  # noqa: BLE001
            pass

    def setZoomFactor(self, factor):
        try:
            self._controller.ZoomFactor = float(factor)
        except Exception:  # noqa: BLE001
            pass

    def zoomFactor(self):
        try:
            return float(self._controller.ZoomFactor)
        except Exception:  # noqa: BLE001
            return 1.0

    def run_javascript(self, script, callback=None):
        try:
            task = self._core.ExecuteScriptAsync(str(script))
        except Exception:  # noqa: BLE001
            return

        def poll():
            if not task.IsCompleted:
                QTimer.singleShot(15, poll)
                return
            value = None
            try:
                raw = task.Result
                value = json.loads(raw) if isinstance(raw, str) else raw
            except Exception:  # noqa: BLE001
                value = None
            if callback is not None:
                try:
                    callback(value)
                except Exception:  # noqa: BLE001
                    pass

        QTimer.singleShot(15, poll)

    def add_init_script(self, source, at_document_ready=True, key=None):
        """常驻注入脚本；DocumentReady 用 DOMContentLoaded 包一层。

        key 给了就做幂等替换：同一 key 重复注册会先把旧的那条从内核里摘掉
        （用户脚本改一次就得重编一段，不摘会越叠越多、同一脚本跑多遍）。
        """
        if not source:
            return None
        code = str(source)
        if at_document_ready:
            code = ("(function(){function _r(){%s}if(document.readyState"
                    "==='loading'){document.addEventListener('DOMContentLoaded',_r);}"
                    "else{_r();}})();" % code)
        try:
            if key:
                old = self._init_ids.get(key)
                if old:
                    try:
                        self._core.RemoveScriptToExecuteOnDocumentCreated(old)
                    except Exception:  # noqa: BLE001
                        pass
            task = self._core.AddScriptToExecuteOnDocumentCreatedAsync(code)
            if key:
                try:
                    sid = wait_task(task, 5.0)
                    self._init_ids[key] = str(sid)
                except Exception:  # noqa: BLE001
                    pass
            return True
        except Exception:  # noqa: BLE001
            return None

    def open_devtools(self):
        try:
            self._core.OpenDevToolsWindow()
        except Exception:  # noqa: BLE001
            pass

    def set_blocker(self, func):
        self._nav_blocker = func

    def set_web_prefs(self, js_enabled=None, images_enabled=None):
        try:
            st = self._core.Settings
            if js_enabled is not None:
                st.IsScriptEnabled = bool(js_enabled)
            if images_enabled is not None:
                st.AreImagesEnabled = bool(images_enabled)
        except Exception as exc:  # noqa: BLE001
            _dbg("prefs fail", exc)

    def set_resource_filter(self, func):
        self._resource_filter = func

    def cookies_for(self, url, timeout=3.0):
        try:
            task = self._core.CookieManager.GetCookiesAsync(str(url))
            items = wait_task(task, timeout)
            out = []
            for c in items:
                out.append({"domain": str(c.Domain), "name": str(c.Name),
                            "value": str(c.Value), "path": str(c.Path),
                            "secure": bool(c.IsSecure)})
            return out
        except Exception:  # noqa: BLE001
            return []

    def capture_png(self):
        """抓取当前可视区域（供内容守卫缩略图使用）。"""
        try:
            from System.IO import MemoryStream
            fmt = __import__("Microsoft.Web.WebView2.Core",
                             fromlist=["CoreWebView2"]).CoreWebView2CapturePreviewImageFormat
            stream = MemoryStream()
            wait_task(self._core.CapturePreviewAsync(fmt.Png, stream), 6)
            data = bytes(stream.ToArray())
            _dbg("capture bytes", len(data))
            pix = QPixmap()
            pix.loadFromData(data, "PNG")
            return pix
        except Exception as exc:  # noqa: BLE001
            _dbg("capture fail", exc)
            return QPixmap()

    def capture_async(self, callback):
        """非阻塞抓帧：完成时回调 QPixmap（失败给空图）。"""
        try:
            from System.IO import MemoryStream
            fmt = __import__("Microsoft.Web.WebView2.Core",
                             fromlist=["CoreWebView2"]).CoreWebView2CapturePreviewImageFormat
            stream = MemoryStream()
            task = self._core.CapturePreviewAsync(fmt.Png, stream)
        except Exception as exc:  # noqa: BLE001
            _dbg("capture_async start fail", exc)
            callback(QPixmap())
            return

        def poll():
            if not task.IsCompleted:
                QTimer.singleShot(20, poll)
                return
            pix = QPixmap()
            try:
                pix.loadFromData(bytes(stream.ToArray()), "PNG")
            except Exception:  # noqa: BLE001
                pass
            callback(pix)

        QTimer.singleShot(20, poll)

    def grab(self):
        return self.capture_png()

    # ---------- 原生扩展（含后台 service worker） ----------
    @property
    def ready(self):
        return bool(self._ready)

    def profile(self):
        if self._controller is None:
            return None
        try:
            return self._controller.CoreWebView2.Profile
        except Exception:  # noqa: BLE001
            return None

    def list_extensions(self):
        """已安装扩展：[{id, name, enabled}]（含内核自带的两三个 Edge 组件）"""
        prof = self.profile()
        if prof is None:
            return []
        items = list(wait_task(prof.GetBrowserExtensionsAsync(), 60))
        return [{"id": str(e.Id), "name": str(e.Name), "enabled": bool(e.IsEnabled)}
                for e in items]

    def add_extension(self, path):
        """安装一个已解包的扩展目录；重复调用等于重装"""
        prof = self.profile()
        if prof is None:
            raise RuntimeError("WebView2 尚未就绪")
        ext = wait_task(prof.AddBrowserExtensionAsync(os.path.abspath(path)), 90)
        return {"id": str(ext.Id), "name": str(ext.Name), "enabled": bool(ext.IsEnabled)}

    def set_extension_enabled(self, ext_id, enabled):
        prof = self.profile()
        if prof is None:
            return False
        for e in list(wait_task(prof.GetBrowserExtensionsAsync(), 60)):
            if str(e.Id) == str(ext_id):
                wait_task(e.EnableAsync(bool(enabled)), 60)
                return True
        return False

    def remove_extension(self, ext_id):
        prof = self.profile()
        if prof is None:
            return False
        for e in list(wait_task(prof.GetBrowserExtensionsAsync(), 60)):
            if str(e.Id) == str(ext_id):
                wait_task(e.RemoveAsync(), 60)
                return True
        return False

    # ---------- 几何与焦点 ----------
    def apply_bounds(self):
        if not self._ready or self._controller is None:
            return
        dpr = self.devicePixelRatioF() or 1.0
        w = max(1, int(self.width() * dpr))
        h = max(1, int(self.height() * dpr))
        try:
            from System.Drawing import Rectangle
            self._controller.Bounds = Rectangle(0, 0, w, h)
        except Exception:  # noqa: BLE001
            pass
        if self._child:
            _lib_user32.SetWindowPos(self._child, None, 0, 0, w, h,
                                     0x0004 | 0x0010)  # SWP_NOZORDER | SWP_NOACTIVATE

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self.apply_bounds()

    def showEvent(self, event):
        super().showEvent(event)
        self.apply_bounds()

    def focusInEvent(self, event):
        super().focusInEvent(event)
        if self._child:
            _lib_user32.SetFocus(self._child)
        try:
            from Microsoft.Web.WebView2.Core import CoreWebView2MoveFocusReason
            self._controller.MoveFocus(CoreWebView2MoveFocusReason.Programmatic)
        except Exception:  # noqa: BLE001
            pass

    def closeEvent(self, event):
        self.dispose()
        super().closeEvent(event)

    def dispose(self):
        try:
            if self._controller is not None:
                self._controller.Close()
        except Exception:  # noqa: BLE001
            pass
        self._controller = None
        self._core = None
        self._ready = False


def _empty_stream():
    from System.IO import MemoryStream
    stream = MemoryStream()
    stream.Write(bytes(0), 0, 0)
    return stream


# 页面右键菜单：接管 contextmenu 事件，把落点和链接回传原生侧
CONTEXT_MENU_JS = """
(function(){
  if(window.__sbxCtxHooked) return; window.__sbxCtxHooked=true;
  document.addEventListener('contextmenu', function(e){
    try{
      var a=e.target.closest?e.target.closest('a'):null;
      window.chrome.webview.postMessage({t:'ctxmenu',x:e.clientX,y:e.clientY,
        link:a?a.href:''});
    }catch(_){}
  }, true);
})();
"""