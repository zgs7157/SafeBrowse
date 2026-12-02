# -*- coding: utf-8 -*-
"""Agent（v1.6.10）：页面卡死后，替人把杀软的「全盘扫描」点起来

为什么需要它
------------
火绒这类国产杀软不开放非交互的扫描入口。官方论坛给的 `HipsMain.exe -s <路径>`
在被自保拦住时进程秒退、界面都不弹（v1.6.9 实测过）。命令行这条路走不通，
那就退一步：像人一样把它的界面点开、点扫描。

不跟自保对抗——所有动作都是正常的前台鼠标点击，和人手点没有区别。

跑在独立子进程里（`SafeBrowse.exe --agent-scan --av 火绒`），原因有三：
  1. 进程一开始就设 DPI 感知，坐标和截图都是物理像素，不用来回换算；
  2. 鼠标 sleep 不会卡住浏览器界面；
  3. 万一点了不该点的，崩的也是这个短命进程。

只在「页面连续 N 秒没响应」（默认 10 秒）时由浏览器调起，并且有冷却时间。
"""
import ctypes
import ctypes.wintypes as wt
import glob
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from browser import settings  # noqa: E402
from shield import avscan  # noqa: E402

AGENT_SCAN_FLAG = "--agent-scan"

_u32 = ctypes.windll.user32

_DPI_DONE = False


def log(msg: str):
    try:
        os.makedirs(settings.LOG_DIR, exist_ok=True)
        with open(os.path.join(settings.LOG_DIR, "agent.log"),
                  "a", encoding="utf-8") as f:
            f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}\n")
    except OSError:
        pass


# ---------------- 进程与窗口 ----------------

def dpi_aware():
    """物理像素坐标。必须在任何窗口 API 之前调用一次。"""
    global _DPI_DONE
    if _DPI_DONE:
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)   # PER_MONITOR
    except Exception:  # noqa: BLE001
        try:
            _u32.SetProcessDPIAware()
        except Exception:  # noqa: BLE001
            pass
    _DPI_DONE = True


_WNDENUM = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)


def _visible_windows():
    """[(hwnd, title)]，只要可见且有标题的顶层窗口"""
    out = []

    def cb(hwnd, _):
        if not _u32.IsWindowVisible(hwnd):
            return True
        n = _u32.GetWindowTextLengthW(hwnd)
        if not n:
            return True
        buf = ctypes.create_unicode_buffer(n + 1)
        _u32.GetWindowTextW(hwnd, buf, n + 1)
        out.append((hwnd, buf.value))
        return True

    _u32.EnumWindows(_WNDENUM(cb), 0)
    return out


def find_window(keyword: str, timeout: float = 12.0):
    end = time.time() + timeout
    while time.time() < end:
        for hwnd, title in _visible_windows():
            if keyword in title:
                return hwnd, title
        time.sleep(0.3)
    return 0, ""


def window_rect(hwnd):
    r = wt.RECT()
    _u32.GetWindowRect(hwnd, ctypes.byref(r))
    return r.left, r.top, r.right, r.bottom


def force_foreground(hwnd) -> bool:
    """把窗口拉到最前。

    Windows 有前台锁：后台进程直接 SetForegroundWindow 会被忽略。先敲一下
    ALT，系统就认为有用户输入，随后这次置前才生效。
    """
    _u32.ShowWindow(hwnd, 9)          # SW_RESTORE
    _u32.keybd_event(0x12, 0, 0, 0)
    ok = _u32.SetForegroundWindow(hwnd)
    _u32.BringWindowToTop(hwnd)
    _u32.keybd_event(0x12, 0, 2, 0)
    time.sleep(0.9)
    return bool(ok) and _u32.GetForegroundWindow() == hwnd


def click(x, y, wait: float = 0.6):
    _u32.SetCursorPos(int(x), int(y))
    time.sleep(0.22)
    _u32.mouse_event(0x0002, 0, 0, 0, 0)   # LEFTDOWN
    time.sleep(0.09)
    _u32.mouse_event(0x0004, 0, 0, 0, 0)   # LEFTUP
    time.sleep(wait)


def grab(rect):
    """截一块屏幕。延迟导入 PIL，避免主程序启动时就加载。"""
    from PIL import ImageGrab
    return ImageGrab.grab(bbox=rect)


# ---------------- 界面识别 ----------------

def _is_button_orange(px) -> bool:
    """火绒主按钮的橙色族。常态 (224,158,75)，悬停略亮，用区间判定。"""
    r, g, b = px[0], px[1], px[2]
    return r > 200 and 125 < g < 195 and b < 115


def find_primary_button(img, min_width: int = 150):
    """在窗口截图里找那个大橙色按钮，返回窗口内相对 bbox。

    按行统计橙色像素，把连续行切成若干横带，逐带取橙色像素的 x 并集——
    只用中间一行的话，鼠标悬停导致该行变色就把右边界算窄了，箭头会点偏到
    文字区，结果启动的是「快速查杀」。

    光靠「够宽」会误判：扫描结果页顶部那条橙色进度带宽度是窗口的八成，
    会被当成按钮，点下去等于在标题栏乱点（实测能把窗口点没）。所以同时
    卡高度（进度条太扁、标题栏太厚）和宽度上限。
    """
    w, h = img.size
    px = img.load()
    dense = []
    for y in range(h):
        cnt = 0
        for x in range(0, w, 2):
            if _is_button_orange(px[x, y]):
                cnt += 1
        if cnt * 2 > 60:
            dense.append(y)
    if not dense:
        return None

    segs, cur = [], [dense[0]]
    for y in dense[1:]:
        if y - cur[-1] <= 2:
            cur.append(y)
        else:
            segs.append(cur)
            cur = [y]
    segs.append(cur)

    max_width = int(w * 0.5)
    for band in segs:
        if not 16 <= len(band) <= 90:      # 太扁是进度条，太厚是标题栏
            continue
        y0, y1 = band[0], band[-1]
        xs = []
        for y in range(y0, y1 + 1):
            for x in range(w):
                if _is_button_orange(px[x, y]):
                    xs.append(x)
        if not xs:
            continue
        x0, x1 = min(xs), max(xs)
        if min_width <= x1 - x0 <= max_width:
            return x0, x1, y0, y1
    return None


def orange_fill(img, box) -> float:
    """某个区域内橙色像素的占比。

    用它判断「有没有切页」比再找一遍按钮可靠：首页那个大按钮占满整块区域，
    切到扫描页后同一位置是深色空白，占比会直接掉到接近 0。
    """
    x0, x1, y0, y1 = box
    w, h = img.size
    x0, x1 = max(0, x0), min(w - 1, x1)
    y0, y1 = max(0, y0), min(h - 1, y1)
    if x1 <= x0 or y1 <= y0:
        return 0.0
    px = img.load()
    hit = total = 0
    for y in range(y0, y1 + 1):
        for x in range(x0, x1 + 1):
            total += 1
            if _is_button_orange(px[x, y]):
                hit += 1
    return hit / max(total, 1)


def dark_ratio(img) -> float:
    """深色像素占比，用来确认截到的是杀软界面而不是别的窗口"""
    w, h = img.size
    px = img.load()
    dark = total = 0
    for y in range(0, h, 7):
        for x in range(0, w, 7):
            total += 1
            r, g, b = px[x, y][:3]
            if r < 60 and g < 60 and b < 60:
                dark += 1
    return dark / max(total, 1)


# ---------------- 杀软剧本 ----------------

def _launch(av: dict) -> bool:
    """唤起杀软主界面。

    优先 explorer.exe 转交——直接 Popen 会被火绒自保静默拦掉（进程秒退），
    交给 shell 启动就跟用户双击一样放行。
    """
    exe = av.get("main_exe") or ""
    if not exe or not os.path.isfile(exe):
        return False
    try:
        subprocess.Popen(["explorer.exe", exe])
        return True
    except OSError:
        pass
    try:
        ctypes.windll.shell32.ShellExecuteW(None, "open", exe, None, None, 1)
        return True
    except Exception:  # noqa: BLE001
        return False


NAV_X = 0.051
# 左侧导航各图标的大致纵向位置。不同版本、不同选中态下项数和顺序会变，
# 所以不写死「第几个是病毒查杀」，而是挨个试，谁能截到橙色大按钮就是谁。
NAV_YS = (0.19, 0.25, 0.31)


def _find_done(img):
    """结果页右上角那个橙色「完成」按钮的中心（窗口内坐标），没有返回 None。

    用色块本身定位，不写死比例：右上角紧挨着「最小化/关闭」，差几十像素就
    点到标题栏上去了（实测把窗口点最小化过）。同时卡一下尺寸，橙色的小
    装饰别处也有，尺寸对不上就不认。
    """
    w, h = img.size
    px = img.load()
    xs, ys = [], []
    for y in range(int(h * 0.08), int(h * 0.20)):
        for x in range(int(w * 0.82), int(w * 0.99)):
            if _is_button_orange(px[x, y]):
                xs.append(x)
                ys.append(y)
    if len(xs) < 400:
        return None
    bw, bh = max(xs) - min(xs), max(ys) - min(ys)
    if not (60 <= bw <= 150 and 18 <= bh <= 55):
        return None
    return (min(xs) + max(xs)) // 2, (min(ys) + max(ys)) // 2


def _done_visible(img) -> bool:
    return _find_done(img) is not None


def _warm_click(l, t, r, b):
    """点一下标题栏空白处，把窗口真正激活。

    被最小化过的窗口经 ShowWindow 拉回来之后，第一下点击常被系统吃掉——
    只拿来激活窗口，不往控件上传。不先垫这一下，脚本第一次点「完成」或者
    点按钮就白点了，日志看着像「点了没反应」。
    """
    click(l + int((r - l) * 0.5), t + 12, wait=0.6)


def _goto_scan_home(l, t, r, b):
    """把界面导回「病毒查杀」首页（有橙色大按钮那一态）。

    这一页有两个状态：带「快速查杀」大按钮的首页，和扫完之后的结果页。
    结果页没有大按钮，右上角挂着个橙色「完成」，点它才回首页——光点左侧
    导航是不够的，导航只是切到这一页，页面还停在结果态。
    """
    img = grab((l, t, r, b))
    for attempt in range(4):
        pt = _find_done(img)
        if pt:
            log(f"  看到结果页的「完成」({pt[0]},{pt[1]})，先点回首页")
            click(l + pt[0], t + pt[1], wait=2.0)
            img = grab((l, t, r, b))
        box = find_primary_button(img)
        if box:
            return img, box
        frac = NAV_YS[attempt % len(NAV_YS)]
        click(l + int((r - l) * NAV_X), t + int((b - t) * frac), wait=1.3)
        img = grab((l, t, r, b))
        box = find_primary_button(img)
        if box:
            log(f"  左侧导航 {frac:.2f} 命中查杀页")
            return img, box
    return img, None


def huorong_full_scan(hwnd) -> dict:
    """火绒 6.x：首页 -> 下拉箭头 -> 全盘查杀。

    火绒界面全程自绘，没有 UIA 控件树，只能靠截图找橙色主按钮。首页是
    「快速查杀」+ 右侧下拉箭头，箭头弹出的菜单贴在按钮正下方、和按钮同宽，
    第一项「全盘查杀」中心约在按钮底边 + 38px。

    窗口不一定停在首页（上回扫完就停在结果页、或者手点到了别的页），
    找不到按钮就挨个点左侧导航，直到截出查杀页为止。

    每一步都留一张截图到 logs\\agent_view.png，事后能回看当时到底什么样。
    """
    l, t, r, b = window_rect(hwnd)
    _warm_click(l, t, r, b)
    img = grab((l, t, r, b))
    box = find_primary_button(img)
    if not box:
        log("  当前不是查杀首页，挨个点左侧导航找")
        img, box = _goto_scan_home(l, t, r, b)
    if not box:
        return {"ok": False, "detail": "窗口里没找到橙色主按钮（界面可能不是首页）"}
    x0, x1, y0, y1 = box
    log(f"  主按钮 bbox={box} 宽={x1 - x0}")

    # 观察图：点到之前先留一张现场
    try:
        os.makedirs(settings.LOG_DIR, exist_ok=True)
        img.save(os.path.join(settings.LOG_DIR, "agent_view.png"))
    except OSError:
        pass

    # 1) 点右侧下拉箭头
    ax, ay = l + x1 - 14, t + (y0 + y1) // 2
    click(ax, ay, wait=1.3)
    log(f"  点下拉箭头 ({ax},{ay})")

    # 2) 菜单第一项「全盘查杀」
    item_x = l + (x0 + x1) // 2
    item_y = t + y1 + 38
    click(item_x, item_y, wait=1.5)
    log(f"  点全盘查杀 ({item_x},{item_y})")

    # 3) 等它切页：原来大按钮那一块应该不再是橙色
    time.sleep(4.0)
    img3 = grab((l, t, r, b))
    f3 = orange_fill(img3, box)
    d3 = dark_ratio(img3)
    log(f"  原按钮区橙色 {f3:.2f} / 深色 {d3:.2f}")

    if f3 < 0.2 and d3 > 0.35:
        return {"ok": True, "detail": f"全盘查杀已开扫（橙色 {f3:.0%}）"}

    # 4) 全盘没点上：退一步点按钮本体（快速查杀），至少让杀软动起来
    log("  全盘没切成功，退一步试快速查杀")
    click(l + (x0 + x1) // 2, t + (y0 + y1) // 2, wait=2.6)
    img4 = grab((l, t, r, b))
    f4 = orange_fill(img4, box)
    log(f"  快速查杀降级：原按钮区橙色 {f4:.2f}")
    if f4 < 0.2:
        return {"ok": True,
                "detail": f"全盘没点动，已退一步启动快速查杀（橙色 {f4:.0%}）"}
    return {"ok": False,
            "detail": f"全盘和快速查杀都没点动（橙色 {f3:.0%}/{f4:.0%}），"
                      f"先看杀软界面是不是被别的窗口挡着"}



def uia_click(hwnd, words, max_scan: int = 4000) -> str:
    """在窗口的控件树里找名字含 words 之一的控件并点击，返回点中的名字。

    火绒那种全自绘界面一个子控件都没有，直接返回空串——调用方据此判定
    「这杀软不吃控件树」，转去走截图剧本。
    """
    try:
        import uiautomation as auto  # noqa: F401
    except Exception as e:  # noqa: BLE001
        log(f"  uiautomation 不可用：{e}")
        return ""
    try:
        root = auto.ControlFromHandle(hwnd)
    except Exception as e:  # noqa: BLE001
        log(f"  取控件树失败：{e}")
        return ""
    if root is None:
        return ""
    stack, seen = [(root, 0)], 0
    low_words = [w.lower() for w in words]
    while stack:
        ctrl, depth = stack.pop()
        if depth > 14:
            continue
        try:
            kids = ctrl.GetChildren()
        except Exception:  # noqa: BLE001
            kids = []
        for k in kids:
            seen += 1
            if seen > max_scan:
                break
            try:
                nm = (k.Name or "").strip()
            except Exception:  # noqa: BLE001
                nm = ""
            if nm and any(w in nm.lower() for w in low_words):
                try:
                    k.Click()
                    log(f"  控件树点中「{nm}」")
                    return nm
                except Exception:  # noqa: BLE001
                    pass
            stack.append((k, depth + 1))
    log(f"  控件树 {seen} 个控件里没有「{words[0]}」")
    return ""


def generic_scan(hwnd) -> dict:
    """通用剧本：先找「全盘查杀」，找不到再退一步点「快速查杀」。

    靠控件树而不是固定坐标/固定颜色，所以 360、腾讯管家、金山毒霸、卡巴、
    ESET、Avast 这类原生窗口都能走。火绒那种全自绘界面控件树是空的，
    会直接返回失败——它有自己的专用剧本。
    """
    l, t, r, b = window_rect(hwnd)
    _warm_click(l, t, r, b)
    try:
        os.makedirs(settings.LOG_DIR, exist_ok=True)
        grab((l, t, r, b)).save(os.path.join(settings.LOG_DIR, "agent_view.png"))
    except Exception:  # noqa: BLE001
        pass

    full = uia_click(hwnd, FULL_WORDS)
    if full:
        time.sleep(2.5)
        return {"ok": True,
                "detail": f"已点「{full}」，现场截图在 logs\\agent_view.png"}

    log(f"  没找到全盘入口，退一步找快速：{QUICK_WORDS[0]}")
    quick = uia_click(hwnd, QUICK_WORDS)
    if quick:
        time.sleep(2.5)
        return {"ok": True,
                "detail": f"已点「{quick}」在扫；没找到全盘入口，可手动切"}
    return {"ok": False,
            "detail": "控件树里找不到快速/全盘按钮（可能是不吃控件树的自绘界面）"}


# 名字 -> (窗口标题关键词, 剧本函数)
PLAYBOOKS = {
    "火绒": ("火绒安全软件", huorong_full_scan),
}

# 没有专用剧本的杀软，靠窗口标题 + 控件树找按钮
TITLE_HINTS = {
    "360": "360",
    "腾讯": "电脑管家",
    "管家": "电脑管家",
    "金山": "金山毒霸",
    "毒霸": "金山毒霸",
    "kaspersky": "Kaspersky",
    "卡巴": "Kaspersky",
    "eset": "ESET",
    "avast": "Avast",
    "avg": "AVG",
    "norton": "Norton",
    "诺顿": "Norton",
    "mcafee": "McAfee",
    "迈克菲": "McAfee",
    "bitdefender": "Bitdefender",
    "瑞星": "瑞星",
    "江民": "江民",
    "2345": "2345",
}

# 按钮文字。按「先快速、后全盘」的顺序用。
QUICK_WORDS = ("快速查杀", "快速扫描", "快速检测", "快速体检",
               "Quick Scan", "Quick scan", "QuickScan")
FULL_WORDS = ("全盘查杀", "全盘扫描", "完整扫描", "全面扫描", "全面查杀",
              "Full Scan", "Full scan", "FullScan")

# 安全中心登记不一定实时：火绒这类杀软在某些状态下会从 SecurityCenter2 里
# 消失（进程还在跑），只靠 WMI 枚举会漏判。这里按安装路径兜一层。
# 带 * 的路径交给 glob，用来吞掉「版本号」那一层目录。
KNOWN_PATHS = {
    "火绒": (
        r"C:\Program Files\Huorong\Sysdiag\bin\HipsMain.exe",
        r"C:\Program Files (x86)\Huorong\Sysdiag\bin\HipsMain.exe",
    ),
    "360安全卫士": (
        r"C:\Program Files (x86)\360\360Safe\360Safe.exe",
        r"C:\Program Files\360\360Safe\360Safe.exe",
    ),
    "360杀毒": (
        r"C:\Program Files (x86)\360\360sd\360sd.exe",
        r"C:\Program Files\360\360sd\360sd.exe",
    ),
    "腾讯电脑管家": (
        r"C:\Program Files (x86)\Tencent\QQPCMgr\*\QQPCTray.exe",
        r"C:\Program Files\Tencent\QQPCMgr\*\QQPCTray.exe",
    ),
    "金山毒霸": (
        r"C:\Program Files (x86)\Kingsoft\Antivirus\*\kavstart.exe",
        r"C:\Program Files (x86)\Kingsoft\KAV\*\kavtray.exe",
        r"C:\Program Files\Kingsoft\Antivirus\*\kavstart.exe",
    ),
    "ESET": (
        r"C:\Program Files\ESET\ESET Security\egui.exe",
        r"C:\Program Files\ESET\ESET NOD32 Antivirus\egui.exe",
    ),
    "Avast": (r"C:\Program Files\Avast Software\Avast\AvastUI.exe",),
    "AVG": (r"C:\Program Files\AVG\Antivirus\avgui.exe",),
    "卡巴斯基": (
        r"C:\Program Files (x86)\Kaspersky Lab\*\avpui.exe",
        r"C:\Program Files\Kaspersky Lab\*\avpui.exe",
    ),
    "Norton": (
        r"C:\Program Files\Norton\*\NortonUI.exe",
        r"C:\Program Files (x86)\Norton\*\NortonUI.exe",
    ),
    "McAfee": (r"C:\Program Files\McAfee\*\mcui.exe",),
    "Bitdefender": (
        r"C:\Program Files\Bitdefender\Bitdefender Security\bdagent.exe",
    ),
    "瑞星": (r"C:\Program Files (x86)\Rising\Rav\rsmain.exe",),
}


def _playbook_for(name: str):
    for key, val in PLAYBOOKS.items():
        if key in (name or ""):
            return val
    low = (name or "").lower()
    for key, title in TITLE_HINTS.items():
        if key in low:
            return (title, generic_scan)
    return (name, generic_scan) if name else None


def _main_exe_of(av: dict) -> str:
    """从安全中心登记的路径猜主程序。火绒的 wsctrlsvc.exe 和 HipsMain.exe 同目录。"""
    path = av.get("path") or ""
    if not path:
        return ""
    d = os.path.dirname(path)
    for cand in ("HipsMain.exe",):
        p = os.path.join(d, cand)
        if os.path.isfile(p):
            return p
    return path if os.path.isfile(path) else ""


def probe_known(only: str = "") -> dict:
    """按安装路径找已知杀软（安全中心没登记时的兜底）。

    路径里允许出现 `*`（腾讯管家、卡巴这些把版本号放在目录名里），
    交给 glob 展开；同一个名字命中的第一条就算。
    """
    for name, paths in KNOWN_PATHS.items():
        if only and only not in name:
            continue
        for pat in paths:
            for p in sorted(glob.glob(pat)):
                if os.path.isfile(p):
                    return {"name": name, "path": p, "main_exe": p,
                            "state": 0, "enabled": True}
    return {}


def scan_all_installed() -> list:
    """把「这台电脑上装了哪些杀软」都列出来，给设置页和日志用。

    先读安全中心，再补上按路径找到的，按名字去重。
    """
    out, seen = [], set()
    for p in avscan.list_products():
        nm = (p.get("name") or "").strip()
        if not nm or nm in seen:
            continue
        seen.add(nm)
        out.append({"name": nm, "path": p.get("path") or "",
                    "enabled": bool(p.get("enabled"))})
    for name in KNOWN_PATHS:
        if name in seen:
            continue
        for pat in KNOWN_PATHS[name]:
            hit = [q for q in sorted(glob.glob(pat)) if os.path.isfile(q)]
            if hit:
                seen.add(name)
                out.append({"name": name, "path": hit[0], "enabled": True})
                break
    return out


def pick_av(prefer: str = "") -> dict:
    """挑要用的杀软：优先第三方（Defender 有自己的命令行，用不着点界面）"""
    cands = scan_all_installed()

    def _pack(c):
        exe = _main_exe_of({"path": c.get("path") or ""})
        if not exe:
            return {}
        return {"name": c["name"], "path": c.get("path") or "",
                "main_exe": exe, "state": 0, "enabled": True}

    if prefer:
        for c in cands:
            if prefer in c["name"]:
                got = _pack(c)
                if got:
                    return got

    # 有专用剧本的优先——点得最准
    for c in cands:
        if "defender" in c["name"].lower():
            continue
        if not any(k in c["name"] for k in PLAYBOOKS):
            continue
        got = _pack(c)
        if got:
            return got

    for c in cands:
        if "defender" in c["name"].lower():
            continue
        got = _pack(c)
        if got:
            return got

    return probe_known(prefer)


def has_content(img) -> bool:
    """截图是不是真有东西（不是一整块纯色）。

    火绒是深色界面，360、腾讯管家是浅色界面——用「深色占比」当判据会把
    浅色杀软全判死。这里只看明暗跨度：截到界面就有层次，纯黑/纯白说明
    截到的是空桌面或者别的东西。
    """
    try:
        g = img.convert("L").resize((64, 64))
        vals = list(g.getdata())
    except Exception:  # noqa: BLE001
        return False
    return bool(vals) and (max(vals) - min(vals)) > 30


def scan_full(av_name: str = "", total_timeout: float = 45.0) -> dict:
    """主流程：找杀软 -> 唤起 -> 置前 -> 按剧本点扫描。

    返回 {"ok": bool, "product": str, "detail": str}
    """
    dpi_aware()
    start = time.time()

    av = pick_av(av_name)
    if not av and av_name:
        log(f"没找到叫「{av_name}」的杀软，改成自动挑")
        av = pick_av()
    if not av:
        log("没有可用的第三方杀软，改走内置急救箱")
        try:
            from shield import rescue
            if getattr(settings, "ENABLE_RESCUE_BOX", True):
                box = rescue.launch_sysrescue()
                if box.get("ok"):
                    log(f"已拉起 360 系统急救箱：{box.get('exe')}")
                    return {"ok": True, "product": "360 系统急救箱",
                            "detail": "已打开 360 系统急救箱，点「开始急救」"}
                scan = rescue.builtin_scan(
                    "quick", budget=min(30, getattr(
                        settings, "RESCUE_SCAN_BUDGET", 45)))
                n = len(scan.get("hits") or [])
                log(f"内置急救扫描完成：{scan.get('scanned')} 个文件，{n} 条发现")
                return {"ok": True, "product": "内置急救箱",
                        "detail": (f"本机没有杀软：内置扫描 {scan.get('scanned')} "
                                   f"个文件，发现 {n} 条，报告 {scan.get('report')}")}
        except Exception as e:  # noqa: BLE001
            log(f"内置急救箱调用失败：{e!r}")
        return {"ok": False, "product": "", "detail": "没找到可操作的杀软"}
    name = av.get("name") or ""
    play = _playbook_for(name)
    if not play:
        log(f"{name} 没有对应的界面剧本，只能打开主界面")
        if _launch(av):
            return {"ok": False, "product": name,
                    "detail": f"已打开{name}，但它没有内置剧本，请手动点全盘扫描"}
        return {"ok": False, "product": name, "detail": "主界面没打开"}

    title_kw, engine = play
    log(f"开始处理 {name}，主程序={av.get('main_exe')}，窗口关键词={title_kw}")

    hwnd, title = find_window(title_kw, timeout=1.5)
    if not hwnd:
        log("主界面没开，先唤起")
        if not _launch(av):
            return {"ok": False, "product": name, "detail": "主界面唤起失败"}
        hwnd, title = find_window(title_kw, timeout=15)
        if not hwnd:
            return {"ok": False, "product": name,
                    "detail": "等了 15 秒主界面也没出来"}

    for attempt in range(3):
        ok_fg = force_foreground(hwnd)
        rect = window_rect(hwnd)
        img = grab(rect)
        log(f"  置前第 {attempt + 1} 次：前台={ok_fg} "
            f"深色占比={dark_ratio(img):.2f} 有内容={has_content(img)}")
        if ok_fg and has_content(img):
            break
        if time.time() - start > total_timeout:
            return {"ok": False, "product": name, "detail": "窗口置前超时"}
    else:
        return {"ok": False, "product": name,
                "detail": "窗口一直没到前台，可能被别的全屏窗口挡着"}

    try:
        res = engine(hwnd)
    except Exception as e:  # noqa: BLE001
        log(f"  剧本执行异常：{e}")
        return {"ok": False, "product": name, "detail": f"操作出错：{e}"}

    res["product"] = name
    log(f"结果：{res}")
    return res


# ---------------- 子进程入口 ----------------

def run_cli(argv=None) -> int:
    """`SafeBrowse.exe --agent-scan --av 火绒` 走这里，不碰 Qt。"""
    argv = list(sys.argv if argv is None else argv)
    av_name = ""
    if "--av" in argv:
        i = argv.index("--av")
        if i + 1 < len(argv):
            av_name = argv[i + 1]
    log(f"Agent 启动，目标={av_name or '自动挑选'}")
    res = scan_full(av_name)
    log(f"Agent 结束：{res}")
    return 0 if res.get("ok") else 1
