# -*- coding: utf-8 -*-
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 zgs7157
"""
SafeBrowse 沙箱防护浏览器 - 启动入口
用法：python main.py            （源码运行）
      SafeBrowse.exe           （打包运行，无控制台黑框）
      SafeBrowse.exe --watchdog --project <根>   （看门狗模式，无窗口）
"""
import argparse
import ctypes
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from browser import settings  # noqa: E402


def _is_remote_session():
    """检测是否远程/虚拟会话（RDP、ToDesk 等）：
    远程会话下 QtWebEngine 的 GPU 合成常失败导致黑屏，应回退软件渲染"""
    try:
        if ctypes.windll.user32.GetSystemMetrics(0x1000):  # SM_REMOTESESSION
            return True
    except Exception:  # noqa: BLE001
        pass
    sess = os.environ.get("SESSIONNAME", "")
    return bool(sess and sess.lower() != "console")


# ---- 必须在 QtWebEngine 初始化之前设置加固参数 ----
# 自动渲染模式：本地会话用硬件加速（动画流畅），远程会话软件渲染（防黑屏）
if settings.ENABLE_GPU is None:
    if _is_remote_session():
        os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] = \
            " ".join(settings.CHROMIUM_FLAGS + ["--disable-gpu"])
    else:
        os.environ.setdefault("QTWEBENGINE_CHROMIUM_FLAGS",
                              " ".join(settings.CHROMIUM_FLAGS))
else:
    os.environ.setdefault("QTWEBENGINE_CHROMIUM_FLAGS",
                          " ".join(settings.CHROMIUM_FLAGS))
# Windows 下显式开启 Chromium 沙箱（多进程 + 低权限隔离）
os.environ["QTWEBENGINE_CHROMIUM_SANDBOX"] = "1"


def _pid_alive(pid):
    if not pid:
        return False
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    h = ctypes.windll.kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,
                                           False, pid)
    if h:
        ctypes.windll.kernel32.CloseHandle(h)
        return True
    return False


def _watchdog_running():
    try:
        with open(settings.WATCHDOG_PID_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return _pid_alive(data.get("pid"))
    except (OSError, ValueError):
        return False


def _watchdog_command():
    """看门狗启动命令：打包后由 exe 自身扮演看门狗（--watchdog），源码模式用 watchdog.py"""
    if getattr(sys, "frozen", False):
        return (f'"{sys.executable}" --watchdog '
                f'--project "{settings.PROJECT_ROOT}"')
    watchdog_script = os.path.join(settings.PROJECT_ROOT, "shield", "watchdog.py")
    return (f'"{sys.executable}" "{watchdog_script}" '
            f'--project "{settings.PROJECT_ROOT}"')


def _watchdog_script_path():
    if getattr(sys, "frozen", False):
        return None
    return os.path.join(settings.PROJECT_ROOT, "shield", "watchdog.py")


def _ensure_watchdog():
    """
    确保看门狗在运行，且脱离浏览器进程树：
    通过 Windows 计划任务启动（父进程为任务计划服务），
    即使浏览器进程被病毒/外力整树 kill，看门狗也能存活并执行应急熔断。
    若计划任务方式不可用，退化为树内直接启动（基础防护仍有效）。
    """
    if _watchdog_running():
        return
    task_name = "SafeBrowse-Watchdog"
    task_cmd = _watchdog_command()
    try:
        subprocess.run(["schtasks", "/Create", "/TN", task_name,
                        "/TR", task_cmd, "/SC", "ONCE", "/ST", "00:00", "/F"],
                       capture_output=True, timeout=15)
        r = subprocess.run(["schtasks", "/Run", "/TN", task_name],
                           capture_output=True, timeout=15)
        if r.returncode != 0:
            raise RuntimeError("schtasks /Run 失败")
        return
    except Exception:  # noqa: BLE001
        # 兜底：直接启动（留在进程树内，但仍有心跳监控）
        try:
            script = _watchdog_script_path()
            if script:
                subprocess.Popen([sys.executable, script,
                                  "--project", settings.PROJECT_ROOT],
                                 creationflags=0x08000000)
            else:
                subprocess.Popen([sys.executable, "--watchdog",
                                  "--project", settings.PROJECT_ROOT],
                                 creationflags=0x08000000)
        except OSError:
            pass


def run_watchdog(project_root):
    """看门狗模式入口：由 exe --watchdog 或 watchdog.py 调用"""
    sys.argv = ["watchdog", "--project", project_root]
    from shield.watchdog import main as watchdog_main
    watchdog_main()


def run_vision_guard(port, project_root):
    """画面守卫模式入口：由 exe --vision-guard 或 vision_guard.py 调用"""
    from shield.vision_guard import run_guard
    return run_guard(int(port), 0)


def run_selftest(project_root):
    """引擎自检（无 GUI）：打包后可执行 SafeBrowse.exe --selftest 验证检测引擎与规则文件"""
    from shield.detector import ThreatDetector
    d = ThreatDetector()
    lines = []
    url_cases = [
        ("http://malware.testing.google.test/", "block", "黑名单拦截"),
        ("http://malware.wicar.org/", "block", "黑名单拦截"),
        ("http://secure-bank-login.xyz/", "block", "启发式仿冒"),
        ("http://61.135.169.125/", "block", "IP 直连"),
        ("https://user.github.io/", "allow", "托管站点放行"),
        ("https://www.bing.com/", "allow", "正常站点放行"),
    ]
    ok = True
    for url, expect, desc in url_cases:
        lv = d.check_url(url).level
        got = "block" if lv >= 2 else "allow"
        good = got == expect
        ok = ok and good
        lines.append(f"[{'PASS' if good else 'FAIL'}] {desc:12s} {url} -> level={lv} 期望={expect}")
    for url, name, expect, desc in [
        ("https://evil.example.com/a.exe", "a.exe", "quarantine", "可执行文件先隔离"),
        ("https://user.github.io/n2n-lan-client.zip", "n2n-lan-client.zip",
         "quarantine", "压缩包先隔离"),
    ]:
        act, reason = d.check_download(url, name)
        good = act == expect
        ok = ok and good
        lines.append(f"[{'PASS' if good else 'FAIL'}] {desc:14s} {name} -> {act} 期望={expect}")

    # 内置广告 / 追踪拦截引擎（v1.8.6）：规则包是否随包、匹配是否正常
    try:
        from browser import adblock
        eng = adblock.engine()
        if not eng.enabled:
            ok = False
            lines.append(f"[FAIL] 广告规则包缺失 {eng.reason}")
        else:
            lines.append(f"[PASS] 广告规则包 {eng.reason}")
        for url, expect, desc in [
            ("https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js",
             True, "广告脚本"),
            ("https://hm.baidu.com/hm.js?x=1", True, "统计脚本"),
            ("https://static.criteo.net/js/ld/publishertag.js", True, "广告平台"),
            ("https://www.baidu.com/img/PCtm.png", False, "正常资源放行"),
            ("https://github.githubassets.com/assets/app.js", False, "正常资源放行"),
        ]:
            got = bool(eng.should_block(url))
            good = got == expect
            ok = ok and good
            lines.append(f"[{'PASS' if good else 'FAIL'}] {desc:14s} "
                         f"{url[:64]} -> {'拦' if got else '放'}")
        css = eng.css_for("www.baidu.com")
        good = len(css) > 5000
        ok = ok and good
        lines.append(f"[{'PASS' if good else 'FAIL'}] 元素隐藏样式 {len(css)} 字节")
    except Exception as exc:  # noqa: BLE001
        ok = False
        lines.append(f"[FAIL] 广告引擎异常 {type(exc).__name__}: {exc}")
    lines.append("SELFTEST_ALL_PASS" if ok else "SELFTEST_FAIL")
    try:
        os.makedirs(os.path.join(project_root, "logs"), exist_ok=True)
        with open(os.path.join(project_root, "logs", "selftest.txt"),
                  "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
    except OSError:
        pass
    for line in lines:
        print(line)
    return 0 if ok else 1


def main():
    # ---- 看门狗 / 自检模式：无窗口后台运行 ----
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--watchdog", action="store_true")
    parser.add_argument("--vision-guard", action="store_true")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--project", default=None)
    parser.add_argument("--agent-scan", action="store_true")
    parser.add_argument("--av", default="")
    args, _ = parser.parse_known_args()
    if args.watchdog:
        run_watchdog(args.project or settings.PROJECT_ROOT)
        return 0
    if args.vision_guard:
        return run_vision_guard(args.port, args.project or settings.PROJECT_ROOT)
    if args.selftest:
        return run_selftest(args.project or settings.PROJECT_ROOT)
    if args.agent_scan:
        # 页面卡死后由主进程调起：替人点杀软的全盘扫描。这里不碰 Qt。
        from shield.agent import run_cli
        return run_cli(sys.argv)

    _ensure_watchdog()

    # WebView2 内核要求主线程是 STA，且必须在 CLR / QApplication 之前设定
    from browser import wv2  # noqa: E402
    wv2.ensure_sta()
    _use_wv2 = wv2.available()

    if not _use_wv2:
        from PySide6.QtWebEngineWidgets import QWebEngineView  # noqa: F401  初始化引擎
    from PySide6.QtGui import QIcon
    from PySide6.QtWidgets import QApplication
    from browser.app import MainWindow

    app = QApplication(sys.argv)
    app.setApplicationName("SafeBrowse")
    # 图标：源码运行读项目 assets；打包后资源在 _internal（sys._MEIPASS），
    # 兜底再找 exe 旁 assets
    _resource_root = getattr(sys, "_MEIPASS", settings.PROJECT_ROOT)
    ico_path = os.path.join(_resource_root, "assets", "app.ico")
    if not os.path.exists(ico_path):
        ico_path = os.path.join(settings.PROJECT_ROOT, "assets", "app.ico")
    if os.path.exists(ico_path):
        app.setWindowIcon(QIcon(ico_path))
    win = MainWindow()
    win.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
