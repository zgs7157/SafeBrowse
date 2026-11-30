# -*- coding: utf-8 -*-
"""
SafeBrowse 安装程序
功能：自定义安装路径 / 复制程序 / 桌面+开始菜单快捷方式 / 注册卸载
模式：GUI 安装（默认）；--install-to <path> 静默安装；--uninstall 静默卸载
"""
import os
import shutil
import subprocess
import sys
import threading
import queue
import time
import winreg
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

APP_NAME = "SafeBrowse"
APP_TITLE = "SafeBrowse - 沙箱防护浏览器"
VERSION = "1.6.10"
UNINSTALL_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\SafeBrowse"


def log(msg):
    try:
        with open(os.path.join(os.environ.get("TEMP", r"C:\Windows\Temp"),
                               "safebrowse_setup.log"), "a", encoding="utf-8") as f:
            f.write(f"{msg}\n")
    except OSError:
        pass


def source_dir():
    """源程序目录 = 安装器所在目录下的 SafeBrowse 文件夹"""
    base = os.path.dirname(sys.executable)
    return os.path.join(base, "SafeBrowse")


def default_install_dir():
    """默认装到可用的非系统盘（避免占 C 盘）；没有额外磁盘再回退到用户目录"""
    for drive in ("D:", "E:", "F:"):
        if os.path.isdir(drive + "\\"):
            return os.path.join(drive + os.sep, "APP", APP_NAME)
    return os.path.join(os.environ.get("LOCALAPPDATA",
                                       os.path.expanduser("~")), "Programs", APP_NAME)


def run_powershell(script):
    try:
        subprocess.run(["powershell", "-NoProfile", "-NonInteractive",
                        "-Command", script], capture_output=True, timeout=60)
        return True
    except Exception:  # noqa: BLE001
        return False


def shell_folder(name):
    """通过 PowerShell 获取特殊文件夹真实路径（桌面可能被 OneDrive 重定向）"""
    script = f"[Environment]::GetFolderPath('{name}')"
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive",
                            "-Command", script], capture_output=True, text=True,
                           timeout=30)
        p = r.stdout.strip()
        if p and os.path.isdir(p):
            return p
    except Exception:  # noqa: BLE001
        pass
    return os.path.join(os.path.expanduser("~"), "Desktop")


def create_shortcut(lnk_path, target, workdir, desc):
    esc = lambda s: s.replace("'", "''")
    script = (
        "$ws = New-Object -ComObject WScript.Shell\n"
        f"$sc = $ws.CreateShortcut('{esc(lnk_path)}')\n"
        f"$sc.TargetPath = '{esc(target)}'\n"
        f"$sc.WorkingDirectory = '{esc(workdir)}'\n"
        f"$sc.IconLocation = '{esc(target)},0'\n"
        f"$sc.Description = '{esc(desc)}'\n"
        "$sc.Save()"
    )
    return run_powershell(script)


def make_shortcuts(install_dir):
    exe = os.path.join(install_dir, "SafeBrowse.exe")
    desktop = shell_folder("Desktop")
    created = []
    lnk_desktop = os.path.join(desktop, APP_NAME + ".lnk")
    if create_shortcut(lnk_desktop, exe, install_dir, APP_TITLE):
        created.append(lnk_desktop)
    start_menu = os.path.join(
        os.environ.get("APPDATA", ""), "Microsoft", "Windows",
        "Start Menu", "Programs")
    lnk_start = os.path.join(start_menu, APP_NAME + ".lnk")
    if create_shortcut(lnk_start, exe, install_dir, APP_TITLE):
        created.append(lnk_start)
    return created


def remove_shortcuts():
    removed = []
    for p in (os.path.join(shell_folder("Desktop"), APP_NAME + ".lnk"),
              os.path.join(os.environ.get("APPDATA", ""), "Microsoft", "Windows",
                           "Start Menu", "Programs", APP_NAME + ".lnk")):
        try:
            if os.path.exists(p):
                os.remove(p)
                removed.append(p)
        except OSError:
            pass
    return removed


def write_uninstall_reg(install_dir):
    try:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY) as key:
            winreg.SetValueEx(key, "DisplayName", 0, winreg.REG_SZ, APP_TITLE)
            winreg.SetValueEx(key, "DisplayVersion", 0, winreg.REG_SZ, VERSION)
            winreg.SetValueEx(key, "Publisher", 0, winreg.REG_SZ, "SafeBrowse")
            winreg.SetValueEx(key, "InstallLocation", 0, winreg.REG_SZ, install_dir)
            icon = os.path.join(install_dir, "SafeBrowse.exe")
            winreg.SetValueEx(key, "DisplayIcon", 0, winreg.REG_SZ, icon)
            unins = os.path.join(install_dir, "SafeBrowseSetup.exe")
            winreg.SetValueEx(key, "UninstallString", 0, winreg.REG_SZ,
                              f'"{unins}" --uninstall')
            winreg.SetValueEx(key, "NoModify", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(key, "NoRepair", 0, winreg.REG_DWORD, 1)
        return True
    except OSError as e:
        log(f"写卸载注册表失败: {e}")
        return False


def read_uninstall_reg():
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY) as key:
            val, _ = winreg.QueryValueEx(key, "InstallLocation")
            return val
    except OSError:
        return None


def clear_uninstall_reg():
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY)
    except OSError:
        pass


def copy_tree(src, dst, progress=None, stop=None, skip_existing=()):
    """复制目录树，progress(count, total, name) 回调

    skip_existing：这些相对路径（小写、用 / 分隔）在目标已存在时不覆盖，
    用于保护用户自己维护的名单与配置，避免升级后丢失。
    """
    skip = {x.lower().replace("\\", "/") for x in skip_existing}
    files = []
    for root, dirs, names in os.walk(src):
        for n in names:
            files.append(os.path.join(root, n))
    total = len(files)
    done = 0
    for f in files:
        if stop is not None and stop():
            return False
        rel = os.path.relpath(f, src)
        target = os.path.join(dst, rel)
        key = rel.lower().replace("\\", "/")
        if key in skip and os.path.exists(target):
            done += 1
            if progress:
                progress(done, total, rel)
            continue
        os.makedirs(os.path.dirname(target), exist_ok=True)
        shutil.copy2(f, target)
        done += 1
        if progress:
            progress(done, total, rel)
    return True


# 用户数据与运行时配置：升级时若已存在则保留，不覆盖
PRESERVE_ON_UPGRADE = (
    "data/blocklist.txt",
    "data/trusted.txt",
    "data/config.json",
)


def install_to(target, progress=None, stop=None):
    """执行安装，返回 (ok, message)"""
    src = source_dir()
    if not os.path.isdir(src):
        return False, f"未找到源程序目录：{src}（请把 SafeBrowseSetup.exe 与 SafeBrowse 文件夹放在一起）"
    try:
        os.makedirs(target, exist_ok=True)
    except OSError as e:
        return False, f"无法创建目标目录：{e}"
    if not copy_tree(src, target, progress=progress, stop=stop,
                     skip_existing=PRESERVE_ON_UPGRADE):
        return False, "安装被取消"
    # 复制卸载器（安装程序自身）到安装目录
    try:
        shutil.copy2(sys.executable, os.path.join(target, "SafeBrowseSetup.exe"))
    except OSError as e:
        log(f"复制卸载器失败: {e}")
    lnks = make_shortcuts(target)
    ok_reg = write_uninstall_reg(target)
    return True, f"安装完成，已创建 {len(lnks)} 个快捷方式" + ("" if ok_reg else "（卸载注册失败）")


def uninstall():
    """卸载：删快捷方式 + 删注册表 + 删除安装目录（核心删除交给临时副本，解除自身占用）"""
    install_dir = read_uninstall_reg()
    removed = remove_shortcuts()
    clear_uninstall_reg()
    if not install_dir or not os.path.isdir(install_dir):
        return True, f"卸载完成（已删除 {len(removed)} 个快捷方式）"
    # 复制自身到临时目录，由副本执行目录删除（副本不占用安装目录里的 exe）
    import tempfile
    import uuid
    tmp = os.path.join(tempfile.gettempdir(), "safebrowse_unins_" + uuid.uuid4().hex[:8])
    try:
        os.makedirs(tmp, exist_ok=True)
        shutil.copy2(sys.executable, os.path.join(tmp, "SafeBrowseSetup.exe"))
        subprocess.Popen([os.path.join(tmp, "SafeBrowseSetup.exe"),
                          "--uninstall-core", install_dir],
                         creationflags=0x08000000)
        return True, f"卸载完成（已删除 {len(removed)} 个快捷方式）"
    except OSError as e:
        log(f"启动卸载副本失败: {e}")
        shutil.rmtree(install_dir, ignore_errors=True)
        return True, "卸载完成（部分文件可能残留，请手动删除安装目录）"


def uninstall_core(install_dir):
    """由临时副本执行：关闭运行中的 SafeBrowse 后删除整个安装目录，最后延迟删除自身"""
    # 先正常关闭主窗口（触发看门狗正常收尾）
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-Command",
                            "Get-Process SafeBrowse -ErrorAction SilentlyContinue | "
                            "Where-Object { $_.MainWindowHandle -ne 0 } | "
                            "ForEach-Object { $_.CloseMainWindow() }"],
                           capture_output=True, timeout=30)
    except Exception:  # noqa: BLE001
        pass
    time.sleep(3)
    # 兜底强杀残留（含无窗口的看门狗）
    subprocess.run(["taskkill", "/IM", "SafeBrowse.exe", "/F"],
                   capture_output=True, creationflags=0x08000000)
    time.sleep(1)
    shutil.rmtree(install_dir, ignore_errors=True)
    # 延迟自删：等本进程退出后删除临时副本 exe 与临时目录
    me = sys.executable
    mydir = os.path.dirname(me)
    cmd = ('cmd /c "timeout /t 3 /nobreak >nul & '
           f'del /f /q "{me}" & rd /s /q "{mydir}""')
    try:
        subprocess.Popen(cmd, shell=True, creationflags=0x08000000)
    except OSError:
        pass
    return 0


# ---------------- GUI ----------------
class SetupWindow(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(f"{APP_TITLE} 安装程序")
        self.geometry("560x360")
        self.resizable(False, False)
        self._queue = queue.Queue()
        self._stop_flag = False

        pad = {"padx": 16, "pady": 6}
        tk.Label(self, text=f"安装 {APP_TITLE}", font=("Microsoft YaHei UI", 15, "bold")).pack(anchor="w", **pad)
        tk.Label(self, text=(
            "自带沙箱隔离、威胁拦截、下载检疫与应急熔断的防护浏览器。\n"
            "安装后可自定义路径，桌面与开始菜单自动创建快捷方式。"),
                 justify="left", fg="#333333").pack(anchor="w", **pad)

        tk.Label(self, text="安装路径：").pack(anchor="w", padx=16)
        row = tk.Frame(self)
        row.pack(fill="x", padx=16, pady=4)
        self.path_var = tk.StringVar(value=default_install_dir())
        self.path_entry = tk.Entry(row, textvariable=self.path_var, width=46)
        self.path_entry.pack(side="left", fill="x", expand=True)
        tk.Button(row, text="浏览…", command=self._browse).pack(side="left", padx=(6, 0))

        self.progress = ttk.Progressbar(self, maximum=100)
        self.progress.pack(fill="x", padx=16, pady=14)
        self.status_var = tk.StringVar(value="准备就绪，点击「开始安装」")
        tk.Label(self, textvariable=self.status_var, fg="#555555").pack(anchor="w", padx=16)

        btns = tk.Frame(self)
        btns.pack(side="bottom", fill="x", padx=16, pady=12)
        self.install_btn = tk.Button(btns, text="开始安装", width=14, command=self._start)
        self.install_btn.pack(side="right")
        tk.Button(btns, text="退出", width=8, command=self.destroy).pack(side="right", padx=(0, 8))

        self.after(100, self._poll)

    def _browse(self):
        d = filedialog.askdirectory(initialdir=self.path_var.get() or os.path.dirname(
            os.environ.get("LOCALAPPDATA", "")), title="选择安装目录")
        if d:
            self.path_var.set(os.path.join(d, "SafeBrowse"))

    def _start(self):
        target = self.path_var.get().strip()
        if not target:
            messagebox.showwarning("提示", "请填写安装路径")
            return
        if os.path.isdir(target) and os.path.exists(os.path.join(target, "SafeBrowse.exe")):
            if not messagebox.askyesno("确认", f"目标目录已存在 SafeBrowse，是否覆盖安装？\n{target}"):
                return
        self.install_btn.config(state="disabled")
        self.status_var.set("正在复制文件（约 553 MB）…")
        t = threading.Thread(target=self._worker, args=(target,), daemon=True)
        t.start()

    def _worker(self, target):
        def progress(done, total, name):
            self._queue.put(("progress", done, total, name))
        ok, msg = install_to(target, progress=progress,
                             stop=lambda: self._stop_flag)
        self._queue.put(("done", ok, msg))

    def _poll(self):
        try:
            while True:
                item = self._queue.get_nowait()
                if item[0] == "progress":
                    _, done, total, name = item
                    self.progress.config(maximum=total, value=done)
                    self.status_var.set(f"正在复制：{name}（{done}/{total}）")
                elif item[0] == "done":
                    _, ok, msg = item
                    self.install_btn.config(state="normal")
                    self.progress.config(value=0)
                    self.status_var.set(msg)
                    if ok:
                        messagebox.showinfo("完成", msg + "\n\n桌面快捷方式已创建，双击即可启动 SafeBrowse。")
                        self.destroy()
                    else:
                        messagebox.showerror("安装失败", msg)
        except queue.Empty:
            pass
        self.after(100, self._poll)


def silent_install(path):
    ok, msg = install_to(path)
    log(f"silent install -> {ok}: {msg}")
    print(msg)
    return 0 if ok else 1


def main():
    args = sys.argv[1:]
    if "--uninstall" in args:
        ok, msg = uninstall()
        log(f"uninstall -> {ok}: {msg}")
        print(msg)
        return 0 if ok else 1
    if "--uninstall-core" in args:
        i = args.index("--uninstall-core")
        if i + 1 < len(args):
            return uninstall_core(args[i + 1])
        print("usage: SafeBrowseSetup.exe --uninstall-core <dir>")
        return 2
    if "--install-to" in args:
        i = args.index("--install-to")
        if i + 1 < len(args):
            return silent_install(args[i + 1])
        print("usage: SafeBrowseSetup.exe --install-to <path>")
        return 2
    app = SetupWindow()
    app.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())





