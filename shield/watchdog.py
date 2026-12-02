# -*- coding: utf-8 -*-
"""
看门狗（独立进程运行）：
  1. 监控浏览器心跳，异常（崩溃/被攻破）时执行应急熔断
  2. 扫描隔离区，封锁带威胁特征的文件
  3. 终止浏览器进程树、清理临时缓存、记录事件

运行方式：python shield/watchdog.py --project <项目根>
退出方式：浏览器正常退出时写 shutdown.flag；看门狗检测到心跳消失后自行退出
"""
import argparse
import ctypes
import glob
import json
import os
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from browser import settings          # noqa: E402
from shield import quarantine         # noqa: E402


def pid_alive(pid: int) -> bool:
    """检查进程是否存活（不依赖 psutil）"""
    if not pid:
        return False
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    h = ctypes.windll.kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if h:
        ctypes.windll.kernel32.CloseHandle(h)
        return True
    return False


def is_watchdog_process(pid) -> bool:
    """
    确认该 pid 确实是看门狗进程。
    Windows 会复用 pid，只看"pid 活着"会把复用给别的进程的旧 pid 误判成
    "已有看门狗在跑"，导致新看门狗直接退出、浏览器失去保护。
    """
    if not pid:
        return False
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             f'(Get-CimInstance Win32_Process -Filter "ProcessId = {int(pid)}").CommandLine'],
            capture_output=True, timeout=15, creationflags=0x08000000)
        cmd = (r.stdout or b"").decode("utf-8", "ignore")
        if not cmd.strip():
            cmd = (r.stdout or b"").decode("mbcs", "ignore")
        return "watchdog" in cmd.lower()
    except Exception:  # noqa: BLE001
        return False


def write_pid_file():
    os.makedirs(settings.LOG_DIR, exist_ok=True)
    with open(settings.WATCHDOG_PID_FILE, "w", encoding="utf-8") as f:
        json.dump({"pid": os.getpid()}, f)


def read_pid_file(path):
    data = _read_json(path)
    if isinstance(data, dict):
        return data.get("pid")
    return None


def _read_json(path, default=None):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def wlog(msg: str):
    """看门狗文件日志（无控制台环境下仍可追踪）"""
    try:
        os.makedirs(settings.LOG_DIR, exist_ok=True)
        with open(os.path.join(settings.LOG_DIR, "watchdog.log"),
                  "a", encoding="utf-8") as f:
            f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}\n")
    except OSError:
        pass


def terminate_browser():
    """终止浏览器进程树"""
    pid = None
    data = _read_json(settings.BROWSER_PID_FILE)
    if isinstance(data, dict):
        pid = data.get("pid")
    if pid:
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"],
                       capture_output=True, creationflags=0x08000000)
    # 兜底：结束所有 SafeBrowse 浏览器进程（按命令行特征）
    subprocess.run(["taskkill", "/F", "/FI", "WINDOWTITLE eq SafeBrowse*"],
                   capture_output=True, creationflags=0x08000000)


def lock_quarantine():
    """扫描隔离区，封锁带威胁特征的文件"""
    blocked = []
    if not os.path.isdir(settings.QUARANTINE_DIR):
        return blocked
    for path in glob.glob(os.path.join(settings.QUARANTINE_DIR, "*")):
        if path.endswith(".blocked") or os.path.isdir(path):
            continue
        info = quarantine.scan_file(path)
        if info["verdict"] != "clean":
            blocked_path = path + ".blocked"
            try:
                os.replace(path, blocked_path)
                os.chmod(blocked_path, 0o444)
                blocked.append(blocked_path)
            except OSError:
                blocked.append(path)
            quarantine._log_quarantine(info, blocked_path, "blocked")
    return blocked


def clean_cache():
    """清理浏览器临时缓存（浏览器异常退出后遗留）"""
    removed = 0
    for base in (settings.PROFILE_DIR,):
        if not os.path.isdir(base):
            continue
        for name in os.listdir(base):
            full = os.path.join(base, name)
            if name in ("GPUCache", "Cache", "Code Cache", "DawnGraphiteCache",
                        "DawnWebGPUCache", "Service Worker"):
                try:
                    shutil.rmtree(full, ignore_errors=True)
                    removed += 1
                except OSError:
                    pass
    return removed


def write_incident(blocked_files, reason):
    os.makedirs(settings.INCIDENT_DIR, exist_ok=True)
    record = {
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        "reason": reason,
        "blocked_files": blocked_files,
        "cache_cleaned": True,
    }
    path = os.path.join(settings.INCIDENT_DIR,
                        f"incident_{time.strftime('%Y%m%d_%H%M%S')}.json")
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(record, f, ensure_ascii=False, indent=2)
    except OSError:
        pass
    return path


def cleanup_schtask():
    """清理由 main.py 创建的看门狗计划任务（本进程退出时调用）"""
    try:
        subprocess.run(["schtasks", "/Delete", "/TN", "SafeBrowse-Watchdog", "/F"],
                       capture_output=True, timeout=10)
    except Exception:  # noqa: BLE001
        pass


def trigger_av_scan():
    """熔断最后一步：调起系统里的杀毒软件把整台电脑扫一遍（v1.6.8）

    浏览器沙箱被突破时，落地的文件不一定都在隔离区里，所以扫全盘而不是只扫
    下载目录。扫描用 DETACHED_PROCESS 拉起，看门狗随后退出也不影响它继续跑。
    """
    if not getattr(settings, "ENABLE_AV_SCAN_ON_EMERGENCY", True):
        wlog("自动查杀：设置里已关闭，跳过")
        return None
    try:
        from shield import avscan
    except Exception as e:  # noqa: BLE001
        wlog(f"自动查杀：模块加载失败 {e!r}")
        return None
    stype = getattr(settings, "AV_SCAN_TYPE", "full")
    custom = getattr(settings, "AV_SCAN_CMD", "")
    res = avscan.start(stype, custom)
    if res.get("ok"):
        wlog(f"自动查杀已拉起：{res['product']}，PID={res['pid']}，"
             f"类型={stype}，命令={res['cmd']}")
        return res

    wlog(f"自动查杀启动失败：{res.get('error')}")

    # 一个杀软都没有的机器：没有命令可调，也没有界面可点，转内置急救箱（v1.7.0）
    try:
        from shield import rescue
        st = rescue.av_status()
        if st.get("none") and getattr(settings, "ENABLE_RESCUE_BOX", True):
            wlog("本机没有任何杀软，转而执行内置急救扫描 + 拉起 360 急救箱")
            box = rescue.emergency(
                "quick", budget=min(30, getattr(settings, "RESCUE_SCAN_BUDGET", 45)))
            res["rescue"] = box
            wlog(f"内置急救箱：{box.get('detail')}")
    except Exception as e:  # noqa: BLE001
        wlog(f"内置急救箱调用失败：{e!r}")

    return res


def emergency():
    """应急熔断：封锁隔离区文件 + 终止浏览器 + 清缓存 + 记录 + 全盘查杀
    （任一步失败不阻断后续）"""
    wlog("== 触发应急响应 ==")
    blocked = []
    try:
        blocked = lock_quarantine()
        wlog(f"封锁隔离区文件 {len(blocked)} 个")
    except Exception as e:  # noqa: BLE001
        wlog(f"lock_quarantine 异常: {e!r}")
    try:
        terminate_browser()
        wlog("已终止浏览器进程树")
    except Exception as e:  # noqa: BLE001
        wlog(f"terminate_browser 异常: {e!r}")
    try:
        cleaned = clean_cache()
        wlog(f"清理缓存目录 {cleaned} 个")
    except Exception as e:  # noqa: BLE001
        wlog(f"clean_cache 异常: {e!r}")
    try:
        incident = write_incident(blocked, "浏览器异常退出/心跳超时，已执行应急熔断")
        wlog(f"事件记录已写入: {incident}")
    except Exception as e:  # noqa: BLE001
        wlog(f"write_incident 异常: {e!r}")
    try:
        trigger_av_scan()
    except Exception as e:  # noqa: BLE001
        wlog(f"trigger_av_scan 异常: {e!r}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--project", required=True)
    args = parser.parse_args()

    # 心跳文件默认基于项目根
    heartbeat = os.path.join(args.project, "logs", "heartbeat.json")
    shutdown = os.path.join(args.project, "logs", "shutdown.flag")

    # 防重复实例：已有存活看门狗则退出（必须确认是看门狗，避免 pid 复用误判）
    old = read_pid_file(settings.WATCHDOG_PID_FILE)
    if old and old != os.getpid() and pid_alive(old) and is_watchdog_process(old):
        wlog("已有实例在运行，本实例退出")
        return
    write_pid_file()
    wlog(f"看门狗启动，监控 {heartbeat}，PID={os.getpid()}")

    # 启动宽限期：浏览器先拉看门狗、再初始化窗口才写自己的 pid 与心跳，
    # 这段时间磁盘上可能是上一轮遗留的心跳（旧 pid 已死）。宽限期内只等浏览器
    # 上线，不做熔断判断，避免把正在启动的新窗口误杀。
    grace_deadline = time.time() + 20.0

    while True:
        time.sleep(1.0)
        hb = _read_json(heartbeat)
        now = time.time()

        if time.time() < grace_deadline:
            if hb and pid_alive(hb.get("pid")):
                grace_deadline = 0.0      # 浏览器已上线，转入正常监控
                wlog("浏览器已上线，进入正常监控")
            else:
                continue

        if not hb or not pid_alive(hb.get("pid")):
            # 浏览器已不存在
            if os.path.exists(shutdown):
                try:
                    os.remove(shutdown)
                except OSError:
                    pass
                cleanup_schtask()
                wlog("浏览器正常退出，看门狗退出")
                return
            if os.path.exists(heartbeat):
                # 心跳还在但进程没了且非正常退出 -> 异常
                wlog("浏览器进程消失且无正常退出标记 -> 应急")
                emergency()
                cleanup_schtask()
                wlog("看门狗退出（应急完成）")
                return
            continue

        # 心跳超时（进程在但长时间不报心跳 -> 疑似被卡死/攻破）
        age = now - hb.get("ts", 0)
        if age > settings.WATCHDOG_TIMEOUT:
            wlog(f"心跳超时 {int(age)}s -> 二次确认（防误杀短暂卡顿）")
            time.sleep(2)
            hb2 = _read_json(heartbeat)
            now2 = time.time()
            if hb2 and pid_alive(hb2.get("pid")) and \
                    (now2 - hb2.get("ts", 0)) <= settings.WATCHDOG_TIMEOUT:
                wlog("心跳已恢复，取消应急")
                continue
            wlog("二次确认仍超时 -> 应急")
            emergency()
            cleanup_schtask()
            wlog("看门狗退出（应急完成）")
            return

        # 浏览器在线，扫描隔离区有无新威胁文件并封锁
        try:
            lock_quarantine()
        except Exception as e:  # noqa: BLE001
            wlog(f"轮询扫描异常: {e!r}")


if __name__ == "__main__":
    main()
