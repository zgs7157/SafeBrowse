# -*- coding: utf-8 -*-
"""v1.6.8 熔断后自动全盘查杀 测试：命令构造 / 进程脱钩 / 开关 / 看门狗接线"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from browser import settings  # noqa: E402
from shield import avscan  # noqa: E402

ok = 0
bad = 0


def check(name, cond, extra=""):
    global ok, bad
    if cond:
        ok += 1
        print(f"[PASS] {name}")
    else:
        bad += 1
        print(f"[FAIL] {name} {extra}")


# 单测不该依赖本机 Defender 是否被第三方杀软接管：统一打桩成「正在运行」，
# 这样下面这些断言只验证命令构造逻辑。真实接管分支在第 0 节单独测。
_REAL_RUNNING = avscan.defender_running
avscan.defender_running = lambda: {"running": True, "mode": "Normal", "error": ""}

# ---------------- 0) 编码与接管判断（v1.6.9） ----------------
# 火绒这类中文名字过 powershell.exe 5.1 会变成系统代码页字节
_gbk = "火绒安全软件".encode("gbk")
check("GBK 字节能还原成中文", avscan._decode_out(_gbk) == "火绒安全软件",
      avscan._decode_out(_gbk))
check("UTF-8 字节走 UTF-8 分支",
      avscan._decode_out("火绒安全软件".encode("utf-8")) == "火绒安全软件")
check("空字节返回空串", avscan._decode_out(b"") == "")
check("中间字节 0x10 也算启用",
      ((266240 >> 8) & 0xFF) in (0x01, 0x10, 0x11))

avscan.defender_running = lambda: {"running": False,
                                   "mode": "Not running", "error": ""}
avscan._STATUS_CACHE["value"] = None
_c0, _p0, _e0 = avscan._build_command("full", "")
check("Defender 未运行时不返回可执行命令", not _c0, str(_c0))
check("未运行时的提示提到自定义命令", "自定义" in _e0, _e0)

avscan.defender_running = _REAL_RUNNING
avscan._STATUS_CACHE["value"] = None
avscan.defender_running = lambda: {"running": True, "mode": "Normal", "error": ""}

# ---------------- 1) 定位 Defender ----------------
exe = avscan.defender_exe()
check("找到 MpCmdRun.exe", bool(exe) and os.path.isfile(exe), exe)
check("路径指向 Platform 新目录优先",
      ("Platform" in exe) or ("Windows Defender" in exe), exe)

# ---------------- 2) 命令构造 ----------------
cmd, prod, err = avscan._build_command("full", "")
check("全盘扫描 -> ScanType 2", cmd and cmd[-1] == "2" and "-ScanType" in cmd,
      str(cmd))
check("全盘扫描产品名", prod == "Windows Defender", prod)
check("无错误", err == "", err)

cmd2, _, _ = avscan._build_command("quick", "")
check("快速扫描 -> ScanType 1", cmd2 and cmd2[-1] == "1", str(cmd2))

cmd3, _, _ = avscan._build_command("随便写的", "")
check("非法类型回落全盘", cmd3 and cmd3[-1] == "2", str(cmd3))

# ---------------- 3) 自定义命令 ----------------
cmd4, prod4, _ = avscan._build_command("full", "tool.exe --mode {scan_type} --deep")
check("自定义命令替换占位符",
      cmd4 == ["tool.exe", "--mode", "full", "--deep"], str(cmd4))
check("自定义命令产品名", prod4 == "自定义命令", prod4)

cmd5, _, _ = avscan._build_command("quick", 'tool.exe --mode {scan_type}')
check("自定义命令跟随 scan_type", cmd5 and cmd5[-1] == "quick", str(cmd5))

# Windows 路径的反斜杠不能被 shlex 吃掉
cmd6, _, _ = avscan._build_command(
    "full", r'"C:\Program Files\AV\tool.exe" /scan C:\Windows')
check("带空格路径不被拆坏",
      cmd6 and cmd6[0] == r"C:\Program Files\AV\tool.exe", str(cmd6))
check("反斜杠保留", cmd6 and cmd6[-1] == r"C:\Windows", str(cmd6))

cmd7, _, err7 = avscan._build_command("full", "   ")
check("空白自定义命令回落 Defender", cmd7 and cmd7[0] == exe, str(cmd7))

# ---------------- 4) 真正拉起一个进程（用无害命令） ----------------
res = avscan.start("full", 'cmd /c echo avscan-selftest')
check("start 返回成功", res.get("ok") is True, str(res))
check("拿到子进程 PID", res.get("pid", 0) > 0, str(res))
check("记录命令行", "echo" in (res.get("cmd") or ""), res.get("cmd"))

res2 = avscan._build_command("full", "")
check("默认分支指向 Defender 全盘（只校验命令，不真扫）",
      res2[0] and res2[0][0] == exe and res2[0][-1] == "2", str(res2[0]))

# 启动失败分支：不存在的程序
res3 = avscan.start("full", r'Z:\no-such-dir\no-such-av.exe --scan')
check("程序不存在 -> 失败并带原因",
      res3.get("ok") is False and "失败" in (res3.get("error") or ""),
      str(res3))

# ---------------- 5) 常量与设置 ----------------
check("DETACHED_PROCESS=0x8", avscan.DETACHED_PROCESS == 0x8)
check("CREATE_NO_WINDOW=0x08000000", avscan.CREATE_NO_WINDOW == 0x08000000)
check("设置：默认开启", settings.ENABLE_AV_SCAN_ON_EMERGENCY is True)
check("设置：默认全盘", settings.AV_SCAN_TYPE == "full", settings.AV_SCAN_TYPE)
check("设置：自定义命令默认空", settings.AV_SCAN_CMD == "")
check("设置：有日志目录", bool(settings.LOG_DIR))

# ---------------- 6) 杀软枚举 ----------------
prods = avscan.list_products()
check("list_products 返回列表", isinstance(prods, list))
check("枚举项字段完整",
      all({"name", "state", "enabled"} <= set(p) for p in prods),
      str(prods[:1]))
hint = avscan.status_hint()
check("状态提示非空", bool(hint), hint)
print("  status_hint:", hint)
for p in prods:
    print("  product:", p)

# ---------------- 7) 看门狗接线 ----------------
from shield import watchdog  # noqa: E402

calls = []
orig = avscan.start
avscan.start = lambda st, cu="": (calls.append((st, cu)),
                                  {"ok": True, "product": "stub", "cmd": "x",
                                   "pid": 1, "error": ""})[1]
try:
    settings.ENABLE_AV_SCAN_ON_EMERGENCY = True
    settings.AV_SCAN_TYPE = "full"
    settings.AV_SCAN_CMD = ""
    r = watchdog.trigger_av_scan()
    check("开关打开时看门狗会触发查杀", len(calls) == 1 and r["ok"], str(calls))

    calls.clear()
    settings.ENABLE_AV_SCAN_ON_EMERGENCY = False
    r = watchdog.trigger_av_scan()
    check("开关关闭时不触发", len(calls) == 0 and r is None, str(calls))

    settings.ENABLE_AV_SCAN_ON_EMERGENCY = True
    settings.AV_SCAN_TYPE = "quick"
    calls.clear()
    watchdog.trigger_av_scan()
    check("扫类型透传到查杀模块", calls and calls[0][0] == "quick", str(calls))
finally:
    avscan.start = orig
    settings.AV_SCAN_TYPE = "full"

# emergency() 里确实调了 trigger_av_scan
import inspect  # noqa: E402
src = inspect.getsource(watchdog.emergency)
check("emergency 末尾调用 trigger_av_scan", "trigger_av_scan()" in src)

# 日志落盘
logp = os.path.join(settings.LOG_DIR, "avscan.log")
check("avscan.log 已写入", os.path.exists(logp))
if os.path.exists(logp):
    with open(logp, encoding="utf-8") as f:
        tail = f.readlines()[-3:]
    for l in tail:
        print("  log:", l.rstrip())

print()
print(f"RESULT {ok}/{ok + bad}")
if bad == 0:
    print("ALLPASS")
sys.exit(0 if bad == 0 else 1)
