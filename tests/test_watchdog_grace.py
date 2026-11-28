# -*- coding: utf-8 -*-
"""验证看门狗启动宽限期：残留旧心跳（死 pid）不应触发熔断"""
import glob
import json
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOGS = os.path.join(ROOT, "logs")
INC = os.path.join(LOGS, "incidents")
HB = os.path.join(LOGS, "heartbeat.json")

out = open(os.path.join(ROOT, "tests", "_watchdog_result.log"), "w", encoding="utf-8")


def log(s):
    out.write(s + "\n")
    out.flush()


# 造残留心跳：一个绝不可能存在的 pid
os.makedirs(INC, exist_ok=True)
with open(HB, "w", encoding="utf-8") as f:
    json.dump({"pid": 999999, "ts": time.time() - 60}, f)
before = len(glob.glob(os.path.join(INC, "*.json")))
log(f"残留心跳已写入 pid=999999，历史事件 {before} 条")

p = subprocess.Popen([sys.executable, os.path.join(ROOT, "shield", "watchdog.py"),
                      "--project", ROOT],
                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
time.sleep(5)
alive = p.poll() is None
after = len(glob.glob(os.path.join(INC, "*.json")))
log(f"5 秒后看门狗存活={alive}，事件数 {after}（此前 {before}）")
log("[PASS] 残留心跳未触发熔断" if alive and after == before else "[FAIL] 仍被误熔断")

# 模拟浏览器上线：写一个活着的 pid（用本进程 pid 充当）
with open(HB, "w", encoding="utf-8") as f:
    json.dump({"pid": os.getpid(), "ts": time.time()}, f)
time.sleep(2.5)
log(f"写入存活心跳后，看门狗存活={p.poll() is None}")

if p.poll() is None:
    p.terminate()
    time.sleep(0.5)
log("--- watchdog.log 尾部 ---")
try:
    with open(os.path.join(LOGS, "watchdog.log"), "r", encoding="utf-8") as f:
        lines = f.read().strip().splitlines()[-8:]
    for line in lines:
        log(line)
except OSError as e:
    log(f"读日志失败 {e}")
out.close()
