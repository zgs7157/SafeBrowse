# -*- coding: utf-8 -*-
"""把 data\ 下的域名情报库打包成安卓端用的紧凑二进制。

格式（gzip 压缩前）：
    magic  "SBD1"
    int32  count
    重复 count 次：
        uint8  flags   1=色情 2=赌博 4=钓鱼/恶意 8=内置黑名单
        uint16 len
        bytes  domain  (utf-8, 全小写 ascii)
条目按域名升序排列，客户端用二分查找 + 逐级去前缀剥父域。

用法： python tools\build_domain_db.py
"""
import gzip
import io
import os
import struct
import sys
import time

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# 注意：不要用 .gz 后缀 —— aapt2 打包时会把 assets 里的 .gz 自动解压并改名，
# 运行时按原文件名就打不开了。这里用 .dat 装 gzip 内容。
OUT = os.path.join(ROOT, "android", "app", "src", "main", "assets", "domains.dat")

SOURCES = [
    ("data/adult_hits.txt", 0x01, "色情"),
    ("data/gamble_hits.txt", 0x02, "赌博"),
    ("data/feed_hits.txt", 0x04, "钓鱼/恶意"),
    ("data/blocklist.txt", 0x08, "内置黑名单"),
]

table = {}


def add(domain, flag):
    table[domain] = table.get(domain, 0) | flag


t0 = time.time()
stats = []
for rel, flag, label in SOURCES:
    path = os.path.join(ROOT, rel)
    n = 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            s = line.strip().lower()
            if not s or s.startswith("#"):
                continue
            # 剔除明显不是域名的行（带空格/斜杠/过长）
            if " " in s or "/" in s or len(s) > 253 or "." not in s:
                continue
            add(s, flag)
            n += 1
    stats.append((label, n))

items = sorted(table.items())
buf = bytearray()
buf += b"SBD1"
buf += struct.pack("<I", len(items))
for d, flag in items:
    b = d.encode("ascii")
    buf += struct.pack("<BH", flag, len(b))
    buf += b

raw = bytes(buf)
packed = gzip.compress(raw, 9)

os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "wb") as f:
    f.write(packed)

print("来源统计：")
for label, n in stats:
    print(f"  {label:<10} {n:>7}")
print(f"去重后条目：{len(items)}")
print(f"原始大小：{len(raw)/1024/1024:.2f} MB")
print(f"压缩后：  {len(packed)/1024/1024:.2f} MB")
print(f"输出：{OUT}")
print(f"耗时：{time.time()-t0:.2f}s")
