# -*- coding: utf-8 -*-
"""v1.6.3 空壳跳板页规则测试（自带 main，直接 python 运行）"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from shield import vision  # noqa: E402

OK = 0
BAD = 0


def check(name, cond, extra=""):
    global OK, BAD
    if cond:
        OK += 1
        print(f"[PASS] {name}")
    else:
        BAD += 1
        print(f"[FAIL] {name}  {extra}")


def J(**kw):
    return vision.judge(**kw)


print("=== is_random_sub ===")
check("zxy28.iaqepi.cn 判为随机子域", vision.is_random_sub("zxy28.iaqepi.cn"))
check("stpw 这类短串 a8k2q.stpw.ltd", vision.is_random_sub("a8k2q.stpw.ltd"))
check("www.a.com 不是", not vision.is_random_sub("www.a.com"))
check("m.a.com 不是", not vision.is_random_sub("m.a.com"))
check("api2.a.com 不是", not vision.is_random_sub("api2.a.com"))
check("img3.a.com 不是", not vision.is_random_sub("img3.a.com"))
check("player.a.com 不是", not vision.is_random_sub("player.a.com"))
check("裸域 a.com 不是", not vision.is_random_sub("a.com"))

print()
print("=== 空壳跳板页 ===")
v = J(text="", title="", url="http://mobile.stpw.ltd/detail/ArTicle/555378.shtml",
      skin=0.05, text_len=0,
      frames=["http://zxy28.iaqepi.cn/index.html"])
check("正文 0 字 + 随机子域 iframe -> 封", v.blocked and v.category == "shell", v.as_dict())

v = J(text="", title="", url="http://x.example.com/p/1", skin=0.05, text_len=0,
      frames=["http://a8k2q.other.ltd/a"])
check("正文 0 字 + 另一家随机子域 iframe -> 封", v.blocked, v.as_dict())

v = J(text="", title="", url="http://x.example.com/p/1", skin=0.05, text_len=0,
      frames=["https://player.bilibili.com/player.html?aid=1"])
check("正文 0 字 + B 站播放器 iframe -> 放行", not v.blocked, v.as_dict())

v = J(text="", title="", url="http://x.example.com/p/1", skin=0.05, text_len=0,
      frames=["https://www.youtube.com/embed/abc"])
check("正文 0 字 + YouTube iframe -> 放行", not v.blocked, v.as_dict())

long_text = "这是一篇很长的正常文章" * 40
v = J(text=long_text, title="随便一篇文章", url="http://x.example.com/a", skin=0.05,
      text_len=len(long_text), frames=["http://zxy28.iaqepi.cn/x"])
check("正文 560 字 + 随机子域 iframe -> 放行（不是壳）", not v.blocked, v.as_dict())

v = J(text="", title="", url="http://x.example.com/p", skin=0.05, text_len=0,
      frames=["http://img.x.example.com/a.html"])
check("正文 0 字 + 自家 iframe -> 放行", not v.blocked, v.as_dict())

v = J(text="", title="", url="http://x.example.com/p", skin=0.35, text_len=0,
      frames=["http://static.partner.com/a.html"])
check("正文 0 字 + 外域 iframe + 肤色 35% -> 封", v.blocked and v.category == "shell",
      v.as_dict())

v = J(text="", title="", url="http://x.example.com/p", skin=0.05, text_len=0,
      frames=["http://static.partner.com/a.html"])
check("正文 0 字 + 外域普通子域 iframe + 肤色 5% -> 放行", not v.blocked, v.as_dict())

short_text = "正常文章开头，这里有一些正文内容，说明页面本身是有字的。" * 2
v = J(text=short_text, title="正常", url="http://x.example.com/a", skin=0.02,
      text_len=len(short_text), frames=["http://zxy28.iaqepi.cn/x"])
check("正常短文（80 字）+ 随机 iframe -> 放行", not v.blocked, v.as_dict())

v = J(text="抖音 记录美好生活", title="抖音", url="http://www.douyin.com/x", skin=0.9,
      frames=["http://zxy28.iaqepi.cn/x"])
check("抖音页带随机 iframe -> 仍豁免", v.exempt and not v.blocked, v.as_dict())

v = J(text="", title="", url="http://x.example.com/p", skin=0.62, text_len=0)
check("肤色 62% 无 frames -> 硬阈值封（回归）", v.blocked and v.category == "visual",
      v.as_dict())

print()
print(f"RESULT {OK}/{OK + BAD} passed, {BAD} failed")
sys.exit(0 if BAD == 0 else 1)
