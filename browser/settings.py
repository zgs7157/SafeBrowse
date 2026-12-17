# -*- coding: utf-8 -*-
"""
SafeBrowse 全局配置
"""
import os
import sys

# ---------- 项目根路径 ----------
if getattr(sys, "frozen", False):
    # 打包运行：项目根 = exe 所在目录
    # （data/ 规则文件、logs/、quarantine/、downloads/、profile/ 都在 exe 旁，用户可改可看）
    PROJECT_ROOT = os.path.dirname(sys.executable)
else:
    # 源码运行：项目根 = 代码目录
    PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# ---------- 目录 ----------
DATA_DIR      = os.path.join(PROJECT_ROOT, "data")
LOG_DIR       = os.path.join(PROJECT_ROOT, "logs")
QUARANTINE_DIR = os.path.join(PROJECT_ROOT, "quarantine")   # 下载隔离区
DOWNLOADS_DIR = os.path.join(PROJECT_ROOT, "downloads")     # 检疫放行后的落盘目录
PROFILE_DIR   = os.path.join(PROJECT_ROOT, "profile")       # 浏览器独立用户数据（与系统浏览器隔离）

BLOCKLIST_FILE = os.path.join(DATA_DIR, "blocklist.txt")    # 恶意域名黑名单（每行一个，支持 # 注释）
LIVE_BAN_FILE  = os.path.join(DATA_DIR, "live_ban.txt")     # 内容管控永久封杀名单（色情/赌博，不给「仍然访问」）
PORTED_EXT_DIR = os.path.join(PROJECT_ROOT, "extensions")   # 扩展搬运器：已导入的扩展包（v1.6.4）
ENABLED_PORTER_EXTS = []                                    # 启用中的搬运扩展 id（读 config.json）
TRUSTED_FILE   = os.path.join(DATA_DIR, "trusted.txt")      # 可信站点白名单（每行一个）
GSB_HITS_FILE  = os.path.join(DATA_DIR, "gsb_hits.txt")     # Google Safe Browsing 命中并固化到本地的域名
FEED_HITS_FILE = os.path.join(DATA_DIR, "feed_hits.txt")    # 免费情报源（钓鱼/恶意域名台账）快照
ADULT_HITS_FILE = os.path.join(DATA_DIR, "adult_hits.txt")  # 色情站点域名库（整表，约 49 万条）
GAMBLE_HITS_FILE = os.path.join(DATA_DIR, "gamble_hits.txt")  # 赌博站点域名库（随包内置）
BAD_HASH_FILE  = os.path.join(DATA_DIR, "bad_hashes.txt")   # 恶意文件指纹库（sha256，v1.6.11）
DNS_CACHE_FILE = os.path.join(DATA_DIR, "dns_cache.json")     # 域名 -> IP 解析缓存（v1.6.5）
DNS_POISON_FILE = os.path.join(DATA_DIR, "dns_poison_ips.txt")  # 已封杀站点用过的 IP（污染池，v1.6.5）

# ---------- 运行时文件 ----------
HEARTBEAT_FILE = os.path.join(LOG_DIR, "heartbeat.json")    # 浏览器心跳（看门狗据此判断存活）
BROWSER_PID_FILE = os.path.join(LOG_DIR, "browser.pid")     # 浏览器主进程 PID
WATCHDOG_PID_FILE = os.path.join(LOG_DIR, "watchdog.pid")   # 看门狗 PID（防重复实例）
SHUTDOWN_FILE  = os.path.join(LOG_DIR, "shutdown.flag")     # 正常退出标记
INCIDENT_DIR   = os.path.join(LOG_DIR, "incidents")         # 威胁事件记录

# ---------- 防护开关 ----------
ENABLE_BLOCKLIST   = True    # 黑名单拦截
ENABLE_HEURISTIC   = True    # 启发式规则
# 内置广告/追踪拦截（网络层，v1.8.6）：规则包 data\adrules\（AdGuard Base +
# EasyList + EasyList China + EasyPrivacy 编译），拦的是请求本身，比只隐藏元素干净
ENABLE_ADBLOCK_NET = True
ENABLE_DOWNLOAD_SHIELD = True  # 下载检疫
# 下载来源闸门（v1.6.11）：下载请求先拿来源 URL 过一遍域名情报
# （黑名单 / GSB / 情报源 / 色情 / 赌博 / 永久封杀 / DNS 换皮），
# 来源站本身是危险的，那么从它下载的任何文件都不放行 —— 哪怕只是个 .txt。
ENABLE_DOWNLOAD_SOURCE_GATE = True
ALLOW_FORCE_VISIT   = True   # 警告页允许"仍然访问"（风险自担，供测试/研究用）
BLOCK_EXECUTABLE_DOWNLOAD = True  # 默认阻止可执行文件直接落盘

# 威胁评分阈值（可通过「⚙设置」调整并持久化）
BLOCK_THRESHOLD = 8          # score >= 8  -> 危险（阻止）
WARN_THRESHOLD  = 3          # score >= 3  -> 可疑（提示）

# 启发式灵敏度: 0=宽松(仅拦截高置信) 1=标准 2=严格
SENSITIVITY = 1

# 看门狗心跳超时(秒)，超过视为浏览器异常
WATCHDOG_TIMEOUT = 15

# ---------- 熔断后自动全盘查杀（v1.6.8） ----------
# 看门狗判定浏览器异常（崩溃 / 被强杀 / 心跳超时）并执行应急熔断后，
# 是否顺手调起系统里的杀毒软件把整台电脑扫一遍。
# 浏览器沙箱一旦被突破，落地的文件不会只待在隔离区里，扫全盘比只封隔离区稳妥。
# 默认开启；关闭后熔断只做封锁 + 清理，不碰杀软。
ENABLE_AV_SCAN_ON_EMERGENCY = True
AV_SCAN_TYPE = "full"     # full=全盘扫描 / quick=快速扫描
# 自定义扫描命令模板，留空则走 Windows Defender（MpCmdRun.exe）。
# 第三方杀软可填自己的命令行，{scan_type} 会被替换成 full 或 quick。
# 例：avp.com start scan  /  savcmd.exe /S
AV_SCAN_CMD = ""

# ---------- 页面卡死后自动点杀软扫描（v1.6.10） ----------
# 页面连续 N 秒完全没有响应，就调 Agent 子进程把杀软界面点开、点「全盘扫描」。
# 这一条是给「命令行走不通」的杀软准备的：火绒这类不开放非交互扫描入口，
# 只能像人一样点界面。有内置剧本的杀软才会真的点下去，其它只把主界面打开。
ENABLE_AGENT_ON_HANG = True
AGENT_HANG_SECONDS = 10          # 连续多少秒没响应算卡死
AGENT_COOLDOWN = 600             # 触发一次后多久内不重复触发（秒）

# ---------- 内置急救箱（v1.7.0） ----------
# 一个杀软都没有的机器上（Defender 被裁掉、第三方一个没装），熔断和页面卡死
# 那两条链路都落空：没有命令可调，也没有界面可点。这时用内置扫描器兜底 ——
# 纯 Python、离线、不依赖任何外部程序，扫临时目录/启动项/Run 键这几处。
# 同时会尝试拉起本机的 360 系统急救箱（没装就给官网地址）。
ENABLE_RESCUE_BOX = True
RESCUE_QUARANTINE_HITS = False   # 内置扫描发现的确定性问题是否直接隔离
RESCUE_SCAN_BUDGET = 45          # 单次扫描时间上限（秒），防止急救本身拖垮机器

# ---------- 危险文件扩展名（下载检疫用） ----------
EXECUTABLE_EXTS = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif",
    ".msi", ".msp", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
    ".ps1", ".psm1", ".cmd", ".jar", ".dll", ".ocx", ".sys", ".drv",
    ".hta", ".cpl", ".reg", ".inf", ".lnk", ".url",
    ".docm", ".xlsm", ".pptm", ".sfx",
}

# 只隔离、不直接拦的类型（v1.7.0）。
# apk / iso 是正常用户会主动下载的东西（手机装应用、做启动盘），一刀切拦掉
# 会挡住正当用途；但它们也确实可能被打包成投毒载体，所以仍然强制过隔离区
# 扫描，扫完再决定放行还是封锁。不受「默认阻止可执行文件」开关影响。
QUARANTINE_ONLY_EXTS = {".apk", ".iso"}

# 安装包（exe/msi/msp）也走「先隔离扫描再放行」（v1.7.0）。
# 拦 exe 等于把「从浏览器装软件」这件事整个堵死 —— 用户下 exe 绝大多数
# 是为了装正经东西。改成隔离区扫一遍：带签名的正常安装包直接放行，
# 命中指纹 / 伪装 / 来源危险的才封。关掉这个开关就回到 v1.6 的直接拒绝。
EXE_QUARANTINE_ONLY = True

# 高度可疑（脚本/宏类），中等风险（可执行但常见），低风险（文档/压缩包）
SUSPICIOUS_EXTS = EXECUTABLE_EXTS | QUARANTINE_ONLY_EXTS | {
    ".doc", ".xls", ".ppt", ".pdf", ".zip", ".rar", ".7z",
    ".tar", ".gz", ".wim", ".img", ".vhd",
}

# ---------- 高风险新顶级域（配合其它特征才拦截，避免误伤） ----------
RISKY_TLDS = {".zip", ".mov", ".top", ".xyz", ".click", ".link", ".download",
              ".win", ".bid", ".loan", ".men", ".party", ".work", ".gdn"}

# ---------- 常见仿冒目标品牌词 ----------
BRAND_KEYWORDS = [
    "bank", "icbc", "ccb", "abc", "boc", "cmb", "pay", "alipay", "wechat",
    "weixin", "qq", "taobao", "tmall", "jd", "pinduoduo", "meituan", "dianping",
    "steam", "epic", "blizzard", "paypal", "apple", "icloud", "microsoft",
    "office365", "google", "facebook", "instagram", "twitter", "amazon",
    "netflix", "spotify", "binance", "okx", "huobi", "coinbase",
]

# ---------- 内网/本机地址（永远放行） ----------
LOCAL_HOSTS = {
    "localhost", "127.0.0.1", "::1",
    "0.0.0.0", "example.com", "example.org", "example.net",
    "safe-browse.local", "start.safebrowse",
}

# ---------- QtWebEngine 渲染模式 ----------
# ENABLE_GPU 三态：
#   None = 自动（默认）：本地会话用硬件加速（动画流畅），远程/虚拟会话自动软件渲染（防黑屏）
#   True = 强制硬件加速；False = 强制软件渲染
ENABLE_GPU = None

CHROMIUM_FLAGS = [
    "--disable-plugins",
    "--disable-pdf-plugin",
    "--disable-sync",
    "--no-default-browser-check",
    "--disable-background-networking",
    "--disable-component-update",
]
# 仅在明确强制软件渲染时追加 --disable-gpu；
# 自动模式下由 main.py 按会话类型决定（本地加速 / 远程软件渲染）
if ENABLE_GPU is False:
    CHROMIUM_FLAGS.append("--disable-gpu")

# ---------- 常规浏览器设置（设置对话框「通用」「浏览控制」页写入） ----------
# 启动页：start=内置起始页；url=自定义网址（START_PAGE_URL 非空时生效）
START_PAGE_MODE = "start"
START_PAGE_URL = ""
# 默认搜索引擎（起始页搜索框使用，{q} 会被替换为关键词）
SEARCH_URL = "https://www.bing.com/search?q={q}"
# 页面缩放（1.0 = 100%）
PAGE_ZOOM = 1.0
# 网页脚本 / 图片加载开关（关闭后更省流量、更安全，但部分网站可能显示异常）
ENABLE_JS = True
ENABLE_IMAGES = True
# 启用的内置扩展（见 browser/extensions.py，「扩展库」里勾选）
ENABLED_EXTENSIONS = ["adblock"]

# ---------- 页面性能档位 ----------
# quality=画质优先 balanced=平衡（默认） smooth=流畅优先（关动画/模糊/WebGL，视频站卡顿时用）
PERF_MODE = "balanced"

# ---------- 网络加载状态提示 ----------
ENABLE_NET_HINT = True      # 状态栏显示加载耗时，慢时给建议
NET_SLOW_SECONDS = 5.0      # 单页加载超过该秒数判定"偏慢"
NET_STALL_SECONDS = 3.0     # 进度超过该秒数无变化判定"卡住"

# ---------- Google Safe Browsing 情报同步 ----------
# Google Safe Browsing v4 已弃用，现行为 v5（urls:search，需 API Key）
# 开启后：定时把访问过的网址送 Google 校验，命中项固化到 data\gsb_hits.txt，
#         之后即使离线也按本地名单拦截
ENABLE_GSB = False
GSB_API_KEY = ""
GSB_PROXY = ""              # 空 = 跟随系统代理；国内访问一般需要代理
GSB_INTERVAL_MINUTES = 30   # 同步间隔（分钟）
GSB_TIMEOUT = 8.0           # 单次请求超时（秒）

# ---------- 免费威胁情报源（不需要账号/Key） ----------
# 定时下载公开的钓鱼/恶意域名台账，合并成 data\feed_hits.txt 直接参与拦截
ENABLE_FEED = True
FEED_INTERVAL_HOURS = 6     # 更新间隔（小时）
FEED_TIMEOUT = 25.0         # 单个源下载超时（秒）

# ---------- 内容域名库（色情 / 赌博 站点整表） ----------
# 色情域名库来自公开的 oisd nsfw（约 49 万条），定时整表下载；
# 赌博域名库随安装包内置（从公开综合拦截表里按赌博特征抽取）。
# 两张表都参与域名拦截，且允许白名单豁免（误封出口），但不可被"仍然访问"绕过。
ENABLE_CONTENT_DB = True
CONTENT_DB_INTERVAL_HOURS = 24   # 色情域名库更新间隔（小时）
CONTENT_DB_TIMEOUT = 200.0       # 整表下载超时（秒），国内直连约 90 秒

# ---------- 零信任（v1.6.5） ----------
# 白名单只豁免「域名库 / 启发式」这类没有证据的判定；
# 一旦拿到内容证据（画面/文字判定命中）或明确情报（Google 判定、污染 IP），
# 白名单也不能把它捞出来——否则白名单就是一条现成的越狱通道。
ENABLE_ZERO_TRUST = True

# ---------- DNS 解析核验（v1.6.5） ----------
# 域名天天换，IP 换得没那么勤：把被内容管控封杀的站点解析出的 IP 记进污染池，
# 之后任何域名只要解析到这些 IP，直接封（踢掉换皮域名）。
# 另外：域名解析到内网/保留地址（10.x / 127.x / 192.168.x / 0.0.0.0）时提示疑似劫持。
ENABLE_DNS_GUARD = True
DNS_CACHE_TTL = 600.0            # 解析结果缓存（秒）
DNS_RESOLVE_TIMEOUT = 2.0        # 单次解析超时（秒）
DNS_HIJACK_HINT = True           # 解析到保留地址时给"疑似劫持"提示

# ---------- 直播内容管控（独立进程实时看画面） ----------
# 开启后浏览器会拉起一个独立守卫进程，每隔几秒把当前页面的缩略画面 + 可见文字
# 送过去判定；命中色情/赌博直播即永久拉黑该域名并关掉标签页，不给"仍然访问"。
# 页面属于抖音（域名/标题/正文出现豁免词）时整体放行。
ENABLE_LIVE_GUARD = True
LIVE_GUARD_INTERVAL = 2.0        # 送检间隔（秒）
LIVE_SKIN_THRESHOLD = 0.30       # 画面肤色像素占比阈值（超过算"裸露面积异常"）
LIVE_EXEMPT_WORDS = ["抖音", "douyin"]   # 豁免词（逗号分隔写在设置里）
VISION_PID_FILE = os.path.join(LOG_DIR, "vision_guard.pid")

# 受保护平台：本身有内容审核，且常以「搜索页 / 入口页」形式出现。
# 这些域名即使画面判定命中（例如在百度结果页看到成人类关键词），
# 也只记日志、不拉黑、不关标签、不换封禁页，避免一枪打掉整个平台。
LIVE_BAN_PROTECTED = [
    "douyin.com", "baidu.com", "bing.com", "google.com", "zhihu.com",
    "bilibili.com", "weibo.com", "qq.com", "weixin.qq.com", "sogou.com",
    "so.com", "toutiao.com", "xiaohongshu.com", "kuaishou.com",
    "taobao.com", "tmall.com", "jd.com", "163.com", "sohu.com",
    "sina.com.cn", "youtube.com", "wikipedia.org", "github.com",
    "microsoft.com", "apple.com", "doubao.com", "gov.cn",
]

# ---------- 用户配置持久化（设置对话框写入） ----------
USER_CONFIG_FILE = os.path.join(DATA_DIR, "config.json")


def _load_user_config():
    r"""启动时读取 data\config.json，覆盖阈值与开关（设置对话框保存的结果）"""
    import json
    try:
        with open(USER_CONFIG_FILE, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except (OSError, ValueError):
        return
    if not isinstance(cfg, dict):
        return
    mapping = {
        "block_threshold": "BLOCK_THRESHOLD",
        "warn_threshold": "WARN_THRESHOLD",
        "enable_blocklist": "ENABLE_BLOCKLIST",
        "enable_heuristic": "ENABLE_HEURISTIC",
        "enable_adblock_net": "ENABLE_ADBLOCK_NET",
        "enable_download_shield": "ENABLE_DOWNLOAD_SHIELD",
        "block_executable_download": "BLOCK_EXECUTABLE_DOWNLOAD",
        "exe_quarantine_only": "EXE_QUARANTINE_ONLY",
        "enable_download_source_gate": "ENABLE_DOWNLOAD_SOURCE_GATE",
        "start_page_mode": "START_PAGE_MODE",
        "start_page_url": "START_PAGE_URL",
        "search_url": "SEARCH_URL",
        "downloads_dir": "DOWNLOADS_DIR",
        "page_zoom": "PAGE_ZOOM",
        "enable_js": "ENABLE_JS",
        "enable_images": "ENABLE_IMAGES",
        "enabled_extensions": "ENABLED_EXTENSIONS",
        "enabled_porter_exts": "ENABLED_PORTER_EXTS",
        "perf_mode": "PERF_MODE",
        "enable_net_hint": "ENABLE_NET_HINT",
        "enable_gsb": "ENABLE_GSB",
        "gsb_api_key": "GSB_API_KEY",
        "gsb_proxy": "GSB_PROXY",
        "gsb_interval_minutes": "GSB_INTERVAL_MINUTES",
        "enable_feed": "ENABLE_FEED",
        "feed_interval_hours": "FEED_INTERVAL_HOURS",
        "enable_content_db": "ENABLE_CONTENT_DB",
        "content_db_interval_hours": "CONTENT_DB_INTERVAL_HOURS",
        "enable_zero_trust": "ENABLE_ZERO_TRUST",
        "enable_dns_guard": "ENABLE_DNS_GUARD",
        "enable_live_guard": "ENABLE_LIVE_GUARD",
        "live_guard_interval": "LIVE_GUARD_INTERVAL",
        "live_skin_threshold": "LIVE_SKIN_THRESHOLD",
        "live_exempt_words": "LIVE_EXEMPT_WORDS",
        "enable_av_scan": "ENABLE_AV_SCAN_ON_EMERGENCY",
        "av_scan_type": "AV_SCAN_TYPE",
        "av_scan_cmd": "AV_SCAN_CMD",
        "enable_agent_on_hang": "ENABLE_AGENT_ON_HANG",
        "agent_hang_seconds": "AGENT_HANG_SECONDS",
        "agent_cooldown": "AGENT_COOLDOWN",
        "enable_rescue_box": "ENABLE_RESCUE_BOX",
        "rescue_quarantine_hits": "RESCUE_QUARANTINE_HITS",
        "rescue_scan_budget": "RESCUE_SCAN_BUDGET",
    }
    for key, attr in mapping.items():
        if key in cfg and isinstance(cfg[key], type(globals().get(attr))):
            globals()[attr] = cfg[key]


_load_user_config()

