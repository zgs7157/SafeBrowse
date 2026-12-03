# -*- coding: utf-8 -*-
"""上游情报库同步：色情（oisd nsfw）+ 钓鱼/恶意（Phishing Army、URLhaus）
→ 重建 data/*.txt → 重建 assets/domains.dat → 重建清单页 → 部署 Cloudflare Pages

用法：
    python tools\\sync_intel.py               # 检查并同步，有变化才重建+部署
    python tools\\sync_intel.py --force       # 忽略指纹，强制重建
    python tools\\sync_intel.py --no-deploy   # 只更新本地，不部署
    python tools\\sync_intel.py --skip-download  # 不下载，用现有 data 重建

退出码：0 成功或无更新；1 下载失败；2 构建/部署失败
"""
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data")
STATE = os.path.join(DATA, "intel_state.json")
LOG = os.path.join(ROOT, "logs", "intel_sync.log")

ADULT_FILE = os.path.join(DATA, "adult_hits.txt")
FEED_FILE = os.path.join(DATA, "feed_hits.txt")

ADULT_SOURCES = [("oisd nsfw", "https://nsfw.oisd.nl/domainswild")]
FEED_SOURCES = [
    ("Phishing Army", "https://phishing.army/download/phishing_army_blocklist_extended.txt"),
    ("URLhaus 镜像", "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-online.txt"),
]

UA = "SafeBrowse/1.0 (+intel-sync)"
TIMEOUT = 120
MIN_RATIO = 0.5          # 新表不足旧表 50% 视为异常，不覆盖

sys.path.insert(0, os.path.join(ROOT, "shield"))
import feeds  # noqa: E402


def log(msg):
    line = "[%s] %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg)
    print(line)
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def fetch(url, tries=2):
    last = None
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                raw = r.read()
            return raw.decode("utf-8", errors="replace")
        except Exception as e:  # noqa: BLE001
            last = e
            log("下载失败 %s（第 %d 次）：%s" % (url, i + 1, e))
            time.sleep(3)
    raise RuntimeError("下载失败：%s -> %s" % (url, last))


def sha256_file(path):
    if not os.path.exists(path):
        return ""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def count_lines(path):
    if not os.path.exists(path):
        return 0
    n = 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.strip() and not line.strip().startswith("#"):
                n += 1
    return n


def read_domains(path):
    """读现有库的域名集合（跳过注释/空行）"""
    if not os.path.exists(path):
        return set()
    out = set()
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            s = line.strip().lower()
            if s and not s.startswith("#"):
                out.add(s)
    return out


def write_lines(path, items, header):
    items = sorted(set(items))
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(header)
        for d in items:
            f.write(d + "\n")
    return len(items)


def sync_adult():
    old_set = read_domains(ADULT_FILE)
    old = len(old_set)
    domains = []
    for name, url in ADULT_SOURCES:
        text = fetch(url)
        part = list(feeds.parse_adult_text(text))
        log("色情源 %s：解析 %d 条" % (name, len(part)))
        domains.extend(part)
    uniq = sorted(set(domains) | old_set)
    if old and len(uniq) * 2 < old:
        raise RuntimeError("色情库条目异常下降（旧 %d -> 新 %d），拒绝覆盖" % (old, len(uniq)))
    n = write_lines(ADULT_FILE, uniq, "# oisd nsfw 色情域名整表（由 sync_intel.py 自动同步，只增不减）\n")
    log("色情库写入 %d 条（旧 %d，新增 %d）" % (n, old, max(0, n - old)))
    return n


def sync_feed():
    old_set = read_domains(FEED_FILE)
    old = len(old_set)
    domains = []
    for name, url in FEED_SOURCES:
        text = fetch(url)
        part = list(feeds.parse_text(text))
        log("恶意源 %s：解析 %d 条" % (name, len(part)))
        domains.extend(part)
    uniq = sorted(set(domains) | old_set)
    if old and len(uniq) * 2 < old:
        raise RuntimeError("恶意库条目异常下降（旧 %d -> 新 %d），拒绝覆盖" % (old, len(uniq)))
    n = write_lines(FEED_FILE, uniq, "# Phishing Army / URLhaus 合并（由 sync_intel.py 自动同步，只增不减）\n")
    log("恶意库写入 %d 条（旧 %d，新增 %d）" % (n, old, max(0, n - old)))
    return n


def find_npx():
    p = shutil.which("npx")
    if p:
        return p
    base = r"C:\Users\Administrator\AppData\Local\Doubao\User Data\sandbox_runtime\bases"
    if os.path.isdir(base):
        for name in os.listdir(base):
            for exe in ("npx.cmd", "npx.exe"):
                c = os.path.join(base, name, "node", exe)
                if os.path.exists(c):
                    return c
    for c in (r"C:\Program Files\nodejs\npx.cmd", r"C:\Program Files (x86)\nodejs\npx.cmd"):
        if os.path.exists(c):
            return c
    return "npx.cmd"


def run(cmd, cwd=None):
    if os.name == "nt" and cmd[0].lower().endswith((".cmd", ".bat")):
        cmd = ["cmd.exe", "/c"] + cmd
    p = subprocess.run(cmd, cwd=cwd or ROOT, capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    out = (p.stdout or "") + (p.stderr or "")
    for line in out.strip().splitlines()[-6:]:
        log("  " + line)
    if p.returncode != 0:
        raise RuntimeError("命令失败(%d)：%s" % (p.returncode, " ".join(cmd)))
    return out


def py():
    if os.path.exists(r"C:\Python314\python.exe"):
        return r"C:\Python314\python.exe"
    return sys.executable


def main():
    args = set(sys.argv[1:])
    force = "--force" in args
    deploy = "--no-deploy" not in args
    skip_dl = "--skip-download" in args

    log("===== 同步开始 =====")
    state = {}
    if os.path.exists(STATE):
        try:
            state = json.load(open(STATE, encoding="utf-8"))
        except Exception:  # noqa: BLE001
            state = {}

    if not skip_dl:
        try:
            a = sync_adult()
            f = sync_feed()
        except Exception as e:  # noqa: BLE001
            log("同步中止：%s" % e)
            return 1
    else:
        a, f = count_lines(ADULT_FILE), count_lines(FEED_FILE)
        log("跳过下载，现有：色情 %d / 恶意 %d" % (a, f))

    sig = {
        "adult_sha": sha256_file(ADULT_FILE),
        "feed_sha": sha256_file(FEED_FILE),
        "adult": a,
        "feed": f,
    }
    changed = force or sig["adult_sha"] != state.get("adult_sha") or sig["feed_sha"] != state.get("feed_sha")
    if not changed:
        log("上游无变化，跳过重建")
        return 0

    try:
        log("重建 domains.dat")
        run([py(), os.path.join(ROOT, "tools", "build_domain_db.py")])
        log("重建清单页")
        run([py(), os.path.join(ROOT, "tools", "gen_domain_page.py")])
    except Exception as e:  # noqa: BLE001
        log("构建失败：%s" % e)
        return 2

    if deploy:
        try:
            cf = os.path.join(ROOT, "dist", "_cf")
            os.makedirs(cf, exist_ok=True)
            src = os.path.join(ROOT, "dist", "_web", "domains.html")
            dst = os.path.join(cf, "index.html")
            with open(src, "rb") as fi, open(dst, "wb") as fo:
                fo.write(fi.read())
            log("部署到 Cloudflare Pages")
            run([find_npx(), "-y", "wrangler@4.42.0", "pages", "deploy", ".",
                 "--project-name=safebrowse-domains", "--branch=main", "--commit-dirty=true"], cwd=cf)
        except Exception as e:  # noqa: BLE001
            log("部署失败（本地数据已更新）：%s" % e)
            return 2

    sig["updated_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
    json.dump(sig, open(STATE, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    log("===== 同步完成：色情 %d / 恶意 %d =====" % (a, f))
    return 0


if __name__ == "__main__":
    sys.exit(main())
