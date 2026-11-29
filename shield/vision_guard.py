# -*- coding: utf-8 -*-
"""
画面守卫：独立进程 + 本地回环 socket

为什么要单开一个进程：
  - 画面分析（逐像素肤色统计 + 关键词扫描）放在浏览器进程里会跟 UI 抢时间片，
    页面多、视频播放时容易卡顿；
  - 独立进程崩了不影响浏览器，浏览器崩了它自己断开退出，互不牵连。

通信设计（不落盘、不外网）：
  浏览器侧先 bind 127.0.0.1 的随机端口并 listen，把端口号通过命令行交给子进程，
  子进程反向 connect 回来。好处：
    - 端口由系统分配，不会撞端口；
    - 父进程一死 socket 立刻断，子进程读到 EOF 自行退出，不留孤儿；
    - 全程只走本地回环，不出网、不写临时文件。

运行方式：
  SafeBrowse.exe --vision-guard --port <端口> [--parent <浏览器PID>]   （打包）
  python shield/vision_guard.py --port <端口>                          （源码）
"""
import argparse
import base64
import json
import os
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from shield import vision  # noqa: E402

CREATE_NO_WINDOW = 0x08000000
DEFAULT_SKIN_THRESHOLD = vision.DEFAULT_SKIN_THRESHOLD


# ============================ 子进程侧 ============================

def _log(msg: str):
    """守卫进程的文件日志（无控制台环境下可追踪）。
    根目录优先取主进程通过环境变量传下来的项目根，其次是源码目录。"""
    try:
        root = os.environ.get("SB_PROJECT_ROOT") or \
            os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        log_dir = os.path.join(root, "logs")
        os.makedirs(log_dir, exist_ok=True)
        with open(os.path.join(log_dir, "vision_guard.log"), "a",
                  encoding="utf-8") as f:
            f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}\n")
    except OSError:
        pass


def _readline(f):
    line = f.readline()
    if not line:
        return None
    return line


def handle_request(req: dict, exempt_words=None, skin_threshold=DEFAULT_SKIN_THRESHOLD) -> dict:
    """处理一帧：解码缩略图 -> 统计肤色 -> 综合判定"""
    seq = req.get("seq", 0)
    w = int(req.get("w") or 0)
    h = int(req.get("h") or 0)
    raw = b""
    b64 = req.get("rgb") or ""
    if b64:
        try:
            raw = base64.b64decode(b64)
        except (ValueError, TypeError):
            raw = b""
    frame = vision.analyze_frame(raw, w, h) if raw else None
    skin = frame["skin"] if frame else 0.0
    v = vision.judge(text=req.get("text") or "",
                     title=req.get("title") or "",
                     url=req.get("url") or "",
                     skin=skin,
                     exempt_words=exempt_words,
                     skin_threshold=skin_threshold,
                     frames=req.get("frames") or None,
                     text_len=req.get("text_len"),
                     blob_doc=bool(req.get("blob_doc")),
                     frame=frame,
                     img_count=int(req.get("img_count") or 0))
    resp = v.as_dict()
    resp["seq"] = seq
    resp["pid"] = os.getpid()
    if frame:
        resp["cells"] = {"max": round(frame["max_cell"], 3),
                         "hot": frame["hot_cells"],
                         "white": frame["white_cells"],
                         "core": round(frame["skin_core"], 3)}
    return resp


def run_guard(port: int, parent_pid: int = 0) -> int:
    """子进程主循环：连回浏览器，逐帧判定，父进程断开即退出。"""
    if parent_pid:
        os.environ["SB_VISION_PARENT"] = str(parent_pid)
    deadline = time.time() + 20
    sock = None
    while time.time() < deadline:
        try:
            sock = socket.create_connection(("127.0.0.1", int(port)), timeout=5)
            break
        except OSError:
            time.sleep(0.25)
    if sock is None:
        _log(f"连接端口 {port} 失败，退出")
        return 2

    _log(f"画面守卫已连接，端口={port}，PID={os.getpid()}")
    sock.settimeout(None)
    f = sock.makefile("rwb")

    # 从浏览器侧带下来的判定参数（首次请求里会给，之后沿用）
    exempt_words = None
    skin_threshold = DEFAULT_SKIN_THRESHOLD

    try:
        while True:
            line = _readline(f)
            if not line:
                break
            try:
                req = json.loads(line.decode("utf-8", "ignore"))
            except ValueError:
                continue
            if req.get("cmd") == "quit":
                break
            if req.get("cmd") == "config":
                ew = req.get("exempt_words")
                exempt_words = list(ew) if isinstance(ew, list) else None
                try:
                    skin_threshold = float(
                        req.get("skin_threshold") or skin_threshold)
                except (TypeError, ValueError):
                    pass
                f.write(b'{"ok":true}\n')
                f.flush()
                continue
            if req.get("cmd") == "ping":
                f.write(b'{"ok":true,"pong":1}\n')
                f.flush()
                continue

            resp = handle_request(req, exempt_words, skin_threshold)
            f.write(json.dumps(resp, ensure_ascii=False).encode("utf-8") + b"\n")
            f.flush()
    except (OSError, ValueError) as e:  # noqa: BLE001
        _log(f"通信中断: {e!r}")
    finally:
        try:
            f.close()
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass
        _log("画面守卫退出")
    return 0


# ============================ 浏览器侧 ============================

class VisionGuard:
    """浏览器主进程里的客户端：负责拉起 / 喂帧 / 收结论 / 自动重启。"""

    def __init__(self, project_root=None, exempt_words=None,
                 skin_threshold=DEFAULT_SKIN_THRESHOLD,
                 connect_timeout=12.0, req_timeout=1.5):
        self.project_root = project_root or os.path.dirname(
            os.path.dirname(os.path.abspath(__file__)))
        self.exempt_words = list(exempt_words or vision.DEFAULT_EXEMPT)
        self.skin_threshold = float(skin_threshold)
        self.connect_timeout = float(connect_timeout)
        self.req_timeout = float(req_timeout)
        self._srv = None
        self._sock = None
        self._proc = None
        self._buf = b""
        self._seq = 0
        self._restarts = 0
        self.frames = 0
        self.blocked = 0
        self.last_error = ""
        self.last_reason = ""

    # ---------- 生命周期 ----------
    @property
    def alive(self) -> bool:
        return self._sock is not None and (self._proc is not None)

    def start(self) -> bool:
        self.stop()
        try:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            srv.settimeout(self.connect_timeout)
            self._srv = srv
            port = srv.getsockname()[1]
        except OSError as e:
            self.last_error = f"端口分配失败：{e}"
            return False

        cmd = self._build_command(port)
        env = dict(os.environ)
        env["SB_PROJECT_ROOT"] = self.project_root
        try:
            self._proc = subprocess.Popen(
                cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, env=env,
                creationflags=CREATE_NO_WINDOW)
        except OSError as e:
            self.last_error = f"进程启动失败：{e}"
            self._close_all()
            return False

        try:
            conn, _ = srv.accept()
        except socket.timeout:
            self.last_error = "守卫进程连接超时"
            self._kill_proc()
            self._close_all()
            return False
        self._sock = conn
        self._sock.settimeout(self.req_timeout)
        self._buf = b""
        # 把判定参数下发一次
        self._send({"cmd": "config", "exempt_words": self.exempt_words,
                    "skin_threshold": self.skin_threshold})
        self._recv_json(timeout=3.0)
        return True

    def _build_command(self, port: int):
        if getattr(sys, "frozen", False):
            return [sys.executable, "--vision-guard", "--port", str(port),
                    "--project", self.project_root]
        script = os.path.join(self.project_root, "shield", "vision_guard.py")
        return [sys.executable, script, "--port", str(port),
                "--project", self.project_root]

    def _kill_proc(self):
        if self._proc is None:
            return
        try:
            if self._proc.poll() is None:
                self._proc.kill()
                try:
                    self._proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    pass
        except OSError:
            pass
        self._proc = None

    def _close_all(self):
        for s in (self._sock, self._srv):
            try:
                if s is not None:
                    s.close()
            except OSError:
                pass
        self._sock = None
        self._srv = None
        self._buf = b""

    def stop(self):
        try:
            if self._sock is not None:
                self._send({"cmd": "quit"})
        except OSError:
            pass
        self._kill_proc()
        self._close_all()

    # ---------- 收发 ----------
    def _send(self, obj: dict):
        if self._sock is None:
            return False
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8") + b"\n"
        try:
            self._sock.sendall(data)
            return True
        except OSError as e:
            self.last_error = f"发送失败：{e}"
            return False

    def _recv_json(self, timeout=None):
        """按行读取一条 JSON；返回 dict 或 None（超时/断开）。"""
        if self._sock is None:
            return None
        old = None
        if timeout is not None:
            try:
                old = self._sock.gettimeout()
                self._sock.settimeout(timeout)
            except OSError:
                old = None
        try:
            while b"\n" not in self._buf:
                chunk = self._sock.recv(65536)
                if not chunk:
                    self.last_error = "守卫进程已断开"
                    self._sock = None
                    return None
                self._buf += chunk
                if len(self._buf) > 4 * 1024 * 1024:   # 异常膨胀，丢弃
                    self._buf = b""
                    return None
            line, self._buf = self._buf.split(b"\n", 1)
            return json.loads(line.decode("utf-8", "ignore") or "{}")
        except socket.timeout:
            self.last_error = "守卫进程响应超时"
            return None
        except (OSError, ValueError) as e:
            self.last_error = f"接收失败：{e}"
            return None
        finally:
            if timeout is not None and old is not None:
                try:
                    self._sock.settimeout(old)
                except OSError:
                    pass

    # ---------- 对外接口 ----------
    def judge(self, text: str, title: str, url: str,
              rgb: bytes = b"", width: int = 0, height: int = 0,
              frames=None, text_len=None, blob_doc=False,
              img_count: int = 0) -> dict | None:
        """送一帧给守卫进程判定，返回 dict（含 blocked/reason/hits/skin）。"""
        if self._sock is None:
            if not self._try_restart():
                return None
        self._seq += 1
        req = {
            "seq": self._seq,
            "w": int(width), "h": int(height),
            "rgb": base64.b64encode(rgb).decode("ascii") if rgb else "",
            "text": (text or "")[:8000],
            "title": (title or "")[:300],
            "url": (url or "")[:2000],
            "frames": [str(x)[:500] for x in (frames or [])][:8],
            "text_len": text_len,
            "blob_doc": bool(blob_doc),
            "img_count": int(img_count or 0),
        }
        if not self._send(req):
            if self._try_restart() and self._send(req):
                pass
            else:
                return None
        resp = self._recv_json()
        if resp is None:
            return None
        self.frames += 1
        if resp.get("blocked"):
            self.blocked += 1
            self.last_reason = resp.get("reason") or ""
        return resp

    def _try_restart(self) -> bool:
        if self._restarts >= 3:
            return False
        self._restarts += 1
        return self.start()


def main():
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--parent", type=int, default=0)
    parser.add_argument("--project", default=None)
    args, _ = parser.parse_known_args()
    return run_guard(args.port, args.parent)


if __name__ == "__main__":
    sys.exit(main())

