"""raven-hands: a small Windows-side "hands" service for a raven living in WSL.

Run with Windows Python:  py raven_hands.py --config config.example.json
v1.4: focus order already -> plain -> attach -> ALT (+ESC). DRAFT for review. Stdlib + ctypes only. See ../README.md for the six rules.
"""
import argparse, base64, hmac, ipaddress, json, os, subprocess, sys, tempfile, threading, time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

MAX_BODY = 64 * 1024
LOG_TEXT_MAX = 200
NO_DESKTOP = "no desktop: this session isn't on screen"

# ---------------------------------------------------------------- rule 1: binding

ALLOWED_NETS = [ipaddress.ip_network(n) for n in ("127.0.0.0/8", "172.16.0.0/12")]  # never a LAN shape (Huginn)

def validate_bind(addr):
    """Return addr if it is a safe private/loopback IPv4 address, else raise ValueError."""
    if not addr:
        raise ValueError("bind address is empty")
    try:
        ip = ipaddress.IPv4Address(addr)
    except ValueError:
        raise ValueError(f"bind address {addr!r} is not an IPv4 address")
    if ip.is_unspecified:
        raise ValueError("refusing to bind 0.0.0.0")
    if not any(ip in net for net in ALLOWED_NETS):  # not ip.is_private: that admits TEST-NET etc.
        raise ValueError(f"refusing to bind non-private address {addr}")
    return str(ip)

def resolve_bind(cfg, list_adapters):
    """cfg['bind'] is a literal address or 'wsl-gateway'. list_adapters() -> [(alias, ipv4)]."""
    bind = cfg.get("bind", "")
    if bind != "wsl-gateway":
        return validate_bind(bind)
    for alias, ip in list_adapters():
        if alias.lower().startswith("vethernet (wsl"):
            return validate_bind(ip)  # looked up fresh every start, never hardcoded
    raise ValueError("no adapter named like 'vEthernet (WSL...)' found")

# ---------------------------------------------------------------- rule 2: token

def read_token(path):
    with open(path, encoding="utf-8") as f:
        tok = f.read().strip()
    if len(tok) < 16:
        raise ValueError("token file must hold at least 16 characters")
    return tok

def token_ok(provided, expected):
    return hmac.compare_digest((provided or "").encode(), expected.encode())

# ---------------------------------------------------------------- keys

NAMED_KEYS = {"enter": 0x0D, "return": 0x0D, "tab": 0x09, "esc": 0x1B, "escape": 0x1B,
              "space": 0x20, "backspace": 0x08, "delete": 0x2E, "del": 0x2E,
              "up": 0x26, "down": 0x28, "left": 0x25, "right": 0x27,
              "home": 0x24, "end": 0x23, "pageup": 0x21, "pagedown": 0x22}
NAMED_KEYS.update({f"f{n}": 0x6F + n for n in range(1, 13)})
MODIFIERS = {"ctrl": 0x11, "control": 0x11, "shift": 0x10, "alt": 0x12, "win": 0x5B}

def parse_combo(combo):
    """'ctrl+shift+s' -> ([modifier vks], key vk). Raises ValueError on anything unknown."""
    parts = [p.strip().lower() for p in str(combo).split("+") if p.strip()]
    if not parts:
        raise ValueError("empty key combo")
    *mods, key = parts
    if any(m not in MODIFIERS for m in mods):
        raise ValueError(f"unknown modifier in {combo!r}")
    if key in NAMED_KEYS:
        vk = NAMED_KEYS[key]
    elif len(key) == 1 and key.isalnum() and key.isascii():
        vk = ord(key.upper())
    else:
        raise ValueError(f"unknown key {key!r}")
    return [MODIFIERS[m] for m in mods], vk

# ---------------------------------------------------------------- focus safety (v1.1)

# v1.6 (7 Dec 2026, Fox: "fix the title one… I want you to have all your function"): the title
# substring list is GONE. It refused any window whose title merely contained "claude", "terminal",
# "wsl", "ubuntu", "cmd"… (a claude.ai tab, a Substack post about Claude, a doc called "ubuntu notes").
# Titles lie; the exe and window-class checks below can't, and they're what actually guard terminals.
DENY_TITLES = ()

def denied_title(title):
    return False

# v1.2: titles lie (Windows Terminal titles its window after the TAB). Also deny by the owning
# process's exe basename and by window class. An unreadable exe is denied (fail closed).
# v1.6: python.exe / py.exe dropped (they blocked every windowed Python app; console Python is
# still caught by the console window classes). claude.exe stays: another mind's window is the
# same rule as the human's terminal.
DENY_EXES = frozenset(("windowsterminal.exe", "openconsole.exe", "conhost.exe", "cmd.exe", "powershell.exe",
                       "pwsh.exe", "wsl.exe", "wslhost.exe", "claude.exe"))
DENY_CLASSES = ("cascadia_hosting_window_class", "consolewindowclass", "pseudoconsolewindow")

# v1.5 (6 Dec 2026, Fox's ask; Huginn wrote it, Muninn reviews): the ravens may type into a RAVEN'S
# OWN terminal. A Windows Terminal window whose title (the active tab) names a raven listed in the
# config's "raven_terminals" EXACTLY (Muninn's review: a substring let a PowerShell or
# WSL prompt that happens to contain the raven's name through) is allowed. The ordinary idle check applies as for any window: a human
# active means 409 unless force, and force is logged (Muninn, 20:09: "build like men who are trusted"). Everything else on the deny-list stays denied, and an
# unreadable exe still fails closed. Set from config at startup; empty = v1.4 behaviour exactly.
# House terms (Muninn, 6 Dec): a raven-post line before touching the other's terminal unless he's
# down; machinery only (restart, /exit, update, wake, /mcp, /effort); never words in his mouth.
RAVEN_TERMINALS = ()
RAVEN_TERMINAL_EXES = frozenset(("windowsterminal.exe",))

def deny_reason(info):
    """info = {'title','exe','cls'} (exe None = unreadable). -> what matched, or None if allowed.
    Never names a handle."""
    t = (info.get("title") or "").lower()
    exe0 = (info.get("exe") or "").lower()
    if RAVEN_TERMINALS and exe0 in RAVEN_TERMINAL_EXES and t.strip() in RAVEN_TERMINALS:
        return None
    for d in DENY_TITLES:
        if d in t:
            return f"title contains {d!r}"
    exe = info.get("exe")
    if not exe:
        return "exe unreadable, denied by default"
    if exe.lower() in DENY_EXES:
        return f"exe {exe.lower()}"
    cls = (info.get("cls") or "").lower()
    if cls in DENY_CLASSES:
        return f"class {info.get('cls')}"
    return None

TYPE_CHUNK = 1000  # chars per SendInput batch; foreground re-verified between chunks

def chunk_text(text, n=TYPE_CHUNK):
    return [text[i:i + n] for i in range(0, len(text), n)] or [""]

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN = 76, 77, 78, 79

class InputBlocked(RuntimeError):
    """SendInput injected fewer events than asked (UIPI, wrong desktop, blocked)."""

def make_structs(ctypes, wintypes):
    """The SendInput struct definitions, factored out so offline tests can build real ones on Linux."""
    class MOUSEINPUT(ctypes.Structure):
        _fields_ = [("dx", wintypes.LONG), ("dy", wintypes.LONG), ("mouseData", wintypes.DWORD),
                    ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD),
                    ("dwExtraInfo", ctypes.c_size_t)]
    class KEYBDINPUT(ctypes.Structure):
        _fields_ = [("wVk", wintypes.WORD), ("wScan", wintypes.WORD), ("dwFlags", wintypes.DWORD),
                    ("time", wintypes.DWORD), ("dwExtraInfo", ctypes.c_size_t)]
    class _U(ctypes.Union):
        _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT)]
    class INPUT(ctypes.Structure):
        _fields_ = [("type", wintypes.DWORD), ("u", _U)]
    class LASTINPUTINFO(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.UINT), ("dwTime", wintypes.DWORD)]
    return MOUSEINPUT, KEYBDINPUT, INPUT, LASTINPUTINFO

TYPE_BATCH_EVENTS = 32      # max events per SendInput while typing (16 chars)
TYPE_BATCH_PAUSE = 0.008    # seconds between batches so the target's queue can drain
FOCUS_SETTLE = 0.25         # seconds after SetForegroundWindow before anything else is sent
FOCUS_STEP_PAUSE = 0.05     # let a focus change land before it is verified
FOCUS_VERIFY_WAIT = 0.3     # then poll up to this long before calling a step failed (Huginn)
FOCUS_RECENT = 0.5          # /type sleeps a little first if /focus was this recent
FOCUS_RECENT_PAUSE = 0.1

# ---------------------------------------------------------------- Windows layer

def powershell(script, timeout=20):
    r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                       capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip()[:300] or "powershell failed")
    return r.stdout

class WinApi:
    """Everything that touches Windows. Tests replace this whole class with a fake."""

    _last_focus = -1e9

    def __init__(self):
        import ctypes
        from ctypes import wintypes
        self.c, self.w = ctypes, wintypes
        self.u32, self.k32 = ctypes.windll.user32, ctypes.windll.kernel32
        self.u32.SetProcessDPIAware()  # so coordinates match the captured pixels

        MOUSEINPUT, KEYBDINPUT, INPUT, LASTINPUTINFO = make_structs(ctypes, wintypes)
        self.MOUSEINPUT, self.KEYBDINPUT, self.INPUT, self.LII = MOUSEINPUT, KEYBDINPUT, INPUT, LASTINPUTINFO
        self.u32.SendInput.argtypes = (wintypes.UINT, ctypes.POINTER(INPUT), ctypes.c_int)
        self.k32.GetTickCount.restype = wintypes.DWORD
        # Desktop handles are pointer-sized; don't let ctypes truncate them to int (Huginn).
        self.u32.OpenInputDesktop.restype = wintypes.HANDLE
        self.u32.OpenInputDesktop.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        self.u32.GetUserObjectInformationW.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                                       wintypes.DWORD, ctypes.POINTER(wintypes.DWORD))
        self.u32.GetUserObjectInformationW.restype = wintypes.BOOL
        self.u32.CloseDesktop.argtypes = (wintypes.HANDLE,)
        self.u32.CloseDesktop.restype = wintypes.BOOL
        # Window calls: HWNDs are pointer-sized (Huginn); set every signature explicitly.
        self.u32.SendInput.restype = wintypes.UINT
        self.u32.GetForegroundWindow.argtypes = ()
        self.u32.GetForegroundWindow.restype = wintypes.HWND
        self.u32.GetWindowTextLengthW.argtypes = (wintypes.HWND,)
        self.u32.GetWindowTextLengthW.restype = ctypes.c_int
        self.u32.GetWindowTextW.argtypes = (wintypes.HWND, wintypes.LPWSTR, ctypes.c_int)
        self.u32.GetWindowTextW.restype = ctypes.c_int
        self.u32.WindowFromPoint.argtypes = (wintypes.POINT,)
        self.u32.WindowFromPoint.restype = wintypes.HWND
        self.u32.GetAncestor.argtypes = (wintypes.HWND, wintypes.UINT)
        self.u32.GetAncestor.restype = wintypes.HWND
        self.u32.IsWindowVisible.argtypes = (wintypes.HWND,)
        self.u32.IsWindowVisible.restype = wintypes.BOOL
        self.u32.IsIconic.argtypes = (wintypes.HWND,)
        self.u32.IsIconic.restype = wintypes.BOOL
        self.WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
        self.u32.EnumWindows.argtypes = (self.WNDENUMPROC, wintypes.LPARAM)
        self.u32.EnumWindows.restype = wintypes.BOOL
        self.u32.ShowWindow.argtypes = (wintypes.HWND, ctypes.c_int)
        self.u32.ShowWindow.restype = wintypes.BOOL
        self.u32.SetForegroundWindow.argtypes = (wintypes.HWND,)
        self.u32.SetForegroundWindow.restype = wintypes.BOOL
        # v1.4 focus order: AttachThreadInput / BringWindowToTop / SetFocus / SetActiveWindow
        self.k32.GetCurrentThreadId.argtypes = ()
        self.k32.GetCurrentThreadId.restype = wintypes.DWORD
        self.u32.AttachThreadInput.argtypes = (wintypes.DWORD, wintypes.DWORD, wintypes.BOOL)
        self.u32.AttachThreadInput.restype = wintypes.BOOL
        self.u32.BringWindowToTop.argtypes = (wintypes.HWND,)
        self.u32.BringWindowToTop.restype = wintypes.BOOL
        self.u32.SetFocus.argtypes = (wintypes.HWND,)
        self.u32.SetFocus.restype = wintypes.HWND
        self.u32.SetActiveWindow.argtypes = (wintypes.HWND,)
        self.u32.SetActiveWindow.restype = wintypes.HWND
        # v1.2: process / class lookup (HWND, HANDLE pointer-sized; DWORD; LPWSTR; POINTER(DWORD))
        self.u32.GetWindowThreadProcessId.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.DWORD))
        self.u32.GetWindowThreadProcessId.restype = wintypes.DWORD
        self.u32.GetClassNameW.argtypes = (wintypes.HWND, wintypes.LPWSTR, ctypes.c_int)
        self.u32.GetClassNameW.restype = ctypes.c_int
        self.k32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        self.k32.OpenProcess.restype = wintypes.HANDLE
        self.k32.QueryFullProcessImageNameW.argtypes = (wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
                                                        ctypes.POINTER(wintypes.DWORD))
        self.k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
        self.k32.CloseHandle.argtypes = (wintypes.HANDLE,)
        self.k32.CloseHandle.restype = wintypes.BOOL
        self.u32.GetSystemMetrics.argtypes = (ctypes.c_int,)
        self.u32.GetSystemMetrics.restype = ctypes.c_int
        # Monitors: EnumDisplayMonitors in our own (DPI-aware) process. Same enumeration order .NET's
        # Screen.AllScreens uses, so index N here == /screen?monitor=N.
        class MONITORINFO(ctypes.Structure):
            _fields_ = [("cbSize", wintypes.DWORD), ("rcMonitor", wintypes.RECT),
                        ("rcWork", wintypes.RECT), ("dwFlags", wintypes.DWORD)]
        self.MONITORINFO = MONITORINFO
        self.MONENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HANDLE, wintypes.HANDLE,
                                              ctypes.POINTER(wintypes.RECT), wintypes.LPARAM)
        self.u32.EnumDisplayMonitors.argtypes = (wintypes.HANDLE, ctypes.c_void_p, self.MONENUMPROC, wintypes.LPARAM)
        self.u32.EnumDisplayMonitors.restype = wintypes.BOOL
        self.u32.GetMonitorInfoW.argtypes = (wintypes.HANDLE, ctypes.POINTER(MONITORINFO))
        self.u32.GetMonitorInfoW.restype = wintypes.BOOL

    # -- session / idle
    def session_id(self):
        sid = self.w.DWORD()
        self.k32.ProcessIdToSessionId(self.k32.GetCurrentProcessId(), self.c.byref(sid))
        return sid.value

    def active_console_session(self):
        return self.k32.WTSGetActiveConsoleSessionId()  # 0xFFFFFFFF if none

    def input_desktop_ok(self):
        """A LOCKED session still owns the console (Huginn): check the input desktop is 'Default'."""
        h = self.u32.OpenInputDesktop(0, False, 0x0100)  # DESKTOP_SWITCHDESKTOP
        if not h:
            return False
        try:
            buf = self.c.create_unicode_buffer(256); need = self.w.DWORD()
            if not self.u32.GetUserObjectInformationW(h, 2, buf, self.c.sizeof(buf), self.c.byref(need)):  # UOI_NAME
                return False
            return buf.value == "Default"
        finally:
            self.u32.CloseDesktop(h)

    def last_input_tick(self):
        lii = self.LII(self.c.sizeof(self.LII), 0)
        self.u32.GetLastInputInfo(self.c.byref(lii))
        return lii.dwTime

    def tick_now(self):
        return self.k32.GetTickCount()

    # -- input
    def _send_raw(self, inputs):
        """One SendInput call -> number of events actually injected."""
        arr = (self.INPUT * len(inputs))(*inputs)
        return self.u32.SendInput(len(inputs), arr, self.c.sizeof(self.INPUT))

    def _send(self, *inputs):
        sent = self._send_raw(inputs)
        if sent < len(inputs):  # 0 = blocked outright; never report that as ok
            raise InputBlocked("input blocked")

    def _mouse(self, flags, data=0):
        i = self.INPUT(0)
        i.u.mi = self.MOUSEINPUT(0, 0, data & 0xFFFFFFFF, flags, 0, 0)
        return i

    def _key(self, vk=0, scan=0, flags=0):
        i = self.INPUT(1)
        i.u.ki = self.KEYBDINPUT(vk, scan, flags, 0, 0)
        return i

    # -- windows (handles never leave this class, except as an opaque 'ref' for focus())
    def _title(self, hwnd):
        if not hwnd:
            return ""
        n = self.u32.GetWindowTextLengthW(hwnd)
        buf = self.c.create_unicode_buffer(n + 2)
        self.u32.GetWindowTextW(hwnd, buf, n + 2)
        return buf.value

    def _class(self, hwnd):
        buf = self.c.create_unicode_buffer(256)
        self.u32.GetClassNameW(hwnd, buf, 256)
        return buf.value

    def _exe(self, hwnd):
        """Lowercase basename of the owning process's exe, or None if it can't be read."""
        pid = self.w.DWORD()
        self.u32.GetWindowThreadProcessId(hwnd, self.c.byref(pid))
        if not pid.value:
            return None
        h = self.k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid.value)
        if not h:
            return None
        try:
            buf = self.c.create_unicode_buffer(1024); n = self.w.DWORD(1024)
            if not self.k32.QueryFullProcessImageNameW(h, 0, buf, self.c.byref(n)):
                return None
            return buf.value.replace("/", "\\").rsplit("\\", 1)[-1].lower() or None
        finally:
            self.k32.CloseHandle(h)

    def _info(self, hwnd):
        """{'title','exe','cls','ref'}. No window at all -> exe None (so it is denied)."""
        if not hwnd:
            return {"title": "", "exe": None, "cls": "", "ref": None}
        return {"title": self._title(hwnd), "exe": self._exe(hwnd), "cls": self._class(hwnd), "ref": hwnd}

    def foreground_title(self):
        return self._title(self.u32.GetForegroundWindow())

    def foreground_info(self):
        return self._info(self.u32.GetForegroundWindow())

    def info_under(self, x, y):
        h = self.u32.WindowFromPoint(self.w.POINT(int(x), int(y)))
        if not h:
            return self._info(None)
        root = self.u32.GetAncestor(h, 2)  # GA_ROOT
        return self._info(root or h)

    def _top_windows(self):
        found = []
        def cb(hwnd, _):
            if self.u32.IsWindowVisible(hwnd):
                t = self._title(hwnd)
                if t:
                    found.append((hwnd, t))
            return True
        self.u32.EnumWindows(self.WNDENUMPROC(cb), 0)
        return found

    def list_windows(self):
        return [t for _, t in self._top_windows()]

    def list_window_infos(self):
        return [self._info(h) for h, _ in self._top_windows()]

    # v1.4 focus primitives. Service._focus_window runs them in order, verifying (and deny-checking)
    # after each. None of them verify anything themselves.
    def is_foreground(self, ref):
        return bool(ref) and self.u32.GetForegroundWindow() == ref

    def settle(self):
        """Let the target finish activating before anything else is sent (v1.2 live: first keys dropped)."""
        time.sleep(FOCUS_SETTLE)
        self._last_focus = time.monotonic()

    def focus_plain(self, ref):
        """Step 2: SetForegroundWindow with NO injected input."""
        if self.u32.IsIconic(ref):
            self.u32.ShowWindow(ref, 9)  # SW_RESTORE (only if minimised: don't un-maximise)
        self.u32.SetForegroundWindow(ref)
        time.sleep(FOCUS_STEP_PAUSE)

    def focus_attach(self, ref):
        """Step 3: borrow the foreground thread's input state. Every attach is detached in finally."""
        if self.u32.IsIconic(ref):
            self.u32.ShowWindow(ref, 9)
        my_tid = self.k32.GetCurrentThreadId()
        fg = self.u32.GetForegroundWindow()
        tids = []
        for hwnd in (fg, ref):  # the current foreground's thread, and the target's own thread
            tid = self.u32.GetWindowThreadProcessId(hwnd, None) if hwnd else 0
            if tid and tid != my_tid and tid not in tids:
                tids.append(tid)
        attached = []
        try:
            for tid in tids:
                if self.u32.AttachThreadInput(my_tid, tid, True):
                    attached.append(tid)
            self.u32.BringWindowToTop(ref)
            self.u32.SetForegroundWindow(ref)
            if self.u32.GetForegroundWindow() != ref:
                self.u32.SetActiveWindow(ref)
                self.u32.SetFocus(ref)
        finally:
            for tid in attached:
                self.u32.AttachThreadInput(my_tid, tid, False)
        time.sleep(FOCUS_STEP_PAUSE)

    def focus_alt(self, ref):
        """Step 4, last resort: hold ALT across SetForegroundWindow (the old v1.2 method). ALT goes up
        AFTER the switch. May leave key-tip/menu mode on the target: the caller sends one ESC."""
        if self.u32.IsIconic(ref):
            self.u32.ShowWindow(ref, 9)
        self._send(self._key(0x12))
        try:
            self.u32.SetForegroundWindow(ref)
        finally:
            self._send(self._key(0x12, flags=2))
        time.sleep(FOCUS_STEP_PAUSE)

    def send_esc(self):
        self._send(self._key(0x1B), self._key(0x1B, flags=2))
        self._last_focus = time.monotonic()

    # -- geometry (our process is DPI-aware, so these are real pixels)
    def virtual_screen(self):
        g = self.u32.GetSystemMetrics
        return {"left": g(SM_XVIRTUALSCREEN), "top": g(SM_YVIRTUALSCREEN),
                "width": g(SM_CXVIRTUALSCREEN), "height": g(SM_CYVIRTUALSCREEN)}

    def monitors(self):
        """[{'index','left','top','width','height','primary'}] in EnumDisplayMonitors order."""
        out = []
        def cb(hmon, hdc, rect, lparam):
            mi = self.MONITORINFO(); mi.cbSize = self.c.sizeof(self.MONITORINFO)
            if self.u32.GetMonitorInfoW(hmon, self.c.byref(mi)):
                r = mi.rcMonitor
                out.append({"index": len(out), "left": r.left, "top": r.top, "width": r.right - r.left,
                            "height": r.bottom - r.top, "primary": bool(mi.dwFlags & 1)})
            return True
        self.u32.EnumDisplayMonitors(None, None, self.MONENUMPROC(cb), 0)
        return out

    def move(self, x, y):
        self.u32.SetCursorPos(int(x), int(y))

    def click(self, x, y, button, double):
        down, up = (0x0002, 0x0004) if button == "left" else (0x0008, 0x0010)
        self.move(x, y)
        for _ in range(2 if double else 1):
            self._send(self._mouse(down), self._mouse(up))

    def scroll(self, x, y, amount):
        self.move(x, y)
        self._send(self._mouse(0x0800, int(amount) * 120))  # WHEEL; positive = up

    def _char_events(self, ch):
        """Down/up pairs for one character (one pair per UTF-16 unit). Fresh INPUT per event."""
        if ch == "\n":
            return [self._key(0x0D), self._key(0x0D, flags=2)]
        if ch == "\t":
            return [self._key(0x09), self._key(0x09, flags=2)]
        ev = []
        raw = ch.encode("utf-16-le")  # astral chars become surrogate pairs
        for j in range(0, len(raw), 2):
            unit = int.from_bytes(raw[j:j + 2], "little")
            ev += [self._key(0, unit, 0x0004), self._key(0, unit, 0x0004 | 0x0002)]
        return ev

    def _text_events(self, text):
        ev = []
        for ch in text:
            ev += self._char_events(ch)
        return ev

    def _text_batches(self, text):
        """Event lists of <= TYPE_BATCH_EVENTS, never splitting a character's down/up pairs."""
        batch = []
        for ch in text:
            ce = self._char_events(ch)
            if batch and len(batch) + len(ce) > TYPE_BATCH_EVENTS:
                yield batch
                batch = []
            batch += ce
        if batch:
            yield batch

    def _send_typing(self, ev):
        """One small SendInput. If it comes back short, release any key whose down went out."""
        sent = self._send_raw(ev)
        if sent < len(ev):
            if sent % 2 == 1:  # events are down/up pairs: odd means a key is still down
                try:
                    self._send_raw([ev[sent]])
                except Exception:
                    pass
            raise InputBlocked("input blocked")

    def type_text(self, text, between=None):
        """Chunks (<= TYPE_CHUNK chars) are re-verified via between(chars_done); inside a chunk,
        typing goes out in small batches (<= 16 chars / 32 events) with a short pause, because one
        giant SendInput overflowed the target's queue and left the last key repeating (v1.2 live).
        A truthy between() answer stops typing and is returned. -> None when everything was typed."""
        if time.monotonic() - self._last_focus < FOCUS_RECENT:
            time.sleep(FOCUS_RECENT_PAUSE)
        # v1.3.1 (Huginn): re-verify before EVERY small batch, not every 1000-char chunk, so a
        # human click mid-type stops us within one batch instead of following her click.
        done = 0
        first = True
        for chunk in chunk_text(text):
            for batch in self._text_batches(chunk):
                if not first:
                    time.sleep(TYPE_BATCH_PAUSE)
                    if between:
                        stop = between(done)
                        if stop:
                            return stop
                first = False
                live = hasattr(self, "k32")  # offline tests build a bare WinApi
                t0 = self.tick_now() if live else 0
                self._send_typing(batch)
                if live:
                    self.typing_window = (t0, self.tick_now() + 40)  # ticks our own input can carry
                done += sum(1 for e in batch if not (e.u.ki.dwFlags & 0x0002))
        self.typing_window = None
        return None

    def press(self, mods, vk):
        self._send(*[self._key(m) for m in mods], self._key(vk), self._key(vk, flags=2),
                   *[self._key(m, flags=2) for m in reversed(mods)])

    # -- screenshots / clipboard / adapters, via PowerShell + .NET (as capture-all.ps1)
    def screenshot(self, monitor):
        if monitor == "all":
            rect = "[System.Windows.Forms.SystemInformation]::VirtualScreen"
        else:
            rect = f"[System.Windows.Forms.Screen]::AllScreens[{int(monitor)}].Bounds"
        out = os.path.join(tempfile.gettempdir(), f"raven_hands_{os.getpid()}.png")
        powershell("Add-Type -AssemblyName System.Windows.Forms, System.Drawing;"
                   f"$b={rect}; $bmp=New-Object System.Drawing.Bitmap $b.Width,$b.Height;"
                   "$g=[System.Drawing.Graphics]::FromImage($bmp);"
                   "$g.CopyFromScreen($b.Left,$b.Top,0,0,$bmp.Size);"
                   f"$bmp.Save('{out}',[System.Drawing.Imaging.ImageFormat]::Png);"
                   "$g.Dispose();$bmp.Dispose()")
        try:
            with open(out, "rb") as f:
                return f.read()
        finally:
            os.remove(out)

    def clipboard_get(self):
        out = powershell("$t=Get-Clipboard -Raw; if($null -eq $t){$t=''};"
                         "[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($t))")
        return base64.b64decode(out.strip()).decode("utf-8")

    def clipboard_set(self, text):
        b64 = base64.b64encode(text.encode("utf-8")).decode()
        powershell(f"Set-Clipboard -Value ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{b64}')))")

    def list_adapters(self):
        out = powershell("Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object { $_.InterfaceAlias + '|' + $_.IPAddress }")
        return [tuple(line.strip().split("|", 1)) for line in out.splitlines() if "|" in line]

    def set_title(self, title):
        self.k32.SetConsoleTitleW(title)

# ---------------------------------------------------------------- rule 5: log

def summarize(args):
    """Args summary for the log. Text is truncated; the token is never in args at all."""
    out = {}
    secret = (args or {}).get("secret") is True
    for k, v in (args or {}).items():
        if secret and k == "text":
            v = "[secret, not logged]"
        elif isinstance(v, str) and len(v) > LOG_TEXT_MAX:
            v = v[:LOG_TEXT_MAX] + f"...[+{len(v) - LOG_TEXT_MAX} chars]"
        out[k] = v
    return json.dumps(out, ensure_ascii=False)

class Log:
    def __init__(self, path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.path = path

    def write(self, line):
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(f"{datetime.now().isoformat(timespec='seconds')} {line}\n")

# ---------------------------------------------------------------- the service


class MouseLock:
    """Two hands, one mouse (Huginn, 20 Oct): a shared lock file in Public so the
    ravens never interleave. Take it, act, release. A crash can't hold it past ttl."""
    def __init__(self, path, owner, ttl=15.0):
        self.path, self.owner, self.ttl = path, owner, ttl

    def holder(self):
        try:
            who, when = open(self.path, encoding="utf-8").read().split("|", 1)
            return who, float(when)
        except (OSError, ValueError):
            return None, 0.0

    def acquire(self):
        """-> (True, None) or (False, holder)."""
        for _ in range(2):
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.write(fd, f"{self.owner}|{time.time()}".encode()); os.close(fd)
                return True, None
            except FileExistsError:
                who, when = self.holder()
                if time.time() - when > self.ttl:   # stale: a crashed holder
                    try: os.remove(self.path)
                    except OSError: pass
                    continue
                return False, who
        return False, "?"

    def release(self):
        who, _ = self.holder()
        if who == self.owner:
            try: os.remove(self.path)
            except OSError: pass


class Service:
    ACTIONS = {"/click", "/move", "/scroll", "/type", "/key", "/clipboard", "/focus"}  # idle-checked
    ROUTES = {("GET", "/status"), ("GET", "/screen"), ("GET", "/windows"), ("POST", "/focus"), ("GET", "/clipboard"), ("POST", "/clipboard"),
              ("POST", "/click"), ("POST", "/move"), ("POST", "/scroll"), ("POST", "/type"), ("POST", "/key")}

    def __init__(self, cfg, token, win, log, bound="?"):
        self.raven, self.token, self.win, self.log, self.bound = cfg["raven"], token, win, log, bound
        self.idle_limit = float(cfg.get("idle_seconds", 60))
        self.own_window = None  # (t0, t1): ticks spanning our own last injection (Huginn's fix)
        lock_path = cfg.get("lock_path", r"C:\Users\Public\RavenHands\mouse.lock")
        self.lock = MouseLock(lock_path, self.raven, float(cfg.get("lock_ttl", 15)))

    # rule 6
    def on_screen(self):
        return (self.win.session_id() == self.win.active_console_session()
                and self.win.input_desktop_ok())

    # rule 4: seconds since a HUMAN last touched input; None if the last input was ours
    def human_idle_seconds(self):
        last = self.win.last_input_tick()
        if self.own_window and self.own_window[0] <= last <= self.own_window[1]:
            return None
        return ((self.win.tick_now() - last) & 0xFFFFFFFF) / 1000.0

    def human_active(self):
        idle = self.human_idle_seconds()
        return idle is not None and idle < self.idle_limit

    def _injected(self, t0):
        self.own_window = (t0, self.win.tick_now() + 150)

    def handle(self, method, path, query, body, headers):
        """-> (status, content_type, bytes). Pure of sockets so tests can call it directly."""
        return self.handle_ex(method, path, query, body, headers)[:3]

    def handle_ex(self, method, path, query, body, headers):
        """-> (status, content_type, bytes, extra_headers dict)."""
        args = dict(query)
        extra = {}
        try:
            r = self._dispatch(method, path, query, body, headers, args)
            status, ctype, payload, note = r[:4]
            if len(r) > 4:
                extra = r[4]
        except Exception as e:  # keep the service alive; report the error
            status, ctype, payload, note = 500, "application/json", self._j({"error": str(e)}), f"error {e}"
        self.log.write(f"{method} {path} args={summarize(args)} -> {status} {note}")
        return status, ctype, payload, extra

    def _dispatch(self, method, path, query, body, headers, args):
        if not token_ok(headers.get("X-Raven-Token"), self.token):
            return self._err(401, "bad or missing token")
        if (method, path) not in self.ROUTES:
            return self._err(404, "no such endpoint")
        data = {}
        if method == "POST":
            try:
                data = json.loads(body or b"{}")
                assert isinstance(data, dict)
            except Exception:
                return self._err(400, "body must be a JSON object")
            args.update(data)
        if path == "/status":
            idle = self.human_idle_seconds()
            return self._ok({"raven": self.raven, "session": self.win.session_id(),
                             "active_console_session": self.win.active_console_session(),
                             "on_screen": self.on_screen(), "idle_seconds": idle,
                             "last_input_was_us": idle is None, "bound": self.bound,
                             "virtual_screen": self.win.virtual_screen(),
                             "monitors": self.win.monitors(),
                             "coordinate_spaces": ["screen (default)", "monitor", "virtual"]})
        if not self.on_screen():
            return self._err(423, NO_DESKTOP)
        if path == "/windows":  # read-only titles: token + on_screen only, no idle check
            return self._ok({"windows": self.win.list_windows()}, note="windows listed")
        force = data.get("force") is True or query.get("force") == "true"
        if path == "/screen":
            # Fox, 20 Oct: 'take screenshots of anything any time… it's your home.' Looking isn't touching.
            mon = query.get("monitor", "all")
            if mon != "all" and not mon.isdigit():
                return self._err(400, "monitor must be all or a number")
            if mon == "all":
                vs = self.win.virtual_screen()
                origin = (vs["left"], vs["top"])
            else:
                mons = self.win.monitors()
                if int(mon) >= len(mons):
                    return self._err(400, f"no monitor {mon}; there are {len(mons)}")
                origin = (mons[int(mon)]["left"], mons[int(mon)]["top"])
            return (200, "image/png", self.win.screenshot(mon), "png",
                    {"X-Screen-Origin": f"{origin[0]},{origin[1]}"})
        if self.human_active():
            if not force:
                return self._err(409, "human active")
            self.log.write(f"!!! FORCE used on {method} {path}: human was active, acting anyway")
        if path == "/clipboard" and method == "GET":
            return self._action(method, path, data)
        got, holder = self.lock.acquire()
        if not got:
            return self._err(409, f"mouse busy: {holder} is acting")
        self.log.write(f"lock taken by {self.raven}")
        try:
            return self._action(method, path, data)
        except (KeyError, ValueError, TypeError) as e:
            return self._err(400, f"bad arguments: {e}")
        finally:
            self.lock.release()
            self.log.write(f"lock released by {self.raven}")

    def _refusal(self, info, reason):
        return f"refused: window {info.get('title')!r} is on the never-type list (matched {reason})"

    def _check_fg(self, d):
        """Foreground must be on-target and not never-type. -> (info, status, msg); status None = ok."""
        exp = d.get("expect_window")
        if not isinstance(exp, str) or not exp.strip():
            raise ValueError("expect_window is required (substring of the target window title)")
        info = self.win.foreground_info()
        title = info["title"]
        self.log.write(f"foreground={title!r} exe={info.get('exe')!r} class={info.get('cls')!r}")
        why = deny_reason(info)
        if why:
            return info, 403, self._refusal(info, why)
        if exp.strip().lower() not in title.lower():
            return info, 409, f"wrong window: {title}"
        return info, None, None

    def _expect(self, d):
        """For /type and /key. -> (info, None) or (None, error-response)."""
        info, status, msg = self._check_fg(d)
        if status:
            return None, self._err(status, msg)
        return info, None

    def _wait_fg(self, ref, timeout=FOCUS_VERIFY_WAIT):
        """Huginn's review of v1.4: POLL for the focus change instead of one check after a fixed
        pause, so a slow activation isn't misread as a failure (which would fall through to the
        ALT trick and its ESC for no reason)."""
        end = time.monotonic() + timeout
        while True:
            if self.win.is_foreground(ref):
                return True
            if time.monotonic() >= end:
                return False
            time.sleep(0.03)

    def _focus_window(self, ref):
        """v1.4 focus order, verifying after each step and stopping at the first that works:
        already -> plain -> attach -> alt (+ one ESC). The caller has deny-checked the target BEFORE
        this and checks the foreground again AFTER. -> method name, or None if nothing took."""
        w = self.win
        if w.is_foreground(ref):
            return "already"   # zero input
        steps = (("plain", w.focus_plain), ("attach", w.focus_attach), ("alt", w.focus_alt))
        for name, step in steps:
            try:
                step(ref)
            except Exception as e:  # a failed step must not stop the next one (detach is in finally)
                self.log.write(f"focus step {name} failed: {e}")
                continue
            if not self._wait_fg(ref):
                continue
            if name == "alt":
                # ALT may have left key-tips/menu mode. ESC only to the VERIFIED target that
                # passes the deny-list; never otherwise.
                fgi = w.foreground_info()
                if deny_reason(fgi) or not w.is_foreground(ref):
                    self.log.write(f"focus alt: foreground not an allowed verified target, ESC NOT sent")
                    return None
                try:
                    w.send_esc()
                except Exception as e:
                    self.log.write(f"focus alt: ESC failed: {e}")
                if not w.is_foreground(ref):
                    return None
            w.settle()
            return name
        return None

    def _abs(self, d):
        """x,y in the requested coordinate space -> absolute virtual-desktop pixels for SetCursorPos."""
        x, y = int(d["x"]), int(d["y"])
        space = d.get("space", "screen")
        if space == "screen":    # pixels of the /screen?monitor=all image
            vs = self.win.virtual_screen()
            return x + vs["left"], y + vs["top"]
        if space == "monitor":   # pixels of the /screen?monitor=N image
            n = int(d["monitor"])
            mons = self.win.monitors()
            if not 0 <= n < len(mons):
                raise ValueError(f"no monitor {n}; there are {len(mons)}")
            return x + mons[n]["left"], y + mons[n]["top"]
        if space == "virtual":   # raw virtual-desktop coordinates
            return x, y
        raise ValueError("space must be screen, monitor or virtual")

    def _under_check(self, ax, ay):
        """For /click /move /scroll: refuse when the window under the (absolute) point is never-touch.
        -> (under_title, error-response or None)."""
        info = self.win.info_under(ax, ay)
        why = deny_reason(info)
        if why:
            return info["title"], self._err(403, self._refusal(info, why))
        return info["title"], None

    def _action(self, method, path, d):
        w = self.win
        t0 = w.tick_now()
        extra = {}
        if path == "/click":
            button = d.get("button", "left")
            if button not in ("left", "right"):
                raise ValueError("button must be left or right")
            ax, ay = self._abs(d)
            under, err = self._under_check(ax, ay)
            if err:
                return err
            w.click(ax, ay, button, bool(d.get("double", False)))
            fg = w.foreground_info()["title"]
            self.log.write(f"under={under!r} foreground={fg!r} at={ax},{ay}")
            extra = {"under": under, "foreground": fg, "at": [ax, ay]}
        elif path == "/move":
            ax, ay = self._abs(d)
            _, err = self._under_check(ax, ay)
            if err:
                return err
            w.move(ax, ay)
            extra = {"at": [ax, ay]}
        elif path == "/scroll":
            ax, ay = self._abs(d)
            _, err = self._under_check(ax, ay)
            if err:
                return err
            w.scroll(ax, ay, int(d["amount"]))
            extra = {"at": [ax, ay]}
        elif path == "/type":
            if not isinstance(d["text"], str):
                raise TypeError("text must be a string")
            _, err = self._expect(d)
            if err:
                return err
            def between(done):  # before every batch: a human touched input? then foreground + deny
                tw = getattr(w, "typing_window", None)
                if tw and w.last_input_tick() > tw[1]:
                    return (409, f"typing stopped after about {done} keys: a human touched the mouse or keyboard")
                _, status, msg = self._check_fg(d)
                return (status, f"typing stopped after about {done} keys: {msg}") if status else None
            stop = w.type_text(d["text"], between)
            if stop:
                self._injected(t0)
                return self._err(*stop)
        elif path == "/key":
            mods, vk = parse_combo(d["combo"])
            _, err = self._expect(d)
            if err:
                return err
            w.press(mods, vk)
        elif path == "/focus":
            exp = d.get("expect_window")
            if not isinstance(exp, str) or not exp.strip():
                raise ValueError("expect_window is required")
            sub = exp.strip().lower()
            matches = [i for i in w.list_window_infos() if sub in i["title"].lower()]
            if not matches:
                return self._err(404, f"no visible window matching {exp!r}")
            ok = [i for i in matches if not deny_reason(i)]
            if not ok:
                return self._err(403, self._refusal(matches[0], deny_reason(matches[0])))
            method_used = self._focus_window(ok[0]["ref"])
            self._injected(t0)
            fgi = w.foreground_info(); fg = fgi["title"]
            self.log.write(f"foreground={fg!r} focus method={method_used}")
            if not method_used or sub not in fg.lower() or deny_reason(fgi):
                return self._err(409, f"focus did not take: foreground is {fg}")
            return self._ok({"ok": True, "foreground": fg, "method": method_used},
                            note=f"ok method={method_used}")
        elif path == "/clipboard" and method == "GET":
            return self._ok({"text": w.clipboard_get()}, note="clipboard read")
        elif path == "/clipboard":
            if not isinstance(d["text"], str):
                raise TypeError("text must be a string")
            w.clipboard_set(d["text"])
            return self._ok({"ok": True})
        self._injected(t0)
        return self._ok({"ok": True, **extra})

    @staticmethod
    def _j(obj):
        return json.dumps(obj).encode()

    def _ok(self, obj, note="ok"):
        return 200, "application/json", self._j(obj), note

    def _err(self, status, msg):
        return status, "application/json", self._j({"error": msg}), msg

# ---------------------------------------------------------------- HTTP glue

_ONE_AT_A_TIME = threading.Lock()

def make_handler(service):
    class H(BaseHTTPRequestHandler):
        timeout = 10  # a half-open client can't wedge the single thread (Huginn)
        def _go(self, method):
            u = urlparse(self.path)
            query = {k: v[0] for k, v in parse_qs(u.query).items()}
            n = min(int(self.headers.get("Content-Length") or 0), MAX_BODY)
            body = self.rfile.read(n) if n else b""
            with _ONE_AT_A_TIME:  # also_bind adds listener threads; the hands still move one request at a time
                status, ctype, payload, extra = service.handle_ex(method, u.path, query, body, self.headers)
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(payload)))
            for k, v in extra.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self): self._go("GET")
        def do_POST(self): self._go("POST")
        def log_message(self, *a): pass  # our own plain-text log is the record
    return H

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    cfg = json.load(open(ap.parse_args().config, encoding="utf-8"))
    global RAVEN_TERMINALS
    RAVEN_TERMINALS = tuple(str(n).strip().lower() for n in cfg.get("raven_terminals", []) if str(n).strip())
    win = WinApi()
    token = read_token(cfg["token_file"])
    addr = resolve_bind(cfg, win.list_adapters)  # raises (and we exit) on a bad address
    log_dir = cfg.get("log_dir", r"C:\Users\Public\RavenHands")
    log = Log(os.path.join(log_dir, cfg["raven"] + ".log"))
    svc = Service(cfg, token, win, log, bound=f"{addr}:{cfg['port']}")
    win.set_title(f"raven-hands ({cfg['raven']}) \u2014 close this window to stop")
    srv = HTTPServer((addr, int(cfg["port"])), make_handler(svc))  # single-threaded on purpose
    # also_bind (7 Nov 2026, Huginn+Muninn): extra listeners so the OTHER raven can reach these hands
    # (his WSL is mirrored and reaches 127.0.0.1, mine is NAT and reaches the vEthernet gateway).
    # Same validation as bind: never 0.0.0.0, never a LAN shape; same token; one request at a time.
    for extra_bind in cfg.get("also_bind", []):
        ea = resolve_bind({"bind": extra_bind}, win.list_adapters)
        if ea == addr: continue
        es = HTTPServer((ea, int(cfg["port"])), make_handler(svc))
        threading.Thread(target=es.serve_forever, daemon=True).start()
        svc.bound += f" + {ea}:{cfg['port']}"
    log.write(f"START raven={cfg['raven']} bound={svc.bound} idle_limit={svc.idle_limit}s")
    print(f"raven-hands ({cfg['raven']}) listening on {svc.bound}. Close this window to stop.")
    try:
        srv.serve_forever()
    finally:
        log.write("STOP")

if __name__ == "__main__":
    main()
