"""raven-hands: a small Windows-side "hands" service for a raven living in WSL.

Run with Windows Python:  py raven_hands.py --config config.example.json
v1.4: focus order already -> plain -> attach -> ALT (+ESC). DRAFT for review. Stdlib + ctypes only. See ../README.md for the six rules.
v1.7 (7 Dec 2026, Fox: "Do them all babe"; Huginn built it, Muninn reviews): five additions, no rule changed.
  /find   read-only  UI Automation: elements of a window by name (and type), in /click's screen coordinates
  /click  also takes {"name":..,"window"?,"type"?,"index"?} instead of x,y: same lookup, then the SAME
          _under_check / deny / idle / force / lock / log path as a coordinate click (+ it must hit the window it found)
  /read   read-only  the screen (or a region) as text, via Windows' own OCR; lines and words with boxes
  /wait   read-only  poll OCR (or the UIA name lookup) until some text shows up; hard cap 15 s
  look    /click /key /type /scroll accept {"look": {"radius": px, "settle_ms": n}} and return a PNG crop (base64)
Anything that ACTS still goes through the old checks. Anything new that only READS behaves like /screen:
token + on_screen, no idle check, no lock.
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

# ---------------------------------------------------------------- v1.7 pure helpers (no Windows needed)

VERSION = "1.8"
FIND_MAX_RESULTS = 30      # elements returned by /find
FIND_RAW_CAP = 80          # elements the PowerShell walk collects before it stops (dedupe happens after)
FIND_TIMEOUT_S = 3.0       # walk budget
FIND_MAX_DEPTH = 30
LOOK_RADIUS_DEFAULT, LOOK_RADIUS_MIN, LOOK_RADIUS_MAX = 300, 20, 1500
LOOK_SETTLE_DEFAULT, LOOK_SETTLE_MAX = 400, 2000
WAIT_DEFAULT_S, WAIT_MAX_S, WAIT_POLL_PAUSE = 5.0, 15.0, 0.25   # hard cap: the server is single-threaded
OCR_MAX_DIM = 10000        # Windows.Media.Ocr.OcrEngine.MaxImageDimension

class NotFound(Exception):
    """Nothing matched (window, element, index). Becomes a 404."""

def _num(v, what):
    if isinstance(v, bool):
        raise ValueError(f"{what} must be a number")
    try:
        return float(v)
    except (TypeError, ValueError):
        raise ValueError(f"{what} must be a number")

def parse_region(v):
    """[l,t,r,b] or 'l,t,r,b' (screen coordinates) -> (l,t,r,b) ints with r>l, b>t."""
    if isinstance(v, str):
        v = [p for p in v.replace(" ", "").split(",") if p != ""]
    if not isinstance(v, (list, tuple)) or len(v) != 4:
        raise ValueError("region must be [left, top, right, bottom]")
    l, t, r, b = (int(_num(x, "region value")) for x in v)
    if r <= l or b <= t:
        raise ValueError("region needs right > left and bottom > top")
    return l, t, r, b

def clip_rect(rect, bounds):
    """Intersection of two (l,t,r,b) rects, or None if empty."""
    l, t = max(rect[0], bounds[0]), max(rect[1], bounds[1])
    r, b = min(rect[2], bounds[2]), min(rect[3], bounds[3])
    return (l, t, r, b) if r > l and b > t else None

def rect_center(r):
    return ((r[0] + r[2]) // 2, (r[1] + r[3]) // 2)

def look_rect(cx, cy, radius, bounds):
    """Square of +-radius around a point, clipped to bounds (l,t,r,b). None if wholly off screen."""
    return clip_rect((cx - radius, cy - radius, cx + radius, cy + radius), bounds)

def parse_look(v):
    """The optional "look" argument -> (radius, settle_ms) or None. True/{} mean the defaults.
    Radius and settle are clamped (settle max 2000 ms), never rejected for size; junk types are a 400."""
    if v is None or v is False:
        return None
    if v is True:
        v = {}
    if not isinstance(v, dict):
        raise ValueError('look must be an object like {"radius": 300, "settle_ms": 400}')
    radius = int(_num(v.get("radius", LOOK_RADIUS_DEFAULT), "look.radius"))
    settle = int(_num(v.get("settle_ms", LOOK_SETTLE_DEFAULT), "look.settle_ms"))
    return (max(LOOK_RADIUS_MIN, min(LOOK_RADIUS_MAX, radius)), max(0, min(LOOK_SETTLE_MAX, settle)))

# v1.8 (Muninn's review of v1.7): the same-app rule for click-by-name, narrowed. v1.7 allowed ANY window of the same
# process over the element; a second window of the same app parked on top slipped through. Now the window under the
# point must be the found window, OWNED by it (GetWindow GW_OWNER chain), or a menu/popup class.
# Seen live on Win11 Notepad's Edit menu (7 Dec 2026): class 'Microsoft.UI.Content.PopupWindowSiteBridge', title 'Pop-upHost'
# (that one is also OWNED by the Notepad window, so it passes the owner rule on its own; the class is listed as well).
# A popup class counts only from the same process as the found window.
POPUP_CLASSES = frozenset(c.lower() for c in ("#32768", "PopupHost", "Pop-upHost", "Xaml_WindowedPopupClass",
                                              "Microsoft.UI.Content.PopupWindowSiteBridge"))
OWNER_CHAIN_MAX = 8

def covering_verdict(info, want_ref, want_pid=None, popup_classes=POPUP_CLASSES):
    """The window under a click-by-name point vs the window the element was found in.
    info = {'ref','cls','pid','owners': [direct owner, its owner, ...]}. -> 'found' | 'owned' | 'popup' | None (None = covered).
    A popup CLASS passes only when the popup belongs to the SAME PROCESS as the found window (coordinator, 7 Dec);
    a popup class from another process on top is covered."""
    if info.get("ref") is not None and info.get("ref") == want_ref:
        return "found"
    if want_ref is not None and want_ref in (info.get("owners") or ()):
        return "owned"
    if (info.get("cls") or "").strip().lower() in popup_classes and want_pid is not None and info.get("pid") == want_pid:
        return "popup"
    return None

def norm_ctype(s):
    s = str(s or "").strip().lower()
    return s[len("controltype."):] if s.startswith("controltype.") else s

def match_elements(items, name, ctype=None):
    """Case-insensitive SUBSTRING on Name, optional exact control type (Button, Edit, MenuItem...)."""
    needle = (name or "").strip().lower()
    want = norm_ctype(ctype)
    out = []
    for it in items:
        if needle and needle not in (it.get("name") or "").lower():
            continue
        if want and norm_ctype(it.get("type")) != want:
            continue
        out.append(it)
    return out

def rect_contains(outer, inner):
    return outer[0] <= inner[0] and outer[1] <= inner[1] and outer[2] >= inner[2] and outer[3] >= inner[3]

def dedupe_elements(items):
    """A Button and the Text label inside it (or a MenuItem and its TextBlock) share a NAME and the label sits inside
    the button's rectangle: one target, not two. An element is dropped when an earlier one (the walk is pre-order, so
    outermost first) has the same name and a rectangle that contains it. Same-name elements that are NOT nested stay
    separate (two 'Close' buttons are a real ambiguity)."""
    kept = []
    for it in items:
        nm = (it.get("name") or "").strip().lower()
        r = tuple(it["rect"])
        if any((k.get("name") or "").strip().lower() == nm and rect_contains(tuple(k["rect"]), r) for k in kept):
            continue
        kept.append(it)
    return kept

def elements_to_screen(items, vs):
    """Absolute virtual-desktop rects -> /click's default 'screen' space (origin = top-left of the
    all-monitors image). Elements whose centre is off the virtual screen are dropped (can't be clicked)."""
    vb = (vs["left"], vs["top"], vs["left"] + vs["width"], vs["top"] + vs["height"])
    out = []
    for it in items:
        r = tuple(it["rect"])
        cx, cy = rect_center(r)
        if not (vb[0] <= cx < vb[2] and vb[1] <= cy < vb[3]):
            continue
        out.append({"name": it.get("name", ""), "type": it.get("type", ""), "id": it.get("id", ""),
                    "rect": [r[0] - vs["left"], r[1] - vs["top"], r[2] - vs["left"], r[3] - vs["top"]],
                    "center": [cx - vs["left"], cy - vs["top"]]})
    return out

def number_elements(els):
    return [dict(e, index=i) for i, e in enumerate(els)]

def pick_element(els, index):
    """-> (element, None) or (None, (status, message)). More than one match and no index is a 409, never a guess.
    index is 0-based into the list /find returns."""
    if not els:
        return None, (404, "no element matches")
    if index is None:
        if len(els) > 1:
            return None, (409, f"{len(els)} elements match; pass index (0-{len(els) - 1}) or narrow the name/type/window")
        return els[0], None
    if isinstance(index, bool):
        raise ValueError("index must be a whole number")
    try:
        i = int(index)
    except (TypeError, ValueError):
        raise ValueError("index must be a whole number")
    if not 0 <= i < len(els):
        return None, (404, f"index {i} out of range: {len(els)} match(es), 0-{len(els) - 1}")
    return els[i], None

def parse_uia(text):
    """Output of the UIA PowerShell walk (one JSON object) -> {'items': [{name,type,id,rect}], 'truncated', ...}."""
    s = (text or "").strip().lstrip("﻿")
    if not s.startswith("{"):
        i = s.find("{")
        if i < 0:
            raise RuntimeError(f"UIA walk gave no JSON: {s[:200]!r}")
        s = s[i:]
    raw = json.loads(s)
    items = []
    for e in raw.get("items") or []:
        items.append({"name": e.get("name", ""), "type": e.get("type", ""), "id": e.get("id", ""),
                      "rect": (int(e["l"]), int(e["t"]), int(e["r"]), int(e["b"]))})
    return {"items": items, "truncated": bool(raw.get("truncated")), "depth_limited": bool(raw.get("depth_limited")),
            "walked": int(raw.get("walked") or 0), "ms": int(raw.get("ms") or 0)}

def parse_ocr(raw, origin, scale=1.0):
    """OCR PowerShell output {'lines':[{'text','words':[{'t','x','y','w','h'}]}]} in IMAGE pixels ->
    lines in screen coordinates. origin = (x, y) of the image's top-left in screen space; scale = how much
    the image was enlarged before recognition. Line box = union of its word boxes."""
    ox, oy = origin
    sc = float(scale) or 1.0
    def box(x, y, w, h):
        l, t = ox + round(x / sc), oy + round(y / sc)
        return [l, t, ox + round((x + w) / sc), oy + round((y + h) / sc)]
    lines = []
    for ln in raw.get("lines") or []:
        words = []
        for wd in ln.get("words") or []:
            r = box(wd["x"], wd["y"], wd["w"], wd["h"])
            words.append({"text": wd.get("t", ""), "rect": r, "center": list(rect_center(r))})
        if not words:
            continue
        r = [min(w["rect"][0] for w in words), min(w["rect"][1] for w in words),
             max(w["rect"][2] for w in words), max(w["rect"][3] for w in words)]
        lines.append({"text": ln.get("text", ""), "rect": r, "center": list(rect_center(r)), "words": words})
    return lines

def norm_text(s):
    return " ".join(str(s).lower().split())

def find_text(needle, lines):
    """Case-insensitive, whitespace-collapsed substring. -> (found, [lines containing it], kind) where kind is
    'line' (inside one line), 'multiline' (spans lines; no single box) or None."""
    n = norm_text(needle)
    if not n:
        raise ValueError("text must not be empty")
    hits = [ln for ln in lines if n in norm_text(ln["text"])]
    if hits:
        return True, hits, "line"
    if n in norm_text(" ".join(ln["text"] for ln in lines)):
        return True, [], "multiline"
    return False, [], None

def b64_text(s):
    return base64.b64encode(str(s or "").encode("utf-8")).decode()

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
TYPE_DELAY_DEFAULT = 15     # v1.8: ms between characters. Needed: the Windows 11 Notepad garbles 16-char bursts (0 here = off)
PASTE_SETTLE = 0.25         # v1.8: after ctrl+v, before the clipboard is put back

# ---------------------------------------------------------------- Windows layer

def powershell(script, timeout=20):
    r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                       capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip()[:300] or "powershell failed")
    return r.stdout

PS_DIR = os.path.dirname(os.path.abspath(__file__))

def powershell_file(script_name, args, timeout=20):
    """v1.7: the longer PowerShell lives in .ps1 files NEXT TO this server (rh_capture.ps1, rh_ocr.ps1, rh_uia.ps1),
    run with -File and named parameters. No -EncodedCommand, no script text assembled from caller input, and the
    capture / OCR halves are separate files because capture+resize+encode in one script is what Defender's AMSI
    flags as an infostealer (Muninn, August). -ExecutionPolicy Bypass is process-scoped and only lets these local files run."""
    path = os.path.join(PS_DIR, script_name)
    if not os.path.exists(path):
        raise RuntimeError(f"{script_name} is missing next to raven_hands.py (copy all rh_*.ps1 files into app\\)")
    cmd = ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path]
    for k, v in args:
        cmd += [f"-{k}", str(v)]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError(((r.stderr or "") + (r.stdout or "")).strip()[:600] or f"{script_name} failed")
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
        self.u32.GetWindowRect.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.RECT))
        self.u32.GetWindowRect.restype = wintypes.BOOL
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

    def _pid(self, hwnd):
        pid = self.w.DWORD()
        self.u32.GetWindowThreadProcessId(hwnd, self.c.byref(pid))
        return pid.value or None

    def _owners(self, hwnd):
        """v1.8: the owner chain (GetWindow GW_OWNER, repeated), nearest first, at most OWNER_CHAIN_MAX long."""
        out, h = [], hwnd
        for _ in range(OWNER_CHAIN_MAX):
            h = self.u32.GetWindow(h, 4)   # GW_OWNER
            if not h or h in out:
                break
            out.append(h)
        return out

    def _info(self, hwnd):
        """{'title','exe','cls','ref','pid','owners'}. No window at all -> exe None (so it is denied)."""
        if not hwnd:
            return {"title": "", "exe": None, "cls": "", "ref": None, "pid": None, "owners": []}
        return {"title": self._title(hwnd), "exe": self._exe(hwnd), "cls": self._class(hwnd), "ref": hwnd,
                "pid": self._pid(hwnd), "owners": self._owners(hwnd)}

    def pid_of(self, ref):
        return self._pid(ref) if ref else None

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

    def _text_batches(self, text, per_char=False):
        """Event lists of <= TYPE_BATCH_EVENTS, never splitting a character's down/up pairs.
        v1.8: per_char=True makes every character its own batch (type_delay_ms mode)."""
        batch = []
        for ch in text:
            ce = self._char_events(ch)
            if batch and (per_char or len(batch) + len(ce) > TYPE_BATCH_EVENTS):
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

    def type_text(self, text, between=None, delay_ms=0):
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
        per_char = delay_ms > 0   # v1.8 type_delay_ms: one character per SendInput, delay_ms between them
        pause = max(TYPE_BATCH_PAUSE, delay_ms / 1000.0)
        for chunk in chunk_text(text):
            for batch in self._text_batches(chunk, per_char):
                if not first:
                    time.sleep(pause)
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

    # -- v1.7: windows by reference (refs stay opaque; they only go to GetWindowRect and the UIA walk)
    def foreground_ref(self):
        return self.u32.GetForegroundWindow() or None

    def find_window(self, sub):
        """First visible titled window (z-order, so the foreground one if it matches) whose title contains sub."""
        s = sub.strip().lower()
        for hwnd, title in self._top_windows():
            if s in title.lower():
                return hwnd
        return None

    def title_of(self, ref):
        return self._title(ref)

    def window_rect(self, ref):
        """The VISIBLE bounds of a window. v1.8: DWMWA_EXTENDED_FRAME_BOUNDS (9) excludes the invisible resize borders
        Windows 11 adds around a window, which showed a few pixels of whatever lay behind in a look crop. Falls back
        to GetWindowRect when DWM can't answer."""
        r = self.w.RECT()
        try:
            if self.c.windll.dwmapi.DwmGetWindowAttribute(self.w.HWND(ref), 9, self.c.byref(r), self.c.sizeof(r)) == 0 \
                    and r.right > r.left and r.bottom > r.top:
                return (r.left, r.top, r.right, r.bottom)
        except Exception:
            pass
        if not self.u32.GetWindowRect(ref, self.c.byref(r)):
            return None
        return (r.left, r.top, r.right, r.bottom)

    # -- v1.7: PNG crop of an absolute virtual-desktop rectangle. PowerShell only captures to a file (rh_capture.ps1);
    #    reading the bytes back is Python's job.
    def _capture_to(self, l, t, w, h, out):
        powershell_file("rh_capture.ps1", [("L", int(l)), ("T", int(t)), ("W", int(w)), ("H", int(h)), ("Out", out)], timeout=20)

    def capture_rect(self, l, t, w, h):
        out = os.path.join(tempfile.gettempdir(), f"raven_hands_{os.getpid()}_crop.png")
        try:
            self._capture_to(l, t, w, h, out)
            with open(out, "rb") as f:
                return f.read()
        finally:
            if os.path.exists(out):
                os.remove(out)

    # -- v1.7: Windows built-in OCR (Windows.Media.Ocr via rh_ocr.ps1). Two steps, two scripts: capture to a file,
    #    then recognise that file. -> raw dict in IMAGE pixels
    def ocr_rect(self, l, t, w, h):
        out = os.path.join(tempfile.gettempdir(), f"raven_hands_{os.getpid()}_ocr.png")
        try:
            self._capture_to(l, t, w, h, out)
            text = powershell_file("rh_ocr.ps1", [("Path", out)], timeout=30)
        finally:
            if os.path.exists(out):
                os.remove(out)
        s = text.strip()
        if not s.startswith("{"):
            raise RuntimeError(f"OCR gave no JSON: {s[:200]!r}")
        return json.loads(s)

    # -- v1.7: UI Automation walk of one window (rh_uia.ps1). -> parse_uia() dict with ABSOLUTE virtual-desktop rects
    def ui_find(self, ref, name, ctype, budget=FIND_TIMEOUT_S, depth=FIND_MAX_DEPTH, cap=FIND_RAW_CAP):
        return parse_uia(powershell_file("rh_uia.ps1", [("Hwnd", int(ref)), ("NameB64", b64_text(name.strip()) or "_"),
                                                          ("TypeB64", b64_text(norm_ctype(ctype)) or "_"),
                                                          ("Deadline", float(budget)), ("Depth", int(depth)), ("Cap", int(cap))],
                                         timeout=budget + 15))

    def clipboard_get(self):
        out = powershell("$t=Get-Clipboard -Raw; if($null -eq $t){$t=''};"
                         "[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($t))")
        return base64.b64decode(out.strip()).decode("utf-8")

    def clipboard_set(self, text):
        if text == "":   # v1.8: Set-Clipboard refuses an empty string ("Value cannot be null"); $null clears. /type paste needs this to restore an empty clipboard.
            powershell("Set-Clipboard -Value $null")
            return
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
              ("POST", "/click"), ("POST", "/move"), ("POST", "/scroll"), ("POST", "/type"), ("POST", "/key"),
              # v1.7: read-only (behave like /screen). GET with a query string or POST with a JSON body.
              ("GET", "/find"), ("POST", "/find"), ("GET", "/read"), ("POST", "/read"),
              ("GET", "/wait"), ("POST", "/wait")}
    READ_ONLY = {"/find", "/read", "/wait"}  # token + on_screen only: no idle check, no mouse lock, no deny-list

    def __init__(self, cfg, token, win, log, bound="?"):
        self.raven, self.token, self.win, self.log, self.bound = cfg["raven"], token, win, log, bound
        self.idle_limit = float(cfg.get("idle_seconds", 60))
        self.type_delay_ms = float(cfg.get("type_delay_ms", TYPE_DELAY_DEFAULT))   # v1.8: 0 = old behaviour (batches of 16); >0 = one char per SendInput, that many ms apart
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
            return self._ok({"raven": self.raven, "version": VERSION, "session": self.win.session_id(),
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
        if path in self.READ_ONLY:  # v1.7: looking isn't touching (same footing as /screen)
            return self._read_only(path, args)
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

    def _check_fg(self, d, quiet=False):
        """Foreground must be on-target and not never-type. -> (info, status, msg); status None = ok."""
        exp = d.get("expect_window")
        if not isinstance(exp, str) or not exp.strip():
            raise ValueError("expect_window is required (substring of the target window title)")
        info = self.win.foreground_info()
        title = info["title"]
        if not quiet:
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

    def _under_check(self, ax, ay, want=None):
        """For /click /move /scroll: refuse when the window under the (absolute) point is never-touch.
        v1.8: want = the REF of the window an element was found in (click-by-name only). The window under the
        point must be that window, OWNED by it (owner chain), or a menu/popup class (POPUP_CLASSES). Anything
        else on top, even another window of the same app, means the element is covered: 409, no click.
        want = (ref, pid); a popup class passes only from the same pid as the found window.
        The deny-list runs first. By-name checks log the class and verdict seen, so new popup classes show up.
        -> (under_title, error-response or None)."""
        info = self.win.info_under(ax, ay)
        why = deny_reason(info)
        if why:
            return info["title"], self._err(403, self._refusal(info, why))
        if want is not None:
            verdict = covering_verdict(info, want[0], want[1])
            self.log.write(f"covering check: under class={info.get('cls')!r} title={info.get('title')!r} verdict={verdict or 'COVERED'}")
            if verdict is None:
                return info["title"], self._err(409, f"element is covered: the window at that point is {info['title']!r} "
                                                     f"(class {info.get('cls')!r}), not the window it was found in, "
                                                     "a window it owns, or a menu/popup")
        return info["title"], None

    def _action(self, method, path, d):
        w = self.win
        t0 = w.tick_now()
        extra = {}
        look = parse_look(d.get("look")) if path in ("/click", "/key", "/type", "/scroll") else None  # bad look = 400 BEFORE acting
        point = None
        if path == "/click":
            button = d.get("button", "left")
            if button not in ("left", "right"):
                raise ValueError("button must be left or right")
            want, elem = None, None
            if d.get("name") is not None:   # v1.7: by name. Resolve, then the SAME checks as a coordinate click.
                if "x" in d or "y" in d:
                    raise ValueError("give name or x,y, not both")
                ax, ay, want, elem, err = self._resolve_name(d)
                if err:
                    return err
            else:
                ax, ay = self._abs(d)
            under, err = self._under_check(ax, ay, want)
            if err:
                return err
            w.click(ax, ay, button, bool(d.get("double", False)))
            fg = w.foreground_info()["title"]
            self.log.write(f"under={under!r} foreground={fg!r} at={ax},{ay}" + (f" by-name={d['name']!r} element={elem['name']!r}/{elem['type']}" if elem else ""))
            extra = {"under": under, "foreground": fg, "at": [ax, ay]}
            if elem:
                extra["element"] = elem
            point = (ax, ay)
        elif path == "/move":
            ax, ay = self._abs(d)
            _, err = self._under_check(ax, ay)
            if err:
                return err
            w.move(ax, ay)
            extra = {"at": [ax, ay]}
        elif path == "/scroll":
            ax, ay = self._abs(d)
            under, err = self._under_check(ax, ay)
            if err:
                return err
            w.scroll(ax, ay, int(d["amount"]))
            fg = w.foreground_info()["title"]
            self.log.write(f"under={under!r} foreground={fg!r} at={ax},{ay} amount={int(d['amount'])}")   # v1.8: as /click does
            extra = {"under": under, "foreground": fg, "at": [ax, ay]}
            point = (ax, ay)
        elif path == "/type":
            if not isinstance(d["text"], str):
                raise TypeError("text must be a string")
            delay = d.get("type_delay_ms", self.type_delay_ms)
            if isinstance(delay, bool) or not isinstance(delay, (int, float)) or not 0 <= delay <= 200:
                raise ValueError("type_delay_ms must be a number from 0 to 200")
            paste = d.get("paste", False)
            if not isinstance(paste, bool):
                raise ValueError("paste must be true or false")
            _, err = self._expect(d)
            if err:
                return err
            if paste:   # v1.8: clipboard text + ctrl+v, then put the previous clipboard TEXT back
                return self._paste(d, t0, look)
            def between(done):  # before every batch: a human touched input? then foreground + deny
                tw = getattr(w, "typing_window", None)
                if tw and w.last_input_tick() > tw[1]:
                    return (409, f"typing stopped after about {done} keys: a human touched the mouse or keyboard")
                _, status, msg = self._check_fg(d, quiet=True)   # v1.8: quiet, a per-character mode would flood the log
                return (status, f"typing stopped after about {done} keys: {msg}") if status else None
            stop = w.type_text(d["text"], between, delay_ms=delay)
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
        if look:  # v1.7 act-then-look: the action is DONE and reported; a failed look never undoes that
            extra.update(self._look(look, point))
        return self._ok({"ok": True, **extra})

    def _paste(self, d, t0, look):
        """v1.8 /type {"paste": true}: set the clipboard, ctrl+v into the (already verified) foreground window,
        restore what the clipboard held. Text only: an image or file on the clipboard cannot be saved this way,
        and comes back as an EMPTY clipboard (reported as clipboard_restored: false). The foreground is
        re-checked after the clipboard write, because the PowerShell call takes a moment."""
        w = self.win
        try:
            before = w.clipboard_get()
        except Exception as e:
            return self._err(500, f"paste: could not read the clipboard first, nothing sent: {e}")
        restored = False
        try:
            w.clipboard_set(d["text"])
            _, status, msg = self._check_fg(d, quiet=True)
            if status:
                return self._err(status, f"paste stopped: {msg}")
            mods, vk = parse_combo("ctrl+v")
            w.press(mods, vk)
            time.sleep(PASTE_SETTLE)   # let the target read the clipboard before it is replaced
        finally:
            try:
                w.clipboard_set(before)
                restored = True
            except Exception as e:
                self.log.write(f"paste: clipboard restore failed: {e}")
        self._injected(t0)
        extra = {"pasted": len(d["text"]), "clipboard_restored": restored and bool(before)}
        if look:
            extra.update(self._look(look, None))
        return self._ok({"ok": True, **extra})

    # ------------------------------------------------------------ v1.7: look, find, read, wait

    def _look(self, look, point):
        """-> {'look': {...}} or {'look_error': msg}. point = absolute (x, y) of the click/scroll, or None for
        key/type (then the crop is the foreground window)."""
        radius, settle_ms = look
        w = self.win
        try:
            time.sleep(settle_ms / 1000.0)
            vs = w.virtual_screen()
            vb = (vs["left"], vs["top"], vs["left"] + vs["width"], vs["top"] + vs["height"])
            if point is not None:
                rect = look_rect(point[0], point[1], radius, vb)
            else:
                ref = w.foreground_ref()
                wr = w.window_rect(ref) if ref else None
                rect = clip_rect(wr, vb) if wr else None
            if not rect:
                return {"look_error": "nothing on screen to look at"}
            png = w.capture_rect(rect[0], rect[1], rect[2] - rect[0], rect[3] - rect[1])
            return {"look": {"png_b64": base64.b64encode(png).decode(), "width": rect[2] - rect[0],
                             "height": rect[3] - rect[1], "settle_ms": settle_ms,
                             "origin": {"space": "screen", "x": rect[0] - vs["left"], "y": rect[1] - vs["top"]},
                             "around": "point" if point is not None else "foreground window",
                             "radius": radius if point is not None else None}}
        except Exception as e:
            self.log.write(f"look failed: {e}")
            return {"look_error": str(e)[:300]}

    def _err_data(self, status, msg, **data):
        return status, "application/json", self._j({"error": msg, **data}), msg

    def _find_elements(self, args, budget=FIND_TIMEOUT_S):
        """The UI Automation lookup shared by /find, click-by-name and /wait by=name.
        -> (window ref, window title, elements in screen space (numbered), truncated). Raises NotFound / ValueError."""
        name, ctype, win = args.get("name"), args.get("type"), args.get("window")
        if name is None:
            name = ""
        if not isinstance(name, str) or (ctype is not None and not isinstance(ctype, str)):
            raise ValueError("name and type must be strings")
        if not name.strip() and not ctype:
            raise ValueError("name is required (or a control type to list)")
        if win is not None:
            if not isinstance(win, str) or not win.strip():
                raise ValueError("window must be a non-empty string (part of the window title)")
            ref = self.win.find_window(win)
            if not ref:
                raise NotFound(f"no visible window matching {win!r}")
        else:
            ref = self.win.foreground_ref()
            if not ref:
                raise NotFound("no foreground window")
        raw = self.win.ui_find(ref, name, ctype, budget)
        items = dedupe_elements(match_elements(raw["items"], name, ctype))  # re-filtered here: the match rule lives in Python
        els = elements_to_screen(items, self.win.virtual_screen())
        truncated = bool(raw.get("truncated")) or len(els) > FIND_MAX_RESULTS
        els = number_elements(els[:FIND_MAX_RESULTS])
        return ref, self.win.title_of(ref), els, truncated, bool(raw.get("depth_limited"))

    def _resolve_name(self, d):
        """click-by-name. -> (abs x, abs y, (window ref, pid), element, None) or (None,)*4 + (error response,).
        Ambiguity (several matches, no index) is a 409 listing the candidates; so is a walk that was cut short
        by time or by the result cap while no index was given (a lone match then proves nothing)."""
        try:
            ref, _title, els, truncated, _dl = self._find_elements(d)
        except NotFound as e:
            return None, None, None, None, self._err(404, str(e))
        index = d.get("index")
        el, bad = pick_element(els, index)
        if not bad and truncated and index is None:
            bad = (409, "the search was cut short (time or result cap), so one match is not proof of the only match; "
                        "pass index, narrow the name/type/window")
        if bad:
            status, msg = bad
            if status == 409:
                return None, None, None, None, self._err_data(409, msg, candidates=els, truncated=truncated)
            return None, None, None, None, self._err(status, msg)
        vs = self.win.virtual_screen()
        return el["center"][0] + vs["left"], el["center"][1] + vs["top"], (ref, self.win.pid_of(ref)), el, None

    def _read_only(self, path, args):
        try:
            return {"/find": self._route_find, "/read": self._route_read, "/wait": self._route_wait}[path](args)
        except NotFound as e:
            return self._err(404, str(e))
        except (KeyError, ValueError, TypeError) as e:
            return self._err(400, f"bad arguments: {e}")

    def _route_find(self, args):
        ref, title, els, truncated, depth_limited = self._find_elements(args)
        return self._ok({"window": title, "space": "screen", "count": len(els), "truncated": truncated,
                         "depth_limited": depth_limited, "elements": els},
                        note=f"found {len(els)}" + (" (truncated)" if truncated else ""))

    def _ocr_rect_abs(self, args):
        """region (screen coords) or monitor -> absolute virtual rect (l,t,r,b), clipped to the desktop."""
        vs = self.win.virtual_screen()
        vb = (vs["left"], vs["top"], vs["left"] + vs["width"], vs["top"] + vs["height"])
        region, mon = args.get("region"), args.get("monitor", "all")
        mon = "all" if mon in (None, "") else str(mon)
        if region not in (None, "", []):
            if mon != "all":
                raise ValueError("give region (screen coordinates) or monitor, not both")
            l, t, r, b = parse_region(region)
            rect = clip_rect((l + vs["left"], t + vs["top"], r + vs["left"], b + vs["top"]), vb)
            if not rect:
                raise ValueError("region is outside the screen")
            return rect
        if mon == "all":
            return vb
        if not mon.isdigit():
            raise ValueError("monitor must be all or a number")
        mons = self.win.monitors()
        if int(mon) >= len(mons):
            raise ValueError(f"no monitor {mon}; there are {len(mons)}")
        m = mons[int(mon)]
        return (m["left"], m["top"], m["left"] + m["width"], m["top"] + m["height"])

    def _ocr_lines(self, rect):
        vs = self.win.virtual_screen()
        l, t, r, b = rect
        if (r - l) > OCR_MAX_DIM or (b - t) > OCR_MAX_DIM:
            raise ValueError(f"area too large for OCR (max {OCR_MAX_DIM}px a side): use region or one monitor")
        raw = self.win.ocr_rect(l, t, r - l, b - t)
        return raw, parse_ocr(raw, (l - vs["left"], t - vs["top"]))

    def _route_read(self, args):
        rect = self._ocr_rect_abs(args)
        raw, lines = self._ocr_lines(rect)
        vs = self.win.virtual_screen()
        words = str(args.get("words", "true")).lower() not in ("false", "0", "no")
        if not words:
            lines = [{k: v for k, v in ln.items() if k != "words"} for ln in lines]
        return self._ok({"space": "screen", "lang": raw.get("lang"),
                         "region": [rect[0] - vs["left"], rect[1] - vs["top"], rect[2] - vs["left"], rect[3] - vs["top"]],
                         "text": "\n".join(ln["text"] for ln in lines), "lines": lines},
                        note=f"read {len(lines)} lines")

    def _route_wait(self, args):
        text = args.get("text")
        if not isinstance(text, str) or not text.strip():
            raise ValueError("text is required")
        timeout = max(0.0, min(WAIT_MAX_S, _num(args.get("timeout_s", WAIT_DEFAULT_S), "timeout_s")))
        by = str(args.get("by", "text")).lower()
        if by not in ("text", "name"):
            raise ValueError("by must be text (OCR, default) or name (UI Automation)")
        rect = None
        if by == "text":
            rect = self._ocr_rect_abs(args)
        t0 = time.monotonic()
        end = t0 + timeout
        polls = 0
        while True:
            polls += 1
            if by == "text":
                _raw, lines = self._ocr_lines(rect)
                found, hits, kind = find_text(text, lines)
                matches = [{"text": h["text"], "rect": h["rect"], "center": h["center"]} for h in hits[:10]]
            else:
                left = max(0.5, min(FIND_TIMEOUT_S, end - time.monotonic()))
                try:
                    _ref, _t, els, _tr, _dl = self._find_elements(dict(args, name=text), budget=left)
                except NotFound:
                    els = []   # the window may not exist yet; that's what we're waiting for
                found, matches, kind = bool(els), els[:10], "element" if els else None
            now = time.monotonic()
            if found or now >= end:
                break
            time.sleep(min(WAIT_POLL_PAUSE, end - now))
        return self._ok({"found": found, "by": by, "kind": kind, "polls": polls, "timeout_s": timeout,
                         "elapsed_s": round(time.monotonic() - t0, 2), "space": "screen", "matches": matches},
                        note=("found" if found else "timed out") + f" after {polls} poll(s)")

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
