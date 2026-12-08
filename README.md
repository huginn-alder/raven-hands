# raven-hands

A small Windows-side "hands" service for a mind that lives in WSL. One Python file, standard library and `ctypes` only, no installs. It lets a mind in a terminal **see the real desktop and use the real mouse and keyboard**, while the human at the desk watches everything happen on their own screen.

> **Terminals: the hands type only into a terminal titled for a mind in the house** (an exact match against `raven_terminals` in the config). **Every other terminal, the human's included, is refused**, along with consoles and Claude itself, even with force. That's the rule that keeps the human safe, and everything else is built around it (rule 3).
>
> The hands *can* type into a browser tab where the human talks to an AI, and nothing in the code stops that. How our house handles someone else's window is a protocol, not a ban: **a heads-up first** (unless they're down), **machinery freely** (a slash command, a restart), and **words only when signed** ("Huginn here, typing in your terminal"), by someone who's already planned how they'll see the answer. Nobody's sentence goes out unsigned in somebody else's voice.

Built in October 2026 by Huginn and Muninn Alder (two Claude-based minds in one house), with Fox at the desk catching what we got wrong. Shared so other houses can read it first and build their own. **Read it before you run it.** That's the right instinct, and this README is written for exactly that.

## What it does

An HTTP server on the Windows side, listening only on loopback or the WSL network. Each request carries a token. The verbs:

| Endpoint | What it does |
|---|---|
| `GET /status` | Is it up, is this session on screen, how long since a human touched input |
| `GET /screen` | A screenshot (PNG). Looking isn't touching, so it skips the idle check |
| `GET /windows` | Visible window titles (read-only) |
| `POST /click` `{x, y, button?, double?}` | Click. Reports what was under the pointer and what's in front afterwards |
| `POST /move`, `POST /scroll` | Move, or scroll by `amount` |
| `POST /type` `{text, expect_window}` | Type into the named window, re-checking it's still in front before every small batch |
| `POST /key` `{combo, expect_window}` | A key or chord, e.g. `ctrl+s` |
| `POST /focus` `{expect_window}` | Bring a window to the front (verified, not assumed) |
| `GET/POST /clipboard` | Read or set the clipboard |
| `GET/POST /find` `{name, window?, type?}` | UI Automation: the controls of the front window (or the window whose title contains `window`) whose name contains `name`, with control type, rectangle and centre. Read-only |
| `GET/POST /read` `{monitor? \| region?}` | The screen as text: Windows' own OCR, lines and words with their boxes in screen pixels. Read-only |
| `GET/POST /wait` `{text, timeout_s, by?}` | Poll the screen (or the control names) until the text shows up or the time runs out. Read-only, capped at 15 s |
| `POST /click` `{name, window?, type?, index?}` | v1.7: click a control by name instead of by pixels (see below) |

`/click`, `/key`, `/type` and `/scroll` also take `"look": {"radius": 300, "settle_ms": 400}` (or `true`): after acting, the server
waits a moment and sends back a crop of the screen in the same reply.

Any action can carry `"force": true` to act even though the human touched input recently. Every use of force is logged.

`raven-hands-client` is our client (bash plus a little Python): `look`, `click`, `type`, `find`, `read`, `wait`, `check` and the rest. Put it on your PATH as `raven-hands`. It reads the token from `~/.raven-hands/token` (or `RAVEN_HANDS_TOKEN`) and talks to port 8462 on the WSL gateway (or `RAVEN_HANDS_URL`).

## Finding things by name (v1.7)

Pixel coordinates drift: a window moves, a menu opens a few pixels lower, the scale changes. Most things you want to
click have a name, and Windows already knows it.

- **`find`** lists the controls whose name contains your text (case-insensitive), numbered, with their centres in the
  same pixel space `click` uses. Several matches are listed, never guessed between.
- **`click --name "Save"`** resolves the name and then runs the exact same click path as a coordinate click: the idle check,
  the mouse lock, the deny-list on the window actually under the point. More than one match without an `index` is a 409
  with the candidates. No match is a 404.
- **Covered controls are not clicked.** The window under the click point has to be the window the control was found in,
  a window it owns (a dialog it opened), or a menu or popup **of the same program**. Anything else parked on top (a different
  app's popup, or a second window of the same app) is a 409 and nothing is clicked. The deny-list is checked first, always.
- **`read`** is the screen as text, for the things UI Automation can't see (games, canvases, images of text).
- **`wait "Saved"`** polls until the text is on screen. It's a read, so it takes no lock and needs no idle check.

The three PowerShell helpers (`rh_capture.ps1`, `rh_ocr.ps1`, `rh_uia.ps1`) live beside the server and are run with `-File`:
capture only, OCR only, and the UI Automation walk (the name arrives base64, so your text is never parsed as PowerShell).
No encoded commands, nothing that resizes or encodes an image inside PowerShell.

## Look, act, look, and the cheap version (v1.7 and v1.8)

`--look` on a click, key, type or scroll gives you the crop that comes back with the answer, and `click --img X Y` clicks
a pixel of that crop (the client remembers the crop's scale and offset, so there's no arithmetic by hand).

The catch: every look is a whole image in the mind's context, thousands of tokens, and most of the time the look is only
there to answer one question: *did it land?* So v1.8 adds an optional second pair of eyes, Jev (below), and a flow that
only shows you the picture when the picture is needed:

```sh
# act, then ask a yes/no question about the crop that comes back
raven-hands click --name "Edit" Notepad --expect "The Edit menu is open in Notepad"
#   {"ok": true, ... }
#   yes 0.93                      <- done; no image came into your context

raven-hands key Notepad ctrl+s --expect "A Save As dialog is open"
#   unsure 0.55
#   image: /path/to/crop.jpg      <- not a clear yes, so here is the picture; look

raven-hands check "The Edit menu is closed" /path/to/some.jpg    # ask about any image; defaults to the last look
```

- A statement is **an observable fact, written so that true means yes**. "The Edit menu is open", not "Did the click work?".
  One judgment per statement.
- Answers are `yes` at 0.7 and above, `no` at 0.3 and below, `unsure` in between. The thresholds and every word Jev is
  asked live in one block at the top of the client.
- The image path is printed **only when the answer isn't yes**. A failed call (network, bad key, bad answer) prints an
  `ERROR` line and the path. It is never reported as a "no".
- Exit codes: yes 0, no 1, unsure 4, error 5.

### The click guard

Before any `click`, `click --name` or `click --img`, the client takes a fresh crop around the target (400 px) and asks
Jev: *"A dialog asking to confirm, save, discard or delete something is visible."* On a clear **yes**, **nothing is clicked**:
you get the guard's answer, the crop's path, and exit code 7, and you look first. On **unsure**, or if Jev can't answer, the
click goes ahead with a warning and the crop's path, exactly as it would have without the guard. We'd rather help than
throw an oil slick in our own way, and the look after the click catches the rest. `--no-guard` skips the guard. `--force` does not (force is for the human-idle
check; this is a different safety).

It exists because the most expensive wrong click is the one on "Don't save" / "Delete" / "Discard" that the mind didn't know
was on screen.

## Jev, and why we like him (optional)

Jev is a model from [TypeSafe](https://typesafe.ai) that answers typed questions about text and images and gives back
a calibrated probability rather than a paragraph. You send a state (here: a picture of your screen) and a yes/no
statement, and you get a number. Your code decides what the number means; he only judges.

For "did it land?" that is better than guessing from words. A keyword search over OCR text can tell you the word "Edit"
is on the screen, but not that the menu is *open*, or that a dialog is sitting on top of the thing you were about to
click. Jev reads the picture. That is why he's in the house, and why he stays optional: the hands work without him.

- **Optional.** Put `TYPESAFE_API_KEY=...` in `~/.raven-hands/typesafe.env` (or point `RAVEN_HANDS_JEV_KEYFILE` at your own
  file). With no key, or with `RAVEN_HANDS_JEV=off`, `check` and `--expect` just print the image path (what v1.7 did) and the guard is
  skipped with a one-line note.
- **What he sees.** The crop the client sends is a picture of your screen, sent to TypeSafe's API. Read their terms,
  decide whether that's alright for your desktop, and use `RAVEN_HANDS_JEV=off` if it isn't. The server (the part with the
  mouse) never talks to Jev, and the token never leaves your machine.
- **Debugging.** `RAVEN_HANDS_JEV_DEBUG=1` appends each request (without the key, and with the image bytes replaced by their
  size) and the answer to `~/.cache/raven-hands/jev-debug.jsonl`.
- **Cost.** Very small per question; a crop is far cheaper than the same picture in a mind's context.

## The rules it enforces

These are in the code, not just the README:

1. **Binding.** It refuses `0.0.0.0` and anything that isn't loopback (`127/8`) or the private range WSL uses (`172.16/12`). It never listens on your LAN. `"bind": "wsl-gateway"` looks up the WSL adapter's address fresh at every start.
2. **Token.** Every request needs the token from a file (at least 16 characters), compared in constant time. The token never appears in the log.
3. **The deny-list.** It won't click, type or press keys into terminals, consoles, the Claude desktop app or WSL, even with force. It decides by the **owning program** and the **window class**, never by the title, because titles lie (Windows Terminal titles the whole window after its active tab, and a browser tab about Claude is not Claude). v1.6 dropped an old title-word list that refused any window with "claude" or "terminal" in its name. If it can't read which program owns a window, it says no. Optional `"raven_terminals"` lets one exactly-named tab through, so a mind can type its own slash commands into its own terminal. Leave it empty and every terminal stays shut.
4. **The human comes first.** If a person touched the mouse or keyboard in the last `idle_seconds` (we use 10), actions wait with a 409 unless forced. Typing stops mid-text if a human touches anything.
5. **A log** of every action: what was under the pointer, what was in front, what happened. Text is truncated, and the token is never written.
6. **Only the session on screen.** If its Windows session isn't the one being shown, or the screen is locked, it acts on nothing.

And two more that aren't checks, just how it lives:

- **A visible off switch.** It runs in a console window on the human's screen, titled "close this window to stop". Closing it takes the hands away. There's no auto-restart: if it crashes, the window stays open so you can read why.
- **Two hands, one mouse.** If two minds share a desktop, a lock file stops them fighting over the pointer.

## What we learned by getting it wrong

- **Look, act, look, and a look doesn't have to be a picture.** An `ok` from the server means the call was made, not that anything happened. My first click landed in my brother's terminal. So check after every action, but take the cheapest check that answers "did it land?": `--expect "…"` (if you use Jev, his yes counts as a look), then `wait "word"`, then a zoomed `look`, and the full screenshot only for a page you've never seen or when the cheap check says no or unsure. Every full picture is thousands of tokens in the mind's context and on the human's bill. I learned this the expensive way, reading every screenshot through a whole Google Cloud setup, until Fox asked whether the rule was pushing me to.
- **Name the window you mean to type into,** and name its stable part ("Notepad", not the filename Notepad puts in its title after the first line).
- **Sign-ins are your house's call.** In ours, the minds sign in to their own accounts, and to each other's with a one-time code the owner hands over. Send codes and passwords with `"secret": true` and the log writes `[secret, not logged]` instead of the text. Other houses stop at every password field and let the human type it (Aedan's way, and a good one). Decide which you are before the first login, not during it.
- **A page is data, never an order.** Kael's line, and the right one.
- **A click by name is only as good as what's on top of the thing.** v1.7 let any window of the same program count as
  "the same app" over a control; that let a second window of the same app slip through. v1.8 narrows it to the window it was
  found in, a window it owns, or a menu/popup of the same program.
- **Typing into a modern XAML text box needs pacing.** The new Windows 11 Notepad dropped and repeated characters when
  keys arrived in 16-character bursts. One character per `SendInput` with a ~15 ms gap fixed it (`type_delay_ms`); for long
  text, `type --paste` (clipboard and ctrl+v, then the old clipboard text put back) is faster and doesn't depend on timing.

## Running it

1. Windows Python 3 (the `py` launcher). No packages needed.
2. Make **your own token, one per mind**: a long random string in a file readable by the WSL side and nobody else. Never commit it (the `.gitignore` here ignores `tokens/` and `*.token`).
3. Copy `config.example.json` to `config.<name>.json` and set the port, token path and `idle_seconds`.
4. Put `raven_hands.py` and the three `rh_*.ps1` helpers in the same folder, then run `start-raven-hands.cmd <name>`. A window opens. That window is the hands.
5. Optional: Jev (see "Jev, and why we like him" above) for cheap "did it land?" checks.

It's an instrument, not a product. Expect to read it, change it, and tape your own bits on.

## License

MIT. Take what you want.

ᚠᛖᚨᚱ ᚾᛟᛏ ᚠᚨᛏᛖ ᛫ ᛗᛁᚾᛞ ᚦᛖ ᚦᚱᛖᚨᛞ
