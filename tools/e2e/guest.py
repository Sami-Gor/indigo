#!/usr/bin/env python3
"""Shared host-side driver library for the Indigo stage scripts.

Two layers:

Host layer (used by the stage runners in the repository root):
  - require_image(image_arg, apps=..., require_ipc=..., marker=...)
  - stage_image(image_arg, persist_dir, fresh_disk=True)
  - run_viewer(persist_dir, cpio, script, env=None, retries=1)
  - scan_log(path, needles)

Guest/viewer layer (used inside the scripted viewer that `run.main` runs on
the host against the QEMU RAM image):
  - Session(ram_path): boot(), install_app(path), launch(name), kill(name),
    touch(x, y), type_text(text), press(key), read_log(name=None),
    frame_hash(), reboot(), power_cut(), lock(), unlock(passcode),
    assert_healthy(), plus screenshot/evidence helpers.

The viewer talks to QEMU the same way VioletOS's own scripted viewers do:
touch packets are written to stdout (run.py forwards them to the guest
serial input), the guest log ring is mapped at 0x49220000 and the 720x1600
scanout at 0x79450000 in guest.ram, and the power fixture page at 0x49002000
is written for the power key / reboot / power-cut fixtures.

The module only uses the Python standard library and pure host-side files; it
never opens a socket or reads secrets.
"""
import array
import json
import mmap
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import time
import zlib

# Guest memory map (guest physical address - QEMU RAM base 0x40000000).
LOG_OFFSET = 0x49220000 - 0x40000000
SCREEN_OFFSET = 0x79450000 - 0x40000000
LOW_OFFSET = 0x49000000 - 0x40000000
WIDTH = 720
HEIGHT = 1600
BAND_ROWS = 32

# QEMU power fixture page (targets/qemu/power.rs): word 1 command (0 awake,
# 1 suspend, 2 power off, 3 reboot), word 13 wake lines, word 17 key level,
# word 18 key press counter.
POWER_PAGE = 0x2000
POWER_CMD = 1
POWER_WAKE_LINES = 13
POWER_KEY_LEVEL = 17
POWER_KEY_PRESSES = 18

# Viewer exit codes understood by run_boot().
EXIT_REBOOT = 42
EXIT_POWER_CUT = 43

# indigo-ui keypad geometry (indigo-ui/src/render.rs).
KEY_COLS = 8
KEY_W = 84
KEY_H = 40
KEY_GAP = 4
KEY_PAD_X = 10
KEY_PAD_Y = 4
KEYBOARD_Y0 = 1420
SEND_BUTTON = (648, 1356)   # centre of Rect(600, 1320, 96, 72)
STATUS_TAP = (360, 90)      # status bar below the 72-row Display band
SEND_KEYS_ROWS = [
    "ABCDEFGH",
    "IJKLMNOP",
    "QRSTUVWX",
    "YZ",
]

# Indigo theme colours (BGRA) used for the scanout band check.
INDIGO_COLORS = {
    0xFF12141A, 0xFF1C1F28, 0xFF242834, 0xFFECEEF4, 0xFF969CAA, 0xFF8C78DC,
    0xFFDEE2EE, 0xFF96C8FF, 0xFFA0A6B4, 0xFF3C404E, 0xFF303442, 0xFFE8ECF4,
    0xFF1E212B, 0xFFFFFFFF,
}


class BootSignal(Exception):
    """Raised in the host script when a boot ended with a fixture signal."""

    def __init__(self, status):
        super().__init__(status)
        self.status = status


class GuestFail(Exception):
    """A guest-driver assertion failed (phase wrappers record the message)."""


class Session:
    """Host-side driver for one QEMU viewer script (maps guest.ram)."""

    def __init__(self, ram_path, log_out=None):
        self.ram_path = str(ram_path)
        self.ram = open(self.ram_path, "r+b")
        self.log = mmap.mmap(self.ram.fileno(), 0x10000, offset=LOG_OFFSET)
        self.screen = mmap.mmap(
            self.ram.fileno(), WIDTH * HEIGHT * 4, offset=SCREEN_OFFSET, prot=mmap.PROT_READ
        )
        self.low = mmap.mmap(self.ram.fileno(), 0x4000, offset=LOW_OFFSET)
        self.seen = ""
        self.home_icons = json.loads(os.environ.get("HOME_ICONS", "{}"))
        self.log_out = log_out if log_out is not None else os.environ.get("INDIGO_E2E_LOG", "")
        self._power_press_count = 0

    # -- guest log ring -----------------------------------------------------
    def text(self):
        n = struct.unpack_from("<I", self.log, 4)[0]
        data = bytes(self.log[8:4096])
        if n <= len(data):
            return data[:n].decode(errors="replace")
        s = n % len(data)
        return (data[s:] + data[:s]).decode(errors="replace")

    def everything(self):
        t = self.text()
        for k in range(min(len(self.seen), len(t)), 0, -1):
            if self.seen.endswith(t[:k]):
                self.seen += t[k:]
                return self.seen
        self.seen += t
        return self.seen

    def save_log(self, path=None):
        dest = path or self.log_out
        if dest:
            Path(dest).parent.mkdir(parents=True, exist_ok=True)
            Path(dest).write_text(self.everything(), encoding="utf-8")
        return dest

    def read_log(self, name=None):
        """Return guest log lines (optionally only lines containing `name:`)."""
        lines = self.everything().splitlines()
        if name is not None:
            needle = name if name.endswith(":") else name + ":"
            lines = [line for line in lines if needle in line]
        return lines

    def fail(self, why):
        self.save_log()
        try:
            self.save_screenshot("failure.png")
        except Exception:
            pass
        print("guest: FAIL " + str(why), file=sys.stderr)
        print("--- guest log tail ---\n" + self.everything()[-6000:], file=sys.stderr)
        raise GuestFail(why)

    def until(self, what, check, timeout=30.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if check():
                return
            time.sleep(0.05)
        self.fail("timeout waiting for " + what)

    def wait_for(self, needle, timeout=30.0):
        self.until(f"log {needle!r}", lambda: needle in self.everything(), timeout)

    # -- boot / apps --------------------------------------------------------
    def boot(self, qemu_image=None, timeout=180):
        """Wait for the Open Runtime and Home (timeout with a clear error)."""
        self.until("Open Runtime ready", lambda: "[open] ready" in self.everything(), timeout)
        self.until("Home shows", lambda: "home: shown" in self.everything(), timeout + 60)
        time.sleep(0.5)
        return True

    def install_app(self, path):
        """Validate a staged app is present in the image (apps are prebuilt)."""
        p = Path(path)
        if not p.exists():
            self.fail(f"install_app: missing {path}")
        name = p.name
        cpio_path = os.environ.get("INDIGO_E2E_CPIO", "")
        if cpio_path and Path(cpio_path).is_file():
            data = Path(cpio_path).read_bytes()
            if f"apps/{name}".encode() not in data:
                self.fail(f"install_app: apps/{name} is not in the boot image")
        return name

    def home_shown(self):
        t = self.everything()
        return t.count("home: shown") + t.count("home: ready")

    def launch(self, name, wait_ready=None, timeout=90):
        if name not in self.home_icons:
            self.fail(f"{name} is not on Home: {sorted(self.home_icons)}")
        x, y = self.home_icons[name]
        before = self.home_shown()
        self.touch(x, y)
        if wait_ready:
            self.until(f"{name} ready", lambda: wait_ready in self.everything(), timeout)
        return before

    def kill(self, name=None):
        """Return to Home by holding the top band for 1.25 s (Display EV_HOME)."""
        before = self.home_shown()
        self.touch_down(100, 10)
        time.sleep(1.25)
        self.touch_up()
        self.until("Home after top-band hold", lambda: self.home_shown() > before, 10)
        time.sleep(0.3)

    # -- touch / text / keys -----------------------------------------------
    @staticmethod
    def _pkt(x, y):
        return bytes([9, x >> 4, y >> 4, ((x & 15) << 4) | (y & 15), 1, 1])

    def touch_down(self, x, y):
        os.write(1, self._pkt(x, y))

    def touch_up(self):
        os.write(1, bytes(6))

    def touch(self, x, y, hold=0.05, settle=0.10):
        self.touch_down(x, y)
        time.sleep(hold)
        self.touch_up()
        time.sleep(settle)

    @staticmethod
    def key_center(ch):
        c = ch.upper()
        if c == " ":
            row, col = 3, 2
        elif c in ("\b", "\x7f", "DEL", "BACKSPACE"):
            row, col = 3, 3
        else:
            found = None
            for r, letters in enumerate(SEND_KEYS_ROWS):
                if c in letters:
                    found = (r, letters.index(c))
                    break
            if found is None:
                raise ValueError(f"keypad has no key for {ch!r}")
            row, col = found
        x = KEY_PAD_X + col * (KEY_W + KEY_GAP) + KEY_W // 2
        y = KEYBOARD_Y0 + KEY_PAD_Y + row * (KEY_H + KEY_GAP) + KEY_H // 2
        return x, y

    def type_text(self, text, wait_edit=True, timeout=60.0):
        """Type on the on-screen keypad.

        With wait_edit=True (default for the e2e journey) each key waits for
        the app's edit frame before the next touch, so slow TCG boots never
        queue two touches into the 40 ms ghost-tap debounce window.
        """
        for ch in text:
            x, y = self.key_center(ch)
            if not wait_edit:
                self.touch(x, y)
                time.sleep(0.02)
                continue
            before = self.everything().count("indigo-e2e: frame phase=edit")
            self.touch(x, y)
            self.until(
                f"edit frame after key {ch!r}",
                lambda before=before: self.everything().count("indigo-e2e: frame phase=edit") > before,
                timeout,
            )

    def power_press(self):
        """Short press of the power key via the QEMU fixture page.

        The fixture latches presses in word 18 (targets/qemu/power.rs): that
        counter is the documented way a press shorter than the Open Runtime's
        40 ms poll is seen by GET POWER_KEY, and it is the only word written
        here. Do not set the held-level word 17 or the wake line (word 13
        bit 0) as well: the wake line goes to Power's wake sources, which set
        POWER_INFO_WANT_SLEEP/WANT_WAKE for the launcher's independent 100 ms
        poll. That path sleeps/wakes the microkernel Runtime while the Open
        Runtime's own lock state machine (runtime/open/lock.rs) waits out its
        320 ms double-press window before acting on the counted press. The
        two paths are not ordered: the wake line can make the app report
        focus_lost/focus_gained before the Open Runtime has called screen_off
        or screen_on, so an unlock sent on that marker is either paired as a
        double press (Home's power sheet takes focus) or processed while
        power.asleep is still false, starting a second pending short whose
        delayed screen_off arrives after the app regained focus, leaving the
        screen dark and touches dropped. The Runtime's screen_off/screen_on
        send EXECUTE POWER 1/0 to Power themselves, so the latched counter
        alone drives the complete lock/unlock state machine.
        """
        def word(i):
            return struct.unpack_from("<I", self.low, POWER_PAGE + i * 4)[0]

        struct.pack_into("<I", self.low, POWER_PAGE + POWER_KEY_PRESSES * 4, word(POWER_KEY_PRESSES) + 1)

    def press(self, key):
        k = key.lower()
        if k == "power":
            self.power_press()
        elif k == "send":
            self.touch(*SEND_BUTTON)
        elif k == "status":
            self.touch(*STATUS_TAP)
        elif k == "home":
            self.kill()
        elif k in ("del", "backspace"):
            x, y = self.key_center("\b")
            self.touch(x, y)
        else:
            x, y = self.key_center(key)
            self.touch(x, y)

    def lock(self):
        """Screen off via a short power press (app receives FOCUS_LOST)."""
        self.power_press()

    def unlock(self, passcode=None):
        """Screen on via a short power press (no passcode is set in QEMU)."""
        self.power_press()

    # -- frame / evidence ---------------------------------------------------
    def frame_lines(self):
        return [line for line in self.everything().splitlines() if "indigo-e2e: frame " in line or "indigo-ui: frame " in line]

    def last_frame(self, phase=None):
        lines = self.frame_lines()
        if phase is not None:
            lines = [line for line in lines if f"phase={phase} " in line]
        if not lines:
            return None
        raw = lines[-1]
        info = {"raw": raw}
        for key, value in re.findall(r"(\w+)=([^\s]+)", raw):
            info[key] = value
        return info

    def frame_hash(self):
        """Current UI framebuffer hash from the app's diagnostic frame line."""
        line = self.last_frame()
        if not line or "frame_hash" not in line:
            self.fail("no frame diagnostic line in guest log")
        if not re.fullmatch(r"[0-9a-f]{16}", line["frame_hash"]):
            self.fail("malformed frame_hash in frame line: " + line["raw"])
        return line["frame_hash"]

    def frame_band_zero(self):
        line = self.last_frame()
        return bool(line and line.get("band_zero") == "true")

    def px(self, x, y):
        return struct.unpack_from("<I", self.screen, (y * WIDTH + x) * 4)[0]

    def band_indigo_hits(self):
        hits = 0
        for y in range(BAND_ROWS):
            base = y * WIDTH * 4
            for x in range(WIDTH):
                if struct.unpack_from("<I", self.screen, base + x * 4)[0] in INDIGO_COLORS:
                    hits += 1
        return hits

    def first_indigo_row(self):
        for y in range(HEIGHT):
            base = y * WIDTH * 4
            for x in range(WIDTH):
                if struct.unpack_from("<I", self.screen, base + x * 4)[0] in INDIGO_COLORS:
                    return y
        return -1

    def save_screenshot(self, path):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        pix = array.array("I")
        pix.frombytes(self.screen[: WIDTH * HEIGHT * 4])
        raw = bytearray()
        for y in range(HEIGHT):
            raw.append(0)
            base = y * WIDTH
            row = bytearray(WIDTH * 3)
            for x in range(WIDTH):
                v = pix[base + x]
                o = x * 3
                row[o] = (v >> 16) & 0xFF
                row[o + 1] = (v >> 8) & 0xFF
                row[o + 2] = v & 0xFF
            raw += row

        def chunk(tag, data):
            return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

        png = (
            b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", WIDTH, HEIGHT, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(bytes(raw), 6))
            + chunk(b"IEND", b"")
        )
        path.write_bytes(png)
        return path

    # -- reboot / power cut / health ---------------------------------------
    def reboot(self):
        """End this viewer run so the runner starts the next QEMU boot."""
        self.save_log()
        raise SystemExit(EXIT_REBOOT)

    def power_cut(self):
        """End this viewer run abruptly (power-cut; disk keeps atomic writes)."""
        self.save_log()
        raise SystemExit(EXIT_POWER_CUT)

    def request_power_off(self):
        """Write the QEMU fixture power-off command word (2)."""
        struct.pack_into("<I", self.low, POWER_PAGE + POWER_CMD * 4, 2)

    def assert_healthy(self, allow=()):
        text = self.everything()
        errors = []
        if "panicked at" in text:
            errors.append("guest log contains a panic")
        if "killed by signal" in text:
            errors.append("guest log contains a killed-by-signal line")
        if "result=fail" in text:
            allowed = [p for p in allow if p in text]
            if not allowed:
                errors.append("guest log contains result=fail")
        for m in re.finditer(r"(indigo-core|indigo-net|indigo-e2e) \(pid \d+\) exited with status (\d+)", text):
            if m.group(2) != "0":
                errors.append(f"{m.group(1)} exited with status {m.group(2)}")
        if errors:
            self.fail("unhealthy guest: " + "; ".join(errors))
        return True


# ---------------------------------------------------------------------------
# Host-side helpers (kept for compatibility; Stage 3 E2E / live-IPC host
# orchestration is in cargo xtask; the scripted viewers use guest.Session)
# ---------------------------------------------------------------------------
def cpio_file_size(cpio, target):
    """Size of `target` in the newc cpio image, or -1 when absent."""
    at = 0
    found = -1
    while cpio[at:at + 6] == b"070701":
        size, namesize = int(cpio[at + 54:at + 62], 16), int(cpio[at + 94:at + 102], 16)
        name = cpio[at + 110:at + 110 + namesize - 1].decode(errors="replace")
        data = (at + 110 + namesize + 3) & ~3
        if name == "TRAILER!!!":
            break
        if name == target:
            found = max(found, size)
        at = (data + size + 3) & ~3
    return found


def cpio_has(cpio, target):
    """True when the uncompressed newc cpio image contains `target`."""
    return cpio_file_size(cpio, target) >= 0


def require_image(image_arg, apps=("indigo-core", "indigo-net"), require_ipc=True,
                  marker=None, home_names=None, violet_dir=None):
    """Validate an AArch64 image directory and return its initfs.cpio bytes."""
    image_arg = Path(image_arg)
    if not (image_arg / "qemu64.json").exists():
        raise SystemExit(f"missing AArch64 image at {image_arg}")
    cpio = (image_arg / "initfs.cpio").read_bytes()
    for app in apps:
        if cpio_file_size(cpio, f"apps/{app}") <= 0:
            raise SystemExit(f"initfs.cpio has no apps/{app}; build the image first")
        if require_ipc and f"@{app}\n".encode() not in cpio:
            raise SystemExit(f"initfs.cpio has no @{app} manifest; mutual IPC grant missing")
    if marker and not cpio_has(cpio, marker):
        raise SystemExit(f"initfs.cpio has no {marker}; package the image first")
    names = home_names
    if names is None:
        try:
            vroot = Path(violet_dir) if violet_dir else Path(os.environ.get("VIOLETOS_DIR", str(Path(__file__).resolve().parents[3] / "violetos")))
            if str(vroot / "targets" / "qemu") not in sys.path:
                sys.path.insert(0, str(vroot / "targets" / "qemu"))
            import home_grid
            names = home_grid.apps(cpio)
        except Exception:
            names = None
    if names is not None:
        for app in apps:
            if app not in names:
                raise SystemExit(f"Home grid does not list {app}: {names}")
    return cpio


def stage_image(image_arg, persist_dir, fresh_disk=True):
    """Symlink the image into a persistent disk directory (fresh disk optional)."""
    image_arg = Path(image_arg)
    persist_dir = Path(persist_dir)
    persist_dir.mkdir(parents=True, exist_ok=True)
    for name in ("qemu64.bin", "qemu64.json", "initfs.cpio"):
        link = persist_dir / name
        if link.is_symlink() or link.exists():
            link.unlink()
        link.symlink_to((image_arg / name).resolve())
    if fresh_disk:
        for name in ("stopwatch.disk", "stopwatch.disk.rootkey", "stopwatch.disk.packages"):
            p = persist_dir / name
            if p.exists():
                p.unlink()
    return persist_dir


def run_viewer(persist_dir, cpio, script, env=None, retries=1):
    """Run one scripted viewer boot through VioletOS's tools/run.py.

    Returns the viewer exit code (0 normally, EXIT_REBOOT / EXIT_POWER_CUT for
    the guest.py reboot()/power_cut() helpers, or a failure code).
    """
    import run  # caller inserted the VioletOS tools directory into sys.path
    import home_grid

    env = dict(env or {})
    old = {}
    for key, value in env.items():
        old[key] = os.environ.get(key)
        os.environ[key] = str(value)
    os.environ["VIOLET_ARCH"] = env.get("VIOLET_ARCH", "aarch64")
    prev_image = run.IMAGES.get("aarch64")
    run.IMAGES["aarch64"] = Path(persist_dir)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            viewer = Path(tmp) / "input.py"
            viewer.write_text(home_grid.viewer(script, cpio))
            viewer.chmod(0o755)
            disk_marker = str(Path(persist_dir) / "stopwatch.disk")
            if retries > 1:
                subprocess.run(["pkill", "-f", disk_marker], capture_output=True)
                time.sleep(1.0)
            rc = None
            for attempt in range(max(1, retries)):
                try:
                    rc = run.main(str(viewer))
                    break
                except Exception as exc:  # transient QEMU launch/teardown race
                    if retries <= 1:
                        raise
                    print(
                        f"transient QEMU launch error (attempt {attempt + 1}): {exc}",
                        file=sys.stderr,
                    )
                    subprocess.run(["pkill", "-f", disk_marker], capture_output=True)
                    time.sleep(3.0)
            if rc is None:
                raise SystemExit("QEMU failed to launch")
            return rc
    finally:
        if prev_image is None:
            run.IMAGES.pop("aarch64", None)
        else:
            run.IMAGES["aarch64"] = prev_image
        for key, value in old.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def scan_log(path, needles):
    """Return labels of any secret/canary needle found in a log file."""
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    hits = []
    for label, needle in needles:
        if needle and needle in text:
            hits.append(label)
    return hits


# The prelude shared by the existing stage viewers (kept in one place).
GUEST_VIEWER_PRELUDE = r"""#!/usr/bin/env python3
import json, mmap, os, re, struct, sys, time
ram = open(sys.argv[1], "r+b")
log = mmap.mmap(ram.fileno(), 0x10000, offset=0x49220000 - 0x40000000)
LOG_OUT = os.environ.get("__LOG_ENV__", "")

def text():
    n = struct.unpack_from("<I", log, 4)[0]
    data = bytes(log[8:4096])
    if n <= len(data):
        return data[:n].decode(errors="replace")
    s = n % len(data)
    return (data[s:] + data[:s]).decode(errors="replace")
seen = ""
def everything():
    global seen
    t = text()
    for k in range(min(len(seen), len(t)), 0, -1):
        if seen.endswith(t[:k]):
            seen += t[k:]
            return seen
    seen += t
    return seen
def fail(why):
    print("__FAIL_PREFIX__", why, "\n--- log tail ---\n" + everything()[-__TAIL__:], file=sys.stderr)
    if LOG_OUT:
        open(LOG_OUT, "w", encoding="utf-8").write(everything())
    sys.exit(1)
def until(what, check, timeout=30.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.05)
    fail(what)
def tap(x, y):
    os.write(1, bytes([9, x >> 4, y >> 4, ((x & 15) << 4) | (y & 15), 1, 1]) + bytes(6))
    time.sleep(.10)

until("Open Runtime ready", lambda: "[open] ready" in everything(), 120)
until("Home shows", lambda: "home: shown" in everything(), 120)
time.sleep(1.0)
"""


def viewer_prelude(fail_prefix, log_env, tail=8000):
    """Build the exact common viewer prelude used by the stage scripts."""
    return (
        GUEST_VIEWER_PRELUDE.replace("__LOG_ENV__", log_env)
        .replace("__FAIL_PREFIX__", fail_prefix)
        .replace("__TAIL__", str(tail))
    )
