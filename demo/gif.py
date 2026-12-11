#!/usr/bin/env python3
"""Record demo/demo.gif: peekleak finds what an attacker can see in a vibe-coded app.

Everything runs for real, against the deliberately leaky sample app in demo/sample-app.js
on localhost, with a mock backend. Every key in it is fake and generated at run time.
Needs: node >= 20 and `pip install pyte pillow`.

    python3 demo/gif.py [out.gif]
"""
import fcntl
import os
import pty
import select
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time

import pyte
from PIL import Image, ImageDraw, ImageFont

COLS, ROWS = 108, 29
FONT_SIZE, SCALE = 15, 2  # drawn at 2x so text stays sharp when GitHub scales it down
PAD, BAR = 18, 30

BG, FG, DIM = (24, 26, 33), (220, 223, 228), (125, 132, 146)
PALETTE = {
    "default": FG, "black": (60, 63, 72), "red": (240, 113, 120), "green": (140, 210, 120),
    "brown": (230, 190, 110), "yellow": (230, 190, 110), "blue": (110, 170, 240),
    "magenta": (200, 140, 230), "cyan": (100, 200, 210), "white": FG,
}

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
URL = "http://localhost:5173"


def font(bold=False):
    name = "DejaVuSansMono-Bold.ttf" if bold else "DejaVuSansMono.ttf"
    for d in ("/usr/share/fonts/truetype/dejavu", "/Library/Fonts", os.path.expanduser("~/Library/Fonts")):
        p = os.path.join(d, name)
        if os.path.exists(p):
            return ImageFont.truetype(p, FONT_SIZE * SCALE)
    sys.exit("DejaVu Sans Mono not found")


REG, BOLD = font(), font(True)
CW = REG.getbbox("M")[2]
CH = int(FONT_SIZE * SCALE * 1.45)


class Recorder:
    def __init__(self, cwd, env):
        self.screen = pyte.Screen(COLS, ROWS)
        self.stream = pyte.Stream(self.screen)
        self.cwd, self.env = cwd, env
        self.frames = []  # (image, milliseconds)

    def feed(self, text):
        self.stream.feed(text.replace("\r\n", "\n").replace("\n", "\r\n"))

    def snap(self, ms, cursor=True):
        self.frames.append((render(self.screen, cursor), ms))

    def clear(self):
        self.feed("\x1b[2J\x1b[H")

    def type(self, text, prompt="\x1b[1;32m$\x1b[0m ", per_char=34, after=250):
        self.feed(prompt)
        self.snap(350)
        for ch in text:
            self.feed(ch)
            self.snap(per_char)
        self.snap(after)
        self.feed("\n")

    def run(self, cmd, hold=900, reveal=0):
        """Run cmd in a real terminal of the same size. reveal > 0 shows output line by line."""
        pid, fd = pty.fork()
        if pid == 0:
            os.chdir(self.cwd)
            os.execvpe("bash", ["bash", "--noprofile", "--norc", "-c", cmd], self.env)
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
        out = b""
        while True:
            r, _, _ = select.select([fd], [], [], 20)
            if not r:
                break
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
        os.waitpid(pid, 0)
        text = out.decode("utf-8", "replace")
        if reveal:
            for line in text.replace("\r\n", "\n").split("\n")[:-1]:
                self.stream.feed(line + "\r\n")
                self.snap(reveal, cursor=False)
            self.stream.feed(text.replace("\r\n", "\n").split("\n")[-1])
        else:
            self.stream.feed(text)
        self.snap(hold, cursor=False)

    def say(self, text, color="38;2;125;132;146", hold=700):
        self.feed(f"\x1b[{color}m{text}\x1b[0m\n")
        self.snap(hold)


def color(fg):
    if fg in PALETTE:
        return PALETTE[fg]
    if fg.startswith("bright"):
        return DIM if fg == "brightblack" else PALETTE.get(fg[6:], FG)
    if len(fg) == 6:
        return tuple(int(fg[i:i + 2], 16) for i in (0, 2, 4))
    return FG


def swatch(size):
    """Every colour the demo uses, drawn as text, so the GIF palette keeps all of them."""
    img = Image.new("RGB", size, BG)
    d = ImageDraw.Draw(img)
    cols = list(PALETTE.values()) + [DIM, (255, 95, 87), (254, 188, 46), (40, 200, 64), (13, 14, 18)]
    for i, c in enumerate(cols):
        d.text((10 + (i % 4) * 200, 10 + (i // 4) * 60), "MW$#ag", fill=c, font=BOLD)
        d.rectangle([150 + (i % 4) * 200, 10 + (i // 4) * 60, 180 + (i % 4) * 200, 40 + (i // 4) * 60], fill=c)
    return img


def render(screen, cursor):
    w, h = COLS * CW + 2 * PAD * SCALE, ROWS * CH + 2 * PAD * SCALE + BAR * SCALE
    img = Image.new("RGB", (w, h), (13, 14, 18))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([0, 0, w - 1, h - 1], radius=12 * SCALE, fill=BG)
    for i, c in enumerate([(255, 95, 87), (254, 188, 46), (40, 200, 64)]):
        x, y, r = (PAD + 8 + i * 20) * SCALE, (BAR // 2 + 4) * SCALE, 6 * SCALE
        d.ellipse([x - r, y - r, x + r, y + r], fill=c)
    title = "peekleak demo"
    d.text(((w - BOLD.getlength(title) * 0.8) / 2, 8 * SCALE), title, fill=DIM, font=REG.font_variant(size=int(FONT_SIZE * SCALE * 0.8)))
    top = (BAR + PAD) * SCALE
    for y in range(ROWS):
        line = screen.buffer[y]
        for x in range(COLS):
            ch = line[x]
            if ch.data in (" ", ""):
                continue
            d.text((PAD * SCALE + x * CW, top + y * CH), ch.data, fill=color(ch.fg), font=BOLD if ch.bold else REG)
    if cursor:
        cx, cy = screen.cursor.x, screen.cursor.y
        d.rectangle([PAD * SCALE + cx * CW, top + cy * CH + 4, PAD * SCALE + (cx + 1) * CW - 2, top + (cy + 1) * CH - 6], fill=DIM)
    return img


def main():
    out = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "demo", "demo.gif"))
    tmp = tempfile.mkdtemp()
    app = None
    try:
        bindir = os.path.join(tmp, "bin")
        os.makedirs(bindir)
        with open(os.path.join(bindir, "peekleak"), "w") as f:
            f.write(f'#!/bin/sh\nexec node "{ROOT}/bin/peekleak.js" "$@"\n')
        os.chmod(os.path.join(bindir, "peekleak"), 0o755)
        env = dict(os.environ, PEEKLEAK_HOME=os.path.join(tmp, "home"), TERM="xterm-256color",
                   PATH=bindir + os.pathsep + os.environ["PATH"], FORCE_COLOR="1")
        env.pop("NO_COLOR", None)
        app = subprocess.Popen(["node", os.path.join(ROOT, "demo", "sample-app.js"), "--verified"], env=env,
                               stdout=subprocess.PIPE, text=True)
        for _ in range(3):
            line = app.stdout.readline()
            if line.startswith("PEEKLEAK_ENDPOINTS="):
                env["PEEKLEAK_ENDPOINTS"] = line.split("=", 1)[1].strip().strip("'")
        time.sleep(0.3)

        rec = Recorder(tmp, env)
        rec.snap(400)
        rec.say("# an app made with an AI app builder, running locally (every key in it is fake)", hold=900)
        rec.type(f"peekleak {URL} --compact", after=300)
        rec.run(f"peekleak {URL} --compact", hold=4200, reveal=120)

        rec.clear()
        rec.say("# deeper checks need proof you own the site (a file or a DNS record)", hold=700)
        rec.type(f"peekleak verify {URL} --check", per_char=26, after=200)
        rec.run(f"peekleak verify {URL} --check | sed 's/ Deep checks.*//'", hold=900)
        rec.type(f"peekleak {URL} --deep --compact", per_char=30, after=300)
        rec.run(f"peekleak {URL} --deep --compact", hold=5500, reveal=110)
    finally:
        if app:
            app.send_signal(signal.SIGTERM)
        shutil.rmtree(tmp, ignore_errors=True)

    frames = [f for f, _ in rec.frames]
    durations = [ms for _, ms in rec.frames]
    w, h = frames[0].size
    frames = [f.resize((w // 2, h // 2), Image.LANCZOS) for f in frames]  # 1x for a small file; text stays crisp from the 2x draw
    sample = Image.new("RGB", (w // 2, h))
    sample.paste(frames[-1], (0, 0))
    sample.paste(swatch((w // 2, h // 2)), (0, h // 2))
    pal = sample.quantize(colors=128, method=Image.Quantize.MEDIANCUT)
    q = [f.quantize(palette=pal, dither=Image.Dither.NONE) for f in frames]
    q[0].save(out, save_all=True, append_images=q[1:], duration=durations, loop=0, optimize=True, disposal=1)
    print(f"{out}: {len(q)} frames, {sum(durations) / 1000:.1f}s, {os.path.getsize(out) // 1024} KB, {w // 2}x{h // 2}")


if __name__ == "__main__":
    main()
