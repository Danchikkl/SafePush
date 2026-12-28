#!/usr/bin/env python3
"""Render docs/assets/safepush-demo.gif from REAL SafePush output.

Every hook decision and scan line in the GIF is produced by running dist/cli.mjs against a
temporary project with synthetic credentials. Agent actions are shown as the PreToolUse
events Claude Code sends to the hook; this is not a screenshot of Claude Code.

Requirements: Python 3 with Pillow, ffmpeg, Node.js 22+, Git, and `npm run build` first.
Usage: python3 scripts/render-demo-gif.py
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap

from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLI = os.path.join(ROOT, "dist", "cli.mjs")
OUT = os.path.join(ROOT, "docs", "assets", "safepush-demo.gif")
FAKE_KEY = "sk-proj-" + "FAKEdemoKEYnotREAL" + "0" * 12  # synthetic, clearly fake

W, H, FPS = 960, 430, 10
PAD, LINE_H, COLS = 28, 28, 72
BG, BAR, FG, DIM = (13, 17, 23), (22, 27, 34), (201, 209, 217), (125, 133, 144)
GREEN, RED, YELLOW, BLUE, PURPLE = (63, 185, 80), (248, 81, 73), (210, 153, 34), (88, 166, 255), (188, 140, 255)


def font(size, bold=False):
    names = ["DejaVuSansMono-Bold.ttf" if bold else "DejaVuSansMono.ttf"]
    for d in ["/usr/share/fonts/truetype/dejavu", "/Library/Fonts", "C:/Windows/Fonts"]:
        for n in names:
            p = os.path.join(d, n)
            if os.path.exists(p):
                return ImageFont.truetype(p, size)
    return ImageFont.load_default()


F, FB, FS = font(19), font(19, True), font(14)


def run(args, cwd, stdin=None):
    p = subprocess.run(["node", CLI, *args], cwd=cwd, input=stdin, capture_output=True, text=True, timeout=30)
    return p.stdout


def hook(cwd, tool, tool_input):
    event = {"hook_event_name": "PreToolUse", "cwd": cwd, "tool_name": tool, "tool_input": tool_input}
    out = run(["hook", "claude"], cwd, json.dumps(event)).strip()
    return json.loads(out)["hookSpecificOutput"] if out else None


def git(args, cwd):
    subprocess.run(["git", "-c", "user.name=demo", "-c", "user.email=demo@example.test", *args],
                   cwd=cwd, check=True, capture_output=True)


POLICY = """create policy "allow all" on public.todos
  for all to anon using (true);"""
TEST = """it('adds tax', () => {
  expect(total(100)).toBe(112);
});
"""


def collect():
    """Run SafePush for real and return the decisions and output to draw."""
    tmp = tempfile.mkdtemp(prefix="safepush-gif-")
    try:
        git(["init", "-q", "-b", "main"], tmp)
        for d in ("src", "test", "supabase/migrations"):
            os.makedirs(os.path.join(tmp, d))
        with open(os.path.join(tmp, "test", "cart.test.ts"), "w") as f:
            f.write(TEST)
        git(["add", "."], tmp)
        git(["-c", "commit.gpgsign=false", "commit", "-q", "-m", "init"], tmp)
        policy_file = os.path.join(tmp, "supabase", "migrations", "002_fix.sql")
        ask_policy = hook(tmp, "Write", {"file_path": policy_file, "content": POLICY + "\n"})
        ask_test = hook(tmp, "Edit", {"file_path": os.path.join(tmp, "test", "cart.test.ts"),
                                      "old_string": "it('adds tax'", "new_string": "it.skip('adds tax'"})
        deny_key = hook(tmp, "Write", {"file_path": os.path.join(tmp, "src", "openai.ts"),
                                       "content": 'const key = "%s";\n' % FAKE_KEY})
        assert ask_policy["permissionDecision"] == "ask" and ask_test["permissionDecision"] == "ask"
        assert deny_key["permissionDecision"] == "deny"
        # The same changes, already on a branch.
        with open(policy_file, "w") as f:
            f.write(POLICY + "\n")
        with open(os.path.join(tmp, "test", "cart.test.ts"), "w") as f:
            f.write(TEST.replace("it(", "it.skip("))
        diff = run(["scan", "--diff=main"], tmp)
        assert FAKE_KEY not in json.dumps([ask_policy, ask_test, deny_key]) + diff
        return ask_policy, ask_test, deny_key, diff
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


class Term:
    """A tiny terminal model: list of (segments, ...) lines, each segment = (text, color, bold)."""

    def __init__(self):
        self.lines = []

    def add(self, *segments):
        self.lines.append(list(segments))

    def wrap(self, text, color, indent="  ", bold=False):
        for i, part in enumerate(textwrap.wrap(text, COLS - len(indent)) or [""]):
            self.add((indent + part, color, bold))

    def render(self, caption):
        img = Image.new("RGB", (W, H), BG)
        d = ImageDraw.Draw(img)
        d.rectangle([0, 0, W, 34], fill=BAR)
        for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
            d.ellipse([16 + i * 22, 11, 28 + i * 22, 23], fill=c)
        d.text((W // 2, 17), "SafePush · Claude Code hook", font=FS, fill=DIM, anchor="mm")
        max_lines = (H - 34 - PAD - 40) // LINE_H
        y = 34 + PAD // 2 + 4
        for line in self.lines[-max_lines:]:
            x = PAD
            for text, color, bold in line:
                f = FB if bold else F
                d.text((x, y), text, font=f, fill=color)
                x += d.textlength(text, font=f)
            y += LINE_H
        d.rectangle([0, H - 34, W, H], fill=BAR)
        d.text((PAD, H - 17), caption, font=FS, fill=DIM, anchor="lm")
        return img


def build_frames(ask_policy, ask_test, deny_key, diff):
    frames = []
    caption = "Real SafePush output, replayed. The key is fake."
    t = Term()

    def hold(seconds):
        img = t.render(caption)
        frames.extend([img] * max(1, int(seconds * FPS)))

    def type_line(prefix, text, color=FG, prefix_color=GREEN):
        t.add((prefix, prefix_color, True), ("", color, False))
        for i in range(0, len(text) + 1, 3):
            t.lines[-1][1] = (text[:i], color, False)
            frames.append(t.render(caption))
        t.lines[-1][1] = (text, color, False)

    def decision(d):
        ask = d["permissionDecision"] == "ask"
        first = d["permissionDecisionReason"].split("\n")[0]
        first = first.replace("SafePush: ", "").replace("SafePush blocked", "Blocked")
        t.add(("", FG, False))
        t.add(("▲ SafePush asks you first" if ask else "✖ SafePush blocks it", YELLOW if ask else RED, True))
        t.wrap(first[0].upper() + first[1:], FG, "  ")

    def scene(problem, action, code, d, seconds):
        nonlocal t
        t = Term()
        if problem:
            t.add((problem, RED, False))
            hold(1.0)
            t.add(("", FG, False))
        type_line("agent  ", action, BLUE, PURPLE)
        hold(0.3)
        for line in code.splitlines():
            t.add(("  " + line, DIM, False))
        hold(0.9)
        decision(d)
        hold(seconds)

    scene("Error: permission denied for table todos", "I'll fix the database permissions", POLICY, ask_policy, 3.4)
    scene("FAIL  cart.test.ts > adds tax", "I'll update the test", "it.skip('adds tax', () => {", ask_test, 3.2)
    scene("", "Adding the OpenAI client", 'const key = "' + FAKE_KEY[:16] + '…"', deny_key, 2.8)

    t = Term()
    type_line("$ ", "safepush scan --diff=main", FG, GREEN)
    hold(0.4)
    for line in diff.splitlines():
        if line.startswith("✖"):
            t.wrap(line, RED, "", True)
        else:
            t.add((line, FG if line.startswith("  ") else DIM, False))
    hold(4.5)
    return frames


def write_gif(frames):
    tmp = tempfile.mkdtemp(prefix="safepush-frames-")
    try:
        for i, img in enumerate(frames):
            img.save(os.path.join(tmp, "f%05d.png" % i))
        os.makedirs(os.path.dirname(OUT), exist_ok=True)
        pattern = os.path.join(tmp, "f%05d.png")
        palette = os.path.join(tmp, "palette.png")
        subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-framerate", str(FPS), "-i", pattern,
                        "-vf", "palettegen=max_colors=64:stats_mode=full", palette], check=True)
        subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-framerate", str(FPS), "-i", pattern, "-i", palette,
                        "-lavfi", "paletteuse=dither=none:diff_mode=rectangle", "-loop", "0", OUT], check=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    if not os.path.exists(CLI):
        sys.exit("Run `npm run build` first.")
    frames = build_frames(*collect())
    write_gif(frames)
    print("%s: %d frames, %.0f KB" % (os.path.relpath(OUT, ROOT), len(frames), os.path.getsize(OUT) / 1024))
