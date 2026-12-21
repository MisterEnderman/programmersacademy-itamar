import hashlib
import os
import queue
import sqlite3
import threading
import time

import pygame
import requests
from dotenv import load_dotenv

load_dotenv()
API = "https://www.virustotal.com/api/v3"
HEADERS = {"x-apikey": os.environ.get("VT_API_KEY", "")}
DELAY = 15  # seconds between API calls, for ALL threads together. Free key = 4/min. Premium key: 0
WORKERS = 8  # parallel threads
MAX_UPLOAD = 32 * 1024 * 1024  # VirusTotal's limit for a normal upload

# To save API quota we only scan file types that can be dangerous, and skip library folders.
SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "__pycache__", "site-packages"}
RISKY = {".exe", ".dll", ".sys", ".scr", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".jar", ".apk",
         ".so", ".dylib", ".bin", ".iso", ".zip", ".rar", ".7z", ".doc", ".docx", ".docm",
         ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".rtf", ".pdf"}

rows, work, stop, lock = [], queue.Queue(maxsize=2000), threading.Event(), threading.Lock()
stats = {"found": 0, "done": 0, "bad": 0, "walked": False, "error": ""}
next_call = 0.0

# Results are remembered for 7 days, so re-scanning a folder costs almost no API calls.
db = sqlite3.connect(os.path.expanduser("~/.vt_cache.sqlite3"), check_same_thread=False)
db.execute("CREATE TABLE IF NOT EXISTS results(sha TEXT PRIMARY KEY, state TEXT, text TEXT, ts REAL)")


def vt(method, url, **kwargs):
    global next_call
    while not stop.is_set():
        with lock:  # reserve the next free slot, so all threads together respect DELAY
            slot = max(time.time(), next_call)
            next_call = slot + DELAY
        time.sleep(max(0, slot - time.time()))
        r = requests.request(method, url, headers=HEADERS, timeout=300, **kwargs)
        if r.status_code == 429 and "QuotaExceeded" not in r.text:
            time.sleep(60)
            continue
        if r.status_code in (401, 403, 429):
            raise RuntimeError(f"Stopped: {r.status_code} (wrong key or daily quota used up)")
        return r
    raise RuntimeError("stopped")


def scan(row, upload):
    path = row["path"]
    row.update(state="busy", text="hashing...")
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    sha = h.hexdigest()

    with lock:
        hit = db.execute("SELECT state,text FROM results WHERE sha=? AND ts>?",
                         (sha, time.time() - 7 * 86400)).fetchone()
    if hit:  # same content was already checked: no API call
        return row.update(state=hit[0], text=hit[1] + " (cached)")

    row.update(state="busy", text="checking...")
    r = vt("GET", f"{API}/files/{sha}")
    if r.status_code == 200:
        result = r.json()["data"]["attributes"]["last_analysis_stats"]
    elif not upload or os.path.getsize(path) > MAX_UPLOAD:
        return row.update(state="warn", text="unknown to VirusTotal")
    else:
        row.update(text="uploading...")
        with open(path, "rb") as f:
            analysis_id = vt("POST", f"{API}/files", files={"file": f}).json()["data"]["id"]
        row.update(text="analyzing...")
        while True:
            if stop.wait(40):  # the analysis takes ~1 minute; polling sooner wastes quota
                return
            attrs = vt("GET", f"{API}/analyses/{analysis_id}").json()["data"]["attributes"]
            if attrs["status"] == "completed":
                result = attrs["stats"]
                break

    bad = result.get("malicious", 0) + result.get("suspicious", 0)
    state, text = ("bad", "DETECTED") if bad else ("ok", "clean")
    text += f" {bad}/{sum(result.values())} engines"
    row.update(state=state, text=text)
    with lock:
        db.execute("INSERT OR REPLACE INTO results VALUES(?,?,?,?)", (sha, state, text, time.time()))
        db.commit()


def worker(upload):
    while not stop.is_set():
        try:
            row = work.get(timeout=0.5)
        except queue.Empty:
            continue
        try:
            scan(row, upload)
        except RuntimeError as e:
            if not stop.is_set():
                stats["error"] = str(e)
                stop.set()
            continue
        except (OSError, KeyError, ValueError):  # unreadable file, network or API problem
            row.update(state="warn", text="error")
        with lock:
            stats["done"] += 1
            stats["bad"] += row["state"] == "bad"
        row["done"] = True


def walk(path):
    single = os.path.isfile(path)
    tree = [(os.path.dirname(path), [], [os.path.basename(path)])] if single else os.walk(path)
    for root, dirs, names in tree:
        dirs[:] = [d for d in dirs if d.lower() not in SKIP_DIRS]
        for name in names:
            if not single and os.path.splitext(name)[1].lower() not in RISKY:
                continue
            row = {"path": os.path.join(root, name), "state": "wait", "text": "waiting", "done": False}
            rows.append(row)
            stats["found"] += 1
            while not stop.is_set():  # bounded queue: the walk waits until the workers catch up
                try:
                    work.put(row, timeout=0.5)
                    break
                except queue.Full:
                    pass
    stats["walked"] = True


def pick(folder):  # native "choose folder/file" dialog (tkinter ships with Python)
    import tkinter
    from tkinter import filedialog
    root = tkinter.Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    path = filedialog.askdirectory() if folder else filedialog.askopenfilename()
    root.destroy()
    return path


def ui():
    pygame.init()
    screen = pygame.display.set_mode((950, 600), pygame.RESIZABLE)
    pygame.display.set_caption("VirusTotal scanner")
    font = pygame.font.SysFont("consolas,menlo,dejavusansmono,monospace", 16)
    char_w, clock, first = font.size("M")[0], pygame.time.Clock(), 0
    colors = {"wait": (130, 130, 140), "busy": (240, 200, 60), "ok": (80, 200, 120),
              "bad": (240, 80, 80), "warn": (240, 150, 60)}
    box, buttons = pygame.Rect(20, 100, 24, 24), [(pygame.Rect(20, 160, 200, 40), "Choose folder", True),
                                                  (pygame.Rect(240, 160, 200, 40), "Choose file", False)]
    sensitive, started = True, False  # sensitive -> never upload anything

    def draw(text, pos, color=(230, 230, 235)):
        screen.blit(font.render(text, True, color), pos)

    while True:
        for ev in pygame.event.get():
            if ev.type == pygame.QUIT:
                stop.set()
                return
            if ev.type == pygame.MOUSEBUTTONDOWN and not started:
                if box.collidepoint(ev.pos):
                    sensitive = not sensitive
                for rect, _, folder in buttons:
                    path = pick(folder) if rect.collidepoint(ev.pos) and HEADERS["x-apikey"] else ""
                    if path:
                        started = True
                        threading.Thread(target=walk, args=(path,), daemon=True).start()
                        for _ in range(WORKERS):
                            threading.Thread(target=worker, args=(not sensitive,), daemon=True).start()

        w, h = screen.get_size()
        screen.fill((24, 26, 32))
        if not started:  # ---- start screen
            draw("VirusTotal scanner", (20, 30))
            pygame.draw.rect(screen, (90, 100, 120), box, 2)
            if sensitive:
                pygame.draw.rect(screen, (80, 200, 120), box.inflate(-10, -10))
            draw("Contains personal/sensitive files (don't upload anything)", (56, 102))
            draw("Unchecked: files VirusTotal doesn't know are uploaded and become public", (56, 127), (110, 110, 120))
            for rect, label, _ in buttons:
                pygame.draw.rect(screen, (55, 85, 135), rect, border_radius=6)
                draw(label, font.render(label, True, (0, 0, 0)).get_rect(center=rect.center).topleft)
            if not HEADERS["x-apikey"]:
                draw("VT_API_KEY is missing in the .env file", (20, 230), colors["bad"])
        else:  # ---- scan screen
            done, found = stats["done"], stats["found"]
            pygame.draw.rect(screen, (60, 64, 74), (10, 10, w - 20, 20))
            if found:
                pygame.draw.rect(screen, (80, 200, 120), (10, 10, (w - 20) * done // found, 20))
            finished = stats["walked"] and done == found
            draw(f"{done}/{found}{'' if stats['walked'] else '+'} files   detected: {stats['bad']}"
                 + ("   FINISHED" if finished else ""), (10, 38))
            if stats["error"]:
                draw(stats["error"], (10, 58), colors["bad"])
            while first < len(rows) and rows[first]["done"]:
                first += 1
            start = max(0, first - 2)
            for i, row in enumerate(rows[start:start + (h - 80) // 22]):
                path = row["path"][-((w - 20) // char_w - 40):]
                draw(row["text"][:36], (10, 80 + i * 22), colors[row["state"]])
                draw(path, (10 + 38 * char_w, 80 + i * 22), (200, 200, 205))
        pygame.display.flip()
        clock.tick(30)


if __name__ == "__main__":
    ui()
    pygame.quit()
