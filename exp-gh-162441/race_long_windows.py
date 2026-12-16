"""gh-162441 Windows race, both directories past the 256-wchar stack buffer:
one thread alternates between a 300- and a 3000-character cwd while readers
call os.getcwd().  In base, the first GetCurrentDirectoryW() can size the
buffer for the 300 one and the second then sees the 3000 one: it fails and
returns the size needed, and base uses that as the length of the unfilled
buffer."""
import os, sys, tempfile, threading, time
SECONDS = float(sys.argv[1]) if len(sys.argv) > 1 else 5
print(sys.version)
with tempfile.TemporaryDirectory() as tmp:
    p = os.path.realpath(tmp)
    dirs = []
    for target in (300, 3000):
        while len(p) < target:
            p = os.path.join(p, "d" * min(200, max(1, target - len(p) - 1)))
            os.mkdir(p)
        dirs.append(p)
    mid, long_ = dirs
    print("lengths", len(mid), len(long_))
    stop = threading.Event()
    bad, errors, calls = [], [], [0]
    def switcher():
        while not stop.is_set():
            os.chdir(mid); os.chdir(long_)
    def reader():
        n = 0
        while not stop.is_set():
            try:
                cwd = os.getcwd()
            except Exception as e:
                errors.append(repr(e)); continue
            if cwd not in (mid, long_):
                bad.append((len(cwd), cwd[:40]))
            n += 1
        calls[0] += n
    ts = [threading.Thread(target=switcher)] + [threading.Thread(target=reader) for _ in range(3)]
    old = os.getcwd()
    for t in ts: t.start()
    time.sleep(SECONDS); stop.set()
    for t in ts: t.join()
    os.chdir(old)
    print(f"{calls[0]} getcwd() calls, {len(bad)} wrong results, {len(errors)} errors")
    if bad: print("first wrong:", bad[0], "lengths seen:", sorted({b[0] for b in bad})[:10])
    if errors: print("first error:", errors[0])
    print("FAIL" if bad or errors else "PASS")
