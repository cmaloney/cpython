"""Benchmark os.getcwd(), os.getcwdb() and os.chdir() at various working
directory lengths, on Linux, macOS and Windows.

Creates no directories: walks existing trees (system libraries, toolchains,
package caches) and picks, for each target length, the real directory whose
getcwd() length is closest.  Lengths are bytes on POSIX and UTF-16 code units
on Windows.  Paths near PATH_MAX (1024 macOS, 4096 Linux) or past MAX_PATH
(260 Windows) rarely exist; use validate_getcwd.py for those.

Usage:
    bench_getcwd.py [--rounds N] [--lengths 1,16,...] [--funcs ...] [--list]
                    NAME=PYTHON ...

Every build runs each (function, length) case once per round, interleaved,
in a child process whose cwd is the chosen directory; the minimum across
rounds is reported, with deltas vs the first build.  Run it on a quiet
machine; min-of-rounds tolerates intermittent load.

Run it with any Python >= 3.8; the builds under test can be anything.
"""
import argparse
import os
import subprocess
import sys
import time

WINDOWS = sys.platform == "win32"

# Windows: posix_getcwd() has a 256-character stack buffer; 255/256 straddle
# it.  POSIX: the stack buffer is MAXPATHLEN (1024 macOS, 4096 Linux).
if WINDOWS:
    DEFAULT_LENGTHS = [3, 8, 16, 32, 64, 96, 128, 192, 240, 255, 256, 300]
else:
    DEFAULT_LENGTHS = [1, 8, 16, 32, 64, 96, 128, 192, 256, 384, 512, 768,
                       1000]

DEFAULT_FUNCS = "getcwd,getcwdb,chdir"
STMTS = {
    "getcwd": "os.getcwd()",
    "getcwdb": "os.getcwdb()",
    # os.chdir() calls _Py_wgetcwd() on Windows (win32_wchdir); on POSIX it
    # is a plain chdir() syscall and serves as a control.
    "chdir": "os.chdir('.')",
}


def _home(*parts):
    return os.path.join(os.path.expanduser("~"), *parts)


def _roots():
    """Deep, stable, readable trees.  Avoid trees whose traversal can prompt
    for permissions (macOS ~/Library, ~/Documents, ~/Desktop)."""
    if WINDOWS:
        env = os.environ.get
        sysroot = env("SystemRoot", r"C:\Windows")
        drive = env("SystemDrive", "C:") + "\\"
        return [
            drive,
            os.path.join(sysroot, "System32"),
            os.path.join(sysroot, "WinSxS"),  # long component names
            os.path.join(sysroot, "servicing"),
            env("ProgramFiles", r"C:\Program Files"),
            env("ProgramFiles(x86)", r"C:\Program Files (x86)"),
            os.path.join(env("ProgramData", r"C:\ProgramData"), "Microsoft"),
            os.path.join(env("LOCALAPPDATA", _home("AppData", "Local")), "uv"),
            os.path.join(env("LOCALAPPDATA", _home("AppData", "Local")),
                         "Microsoft"),
            _home(".cargo"),
            _home(".rustup"),
        ]
    roots = ["/", "/usr", "/opt"]
    if sys.platform == "darwin":
        roots += ["/System/Library", "/Library", "/Applications/Xcode.app",
                  "/Library/Developer", "/opt/homebrew"]
    else:
        roots += ["/usr/share", "/usr/lib", "/usr/include", "/usr/src",
                  "/var/lib", "/snap", "/nix/store"]
    roots += [_home(".local", "share", "uv"), _home(".cache"), _home(".npm"),
              _home(".cargo"), _home(".rustup")]
    return roots


def cwd_len(path):
    return len(path) if WINDOWS else len(os.fsencode(path))


def discover(targets, budget=60.0):
    """Map each target length -> (actual getcwd length, path)."""
    best = {}  # target -> (abs diff, path)

    def consider(path):
        n = cwd_len(path)
        for t in targets:
            d = abs(n - t)
            if t not in best or d < best[t][0]:
                best[t] = (d, path)

    def done():
        return all(t in best and best[t][0] == 0 for t in targets)

    deadline = time.monotonic() + budget
    for root in _roots():
        if not os.path.isdir(root):
            continue
        consider(os.path.realpath(root))
        if os.path.dirname(root) == root:
            continue  # "/" or "C:\": don't walk a whole drive
        for dirpath, _, _ in os.walk(root, followlinks=False):
            consider(os.path.realpath(dirpath))
            if done() or time.monotonic() > deadline:
                break
        if done() or time.monotonic() > deadline:
            break

    # Confirm with getcwd() itself (symlinks, firmlinks, 8.3 names, ...).
    result = {}
    old = os.getcwd()
    try:
        for t, (_, path) in sorted(best.items()):
            try:
                os.chdir(path)
                real = os.getcwd()
            except OSError:
                continue
            result[t] = (cwd_len(real), real)
    finally:
        os.chdir(old)
    return result


# Full precision: `python -m timeit` rounds to 3 significant figures, which is
# 10 ns steps once getcwd() costs microseconds.
DRIVER = """
import os, sys, timeit
t = timeit.Timer(sys.argv[1], 'import os')
n, _ = t.autorange()
n = max(n, 1) * 2
print(min(t.repeat(5, n)) / n * 1e9)
"""


def run_timeit(python, cwd, stmt):
    out = subprocess.run([python, "-c", DRIVER, stmt],
                         cwd=cwd, capture_output=True, text=True)
    if out.returncode:
        sys.exit(f"{python} failed in {cwd!r}:\n{out.stderr}")
    return float(out.stdout)


def load_string():
    if hasattr(os, "getloadavg"):
        return "loadavg: %.2f %.2f %.2f" % os.getloadavg()
    return ""


def main():
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rounds", type=int, default=5)
    ap.add_argument("--lengths", default=",".join(map(str, DEFAULT_LENGTHS)))
    ap.add_argument("--funcs", default=DEFAULT_FUNCS,
                    help=f"comma-separated, from {', '.join(STMTS)}")
    ap.add_argument("--budget", type=float, default=60.0,
                    help="seconds to spend looking for directories")
    ap.add_argument("--list", action="store_true",
                    help="only show the directories that would be used")
    ap.add_argument("builds", nargs="*", metavar="NAME=PYTHON")
    args = ap.parse_args()

    targets = [int(x) for x in args.lengths.split(",")]
    dirs = discover(targets, args.budget)
    seen, cases = set(), []
    for t in targets:
        if t in dirs and dirs[t][1] not in seen:
            seen.add(dirs[t][1])
            cases.append(dirs[t])
    print(f"platform: {sys.platform}; directories:")
    for n, path in cases:
        print(f"  {n:5}  {path}")
    if args.list or not args.builds:
        return

    builds = [b.split("=", 1) for b in args.builds]
    for name, py in builds:
        ver = subprocess.run([py, "-c", "import sys; print(sys.version)"],
                             capture_output=True, text=True).stdout.strip()
        print(f"{name}: {py}\n    {ver}")
    print(load_string())

    hdr = f"{'func':8} {'len':>5}" + "".join(f"{n:>10}" for n, _ in builds)
    hdr += "".join(f"{'d' + n:>11}" for n, _ in builds[1:])
    print(hdr + "   (ns/call, min of rounds)")
    for func in args.funcs.split(","):
        stmt = STMTS[func]
        for n, path in cases:
            best = {name: float("inf") for name, _ in builds}
            for _ in range(args.rounds):
                for name, py in builds:
                    best[name] = min(best[name], run_timeit(py, path, stmt))
            base = best[builds[0][0]]
            line = f"{func:8} {n:5}"
            line += "".join(f"{best[name]:10.1f}" for name, _ in builds)
            line += "".join(f"{best[name] - base:+10.1f} "
                            for name, _ in builds[1:])
            print(line, flush=True)
    print(load_string())


if __name__ == "__main__":
    main()
