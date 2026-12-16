"""Run bench_getcwd.py on directories created at exact cwd lengths.

bench_getcwd.py only uses existing directories, and on Windows those rarely
go past ~230 characters, so the lengths around the 256-wchar stack buffer
(255/256) and past MAX_PATH are not covered.  This wrapper creates a chain
of nested directories under --root (default: the temp dir), takes one
directory per requested length, and then runs bench_getcwd.main() unchanged
(same timing driver, same min-of-rounds interleaving) on those directories.
The tree is removed at exit.

    PYTHON bench_getcwd_mkdirs.py [--root DIR] [bench_getcwd.py options] \
        NAME=PYTHON ...

Lengths past MAX_PATH need long path support on Windows.
"""
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench_getcwd  # noqa: E402

if bench_getcwd.WINDOWS:
    bench_getcwd.DEFAULT_LENGTHS = [16, 64, 128, 192, 240, 254, 255, 256,
                                    257, 300, 1000]


def make_dirs(base, targets):
    """Create nested directories so that each target length exists.  Each
    target gets its own chain from base; chains share their common prefix."""
    result = {}
    base = os.path.realpath(base)
    for t in sorted(targets):
        path = base
        n = bench_getcwd.cwd_len(path)
        if t < n + 2:
            continue
        while n < t:
            r = t - n            # need a separator plus a name of r - 1
            k = min(200, r - 1)
            if r - (k + 1) == 1:  # don't leave a remainder of 1
                k -= 1
            path = os.path.join(path, "d" * k)
            os.makedirs(path, exist_ok=True)
            n = bench_getcwd.cwd_len(path)
        result[t] = path
    return result


def run_timeit(python, cwd, stmt):
    """Like bench_getcwd.run_timeit(), but the child changes to `cwd` itself:
    on Windows, CreateProcess() refuses a current directory of MAX_PATH
    (260) characters or more, even with long path support."""
    driver = ("import os as _os, sys as _sys\n"
              "_os.chdir(_sys.argv.pop(2))\n" + bench_getcwd.DRIVER)
    out = subprocess.run([python, "-c", driver, stmt, cwd],
                         capture_output=True, text=True)
    if out.returncode:
        sys.exit(f"{python} failed in {cwd!r}:\n{out.stderr}")
    return float(out.stdout)


def main():
    root = None
    argv = sys.argv[1:]
    if "--root" in argv:
        i = argv.index("--root")
        root = argv[i + 1]
        del argv[i:i + 2]
    tmp = tempfile.mkdtemp(prefix="g", dir=root)  # keep the prefix short
    try:
        def discover(targets, budget=None):
            made = make_dirs(tmp, targets)
            result = {}
            old = os.getcwd()
            try:
                for t, path in made.items():
                    os.chdir(path)
                    real = os.getcwd()
                    result[t] = (bench_getcwd.cwd_len(real), real)
            finally:
                os.chdir(old)
            return result

        bench_getcwd.discover = discover
        bench_getcwd.run_timeit = run_timeit
        sys.argv[1:] = argv
        bench_getcwd.main()
    finally:
        shutil.rmtree(tmp)


if __name__ == "__main__":
    main()
