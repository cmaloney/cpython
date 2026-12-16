"""Check os.getcwd(), os.getcwdb() and os.chdir() behavior for gh-162441,
on Linux, macOS and Windows.  Run it with the build under test:

    PYTHON validate_getcwd.py [--deep N] [--race-seconds S]

Unlike bench_getcwd.py this creates directories (in a temporary directory,
removed at exit), since paths past PATH_MAX / MAX_PATH do not otherwise
exist.  It checks:

  boundary  exact results at lengths around posix_getcwd()'s stack buffer
            (MAXPATHLEN: 1024 macOS, 4096 Linux, 256 Windows), where it
            switches to the heap buffer
  deep      correctness and time for a very deep working directory (base
            was quadratic on macOS: ~9 s for 100 KB)
  deleted   POSIX: a removed working directory raises OSError, through the
            stack path and through the heap path
  race      one thread switches between a short and a long directory while
            others call getcwd(); every result must be one of the two
            (Windows: the race that read past the buffer)
  chdir-env Windows: os.chdir() sets the per-drive "=X:" variable

Exit status is 1 if any check FAILs.  SKIPs are platform limits (e.g.
Windows without long path support), not failures.
"""
import argparse
import errno
import os
import sys
import tempfile
import threading
import time

WINDOWS = sys.platform == "win32"
NAME = 200  # length of a path component (NAME_MAX is 255 nearly everywhere)

results = []


def report(status, check, detail=""):
    results.append(status)
    print(f"{status:5} {check:28} {detail}", flush=True)


def cwd_len(path):
    return len(path) if WINDOWS else len(os.fsencode(path))


def stack_size():
    """Size of posix_getcwd()'s stack buffer (MAXPATHLEN)."""
    if WINDOWS:
        return 256
    try:
        return os.pathconf("/", "PC_PATH_MAX")
    except (OSError, ValueError, AttributeError):
        return 1024 if sys.platform == "darwin" else 4096


def same(a, b):
    if WINDOWS:
        return os.path.normcase(a) == os.path.normcase(b)
    return a == b


class Chain:
    """A chain of nested directories built with relative mkdir()/chdir(),
    so that no path argument is long; the process cwd is its deepest one."""

    def __init__(self, base):
        os.chdir(base)
        self.expected = os.getcwd()
        self.names = []

    def grow_to(self, length):
        """Grow (or shrink) so that getcwd() is exactly `length` long."""
        # A component adds at least 2 ("/x"): back off until it fits.
        while self.names and 0 != length - cwd_len(self.expected) < 2:
            self.pop()
        while True:
            r = length - cwd_len(self.expected)
            if r == 0:
                return
            if r < 2:
                raise ValueError(f"cannot reach length {length} exactly")
            k = min(NAME, r - 1)
            if r - (k + 1) == 1:  # don't leave a remainder of 1
                k -= 1
            name = "d" * k
            os.mkdir(name)
            os.chdir(name)
            self.names.append(name)
            self.expected = os.path.join(self.expected, name)

    def pop(self):
        name = self.names.pop()
        os.chdir("..")
        os.rmdir(name)
        self.expected = os.path.dirname(self.expected)

    def unwind(self):
        while self.names:
            self.pop()


def check_cwd(label, expected):
    try:
        cwd = os.getcwd()
        cwdb = os.getcwdb()
    except OSError as exc:
        ok = exc.errno in (errno.ENAMETOOLONG, errno.ERANGE)
        report("OK" if ok else "FAIL", label,
               f"{type(exc).__name__}: {exc.strerror} (errno "
               f"{errno.errorcode.get(exc.errno, exc.errno)}); refusing a "
               f"long cwd is allowed" if ok else repr(exc))
        return False
    except MemoryError:
        report("FAIL", label, "MemoryError")
        return False
    if not same(cwd, expected):
        report("FAIL", label, f"getcwd() = {cwd[:60]!r}... len {len(cwd)}")
        return False
    if cwdb != os.fsencode(cwd):
        report("FAIL", label, "getcwdb() != fsencode(getcwd())")
        return False
    report("PASS", label, f"len {cwd_len(cwd)}")
    return True


def check_boundaries(tmp):
    s = stack_size()
    lengths = [s - 2, s - 1, s, s + 1, 2 * s - 1, 2 * s, 2 * s + 1, 5000]
    if WINDOWS:
        lengths += [259, 260, 261]
    lengths = sorted(set(lengths))
    chain = Chain(tmp)
    try:
        for length in lengths:
            label = f"boundary {length} (buf {s})"
            if length < cwd_len(chain.expected):
                report("SKIP", label, "temp dir is already longer")
                continue
            try:
                chain.grow_to(length)
            except OSError as exc:
                report("SKIP", label, f"cannot create: {exc}")
                break
            check_cwd(label, chain.expected)
    finally:
        chain.unwind()


def check_deep(tmp, length):
    chain = Chain(tmp)
    label = f"deep {length}"
    try:
        try:
            chain.grow_to(length)
        except OSError as exc:
            report("SKIP", label, f"cannot create: {exc}")
            return
        t0 = time.perf_counter()
        ok = check_cwd(label, chain.expected)
        dt = time.perf_counter() - t0
        if ok:
            t0 = time.perf_counter()
            os.getcwdb()
            print(f"      {'deep getcwdb() time':28} {time.perf_counter() - t0:.3f} s "
                  f"(getcwd+getcwdb {dt:.3f} s)")
    finally:
        chain.unwind()


def check_deleted(tmp):
    if WINDOWS:
        report("SKIP", "deleted", "Windows cannot remove the cwd")
        return
    for label, length in [("deleted (stack path)", None),
                          ("deleted (heap path)", stack_size() + 100)]:
        chain = Chain(tmp)
        try:
            if length is not None:
                chain.grow_to(length)
            name = "victim"
            os.mkdir(name)
            os.chdir(name)
            parent = os.open("..", os.O_RDONLY)
            try:
                os.rmdir(name, dir_fd=parent)
                try:
                    cwd = os.getcwd()
                except FileNotFoundError:
                    report("PASS", label, "FileNotFoundError")
                except OSError as exc:
                    report("PASS", label, f"{type(exc).__name__} "
                           f"{errno.errorcode.get(exc.errno, exc.errno)}")
                except MemoryError:
                    report("FAIL", label, "MemoryError")
                else:
                    report("FAIL", label, f"no error: {cwd[:60]!r}")
            finally:
                os.fchdir(parent)
                os.close(parent)
        except OSError as exc:
            report("SKIP", label, f"cannot set up: {exc}")
        finally:
            chain.unwind()


def check_race(tmp, seconds):
    s = stack_size()
    short = os.path.realpath(tmp)
    chain = Chain(tmp)
    try:
        try:
            chain.grow_to(s + 50)
        except OSError as exc:
            report("SKIP", "race", f"cannot create long dir: {exc}")
            return
        long_ = chain.expected
        # An absolute (or relative) path to long_ can be too long for
        # chdir() on POSIX, so switch with fchdir() there.  Windows takes
        # long paths when long path support is enabled.
        if WINDOWS:
            short_target, long_target = short, long_
        else:
            short_target = os.open(short, os.O_RDONLY)
            long_target = os.open(".", os.O_RDONLY)
        stop = threading.Event()
        bad = []
        errors = []
        calls = [0]

        def switcher():
            while not stop.is_set():
                try:
                    os.chdir(short_target)
                    os.chdir(long_target)
                except OSError as exc:
                    bad.append(f"chdir: {exc}")
                    stop.set()

        def reader():
            n = 0
            while not stop.is_set():
                try:
                    cwd = os.getcwd()
                except OSError as exc:
                    errors.append(f"getcwd: {exc!r}")
                    continue
                if not (same(cwd, short) or same(cwd, long_)):
                    bad.append(f"{cwd[:60]!r}... len {len(cwd)}")
                n += 1
            calls[0] += n

        threads = [threading.Thread(target=switcher)]
        threads += [threading.Thread(target=reader) for _ in range(3)]
        for t in threads:
            t.start()
        time.sleep(seconds)
        stop.set()
        for t in threads:
            t.join()
        os.chdir(long_target)  # back to the end of the chain for unwind()
        if not WINDOWS:
            os.close(short_target)
            os.close(long_target)
        label = f"race (short {cwd_len(short)}/long {cwd_len(long_)})"
        # POSIX: past PATH_MAX, libc getcwd() can walk up ".." in user
        # space (macOS), so a concurrent chdir() makes it fail (ENOENT).
        # That's libc, not Python: only wrong values fail there.  Windows'
        # GetCurrentDirectoryW() is atomic, so any error fails.
        if WINDOWS:
            bad += errors
        if bad:
            report("FAIL", label, f"{len(bad)} bad of {calls[0]}: {bad[0]}")
        else:
            note = (f"; {len(errors)} OSError from libc, e.g. {errors[0]}"
                    if errors else "")
            report("PASS", label, f"{calls[0]} getcwd() calls{note}")
    finally:
        chain.unwind()


def check_chdir_env(tmp):
    if not WINDOWS:
        return
    import ctypes
    get = ctypes.windll.kernel32.GetEnvironmentVariableW
    chain = Chain(tmp)
    try:
        for length in (100, 300):
            label = f"chdir-env {length}"
            try:
                chain.grow_to(length)
            except OSError as exc:
                report("SKIP", label, f"cannot create: {exc}")
                return
            # os.chdir() (win32_wchdir) sets "=X:" from the new cwd
            os.chdir(".")
            var = "=" + chain.expected[0] + ":"
            buf = ctypes.create_unicode_buffer(40000)
            n = get(var, buf, len(buf))
            if n and same(buf.value, chain.expected):
                report("PASS", label, f"{var} len {n}")
            else:
                report("FAIL", label, f"{var} = {buf.value[:60]!r} (n={n})")
    finally:
        chain.unwind()


def main():
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--deep", type=int,
                    default=30000 if WINDOWS else 100_000,
                    help="length of the deep working directory")
    ap.add_argument("--race-seconds", type=float, default=3.0)
    args = ap.parse_args()

    print(sys.version)
    print(f"platform {sys.platform}, stack buffer {stack_size()}")
    old = os.getcwd()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = os.path.realpath(tmp)
        try:
            for check in (check_boundaries, check_deleted, check_chdir_env):
                os.chdir(tmp)
                check(tmp)
            os.chdir(tmp)
            check_race(tmp, args.race_seconds)
            os.chdir(tmp)
            check_deep(tmp, args.deep)
        finally:
            os.chdir(old)
    failed = results.count("FAIL")
    print(f"\n{results.count('PASS')} passed, {failed} failed, "
          f"{results.count('SKIP')} skipped")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
