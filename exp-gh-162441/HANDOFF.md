# Handoff: validate gh-162441 (getcwd) on Linux / Windows

Issue: https://github.com/python/cpython/issues/162441
Branch: `exp/gh-162441-getcwd` on https://github.com/cmaloney/cpython

## The patch

There is one fix commit: "gh-162441: Fix getcwd() edge cases in os.getcwd()
and the runtime". Its message is the future PR description, so read it first.
In short:

- **POSIX `os.getcwd()`/`os.getcwdb()`** (`Modules/posixmodule.c`,
  `posix_getcwd()`): try `getcwd()` with a `MAXPATHLEN` stack buffer first.
  On ERANGE, use a heap buffer of twice the size and keep doubling it, up to
  1 MiB. Past that, raise the ERANGE as OSError instead of growing until
  MemoryError (the illumos bug). Doubling also fixes quadratic time on macOS
  for very deep paths.
- **Windows `os.getcwd()`**: try a 256-wchar stack buffer first, then fall
  back to `_Py_wgetcwd()`.
- **Windows `_Py_wgetcwd()`** (`Python/fileutils.c`): stack buffer first,
  then a loop that retries `GetCurrentDirectoryW()` with the size it asks for.
  This fixes a race that read past the end of the buffer when another thread
  changed to a longer directory between two calls. The function now returns
  memory allocated with `PyMem_RawMalloc`, so callers changed:
  - `win32_wchdir()`, which `os.chdir()` uses
  - `_Py_abspath()`
  - `_PyPathConfig_ComputeSysPath0()`, which makes `python -m` put a cwd
    longer than MAX_PATH in `sys.path[0]`
  - `_PyModule_IsPossiblyShadowing()`
- **Tests:**
  - `test_posix.test_getcwd_long_pathnames` used to never run, because of an
    indentation bug. It now runs.
  - New, Windows-only: `test_cmd_line_script.test_dash_m_long_cwd`.

What's already done on macOS (Apple Silicon):

- Tests pass, including `-R 3:3` refleak runs.
- `validate_getcwd.py` passes on base and on the fix.
- Perf: the fix is 24-134 ns faster than base. See `README.md` and `results/`.

**This patch has never been compiled on Windows or Linux.** The Windows code
paths are completely untested, so expect to fix build errors first.

## Your job, on this machine

Follow `exp-gh-162441/README.md` sections 1-4:

1. **Build** base (`60d0167bd7c`) and the fix as release builds, and the fix
   as a debug build. If the fix doesn't compile, or MSVC warns about the
   changed code, fix it (see "Iterating").
2. **Tests** on the debug build. They must pass, with no refleaks.
   - Windows: run with long path support on, and off if you can.
     `test_dash_m_long_cwd` must PASS with it on.
   - Linux: `test_getcwd_long_pathnames` must run, not skip.
3. **Behavior:** run `validate_getcwd.py` on base and on the fix.
   - The fix must have no FAIL.
   - Windows `race`: base failing is evidence for the bug. Keep that output.
   - Windows `chdir-env`: checks the `=C:` variable after `os.chdir()`.
4. **Perf:** run `bench_getcwd.py` with base and the fix on a quiet machine.
   - Windows: look closely at lengths 255/256, on either side of the stack
     buffer, and at `chdir`.
   - Linux: `getcwd()` is a cheap syscall there (unlike macOS's 4 µs), so
     buffer-handling costs show up more. That makes it the platform most
     likely to show a regression.
   - A regression means the fix is slower than base beyond about ±1%,
     consistently across rerun rounds.

Record the machine details in your report: OS version, CPU, compiler and
version, release or PGO build, and the LongPathsEnabled setting.

## Iterating

- **Don't touch `gh-162441-getcwd-erange`**; that's the PR branch. Don't
  open a PR or comment on GitHub.
- **Work on your own branch:** `exp/gh-162441-getcwd-linux` or
  `exp/gh-162441-getcwd-windows`, started from `exp/gh-162441-getcwd`.
- **Commits:**
  - Put each code change in its own **new commit** on top. Don't amend,
    rebase or force-push; Cody folds them in later.
  - The subject says what and why, e.g. "Windows: fix C4267 in
    posix_getcwd()". If perf drove the change, put before/after numbers in
    the body.
  - Commit results to `exp-gh-162441/results/<os>-*.txt` (`linux-*`,
    `windows-*`). Keep any local paths with your username out of them.
- **Push only to your own `exp/...-<os>` branch on `personal`**
  (https://github.com/cmaloney/cpython).
- **If you change the C code:** rebuild both build types and rerun sections
  2-4. A change for one OS must not break the other paths:
  - Keep `#ifdef MS_WINDOWS` / POSIX separation.
  - Don't change shared code without noting it in your report.
- **Ground rules for the code:**
  - Don't change behavior (exceptions, errno, results) beyond what the fix
    commit message describes.
  - Prefer the generic shape (stack first, then heap) over
    platform-specific fast paths.
- **Benchmarking under load:** if load is high or numbers jump around, wait
  and rerun. Report the minimum across rounds, not single runs.
- **If you're stuck** (a design question, or a regression you can't explain),
  stop and write it up rather than redesigning.

## Report back

Commit `exp-gh-162441/results/<os>-REPORT.md` to your branch:

1. Machine details: OS version, CPU, compiler, build type, LongPathsEnabled.
2. Build: did it compile cleanly? Paste any warnings in the changed code.
3. Tests: pass/fail, refleaks, and any skips that matter.
4. Behavior: the validate summary lines for base and the fix, plus anything
   different from the expected results in the README.
5. Perf: the bench table (fix vs base) and a one-line verdict.
6. Commits you added: subject and reason for each, with numbers if
   perf-driven.
7. Open questions for Cody.
