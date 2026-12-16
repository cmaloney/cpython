# gh-162441 getcwd: cross-platform validation runbook

Experimental scaffolding for https://github.com/python/cpython/issues/162441.
Not for upstream: this directory is dropped before the PR.

- Base (upstream before the fix): `60d0167bd7c`
- Fix: the commit right after it on this branch
  ("gh-162441: Fix getcwd() edge cases in os.getcwd() and the runtime")
- This directory: the commit after that

Scripts run under any Python >= 3.8, or the build under test.

- `bench_getcwd.py`: times `os.getcwd()`, `os.getcwdb()` and `os.chdir('.')`
  at many cwd lengths. **It creates no directories**; it finds existing ones.
  Builds take turns each round, and the minimum across rounds is reported.
  `--list` shows the directories it picked.
- `validate_getcwd.py`: checks behavior and exits 1 on any FAIL. It creates
  and removes directories under the temp dir. Checks:
  - `boundary`: exact results just around the stack buffer size
  - `deep`: correctness and time for a very deep cwd
  - `deleted`: a removed cwd (POSIX only)
  - `race`: getcwd() while another thread switches directories
  - `chdir-env`: the Windows `=X:` environment variable

The stack buffer is `MAXPATHLEN`: 1024 on macOS, 4096 on Linux, and 256
wchar on Windows. A path at or past that length takes the heap path.

## 1. Builds

You need three builds: base and fix as release builds for perf, and the fix
as a debug build for tests.

Linux:

```sh
git worktree add --detach ../gc-base 60d0167bd7c
git worktree add --detach ../gc-new  exp/gh-162441-getcwd
git worktree add --detach ../gc-dbg  exp/gh-162441-getcwd
(cd ../gc-base && ./configure -q && make -j"$(nproc)" -s)
(cd ../gc-new  && ./configure -q && make -j"$(nproc)" -s)
(cd ../gc-dbg  && ./configure -q --with-pydebug && make -j"$(nproc)" -s)
# binaries: ../gc-*/python
```

Windows (cmd, from the checkout; `^` is an escape character in cmd, so
don't use `branch^`):

```bat
git worktree add --detach ..\gc-base 60d0167bd7c
git worktree add --detach ..\gc-new  exp/gh-162441-getcwd
pushd ..\gc-base && PCbuild\build.bat -p x64 -e && popd
pushd ..\gc-new  && PCbuild\build.bat -p x64 -e && PCbuild\build.bat -p x64 -d -e && popd
rem release: ..\gc-*\PCbuild\amd64\python.exe   debug: ..\gc-new\PCbuild\amd64\python_d.exe
```

**Long paths on Windows.** The checks past 260 characters, and
`test_cmd_line_script.test_dash_m_long_cwd`, need long path support. Set
`HKLM\SYSTEM\CurrentControlSet\Control\FileSystem\LongPathsEnabled` to the
DWORD value 1. Without it those cases SKIP. Record which setting you ran
with, and run both ways if you can.

## 2. Tests (fix, debug build)

```sh
PY -m test test_os test_cmd_line_script test_embed test_import \
           test_posixpath test_ntpath test_genericpath test_site \
           test_pathlib test_shutil test_tempfile test_runpy test_cmd_line -j0
PY -m test test_os test_cmd_line_script -R 3:3 -m '*getcwd*' -m '*chdir*' -m '*dash_m*'
PY -m test test_os -v -m 'test_getcwd*'   # must say "ok", not "skipped"
```

`PY` is the debug binary, or `python.bat -d` in `gc-new` on Windows.

## 3. Behavior (base and fix, release builds)

```sh
BASE exp-gh-162441/validate_getcwd.py > exp-gh-162441/results/<os>-validate-base.txt
NEW  exp-gh-162441/validate_getcwd.py > exp-gh-162441/results/<os>-validate-new.txt
```

Expected results for the fix:

- Every check PASSes. SKIPs are fine when they come from platform limits.
- `boundary`: exact matches from MAXPATHLEN-2 to MAXPATHLEN+1, and at 2x.
  Linux may answer ENAMETOOLONG past 4096; the script reports that as OK,
  which is what the test suite allows too.
- `deep`: on macOS, 100 KB takes ~11 s on base and ~0.5 s on the fix. On
  Linux, ENAMETOOLONG is fine. On Windows, 30000 characters needs long paths.
- `race`: on Windows, base may FAIL (that's the read-past-buffer bug); the fix
  must PASS. On POSIX, libc can raise ENOENT while walking up past PATH_MAX;
  the script counts that as a note, not a failure.

## 4. Perf (release builds, quiet machine)

```sh
python exp-gh-162441/bench_getcwd.py --list
python exp-gh-162441/bench_getcwd.py --rounds 5 base=BASE new=NEW \
    | tee exp-gh-162441/results/<os>-bench.txt
```

Default lengths:

- POSIX: 1 to 1000, as far as existing directories go.
- Windows: 3 to 300, including 255 and 256 on either side of the stack buffer.

Funcs: `getcwd`, `getcwdb`, `chdir`. On Windows `chdir` goes through
`win32_wchdir()` and `_Py_wgetcwd()`; on POSIX it's just a control.

A full run with two builds takes about 15-25 minutes. Use `--lengths`,
`--funcs` and `--rounds` to trim it. Check the load first, since min-of-rounds
only tolerates load that comes and goes. On Windows, close heavy apps.

**What would be a regression:** the fix slower than base at short lengths,
beyond noise (about ±1% of the per-call time). On Windows, lengths of 256 or
more take the fallback (`GetCurrentDirectoryW()` twice, as base also does).

## macOS results (Apple Silicon, release -O3) in `results/`

macOS `getcwd()` itself takes 4-14 µs, and the cost grows with depth.
Python's buffer handling is under 150 ns of that. Results by version:

| File | Versions compared | Result |
|---|---|---|
| `macos-1`, `macos-2` | base, 4 KiB heap start, 1 KiB | `getcwd()` within noise; `getcwdb()` +30..95 ns |
| `macos-3` | adds a 256 B start | 2x slower past 255 bytes: libc walks the whole tree, then fails with ERANGE, then the retry walks again |
| `macos-4` | the current commit, stack first | `getcwd()`/`getcwdb()` 24-134 ns faster than base (no allocation), except `getcwdb()` at 16 bytes (+23 ns, noise); `chdir` flat |
