# gh-162441 getcwd: Windows report

Branch `exp/gh-162441-getcwd-windows`, from `exp/gh-162441-getcwd` (41af2f0dc94).
No change to the C code or the tests: the fix commit (7cd66dae3b5) was
measured as is.

**Summary**

- It compiles cleanly with MSVC. It fixes the race: base returns wrong
  strings, and has crashed. Tests pass, with no refleaks, except the new
  `test_dash_m_long_cwd`, which cannot work on Windows as written: Windows
  cannot start a process whose current directory is MAX_PATH or longer.
- Perf: no regression below 256 characters that the patch causes. There
  is a real regression at 256 and longer (+35..47%), and a small one in
  `os.chdir()` (+1..4% at 257 and shorter).

## 1. Machine

| | |
|---|---|
| OS | Windows 11 Pro 10.0.26300 |
| CPU | Intel N150 (4 cores / 4 threads, no SMT), 12 GB RAM, power plan Balanced |
| Compiler | MSVC 14.44.35207 (v143, `MSC v.1944`), VS Build Tools 17.14 |
| Builds | release `build.bat -p x64 -e` (base and fix), debug `-d` (fix), and as an extra layout control, PGO `--pgo` (base and fix) |
| LongPathsEnabled | 1. Not run with 0: the shell was not elevated (see open questions) |
| Disks | Source trees and builds on a Dev Drive (ReFS, `D:`). `%TEMP%` (validate, race) and the stock bench directories are on `C:` (NTFS). |

Benchmarks were pinned to CPU 3 (`start /affinity 8`; children inherit it),
and nothing else heavy ran during them.

## 2. Build

- All five builds compiled with no errors. There are no warnings in the
  changed code.
- The only warnings: `Modules\expat\xmlparse.c(9540)` C4267, in pyexpat and
  _elementtree, plus one in `_zoneinfo` in the PGO builds. Base gives
  exactly the same ones.
- Every `_Py_wgetcwd()` caller is in code built on Windows (posixmodule,
  moduleobject, fileutils, pathconfig), so the new signature is checked
  here.
- `sys.version` says `-dirty` because the build rewrites generated files
  with CRLF. `git crlf-refresh` clears them; there are no content changes.

## 3. Tests (fix, debug build, LongPathsEnabled=1)

Full log: `windows-tests.txt`.

**README test list, `-j0`: 12 OK, 3 failed.**

| Test | Cause | On base? |
|---|---|---|
| `test_os.test_device_encoding` | environment: the session has no console | fails on base too (release build) |
| `test_shutil` `TestWhich{,Bytes}.test_environ_path_cwd` | environment: `NoDefaultCurrentDirectoryInExePath=1` is set in this session | fails on base too |
| `test_cmd_line_script.test_dash_m_long_cwd` (new) | `CreateProcess()` fails with WinError 87 before the child runs | not a patch bug: see below |

**Why `test_dash_m_long_cwd` cannot pass.** Windows refuses to start a
process whose current directory is MAX_PATH (260) characters or longer,
even with LongPathsEnabled=1. That happens whatever the build and whatever
the child program (`cmd.exe` too):

- an explicit `cwd=`, with or without a `\\?\` prefix, gives
  ERROR_DIRECTORY (267);
- an inherited one gives ERROR_INVALID_PARAMETER (87).

See `windows-syspath0.txt`.

**The C change itself works.** `windows-syspath0.txt` also has an
in-process check. It calls `_PyPathConfig_ComputeSysPath0()` with `-m` and
a 350-character cwd, through `PySys_SetArgvEx(updatepath=1)` via ctypes.
Base leaves `sys.path` unchanged; the fix inserts the 350-character cwd as
`sys.path[0]`.

**Refleaks: none.**

- `test_os` `-R 3:3 -m '*getcwd*' -m '*chdir*'` passed.
  `test_getcwd_long_path` goes to 2000 characters, so the heap path of
  `posix_getcwd()` and `_Py_wgetcwd()` is covered.
- `test_cmd_line_script` `-R 3:3 -m '*dash_m*'`, rerun without
  `test_dash_m_long_cwd`, passed with no leaks.

**`-m 'test_getcwd*' -v`.** `test_getcwd`, `test_getcwd_long_path` (2000)
and `test_getcwdb` are ok, and `test_posix.test_getcwd_long_pathnames` is
ok, not skipped.

**Not investigated.** The `-j0` run printed
`minkernel\crts\ucrt\src\appcrt\lowio\write.cpp(51) : Assertion failed:
(_osfile(fh) & FOPEN)` once, from a worker. It's debug CRT output, and the
run continued. I have no base debug build to compare against.

## 4. Behavior

`windows-validate-{base,new}.txt` (release builds):

```
base: 15 passed, 0 failed, 1 skipped
new:  15 passed, 0 failed, 1 skipped
```

- The skip is `deleted`: Windows cannot remove the current directory.
- `boundary` 254-257, 259-261, 511-513 and 5000 are exact; `chdir-env` 100 and 300
  PASS; `deep 30000` PASS.

**Different from the README:** base PASSes `race` here. Its switcher
alternates between 47 and 306 characters. Base only makes its second
`GetCurrentDirectoryW()` call after the first one saw the 306-character
directory, so the second call sees the same or a shorter one, and the bug
never triggers.

`race_long_windows.py` (new) alternates between 300 and 3000 characters
(`windows-race-long-{base,new}.txt`):

- **Base:** FAIL in all 11 recorded runs, each with 600-800 wrong
  3001-character results out of ~1M calls. That's the length GetCurrentDirectoryW()
  asks for, used on a 301-element buffer, so it reads past the end. In
  earlier, unrecorded runs, 2 of 6 ended in an access violation
  (0xC0000005) in a reader thread inside `os.getcwd()`; faulthandler showed
  the trace.
- **Fix:** PASS in 3 of 3 runs, ~450-510k calls each, no wrong result.

## 5. Perf

All tables are in ns per call, min of 5 rounds. Full output:
`windows-bench-{release,pgo}-{stock,exact}.txt`. "stock" is
`bench_getcwd.py` on existing directories on C:, which only reach 227
characters. "exact" is `bench_getcwd_mkdirs.py`, with directories at
exact lengths on D:.

### Release builds: the deltas are mostly code layout

In the release builds, getcwd/getcwdb are slower on the fix by ~1.1 ns per
character. At 227 characters that's +251 ns (+41%).

The patch does not cause this:

- **Same code.** The disassembly of the short path of `posix_getcwd()` is
  the same work in both builds: one `GetCurrentDirectoryW()` into the
  stack buffer, then `PyUnicode_FromWideChar(wbuf, len)`. The code of
  `PyUnicode_FromWideChar` is byte-for-byte identical.
- **Moved code.** That code moved by 0xD0 bytes. The inner loop of
  `find_maxchar_surrogates` is 32-byte aligned in base and not in the fix.
  The N150 (Gracemont) has no µop cache.
- **Same delta on untouched APIs.** `windows-micro-control.txt` times APIs
  the patch does not touch, in the same 181-character cwd. They are slower
  by the same amount:

| 181 chars | release base | release new | delta | PGO base | PGO new | delta |
|---|---|---|---|---|---|---|
| `os.getcwd()` | 531 | 712 | **+181** | 450 | 487 | **+37** |
| `nt._getfullpathname('.')` (untouched) | 1268 | 1445 | **+177** | 1179 | 1213 | **+34** |
| `nt._getfullpathname(w)` (untouched) | 1360 | 1570 | **+210** | 1316 | 1350 | **+34** |

So I built base and the fix with PGO as well. PGO is what ships, and it
re-lays out the hot code. The verdict uses the PGO numbers.

### PGO builds (the verdict)

Exact lengths, on D: (`windows-bench-pgo-exact.txt`):

```
func       len      base       new       dnew
getcwd      64     329.6     321.8      -7.8
getcwd     128     414.1     429.6     +15.4
getcwd     192     477.5     513.6     +36.1
getcwd     240     542.3     586.5     +44.2
getcwd     254     542.3     608.9     +66.5
getcwd     255     557.6     611.3     +53.7
getcwd     256     689.0     933.1    +244.1
getcwd     257     692.0     932.8    +240.8
getcwd     300     736.1    1016.1    +280.0
getcwd    1000    1635.3    2397.2    +762.0
getcwdb     64     383.5     382.8      -0.7
getcwdb    128     445.4     469.2     +23.8
getcwdb    192     527.9     567.2     +39.3
getcwdb    240     582.4     633.0     +50.7
getcwdb    254     588.4     645.2     +56.8
getcwdb    255     593.8     660.6     +66.8
getcwdb    256     735.0     958.4    +223.4
getcwdb    257     739.4     985.4    +246.0
getcwdb    300     794.7    1068.5    +273.9
getcwdb   1000    1780.6    2521.7    +741.1
chdir       64   19782.3   20639.0    +856.7
chdir      128   21144.6   21550.9    +406.3
chdir      192   21661.3   21831.7    +170.3
chdir      240   21986.3   22378.7    +392.4
chdir      254   21456.5   21749.9    +293.3
chdir      255   21468.6   21842.5    +373.9
chdir      256   21536.4   21822.6    +286.2
chdir      257   21481.9   21851.0    +369.0
chdir      300   23065.6   22991.2     -74.4
chdir     1000   29713.5   29670.8     -42.7
```

Stock directories, on C: (`windows-bench-pgo-stock.txt`):

```
func       len      base       new       dnew
getcwd       3     253.9     248.7      -5.2
getcwd      17     278.8     263.1     -15.7
getcwd      32     292.4     288.9      -3.5
getcwd      64     332.3     326.1      -6.3
getcwd      96     358.2     374.1     +15.9
getcwd     128     409.0     431.0     +22.0
getcwd     192     480.2     532.5     +52.2
getcwd     227     501.9     571.0     +69.2
getcwdb      3     298.7     294.8      -3.9
getcwdb     17     319.3     309.1     -10.2
getcwdb     32     338.3     334.2      -4.1
getcwdb     64     377.2     383.8      +6.6
getcwdb     96     405.4     418.2     +12.8
getcwdb    128     451.7     475.6     +23.9
getcwdb    192     529.4     547.7     +18.4
getcwdb    227     563.2     604.0     +40.8
chdir        3   58065.5   58594.5    +529.1
chdir       17   58754.8   59606.6    +851.8
chdir       32   59982.7   60170.0    +769.1
chdir       64   59843.4   60579.1    +735.7
chdir       96   60591.4   61280.0    +688.5
chdir      128   62349.0   62999.3    +650.3
chdir      192   63519.4   64066.8    +547.4
chdir      227   63585.4   64549.4    +964.0
```

`os.chdir()` costs ~20 µs on the Dev Drive and ~60 µs on C:, so the
filesystem dominates it.

### Verdict

**Shorter than 256:** no regression from the patch. It's within noise up
to 64 characters. The +15..69 ns at 96-255 matches, in size, the slowdown
of APIs the patch does not touch (+34 ns at 181). That is layout, not the
patch.

**256 and longer** (the fallback path): **a regression from the patch**,
+35% at 256 and +47% at 1000. The step from 255 to 256 is +131 ns on base
and +322 ns on the fix. The patch adds two costs there:

1. A third `GetCurrentDirectoryW()` call. `posix_getcwd()` tries its
   256-wchar stack buffer, then `_Py_wgetcwd()` tries its own 256-wchar
   stack buffer again before it allocates. Base made 2 calls. (The README
   says "twice, as base also does"; it is 3 now.)
2. A `wcslen()` over the result. `_Py_wgetcwd()` does not return the
   length, so `posix_getcwd()` uses `PyUnicode_FromWideChar(cwd, -1)`.
   This is the cost that grows with length: +762 ns at 1000.

In absolute terms it's +0.24 µs at 256 and +0.76 µs at 1000, for paths
past 255 characters, which are rare. See open question 2.

**`os.chdir()`:** a small regression. It's +0.7..1.5% on C: and +0.8..4.3%
on D: at 257 and shorter, in all four tables, and neutral at 300 and
1000. That fits the extra allocation and copy: base filled a MAX_PATH stack
buffer in `win32_wchdir()`; the fix always gets a heap copy from
`_Py_wgetcwd()`. It's at the edge of the ~1% bar. See open question 3.

## 6. Commits added

| Commit | Subject | Reason |
|---|---|---|
| 15a7d016a5b | EXP: gh-162441 Windows race check with both directories past the stack buffer | `validate_getcwd.py`'s race cannot catch the base bug on Windows (section 4). `race_long_windows.py` can. |
| f3aa8b457cb | EXP: gh-162441 bench_getcwd_mkdirs: chdir in the child past MAX_PATH | `CreateProcess()` refuses a cwd of 260 or more, so the child changes directory itself before timing. |
| (this one) | EXP: gh-162441 Windows results and report | Results files and this report. |

Two errors in 15a7d016a5b, left as is because of the no-amend rule:

- It also adds `bench_getcwd_mkdirs.py`, by mistake (a stray `git add`).
  The bench wrapper creates exact-length directories so 255/256 can be
  measured; f3aa8b457cb's message says so.
- It says the access violation came "in 2 of 5 runs". It was 2 of 6 early
  runs, and 0 of the 11 recorded in `windows-race-long-base.txt`.

No C or test code was changed. Nothing shared with POSIX was touched.

## 7. Open questions for Cody

1. **`test_dash_m_long_cwd` can't work as a subprocess test on Windows**,
   since `CreateProcess()` won't start a child in a cwd of MAX_PATH or
   longer. Options:
   - test through `_testembed`, changing directory before
     `Py_InitializeFromConfig()`;
   - test in-process through `PySys_SetArgvEx(updatepath=1)` (deprecated,
     but it is what `windows-syspath0.txt` does);
   - drop the test.

   This also limits who sees the change. Only an embedder, or a process
   whose cwd got long before startup by some other route, can start with
   such a cwd. Should the NEWS entry and commit message still say
   "`python -m` now puts a current directory longer than MAX_PATH in
   sys.path[0]"?
2. **Cost of the fallback at 256 and longer** (+35..47%). Do you want it
   back to base's level? Both fixes change `_Py_wgetcwd()`'s interface:
   - have `_Py_wgetcwd()` also return the length, so there's no `wcslen()`;
   - and/or let `posix_getcwd()` skip `_Py_wgetcwd()`'s stack attempt
     (for example a size hint, or a Windows-only helper that starts from
     a given size).

   Or accept it, since those paths are rare.
3. **`os.chdir()` +1..4% at 257 and shorter.** `win32_wchdir()` could fill
   a MAX_PATH stack buffer first and call `_Py_wgetcwd()` only when that's
   too small. That's the same "stack first" shape, and it stays race-safe,
   but your commit message describes `win32_wchdir()` as just using
   `_Py_wgetcwd()`. Not done here: your call, and the gain is near the
   noise.
4. **`validate_getcwd.py` race on Windows.** Should it use two lengths both
   past 256, like `race_long_windows.py`? As written, base passes. I left
   the shared script alone so the other platforms' runs stay comparable.
5. **LongPathsEnabled=0** was not run: changing it needs an elevated
   shell. With it off, the long-path cases should SKIP: validate
   `boundary` at 260 and longer, `deep`, and `test_dash_m_long_cwd`.
6. **(Minor)** `_Py_wgetcwd()`'s retry loop has no bound, by design ("with
   no fixed limit"). It only spins while another thread keeps switching to
   ever-longer directories, so I don't see a practical problem. Noting it
   in case you want a cap for symmetry with the 1 MiB POSIX limit.
