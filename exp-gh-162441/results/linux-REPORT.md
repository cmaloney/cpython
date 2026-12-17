# gh-162441 getcwd: Linux validation report

Fix: `7cd66dae3b5` (tested at `41af2f0dc94`, which only adds this
directory).  Base: `60d0167bd7c`.  **No C changes were needed on Linux.**

## 1. Machine

| | |
|---|---|
| OS | Arch Linux, kernel 7.3.8-arch1-1, x86_64 |
| libc | glibc 2.44 |
| CPU | AMD Ryzen 9 7950X3D, 16 cores / 32 threads; governor `performance` |
| Compiler | GCC 16.2.1 20260810 |
| Perf builds | base and fix: `--enable-optimizations --with-lto` (PGO+LTO), out of tree |
| Test build | fix: `--with-pydebug` |
| MAXPATHLEN | 4096 (`pathconf("/", PC_PATH_MAX)`) |

## 2. Build

The fix compiles cleanly.  The debug build has 0 warnings.  The PGO+LTO
builds emit the same set of warnings for base and fix (diffed), none in the
changed files (`posixmodule.c`, `fileutils.c`, `pathconfig.c`,
`moduleobject.c`): they are the usual expat/ceval/typeobject GCC 16 warnings.

## 3. Tests (fix, debug build): `linux-tests.txt`

- README test list (13 files, `-j0`): SUCCESS, 3077 run, 589 skipped
  (`test_os.test_windows` is the only skipped file).
- `-R 3:3 -m '*getcwd*' -m '*chdir*' -m '*dash_m*'` on `test_os`,
  `test_cmd_line_script`: SUCCESS, no leaks.
- `test_getcwd_long_pathnames`: **ok (runs, not skipped)**.  glibc returns
  the full path past 4096 bytes, so the test goes all the way to 5000 bytes
  and exercises the heap path; it never hits the ENAMETOOLONG branch here.
- `test_dash_m_long_cwd` is Windows-only: skipped.
- Full suite (`-j8 -u all,-network,-gui`): SUCCESS, see "Full suite" below.

## 4. Behavior: `linux-validate-base.txt`, `linux-validate-new.txt`

Both: `12 passed, 0 failed, 0 skipped`.

| check | base | fix |
|---|---|---|
| boundary 4094..4097, 5000, 8191..8193 | PASS (exact) | PASS (exact) |
| deleted (stack path / heap path) | PASS, FileNotFoundError | PASS, FileNotFoundError |
| race (short 16 / long 4146) | PASS; 72751 of 380759 calls ENOENT from libc | PASS; 60284 of 393604 calls ENOENT from libc |
| deep 100000 | PASS | PASS |
| deep getcwdb() time | 0.105 s | 0.005 s |

Differences from the README's expectations:

- **No ENAMETOOLONG on Linux.** The README says Linux may answer
  ENAMETOOLONG past 4096 and the deep check may hit it.  With glibc 2.44,
  `getcwd()` with a caller buffer falls back to its own tree walk when the
  syscall fails, so every length up to 100000 returns the exact path, on
  base and on the fix.
- **Deep is 21x faster on Linux too** (0.105 s to 0.005 s for 100 KB): that
  fallback walks the tree on every call, as on macOS, so the old 1 KiB
  growth made it quadratic here as well.
- The race ENOENTs are glibc's tree walk racing with the other thread's
  `chdir()`, on both builds; the script counts them as notes, as documented.

## 5. Perf

### `bench_getcwd.py --rounds 5`: `linux-bench.txt`

Load avg 5.8 at start, 2.0 at end.  On this machine the directory finder
tops out at 256 bytes, so the bench only covers the stack path.

| func | len | base ns | new ns | delta ns |
|---|--:|--:|--:|--:|
| getcwd | 1 | 379.0 | 380.5 | +1.5 |
| getcwd | 8 | 409.1 | 413.1 | +4.0 |
| getcwd | 16 | 437.5 | 426.3 | -11.2 |
| getcwd | 32 | 467.5 | 458.3 | -9.3 |
| getcwd | 64 | 512.6 | 511.4 | -1.2 |
| getcwd | 96 | 550.2 | 544.4 | -5.8 |
| getcwd | 128 | 585.1 | 576.1 | -9.0 |
| getcwd | 192 | 626.1 | 616.6 | -9.5 |
| getcwd | 256 | 702.1 | 698.7 | -3.4 |
| getcwdb | 1 | 381.5 | 379.6 | -1.9 |
| getcwdb | 8 | 414.6 | 414.4 | -0.2 |
| getcwdb | 16 | 434.9 | 436.4 | +1.4 |
| getcwdb | 32 | 467.0 | 469.1 | +2.1 |
| getcwdb | 64 | 517.2 | 513.5 | -3.8 |
| getcwdb | 96 | 550.6 | 548.2 | -2.4 |
| getcwdb | 128 | 597.4 | 593.5 | -3.9 |
| getcwdb | 192 | 631.7 | 632.7 | +1.1 |
| getcwdb | 256 | 712.5 | 710.0 | -2.4 |
| chdir | 1..256 | 528.4..534.2 | 524.2..533.8 | -4.3..-0.3 |

The two positive `getcwd` deltas (len 1 and 8, up to +1.0%) were rerun with
pyperf below: the fix is faster there too, so they were noise.

### pyperf A/B: `linux-pyperf.txt`

Two interleaved runs per side (base,new then new,base), 8 processes x 5
values each, `taskset -c 8-15`.  Lengths 5000 and 9000 use directories made
for the run (relative `chdir` chain), to cover the heap path that
`bench_getcwd.py` can't reach here.

| Benchmark | base | new | delta | new/base |
|---|--:|--:|--:|--:|
| `getcwd() len 1` | 383 ± 2 ns | 381 ± 3 ns | -1.4 ns | 1.00x faster |
| `getcwdb() len 1` | 382 ± 2 ns | 380 ± 2 ns | -1.9 ns | 1.00x faster |
| `getcwd() len 8` | 416 ± 3 ns | 413 ± 2 ns | -2.8 ns | 1.01x faster |
| `getcwdb() len 8` | 422 ± 2 ns | 419 ± 2 ns | -2.7 ns | 1.01x faster |
| `getcwd() len 16` | 436 ± 2 ns | 428 ± 1 ns | -8.2 ns | 1.02x faster |
| `getcwdb() len 16` | 438 ± 5 ns | 435 ± 4 ns | -2.6 ns | 1.01x faster |
| `getcwd() len 256` | 701 ± 6 ns | 698 ± 6 ns | -2.9 ns | 1.00x faster |
| `getcwdb() len 256` | 710 ± 12 ns | 705 ± 4 ns | -5.2 ns | 1.01x faster |
| `getcwd() len 5000` | 389 ± 62 us | 219 ± 3 us | -170.1 us | 1.78x faster |
| `getcwdb() len 5000` | 425 ± 83 us | 220 ± 3 us | -204.5 us | 1.93x faster |
| `getcwd() len 9000` | 961 ± 14 us | 457 ± 5 us | -503.7 us | 2.10x faster |
| `getcwdb() len 9000` | 957 ± 10 us | 458 ± 5 us | -498.9 us | 2.09x faster |

**Verdict: no regression on Linux.**  The stack path is 0-2% (1-8 ns)
faster at every length.  Past 4096 bytes, where glibc walks the tree, the
fix is 1.8-2.1x faster.

## 6. Commits added

None to the C code or tests.  The only commit adds these result files.

## 7. Open questions for Cody

1. The README and HANDOFF say Linux may answer ENAMETOOLONG past 4096.  On
   glibc 2.44 it doesn't, and the slow fallback walk is the reason the
   doubling helps Linux too.  Should the commit message's "Doubling also
   matters on macOS" paragraph say "on macOS and glibc"?  (Not changed: the
   commit message is yours.)
2. `bench_getcwd.py` can't reach the Linux heap path (> 4096) without
   creating directories.  The pyperf numbers above come from directories
   made for the run.  Do you want a `--deep` option in the bench script, or
   is `linux-pyperf.txt` enough?
3. Only glibc was tested, not musl.  The heap path's behavior past 4096
   depends on libc, so an Alpine run may be worth it before the PR.

## Full suite

`41af2f0dc94` build-gh162441-dbg (debug): `-j8 -u all,-network,-gui`,
SUCCESS: 478 test files OK, 78 skipped (platform), 8 resource-denied
(network/gui/cpu-heavy); 54,006 tests run.  No failures.
