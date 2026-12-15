import time
from _colorize import get_colors  # type: ignore[import-not-found]

from .logger import Logger
from .reporter import Reporter
from .result import State, TestResult
from .results import TestResults
from .runtests import RunTests
from .single import PROGRESS_MIN_TIME
from .utils import count, format_duration, printlist


class ConsoleReporter(Reporter):
    """Print the progress and the results to stdout, in the main process."""

    def __init__(self, logger: Logger, results: TestResults,
                 print_slowest: bool) -> None:
        self.logger = logger
        self.results = results
        self.print_slowest = print_slowest
        self.first_runtests: RunTests | None = None

    def run_started(self, runtests: RunTests) -> None:
        if self.first_runtests is None:
            self.first_runtests = runtests
        if runtests.rerun:
            print()
        self.runtests = runtests
        self.test_index = 0
        self.start_time: float | None = None
        if runtests.forever:
            self.test_count_text = ''
            self.test_count_width = 3
        else:
            self.test_count_text = f'/{len(runtests.tests)}'
            self.test_count_width = len(self.test_count_text) - 1

    def display_progress(self, text: str) -> None:
        if self.runtests.quiet:
            return
        # "[ 51/405/1] test_tcl passed"
        line = f"{self.test_index:{self.test_count_width}}{self.test_count_text}"
        fails = len(self.results.bad) + len(self.results.env_changed)
        if fails and not self.runtests.pgo:
            line = f"{line}/{fails}"
        self.logger.log(f"[{line}] {text}")

    def format_running(self, running: list[tuple[str, float]] | None) -> str | None:
        if not running or self.runtests.pgo:
            return None
        tests = ', '.join(f'{name} ({format_duration(secs)})'
                          for name, secs in running)
        return f"running ({len(running)}): {tests}"

    def test_started(self, test_name: str) -> None:
        self.test_index += 1
        self.start_time = time.perf_counter()
        self.display_progress(test_name)

    def tests_running(self, running: list[tuple[str, float]]) -> None:
        if text := self.format_running(running):
            self.logger.log(text)

    def test_result(self, result: TestResult, output: str | None = None,
                    error: str | None = None,
                    running: list[tuple[str, float]] | None = None) -> None:
        text = str(result)
        if self.start_time is not None:
            # Run by the main process: test_started() was called
            duration = time.perf_counter() - self.start_time
            self.start_time = None
            if duration >= PROGRESS_MIN_TIME:
                text = f"{text} in {format_duration(duration)}"
        else:
            self.test_index += 1
            if error:
                # WORKER_BUG
                text += f' ({error})'
            elif (result.duration and result.duration >= PROGRESS_MIN_TIME
                  and not self.runtests.pgo):
                text += f' ({format_duration(result.duration)})'
            if running_text := self.format_running(running):
                text += f' -- {running_text}'
        self.display_progress(text)

        # --verbose3 ignores the output on success
        if output and not (self.runtests.output_on_failure
                           and result.state == State.PASSED):
            print(output, flush=True)

    def run_finished(self, results: TestResults, state: str) -> None:
        if self.runtests.rerun and results.bad:
            ansi = get_colors()
            print(f"{ansi.BOLD_RED}{count(len(results.bad), 'test')} "
                  f"failed again:{ansi.RESET}")
            printlist(results.bad)

        # If running the test suite for PGO then no one cares about results.
        if self.runtests.pgo:
            return
        print()
        print(f"== Tests result: {state} ==")
        results.display_result(self.runtests.tests, self.runtests.quiet,
                               self.print_slowest)

    def summary(self, results: TestResults, state: str) -> None:
        assert self.first_runtests is not None
        duration = time.perf_counter() - self.logger.start_time
        print()
        print(f"Total duration: {format_duration(duration)}")
        results.display_summary(self.first_runtests,
                                bool(self.first_runtests.match_tests))
        print(f"Result: {state}")
