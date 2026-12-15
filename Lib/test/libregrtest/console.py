import time
from _colorize import get_colors  # type: ignore[import-not-found]

from .logger import Logger
from .reporter import Reporter
from .results import TestResults
from .runtests import RunTests
from .utils import count, format_duration, printlist


class ConsoleReporter(Reporter):
    """Print the results to stdout, in the main process."""

    def __init__(self, logger: Logger, print_slowest: bool) -> None:
        self.logger = logger
        self.print_slowest = print_slowest
        self.first_runtests: RunTests | None = None

    def run_started(self, runtests: RunTests) -> None:
        if self.first_runtests is None:
            self.first_runtests = runtests
        if runtests.rerun:
            print()
        self.runtests = runtests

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
