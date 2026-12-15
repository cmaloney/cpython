import unittest
from types import TracebackType
from typing import Any, Callable, TextIO

lazy from .github import GitHubActionsReporter, GitHubChecksReporter
lazy from .junit import JUnitReporter
from .result import TestResult
from .results import TestResults
from .runtests import RunTests
from .utils import StrPath

ExcInfo = tuple[type[BaseException], BaseException, TracebackType]


class Reporter:
    """Report test results, for example to a CI service. A no-op here."""

    def run_started(self, runtests: RunTests) -> None:
        """Called at the start of each run, and in the test process."""

    def test_suite_started(self) -> None:
        """Called in the test process before a test suite runs."""

    def test_case_started(self, test_case: str) -> None:
        """Called in the test process before a test case runs."""

    def test_case_finished(self, test_case: str, outcome: str,
                           duration: float | None,
                           err: ExcInfo | str | None = None,
                           output: tuple[str, str] | None = None) -> None:
        """Called in the test process when a test case has an outcome.

        outcome is "success", "error", "failure", "skipped",
        "expected_failure" or "unexpected_success". err is the exception of
        an error or a failure, or the reason of a skip. output is the
        captured (stdout, stderr) of an error or a failure.
        """

    def test_case_failed(self, test_case: str, traceback: str,
                         stream: TextIO) -> None:
        """Called in the test process after a test case failed."""

    def test_suite_finished(self, result: unittest.TestResult) -> None:
        """Called in the test process after a test suite ran."""

    def test_started(self, test_name: str) -> None:
        """Called before a test file runs in the main process."""

    def tests_running(self, running: list[tuple[str, float]]) -> None:
        """Called in the main process while waiting for worker processes.

        running lists the (test_name, seconds) of the long running tests.
        """

    def test_result(self, result: TestResult, output: str | None = None,
                    error: str | None = None,
                    running: list[tuple[str, float]] | None = None) -> None:
        """Called in the main process after a test file completed.

        For a test file run in a worker process, output is the output of
        the worker, error the error of the worker and running as for
        tests_running().
        """

    def run_finished(self, results: TestResults, state: str) -> None:
        """Called in the main process after each run."""

    def summary(self, results: TestResults, state: str) -> None:
        """Called in the main process after all runs."""


class MultiReporter(Reporter):
    """Send each event to several reporters, in order."""

    def __init__(self, reporters: list[Reporter]) -> None:
        self.reporters = reporters


def _forward(name: str) -> Callable[..., None]:
    def forward(self: MultiReporter, *args: Any, **kwargs: Any) -> None:
        for reporter in self.reporters:
            getattr(reporter, name)(*args, **kwargs)
    forward.__name__ = name
    forward.__qualname__ = f"MultiReporter.{name}"
    return forward


# Each hook of MultiReporter calls that hook of every reporter
for _name in list(vars(Reporter)):
    if not _name.startswith("_"):
        setattr(MultiReporter, _name, _forward(_name))
del _name


def get_reporter(*reporters: Reporter,
                 junit_filename: StrPath | None = None) -> Reporter:
    """Return a reporter for the given reporters, then the JUnit XML and
    CI reporters.

    A console reporter goes first: CI annotations follow the test output.
    """
    reporters = (*reporters, JUnitReporter(junit_filename))
    if GitHubActionsReporter.enabled():
        reporters = (*reporters, GitHubActionsReporter())
    if GitHubChecksReporter.enabled():
        reporters = (*reporters, GitHubChecksReporter())
    return MultiReporter(list(reporters))
