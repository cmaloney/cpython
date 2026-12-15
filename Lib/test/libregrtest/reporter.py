from typing import Any, Callable, TextIO

lazy from .github import GitHubActionsReporter
from .result import TestResult
from .results import TestResults
from .runtests import RunTests


class Reporter:
    """Report test failures, for example to a CI service. A no-op here."""

    def run_started(self, runtests: RunTests) -> None:
        """Called at the start of each run, and in the test process."""

    def test_case_failed(self, test_case: str, traceback: str,
                         stream: TextIO) -> None:
        """Called in the test process after a test case failed."""

    def test_result(self, result: TestResult) -> None:
        """Called in the main process after a test file completed."""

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


def get_reporter(*reporters: Reporter) -> Reporter:
    """Return a reporter for the given reporters, then the CI reporters."""
    if GitHubActionsReporter.enabled():
        reporters = (*reporters, GitHubActionsReporter())
    return MultiReporter(list(reporters))
