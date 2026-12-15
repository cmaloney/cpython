import html
import os
import pathlib
import re
import sys
import unittest
from _colorize import decolor  # type: ignore[import-not-found]
lazy from datetime import datetime, UTC
from traceback import format_exception
from types import TracebackType
from typing import TextIO
lazy from xml.etree import ElementTree as ET

from test import support
from .findtests import findtestdir
from .result import TestResult
from .results import TestResults
from .runtests import RunTests
from .utils import StrPath, count, sanitize_xml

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

    def test_result(self, result: TestResult) -> None:
        """Called in the main process after a test file completed."""

    def summary(self, results: TestResults, state: str) -> None:
        """Called in the main process after all runs."""

    @staticmethod
    def parse_traceback(traceback: str) -> tuple[str | None, str | None, str]:
        """Return (filename, line, exception) of a failure."""
        # A frame is its "File" line and its source lines
        frames = list(re.finditer(
            r'^ *File "(.*)", line (\d+).*\n(?:    .*\n)*', traceback,
            re.MULTILINE))
        filename = line = None
        exception = traceback
        if frames:
            filename, line = frames[0].groups()
            exception = traceback[frames[-1].end():]
        # Prefer the last frame in a test file, the assertion
        for frame in frames:
            if pathlib.Path(frame[1]).name.startswith("test_"):
                filename, line = frame.groups()
        return filename, line, exception.strip()


class MultiReporter(Reporter):
    """Send each event to several reporters, in order."""

    def __init__(self, reporters: list[Reporter]) -> None:
        self.reporters = reporters

    def run_started(self, runtests: RunTests) -> None:
        for reporter in self.reporters:
            reporter.run_started(runtests)

    def test_suite_started(self) -> None:
        for reporter in self.reporters:
            reporter.test_suite_started()

    def test_case_started(self, test_case: str) -> None:
        for reporter in self.reporters:
            reporter.test_case_started(test_case)

    def test_case_finished(self, test_case: str, outcome: str,
                           duration: float | None,
                           err: ExcInfo | str | None = None,
                           output: tuple[str, str] | None = None) -> None:
        for reporter in self.reporters:
            reporter.test_case_finished(test_case, outcome, duration, err,
                                        output)

    def test_case_failed(self, test_case: str, traceback: str,
                         stream: TextIO) -> None:
        for reporter in self.reporters:
            reporter.test_case_failed(test_case, traceback, stream)

    def test_suite_finished(self, result: unittest.TestResult) -> None:
        for reporter in self.reporters:
            reporter.test_suite_finished(result)

    def test_result(self, result: TestResult) -> None:
        for reporter in self.reporters:
            reporter.test_result(result)

    def summary(self, results: TestResults, state: str) -> None:
        for reporter in self.reporters:
            reporter.summary(results, state)


def get_reporter(junit_filename: StrPath | None = None) -> Reporter:
    reporters: list[Reporter] = [JUnitReporter(junit_filename)]
    if GitHubActionsReporter.enabled():
        reporters.append(GitHubActionsReporter())
    return MultiReporter(reporters)


class JUnitReporter(Reporter):
    """Write the results as JUnit XML, for --junit-xml.

    The test process adds a <testsuite> to support.junit_xml_list for each
    test suite. The main process collects them from the test results and
    writes the file.
    """

    # The <testcase> child holding the details of each outcome
    DETAILS = {"error": "error", "failure": "failure",
               "expected_failure": "output", "skipped": "skipped",
               "unexpected_success": "outcome"}

    def __init__(self, filename: StrPath | None = None) -> None:
        self.filename = os.path.abspath(filename) if filename else None
        self.suite: ET.Element | None = None
        self.case: ET.Element | None = None
        self.suites: list[ET.Element] = []

    def test_suite_started(self) -> None:
        self.suite = None
        if support.junit_xml_list is not None:
            self.suite = ET.Element("testsuite")
            start = datetime.now(UTC).replace(tzinfo=None)
            self.suite.set("start", start.isoformat(" "))

    def test_case_started(self, test_case: str) -> None:
        if self.suite is not None:
            self.case = ET.SubElement(self.suite, "testcase")

    def test_case_finished(self, test_case: str, outcome: str,
                           duration: float | None,
                           err: ExcInfo | str | None = None,
                           output: tuple[str, str] | None = None) -> None:
        # Only the first outcome of a test case is recorded
        case, self.case = self.case, None
        if case is None:
            return
        case.set("name", test_case)
        case.set("status", "run")
        case.set("result", "completed")
        if duration is not None:
            case.set("time", f"{duration:0.6f}")
        if output is not None:
            stdout, stderr = output
            ET.SubElement(case, "system-out").text = sanitize_xml(
                stdout.rstrip())
            ET.SubElement(case, "system-err").text = sanitize_xml(
                stderr.rstrip())
        tag = self.DETAILS.get(outcome)
        if outcome == "unexpected_success":
            ET.SubElement(case, tag).text = "UNEXPECTED_SUCCESS"
        elif isinstance(err, str):
            if err:
                ET.SubElement(case, tag).text = sanitize_xml(err)
        elif err is not None:
            err_type, err_value, err_tb = err
            if err_type.__module__ == "builtins":
                typename = err_type.__name__
            else:
                typename = f"{err_type.__module__}.{err_type.__name__}"
            message = format_exception(err_type, err_value, None)
            details = format_exception(err_type, err_value, err_tb)
            element = ET.SubElement(case, tag)
            element.set("type", sanitize_xml(typename))
            element.set("message", sanitize_xml("".join(message)))
            element.text = sanitize_xml("".join(details))

    def test_suite_finished(self, result: unittest.TestResult) -> None:
        suite, self.suite = self.suite, None
        if suite is None or support.junit_xml_list is None:
            return
        suite.set("tests", str(result.testsRun))
        suite.set("errors", str(len(result.errors)))
        suite.set("failures", str(len(result.failures)))
        support.junit_xml_list.append(ET.tostring(suite).decode("ascii"))

    def test_result(self, result: TestResult) -> None:
        for xml_data in result.xml_data or ():
            try:
                self.suites.append(ET.fromstring(xml_data))
            except ET.ParseError:
                print(result.xml_data, file=sys.__stderr__)
                raise

    def summary(self, results: TestResults, state: str) -> None:
        # Don't create an empty XML file
        if not self.filename or not self.suites:
            return
        root = ET.Element("testsuites")
        totals = dict.fromkeys(("tests", "errors", "failures"), 0)
        for suite in self.suites:
            root.append(suite)
            for key in totals:
                try:
                    totals[key] += int(suite.get(key, 0))
                except ValueError:
                    pass
        for key, value in totals.items():
            root.set(key, str(value))
        with open(self.filename, "wb") as fp:
            for data in ET.tostringlist(root):
                fp.write(data)


class GitHubActionsReporter(Reporter):
    """Annotate failures in the job log and list them in the job summary."""

    ESCAPE_DATA = str.maketrans({"%": "%25", "\r": "%0D", "\n": "%0A"})
    ESCAPE_PROPERTY = ESCAPE_DATA | str.maketrans({":": "%3A", ",": "%2C"})

    @staticmethod
    def enabled() -> bool:
        return bool(os.environ.get("GITHUB_STEP_SUMMARY"))

    def run_started(self, runtests: RunTests) -> None:
        self.runtests = runtests

    def test_case_failed(self, test_case: str, traceback: str,
                         stream: TextIO) -> None:
        if not self.runtests.final_run:
            return
        filename, line, exception = self.parse_traceback(decolor(traceback))
        self.annotate(test_case, exception, filename, line, stream)

    def test_result(self, result: TestResult) -> None:
        if not self.runtests.final_run:
            return
        if not result.is_failed(self.runtests.fail_env_changed):
            return
        # Already annotated by test_case_failed()
        if result.failed_test_cases:
            return
        # "test.test_x.test_y" is test_x/test_y.py or test_x/test_y/__init__.py
        name = result.test_name.removeprefix("test.")
        path = pathlib.Path(findtestdir(self.runtests.test_dir),
                            *name.split("."))
        filename = None
        for candidate in (path.with_suffix(".py"), path / "__init__.py"):
            if candidate.exists():
                filename = str(candidate)
        message = "\n".join([str(result), *(result.env_changed_reasons or ())])
        self.annotate(result.test_name, decolor(message), filename)

    def annotate(self, title: str, message: str, filename: str | None,
                 line: str | None = None,
                 stream: TextIO | None = None) -> None:
        if filename:
            # Make installed stdlib paths relative to the checkout
            path = pathlib.Path(filename)
            stdlib_dir = pathlib.Path(os.__file__).parent
            if path.is_relative_to(stdlib_dir):
                filename = ("Lib" / path.relative_to(stdlib_dir)).as_posix()
            # GitHub needs a line to show the annotation on the file
            line = line or "1"
        props = {"file": filename, "line": line, "title": title}
        props_text = ",".join(f"{key}={value.translate(self.ESCAPE_PROPERTY)}"
                              for key, value in props.items() if value)
        print(f"::error {props_text}::{message.translate(self.ESCAPE_DATA)}",
              file=stream, flush=True)

    def summary(self, results: TestResults, state: str) -> None:
        failed = [result for result in results.rerun_results
                  if result.is_failed(self.runtests.fail_env_changed)]
        if not failed:
            return
        ncases = sum(len(result.failed_test_cases) for result in failed)
        blocks = [f"## {decolor(state)}: "
                  f"{count(len(failed), 'test file')} and "
                  f"{count(ncases, 'test case')} failed"]
        for result in failed:
            blocks.append(f"### {decolor(str(result))}")
            if result.env_changed_reasons:
                blocks.append("\n".join(
                    f"- {reason}" for reason in result.env_changed_reasons))
            for name, traceback in result.failed_test_cases:
                # Expand short tracebacks if there are only a few
                if ncases <= 5 and traceback.count("\n") < 30:
                    details = "<details open>"
                else:
                    details = "<details>"
                blocks += [f"{details}<summary>{html.escape(name)}</summary>",
                           f"```pytb\n{decolor(traceback).rstrip()}\n```",
                           "</details>"]
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a",
                  encoding="utf-8") as fp:
            fp.write("".join(f"{block}\n\n" for block in blocks))
