import html
lazy import json
import os
import pathlib
import re
import sys
import time
import unittest
lazy import urllib.request
from _colorize import decolor, get_colors  # type: ignore[import-not-found]
lazy from datetime import datetime, UTC
from traceback import format_exception
from types import TracebackType
from typing import Any, NamedTuple, TextIO
lazy from xml.etree import ElementTree as ET

from test import support
from .findtests import findtestdir
from .logger import Logger
from .result import State, TestResult
from .results import TestResults
from .runtests import RunTests
lazy from .single import PROGRESS_MIN_TIME
from .utils import StrPath, count, format_duration, printlist, sanitize_xml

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

    def test_started(self, test_name: str) -> None:
        for reporter in self.reporters:
            reporter.test_started(test_name)

    def tests_running(self, running: list[tuple[str, float]]) -> None:
        for reporter in self.reporters:
            reporter.tests_running(running)

    def test_result(self, result: TestResult, output: str | None = None,
                    error: str | None = None,
                    running: list[tuple[str, float]] | None = None) -> None:
        for reporter in self.reporters:
            reporter.test_result(result, output, error, running)

    def run_finished(self, results: TestResults, state: str) -> None:
        for reporter in self.reporters:
            reporter.run_finished(results, state)

    def summary(self, results: TestResults, state: str) -> None:
        for reporter in self.reporters:
            reporter.summary(results, state)


def get_reporter(*reporters: Reporter,
                 junit_filename: StrPath | None = None) -> Reporter:
    """Return the reporters, then the JUnit and CI reporters.

    A console reporter goes first: CI annotations follow the test output.
    """
    reporters = (*reporters, JUnitReporter(junit_filename))
    if GitHubActionsReporter.enabled():
        reporters = (*reporters, GitHubActionsReporter())
    if GitHubChecksReporter.enabled():
        reporters = (*reporters, GitHubChecksReporter())
    return MultiReporter(list(reporters))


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

    def test_result(self, result: TestResult, output: str | None = None,
                    error: str | None = None,
                    running: list[tuple[str, float]] | None = None) -> None:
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


class Annotation(NamedTuple):
    """A failure to show on a line of a file, for CI reporters."""
    title: str
    message: str
    filename: str | None = None
    line: str | None = None

    @classmethod
    def make(cls, title: str, message: str, filename: str | None = None,
             line: str | None = None) -> "Annotation":
        if filename:
            # Make installed stdlib paths relative to the checkout
            path = pathlib.Path(filename)
            stdlib_dir = pathlib.Path(os.__file__).parent
            if path.is_relative_to(stdlib_dir):
                filename = ("Lib" / path.relative_to(stdlib_dir)).as_posix()
            # GitHub needs a line to show the annotation on the file
            line = line or "1"
        return cls(title, message, filename, line)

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

    @classmethod
    def for_test_case(cls, test_case: str, traceback: str) -> "Annotation":
        filename, line, exception = cls.parse_traceback(decolor(traceback))
        return cls.make(test_case, exception, filename, line)

    @classmethod
    def for_result(cls, result: TestResult,
                   test_dir: StrPath | None) -> list["Annotation"]:
        """Annotate each failed test case, or else the whole test file."""
        if result.failed_test_cases:
            return [cls.for_test_case(name, traceback)
                    for name, traceback in result.failed_test_cases]
        # "test.test_x.test_y" is test_x/test_y.py or test_x/test_y/__init__.py
        name = result.test_name.removeprefix("test.")
        path = pathlib.Path(findtestdir(test_dir), *name.split("."))
        filename = None
        for candidate in (path.with_suffix(".py"), path / "__init__.py"):
            if candidate.exists():
                filename = str(candidate)
        message = "\n".join([str(result), *(result.env_changed_reasons or ())])
        return [cls.make(result.test_name, decolor(message), filename)]


def failed_results(results: TestResults,
                   fail_env_changed: bool) -> list[TestResult]:
    """Results of the test files that failed in the last run."""
    return [result for result in results.rerun_results
            if result.is_failed(fail_env_changed)]


def failure_summary(failed: list[TestResult], state: str) -> str:
    """Markdown listing the failed test files and their tracebacks."""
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
    return "".join(f"{block}\n\n" for block in blocks)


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
        # Print as the test fails, next to its output in the job log
        if self.runtests.final_run:
            self.annotate(Annotation.for_test_case(test_case, traceback),
                          stream)

    def test_result(self, result: TestResult, output: str | None = None,
                    error: str | None = None,
                    running: list[tuple[str, float]] | None = None) -> None:
        if not self.runtests.final_run:
            return
        if not result.is_failed(self.runtests.fail_env_changed):
            return
        # Already annotated by test_case_failed()
        if result.failed_test_cases:
            return
        for annotation in Annotation.for_result(result,
                                                self.runtests.test_dir):
            self.annotate(annotation)

    def annotate(self, annotation: Annotation,
                 stream: TextIO | None = None) -> None:
        props = {"file": annotation.filename, "line": annotation.line,
                 "title": annotation.title}
        props_text = ",".join(f"{key}={value.translate(self.ESCAPE_PROPERTY)}"
                              for key, value in props.items() if value)
        message = annotation.message.translate(self.ESCAPE_DATA)
        print(f"::error {props_text}::{message}", file=stream, flush=True)

    def summary(self, results: TestResults, state: str) -> None:
        failed = failed_results(results, self.runtests.fail_env_changed)
        if not failed:
            return
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a",
                  encoding="utf-8") as fp:
            fp.write(failure_summary(failed, state))


class GitHubChecksReporter(Reporter):
    """Report the run as a GitHub check run with failures as annotations.

    For CI outside GitHub Actions, such as buildbots: failures show on the
    commit, its pull request and the lines of code that failed.
    Set GITHUB_CHECK_NAME (the check's name), GITHUB_REPOSITORY (owner/repo),
    GITHUB_SHA (the commit tested) and GITHUB_TOKEN (a GitHub App token
    that can write checks). Optional: GITHUB_CHECK_DETAILS_URL (the build
    log) and GITHUB_API_URL.
    """

    # GitHub's limits: annotations per request and characters per field
    MAX_ANNOTATIONS = 50
    MAX_TEXT = 65535

    @staticmethod
    def enabled() -> bool:
        return bool(os.environ.get("GITHUB_CHECK_NAME"))

    def run_started(self, runtests: RunTests) -> None:
        self.runtests = runtests

    @staticmethod
    def conclusion(state: str) -> str:
        state = decolor(state)
        if state == "SUCCESS":
            return "success"
        if state == "NO TESTS RAN":
            return "neutral"
        if state == "INTERRUPTED":
            return "cancelled"
        return "failure"

    def check_runs(self, results: TestResults,
                   state: str) -> list[dict[str, Any]]:
        """Return the check run, then updates that add more annotations."""
        failed = failed_results(results, self.runtests.fail_env_changed)
        annotations = [
            {"path": annotation.filename,
             "start_line": int(annotation.line),
             "end_line": int(annotation.line),
             "annotation_level": "failure",
             "title": annotation.title[:255],
             "message": annotation.message[:self.MAX_TEXT]}
            for result in failed
            for annotation in Annotation.for_result(result,
                                                    self.runtests.test_dir)
            # GitHub can only show files of the repository
            if annotation.filename
            and not pathlib.PurePath(annotation.filename).is_absolute()]
        title = decolor(state)
        summary = f"## {title}"
        if failed:
            title += f": {count(len(failed), 'test file')} failed"
            summary = failure_summary(failed, state)
        if len(summary) > self.MAX_TEXT:
            cut = "\n\n(truncated)\n"
            summary = summary[:self.MAX_TEXT - len(cut)] + cut
        output = {"title": title, "summary": summary}
        check_run = {
            "name": os.environ["GITHUB_CHECK_NAME"],
            "head_sha": os.environ["GITHUB_SHA"],
            "status": "completed",
            "conclusion": self.conclusion(state),
            "output": output,
        }
        if details_url := os.environ.get("GITHUB_CHECK_DETAILS_URL"):
            check_run["details_url"] = details_url
        batches = [annotations[i:i + self.MAX_ANNOTATIONS]
                   for i in range(0, len(annotations), self.MAX_ANNOTATIONS)]
        if batches:
            output["annotations"] = batches[0]
        return [check_run] + [{"output": output | {"annotations": batch}}
                              for batch in batches[1:]]

    def request(self, method: str, path: str,
                data: dict[str, Any]) -> dict[str, Any]:
        api_url = os.environ.get("GITHUB_API_URL", "https://api.github.com")
        request = urllib.request.Request(
            f"{api_url}/repos/{os.environ['GITHUB_REPOSITORY']}/{path}",
            data=json.dumps(data).encode(), method=method,
            headers={"Accept": "application/vnd.github+json",
                     "Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}",
                     "Content-Type": "application/json",
                     "X-GitHub-Api-Version": "2022-11-28"})
        with urllib.request.urlopen(request, timeout=60) as response:
            return json.load(response)

    def summary(self, results: TestResults, state: str) -> None:
        check_run, *updates = self.check_runs(results, state)
        try:
            created = self.request("POST", "check-runs", check_run)
            # The first request takes 50 annotations, each update 50 more
            for update in updates:
                self.request("PATCH", f"check-runs/{created['id']}", update)
        except (OSError, KeyError, ValueError) as exc:
            # The tests ran: a failed report doesn't change their result
            print(f"Warning: failed to create the GitHub check run "
                  f"{check_run['name']!r}: {exc}", file=sys.stderr, flush=True)
            return
        print(f"GitHub check run: {created.get('html_url')}", flush=True)
