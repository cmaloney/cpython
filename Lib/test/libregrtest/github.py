import html
lazy import json
import os
import pathlib
import re
import sys
lazy import urllib.request
from _colorize import decolor  # type: ignore[import-not-found]
from typing import Any, NamedTuple, TextIO

from .findtests import findtestdir
from .reporter import Reporter
from .result import TestResult
from .results import TestResults
from .runtests import RunTests
from .utils import StrPath, count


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
             "start_line": int(annotation.line or 1),
             "end_line": int(annotation.line or 1),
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
