import os
import sys
import unittest
lazy from datetime import datetime, UTC
from traceback import format_exception
lazy from xml.etree import ElementTree as ET

from test import support
from .reporter import ExcInfo, Reporter
from .result import TestResult
from .results import TestResults
from .utils import StrPath, sanitize_xml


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
        if tag is None:
            return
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
