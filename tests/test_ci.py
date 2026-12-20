"""The workflow that runs these tests: what it runs on, for how long, and with which rights."""

import re
from pathlib import Path

WORKFLOW = (Path(__file__).parents[1] / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")


def test_the_jobs_are_the_four_that_are_meant():
    jobs = re.findall(r"- \{os: ([a-z]+)-latest, python: \"([0-9.]+)\"\}", WORKFLOW)
    assert sorted(jobs) == [("macos", "3.14"), ("ubuntu", "3.11"), ("ubuntu", "3.14"), ("windows", "3.14")]
    assert "os: [" not in WORKFLOW, "a list of systems times a list of versions is six jobs"


def test_a_job_that_hangs_is_ended():
    assert re.search(r"^    timeout-minutes: 10$", WORKFLOW, re.MULTILINE)


def test_the_workflow_keeps_its_rights_small():
    assert re.search(r"^permissions:\n  contents: read$", WORKFLOW, re.MULTILINE)
    assert "persist-credentials: false" in WORKFLOW and "pull_request_target" not in WORKFLOW
