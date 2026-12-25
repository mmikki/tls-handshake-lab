"""That CI's parts of the tests are all of the tests (tests/conftest.py)."""

import re
from pathlib import Path

import pytest
from conftest import part_of

CI = (Path(__file__).parents[1] / ".github" / "workflows" / "ci.yml").read_text()


@pytest.mark.parametrize("many", [0, 1, 2, 3, 100, 101])
def test_each_test_is_in_one_of_the_parts_that_ci_runs(many):
    (numbers,) = re.findall(r"^ +part: \[(.+)\]$", CI, re.MULTILINE)
    (count,) = re.findall(r"^ +LAB_PART: \$\{\{ matrix\.part \}\}/(\d+)$", CI, re.MULTILINE)
    parts = [part_of(list(range(many)), f"{number}/{count}") for number in numbers.split(", ")]
    assert sorted(n for part in parts for n in part) == list(range(many))
    assert max(map(len, parts)) - min(map(len, parts)) <= 1


@pytest.mark.parametrize("part", ["0/3", "4/3", "1", "/3", "1/", "-1/3", "a/b", "1/3/3"])
def test_a_part_that_there_is_not_is_an_error_and_not_a_test_run_of_nothing(part):
    with pytest.raises(pytest.UsageError):
        part_of([1, 2, 3], part)


def test_the_job_that_must_pass_waits_for_all_parts_and_passes_only_with_them():
    job = re.search(r"^  tests:\n((?:    .*\n)+)", CI, re.MULTILINE)[1]
    assert "needs: tests-part\n" in job and "if: always()\n" in job and '[ "$PARTS" = success ]' in job
