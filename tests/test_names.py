from __future__ import annotations

import json
from pathlib import Path

import pytest

from emailauthn import parse_session_name, parse_user_name, session_name, user_name

NAMES = json.loads((Path(__file__).parent / "vectors.json").read_text())["names"]
PROJECT, USER, SESSION = NAMES["project"], NAMES["user"], NAMES["session"]


def test_build() -> None:
    assert user_name(PROJECT, USER) == NAMES["userName"]
    assert session_name(PROJECT, USER, SESSION) == NAMES["sessionName"]


def test_parse() -> None:
    assert parse_user_name(NAMES["userName"]) == (PROJECT, USER)
    assert parse_session_name(NAMES["sessionName"]) == (PROJECT, USER, SESSION)


@pytest.mark.parametrize("name", NAMES["invalidUserNames"])
def test_parse_user_name_refuses(name: str) -> None:
    with pytest.raises(ValueError):
        parse_user_name(name)


@pytest.mark.parametrize("name", NAMES["invalidSessionNames"])
def test_parse_session_name_refuses(name: str) -> None:
    with pytest.raises(ValueError):
        parse_session_name(name)
