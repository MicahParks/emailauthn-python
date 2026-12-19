from __future__ import annotations

import re

_UUID = re.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_USER = "projects/{project}/users/{user}"
_SESSION = "projects/{project}/users/{user}/sessions/{session}"


def user_name(project: str, user: str) -> str:
    return f"projects/{project}/users/{user}"


def session_name(project: str, user: str, session: str) -> str:
    return f"projects/{project}/users/{user}/sessions/{session}"


def parse_user_name(name: str) -> tuple[str, str]:
    project, user = _parse(_USER, name)
    return project, user


def parse_session_name(name: str) -> tuple[str, str, str]:
    project, user, session = _parse(_SESSION, name)
    return project, user, session


def _parse(pattern: str, name: str) -> list[str]:
    want = pattern.split("/")
    got = name.split("/")
    if len(want) != len(got):
        raise ValueError(f"{name!r} is not shaped like {pattern}")
    ids = []
    for segment, value in zip(want, got, strict=True):
        if not segment.startswith("{"):
            if segment != value:
                raise ValueError(f"{name!r} is not shaped like {pattern}")
            continue
        if _UUID.fullmatch(value) is None:
            raise ValueError(f"{name!r} has a malformed {segment}")
        ids.append(value)
    return ids
