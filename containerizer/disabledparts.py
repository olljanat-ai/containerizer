"""Parts of a repository that are not in use any more (Admin -> Repositories -> Not in use): whole application folders
of a repository split into applications, and single components. OrgRepository.DisabledParts holds them as JSON:
{"<application folder, or . for the whole repository>": ["<project path, as Component.ProjectPath>", ...]}, with "*" for the whole folder.

A disabled folder is neither assessed nor deployed and its results are hidden (vDisabledApplication). A disabled
component is left out of the assessment (assess.assess treats its project as a tool), so it counts in neither the rating
nor the score, is not built or deployed, and gets no findings, migration plan or Make it A work. Library code other
components use is still assessed with them."""
from __future__ import annotations

import json
from contextlib import contextmanager
from contextvars import ContextVar

ALL = "*"
_current: ContextVar[frozenset] = ContextVar("disabled_components", default=frozenset())


def parse(text: str | None) -> dict[str, list[str]]:
    try:
        d = json.loads(text) if text else {}
    except ValueError:
        return {}
    if not isinstance(d, dict):
        return {}
    return {str(k): [str(x) for x in v] for k, v in d.items() if isinstance(v, list) and v}


def dump(parts: dict) -> str | None:
    out = {k: sorted(set(v)) for k, v in sorted(parts.items()) if v}
    return json.dumps(out, ensure_ascii=False) if out else None


def folder_key(path: str | None) -> str:
    return (path or "").strip("/") or "."


def components_of(parts: dict, folder: str | None) -> frozenset:
    """The disabled components (project paths) of one application folder."""
    return frozenset(x for x in (parts or {}).get(folder_key(folder), ()) if x != ALL)


def folder_off(parts: dict, folder: str) -> bool:
    return folder_key(folder) != "." and ALL in (parts or {}).get(folder_key(folder), ())


@contextmanager
def leaving_out(components):
    """assess.assess leaves these components (project paths) out within the block (this thread only)."""
    token = _current.set(frozenset(components or ()))
    try:
        yield
    finally:
        _current.reset(token)


def current() -> frozenset:
    return _current.get()


def for_order(connect, payload: dict) -> frozenset:
    """The disabled components of a Make it A order's application (its source: a scan's clone and a folder in it)."""
    src = payload.get("source") or {}
    if connect is None or src.get("type") != "org-clone" or not src.get("scan_id"):
        return frozenset()
    conn = connect()
    try:
        cur = conn.cursor()
        cur.execute("SELECT TOP (1) DisabledParts FROM cz.OrgRepository WHERE ScanId = %s AND AppName = %s "
                    "ORDER BY RepositoryId DESC", (int(src["scan_id"]), str(src.get("dir") or "").rsplit("/", 1)[-1]))
        row = cur.fetchone()
    except Exception as ex:  # noqa: BLE001 - an older schema; anything else fails where the order uses the database
        print(f"disabled components not read: {type(ex).__name__}: {str(ex)[:200]}", flush=True)
        return frozenset()
    finally:
        conn.close()
    return components_of(parse(row[0] if row else None), src.get("subdir"))
