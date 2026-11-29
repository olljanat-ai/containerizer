"""Failure classes (docs/bug-reports.md): every component whose build or run failed in its application's latest
scan, grouped by what failed, so the failure that costs the most applications is the one seen first.

- **The class** of a failed component (`classify`) comes from the result its scan stored (VerifyStatus and
  VerifyDetail: the reason and the end of the log), without anything that names the application: the first compiler,
  NuGet, MSBuild or TypeScript error code (`error NU1301`), npm's error code, the exception a run died of, or else
  its first error line with paths, quoted names and numbers taken out.
- **The page** (Admin → Bug reports, *Failure classes*; administrators): the classes with how many applications and
  components each has, most applications first, each with its components and what they said.
- **Managing them**: *Flag all* makes a bug report of every component of the class that has none open, labelled
  with the class (bugreports.flag); *Ignore* takes a class off the list with a note (a fault of the applications,
  not of the tool) and *Watch again* brings it back; the note alone can be saved too. What a person decided is in
  cz.FailureClass (schema 67), by the class's key: it holds for the components that fail the same way later.
- **The export** (bugreports.export) carries the classes with their counts next to the reports.

Nothing is stored about the failures themselves: the classes are read from the latest scans each time.
"""
from __future__ import annotations

import hashlib
import re
import sys
from html import escape as e

from .buildlog import DOCKER_RE, ERROR_RE

BASE = "/admin/bugs"
MAX_NOTE = 1000
MAX_SHOWN = 100                   # classes on the page
MAX_FLAG = 50                     # reports one Flag all makes
MAX_MEMBERS = 200                 # components of a class listed (page and export)
STAGE_TEXT = {"build": "Build", "run": "Run"}

CODE_RE = re.compile(r"\berror\s+([A-Z]{2,10}\d{3,5})\b\s*:?\s*([^\n\[|]*)")
NPM_RE = re.compile(r"\bnpm (?:ERR!|error) code (\w{2,40})")
EXC_RE = re.compile(r"(?<![\w.])((?:[A-Za-z_]\w*\.)*[A-Z]\w*(?:Exception|Error))\b(?::[ \t]*([^\n|]*))?")
STEP_RE = re.compile(r"^#\d+\s+[\d.]+\s+")


def normalize(line: str, limit: int = 140) -> str:
    """An error line without what differs from one application to the next: quoted names, paths, ids and numbers."""
    line = STEP_RE.sub("", line or "")
    line = re.sub(r"(['\"`]).{1,200}?\1", "'…'", line)
    line = re.sub(r"\b[a-z][a-z0-9+.-]*://[^\s'\"]+", "<url>", line)
    line = re.sub(r"(?<![\w<])(?:[A-Za-z]:)?(?:[/\\][\w.@~+-]+)+[/\\]?", "<path>", line)
    line = re.sub(r"\b[0-9a-f]{8,}\b", "<id>", line)
    line = re.sub(r"\d+", "#", line)
    return " ".join(line.split())[:limit]


def classify(status: str | None, detail: str | None) -> dict:
    """The class of a failed component: {"key", "stage" (build or run), "title", "message" (what this one said)}."""
    stage = "run" if status == "run-failed" else "build"
    text = str(detail or "")
    log = text.split("\n\n", 1)[1] if text.startswith(("Steps tried:", "Why:")) and "\n\n" in text else text

    def code():
        m = CODE_RE.search(log)
        return (m[1], m[2]) if m else None

    def npm():
        m = NPM_RE.search(log)
        return (f"npm {m[1]}", "") if m else None

    def exc():
        m = EXC_RE.search(log)
        return (m[1], m[2] or "") if m else None
    found = next((x for x in (f() for f in ((exc, code, npm) if stage == "run" else (code, npm, exc))) if x), None)
    if found:
        name, message = found
        return {"key": f"{stage}:{name}"[:200], "stage": stage, "title": name, "message": normalize(message, 300)}
    lines = [" ".join(l.split()) for l in log.splitlines()]
    errs = [l for l in lines if ERROR_RE.search(l) and not DOCKER_RE.match(l)]
    own = [l for l in lines if l and not DOCKER_RE.match(l)]         # Docker's report of the step says where, not why
    line = normalize(errs[0] if errs else (own or [l for l in lines if l] or [""])[-1])
    if not line:
        return {"key": f"{stage}:no log", "stage": stage, "title": "Nothing in the log", "message": ""}
    return {"key": f"{stage}:{line}"[:200], "stage": stage, "title": line, "message": ""}


def ident(key: str) -> str:
    """A class's key as the page's forms name it."""
    return hashlib.sha1(key.encode("utf-8", "replace")).hexdigest()[:12]


def label_of(cls: dict) -> str:
    """The label the reports of a class get: its title, as far as a label may hold it."""
    return " ".join(re.sub(r"[^\w .+#/-]", " ", cls["title"]).split())[:30].strip() or "failure class"


def collect(conn) -> list[dict]:
    """The classes of the latest scans' failed components, most applications first: key, id, stage, title, state
    (watched or ignored), note, members [{application_id, application, component_id, component, message, bug}]."""
    from .webui import VERIFY_FAILED
    cur = conn.cursor(as_dict=True)
    cur.execute("SELECT ApplicationId, ApplicationName, ComponentId, ComponentName, VerifyStatus, VerifyDetail "
                "FROM cz.vComponentLatest WHERE VerifyStatus IN (" + ",".join(f"N'{x}'" for x in VERIFY_FAILED) + ") "
                "ORDER BY ApplicationName, ComponentName")
    failed = cur.fetchall()
    cur.execute("SELECT ComponentId, BugId FROM cz.BugReport WHERE Status = N'open'")
    bugs = {r["ComponentId"]: int(r["BugId"]) for r in cur.fetchall()}
    cur.execute("SELECT ClassKey, State, Note, UpdatedBy, UpdatedAt FROM cz.FailureClass")
    kept = {r["ClassKey"]: r for r in cur.fetchall()}
    out: dict[str, dict] = {}
    for r in failed:
        c = classify(r["VerifyStatus"], r.get("VerifyDetail"))
        k = kept.get(c["key"]) or {}
        cls = out.setdefault(c["key"], {"key": c["key"], "id": ident(c["key"]), "stage": c["stage"], "title": c["title"],
                                        "state": k.get("State") or "watched", "note": k.get("Note") or "",
                                        "by": k.get("UpdatedBy") or "", "members": []})
        cls["members"].append({"application_id": r["ApplicationId"], "application": r["ApplicationName"],
                               "component_id": r["ComponentId"], "component": r["ComponentName"],
                               "message": c["message"], "bug": bugs.get(r["ComponentId"])})
    for cls in out.values():
        cls["applications"] = len({m["application_id"] for m in cls["members"]})
        cls["flagged"] = sum(1 for m in cls["members"] if m["bug"])
    return sorted(out.values(), key=lambda c: (-c["applications"], -len(c["members"]), c["key"]))


def exported(conn) -> list[dict]:
    """The classes for the bug report export: the counts, what a person decided, and each component's own words."""
    return [{"class": c["key"], "stage": c["stage"], "title": c["title"], "state": c["state"], "note": c["note"],
             "applications": c["applications"], "components": len(c["members"]), "flagged": c["flagged"],
             "members": [{"application": m["application"], "component": m["component"], "message": m["message"],
                          "report": m["bug"]} for m in c["members"][:MAX_MEMBERS]]} for c in collect(conn)]


def keep(conn, key: str, state: str | None, note: str | None, user: str) -> None:
    """Record what a person decided about a class (None: as it is)."""
    cur = conn.cursor()
    cur.execute("UPDATE cz.FailureClass SET State = COALESCE(%s, State), Note = COALESCE(%s, Note), UpdatedBy = %s, "
                "UpdatedAt = SYSUTCDATETIME() WHERE ClassKey = %s", (state, note, (user or "")[:200], key[:200]))
    if not cur.rowcount:
        cur.execute("INSERT cz.FailureClass (ClassKey, State, Note, UpdatedBy) VALUES (%s, %s, %s, %s)",
                    (key[:200], state or "watched", note or "", (user or "")[:200]))


def flag_all(conn, cls: dict, user: str) -> int:
    """A bug report for every component of the class that has none open, labelled with the class. How many."""
    from . import bugreports
    label, n = label_of(cls), 0
    cur = conn.cursor()
    for m in cls["members"]:
        if m["bug"] or n >= MAX_FLAG:
            continue
        bug = bugreports.flag(conn, m["component_id"], f"Failure class: {cls['title']}"[:bugreports.MAX_NOTE], user)
        if bug:
            cur.execute("UPDATE cz.BugReport SET Labels = %s WHERE BugId = %s", (label, bug))
            n += 1
    return n


def section(conn, csrf: str, view: str = "") -> str:
    """The Failure classes section of the Bug reports page."""
    view = "ignored" if view == "ignored" else "watched"
    every = collect(conn)
    shown = [c for c in every if c["state"] == view]
    n_of = {v: sum(1 for c in every if c["state"] == v) for v in ("watched", "ignored")}
    out = ["<h2 id='classes'>Failure classes</h2><p class='small'>Every component whose build or run failed in its "
           "application's latest scan, grouped by what failed: an error code, the exception a run died of, or the first "
           "error line without its names and numbers. The class with the most applications is first: a fix for it helps "
           "the most. <b>Flag all</b> makes a bug report of each of its components that has none, labelled with the "
           "class, so that the cases can be exported and tried; <b>Ignore</b> takes a class off this list when the "
           "applications are at fault, not Containerizer. The export carries these counts.</p>"
           "<p class='chips'>"
           + " ".join(f"<a class='chip{' on' if v == view else ''}' href='{BASE}{'?classes=ignored' if v == 'ignored' else ''}#classes'>"
                      f"{t} ({n_of[v]})</a>" for v, t in (("watched", "Watched"), ("ignored", "Ignored"))) + "</p>"]
    if not shown:
        out.append("<p class='muted'>" + ("No failed build or run in the latest scans." if not every else
                                          f"No {view} class.") + "</p>")
        return "".join(out)
    back = f"<input type='hidden' name='View' value='{view}'>"
    trs = []
    for c in shown[:MAX_SHOWN]:
        members = "".join(
            f"<li><a href='/app/{int(m['application_id'])}#c{int(m['component_id'] or 0)}'>{e(m['application'])}</a> / "
            f"{e(m['component'])}" + (f" <a class='chip' href='#bug{m['bug']}'>report #{m['bug']}</a>" if m["bug"] else "")
            + (f"<br><span class='muted'>{e(m['message'])}</span>" if m["message"] else "") + "</li>"
            for m in c["members"][:MAX_MEMBERS])
        left = len(c["members"]) - c["flagged"]
        flag = (f" · <form method='post' action='{BASE}/classes/{c['id']}/flag' class='inline'>{csrf}{back}<button class='link' "
                f"title='Label: {e(label_of(c))}'>Flag all ({left})</button></form>" if left else "")
        other = "watch" if view == "ignored" else "ignore"
        manage = (f"<form method='post' action='{BASE}/classes/{c['id']}/keep' class='inline'>{csrf}{back}"
                  f"<input name='Note' value='{e(c['note'])}' maxlength='{MAX_NOTE}' size='48' placeholder='note: why, or what fixes it' "
                  f"aria-label='Note of the class {e(c['title'])}'> <button class='link' name='Do' value='note'>Save</button> · "
                  f"<button class='link' name='Do' value='{other}'>{'Watch again' if other == 'watch' else 'Ignore'}</button></form>")
        trs.append(f"<tr id='class{c['id']}'><td>{STAGE_TEXT[c['stage']]}</td><td><details><summary><b>{e(c['title'])}</b></summary>"
                   f"<ul class='checks small'>{members}</ul></details>"
                   + f"<div class='small' style='margin-top:6px'>{manage}{flag}"
                   + (f" <span class='muted'>ignored by {e(c['by'])}</span>" if c["by"] and c["state"] == "ignored" else "")
                   + f"</div></td><td class='num'>{c['applications']}</td><td class='num'>{len(c['members'])}</td>"
                   f"<td class='num'>{c['flagged']}</td></tr>")
    out.append("<table><thead><tr><th>Fails at</th><th>What fails</th><th class='num'>Applications</th>"
               "<th class='num'>Components</th><th class='num'>Flagged</th></tr></thead>"
               f"<tbody>{''.join(trs)}</tbody></table>")
    if len(shown) > MAX_SHOWN:
        out.append(f"<p class='muted small'>The {MAX_SHOWN} classes with the most applications of {len(shown)}.</p>")
    return "".join(out)


def route(conn, s, method: str, parts: list, form: dict):
    """POST /admin/bugs/classes/<id>/flag|keep (administrators: bugreports.route checked). None: not found."""
    from urllib.parse import quote
    from .admin import redirect
    if method != "POST" or len(parts) != 4 or not re.fullmatch(r"[0-9a-f]{12}", parts[2]) or parts[3] not in ("flag", "keep"):
        return None
    view = "?classes=ignored&" if form.get("View", [""])[0] == "ignored" else "?"
    say = lambda text: redirect(f"{BASE}{view}msg={quote(text)}#classes")  # noqa: E731
    try:
        cls = next((c for c in collect(conn) if c["id"] == parts[2]), None)
        if cls is None:
            return say("That class has no failed component any more.")
        if parts[3] == "flag":
            n = flag_all(conn, cls, s.user)
            conn.commit()
            return say(f"Flagged {n} component{'s' if n != 1 else ''} with the label “{label_of(cls)}”." if n else
                       "Every component of the class is flagged already.")
        do = form.get("Do", ["note"])[0]
        note = " ".join(form.get("Note", [""])[0].split())[:MAX_NOTE]
        keep(conn, cls["key"], {"ignore": "ignored", "watch": "watched"}.get(do), note, s.user)
        conn.commit()
        return say({"ignore": "Ignored: it is under Ignored now.", "watch": "Watched again."}.get(do, "Note saved."))
    except Exception as ex:  # noqa: BLE001      a database from before schema 67
        conn.rollback()
        print(f"failure class {parts[2]}: {type(ex).__name__}: {ex}", file=sys.stderr)
        return say("Failure classes need the database of version 0.54.9 or later.")
