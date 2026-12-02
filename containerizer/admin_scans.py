"""Admin pages for scheduled organization scans and their repositories (docs/scheduled-scans.md).

- Organization scans: what to scan (provider, organization), where the results go (registry, output
  repository), the filters, and the schedule (days and time, UTC); "Discover", "Run full scan", cancel,
  and the runs with their progress (run_progress: the repositories in progress, the step each one is on and where
  the time goes, from OrgScanRun.Activity). Tokens are not entered here: the scan uses the read-only token registered for its
  organization and the write token registered for its output repository (Source control,
  admin_credentials.py), and does not run without them.
- Discovery: a cheap first run that only lists the projects, the repositories and each one's latest
  commit (the provider's API; nothing is cloned or assessed), so administrators can disable deprecated
  projects and repositories before the first full scan.
- Repositories: every repository the scans have found, enabled or disabled, with the reason when a
  scan skipped it (Dockerfile, no application code, stale, ...) and its latest commit. Administrators
  enable or disable them one by one or in bulk; "Automatic" hands the decision back to the scan.
- Projects (Azure DevOps projects, GitLab subgroups): disabling one leaves all its repositories out
  of the full scan. A disabled repository or project is also hidden from the results pages.

The worker (worker.py) does the scanning. Same conventions as admin.py: plain HTML forms with the
session's CSRF token, everything escaped, changes audited by triggers.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qsl, urlencode

from .admin import URL_RE, Response, _code, _d, e, page, redirect

PROVIDERS = {"azure-devops": "Azure DevOps", "github": "GitHub", "gitlab": "GitLab"}
SKIP_TEXT = {"skipped-dockerfile": "Has a Dockerfile", "skipped-no-code": "No application code",
             "skipped-unsupported": "Language not supported", "skipped-no-app": "Nothing to deploy",
             "skipped-stale": "Not updated recently", "skipped-archived": "Archived", "skipped-empty": "Empty",
             "skipped-fork": "Fork", "skipped-filter": "Left out by the filter",
             "skipped-output": "The scan's output repository", "skipped-no-access": "No access to its content"}
LAST_TEXT = {"deployed": "Deployed to the sandbox", "no-a-components": "Assessed: no component rated A",
             "sandbox-off": "Assessed: its sandbox is turned off",
             "moved": "Assessed: its files are in its own output repository",
             "error": "Failed", "disabled": "Not processed (disabled)", **{k: "Skipped" for k in SKIP_TEXT}}
RUN_TEXT = {"queued": "Queued", "running": "Running", "succeeded": "Finished", "failed": "Failed",
            "cancelled": "Cancelled"}
KIND_TEXT = {"full": "Full scan", "discovery": "Discovery"}
# the appliance's own registry, the only one scans push to (org.SANDBOX_REGISTRY)
from .org import SANDBOX_REGISTRY as LOCAL_REGISTRY  # noqa: E402
BRANCH_RE = re.compile(r"(?!-)(?!.*\.\.)[A-Za-z0-9._/-]{1,200}")
ORG_RE = re.compile(r"[\w .\-/]{1,200}")
TIME_RE = re.compile(r"([01]\d|2[0-3]):([0-5]\d)")
SCAN_COLS = ("Name", "Provider", "Organization", "ApiUrl", "Registry", "OutputRepo", "OutputBranch", "ImagePullSecret", "IncludeRegex", "ExcludeRegex", "SkipForks", "StaleDays", "Verify",
             "Gate", "PushImages", "UseAi", "LlmMode", "LlmHeavy", "ScheduleDays", "ScheduleMinute", "Enabled",
             "NewReposEnabled", "DiscoveryDays", "DiscoveryMinute")
FLAGS = ("SkipForks", "Verify", "Gate", "PushImages", "UseAi", "LlmHeavy", "Enabled")
LLM_MODES = {"inline": "Inline: ask during the scan",
             "queued": "Queued: later, in the LLM queue (rules only during the scan)"}
NEW_DAYS = 7
PAUSED = " <span class='st st-off'>Paused</span>"
# header checkbox of a bulk list (app.js): checks or clears every row of the list
SELECT_ALL = "<input type='checkbox' data-select-all='{name}' aria-label='Select all {what}' title='Select all'>"
NEW_CHIP = " <span class='st st-run'>New</span>"


def _q(q: dict, k: str, default: str = "") -> str:
    return q.get(k, [default])[0][:200]


VIEW_KEYS = ("show", "scan", "q", "project", "sort")


def _view(form: dict, path: str) -> str:
    """The list view a bulk form was sent from (its hidden `view`: the list's filters), to return to it."""
    pairs = [(k, v) for k, v in parse_qsl((form.get("view") or [""])[0])
             if k in VIEW_KEYS and len(v) <= 400][:len(VIEW_KEYS)]
    return path + ("?" + urlencode(pairs) if pairs else "")


def _view_field(params: dict) -> str:
    return f"<input type='hidden' name='view' value='{e(urlencode(params))}'>"


def _back(url: str, msg: str) -> Response:
    return redirect(url + ("&" if "?" in url else "?") + urlencode({"msg": msg}))


def _project_name(name: str) -> str:
    return "(no project)" if name == "_" else name


def _repo_name(r: dict) -> str:
    return r["Name"] if r["ProjectName"] == "_" else f"{r['ProjectName']}/{r['Name']}"


def _secs(n) -> str:
    n = int(n or 0)
    if n < 90:
        return f"{n} s"
    if n < 5400:
        return f"{round(n / 60)} min"
    return f"{n / 3600:.1f} h"


def repo_state(r: dict) -> tuple[str, str, str]:
    """(state, who decides, reason) as the repository list shows them."""
    if r.get("RemovedAt"):
        return "Removed", "", f"no longer in the organization (since {_d(r['RemovedAt'])})"
    note = f" ({r['AdminNote']})" if r.get("AdminNote") else ""
    if r.get("ProjectState") == "disabled":
        pnote = f" ({r['ProjectNote']})" if r.get("ProjectNote") else ""
        return "Disabled", "administrator", f"project {r['ProjectName']} disabled by an administrator" + pnote
    skip = f"{SKIP_TEXT.get(r['SkipStatus'], r['SkipStatus'])}: {r.get('SkipReason') or ''}" if r.get("SkipStatus") else ""
    if r.get("Hidden"):
        return "Hidden", "administrator", "hidden by an administrator (disabled)" + note
    if r.get("IsHidden") and r.get("AdminState") != "enabled":
        # an automatic skip the provider's API shows (archived, empty, fork, stale, filtered), or a clone the
        # provider refused (no access): listed under Hidden
        return "Hidden", "automatic", skip + (f"; {r['AdminNote']}" if r.get("AdminNote") else "")
    if r.get("AdminState") == "disabled":
        return "Disabled", "administrator", "disabled by an administrator" + note + (f"; automatic skip: {skip}" if skip else "")
    if r.get("AdminState") == "enabled":
        over = f"; overrides the automatic skip: {SKIP_TEXT.get(r['SkipStatus'], r['SkipStatus'])}: {r['SkipReason']}" \
            if r.get("SkipStatus") else ""
        return "Enabled", "administrator", "enabled by an administrator" + note + over
    if r.get("SkipStatus"):
        return "Disabled", "automatic", skip
    if not r.get("LastStatus"):
        return "Enabled", "automatic", "new: not scanned yet" if not r.get("LatestCommitAt") else "discovered: not scanned yet"
    return "Enabled", "automatic", ""


def state_chip(state: str, who: str) -> str:
    css = {"Enabled": "st-ok", "Disabled": "st-off", "Hidden": "st-off", "Removed": "st-off"}.get(state, "")
    return f"<span class='st {css}'>{e(state)}</span>" + (f"<div class='muted small'>{e(who)}</div>" if who else "")


def run_chip(status: str) -> str:
    css = {"succeeded": "st-ok", "failed": "st-bad", "cancelled": "st-off", "running": "st-run", "queued": "st-run"}
    return f"<span class='st {css.get(status, '')}'>{e(RUN_TEXT.get(status, status))}</span>"


# --------------------------------------------------------------------------- routing

def route(adm, conn, s, a, method: str, kind: str, parts: list, q: dict, form: dict, flash: str) -> Response:
    ident = int(parts[1]) if len(parts) > 1 and re.fullmatch(r"\d{1,9}", parts[1]) else None
    action = parts[2] if len(parts) > 2 else ""
    if kind == "scans":
        if len(parts) > 1 and parts[1] == "new":
            return save_scan(conn, None, form, _local(adm)) if method == "POST" else edit_scan(adm, conn, s, a, None, flash, q)
        if ident is None:
            return list_scans(adm, conn, s, a, flash) if method == "GET" and len(parts) == 1 else _nf()
        if method == "POST":
            if action in ("run", "discover"):
                return run_now(conn, ident, "discovery" if action == "discover" else "full")
            if action == "cancel":
                return cancel_run(conn, ident, form)
            if action == "delete":
                return delete_scan(conn, ident)
            if not action:
                return save_scan(conn, ident, form, _local(adm))
            return _nf()
        if action == "runs" and len(parts) == 4 and re.fullmatch(r"\d{1,9}", parts[3]):
            return run_progress(adm, conn, s, a, ident, int(parts[3]), flash)
        return edit_scan(adm, conn, s, a, ident, flash, q) if not action else _nf()
    if kind == "repositories":
        if len(parts) > 1 and parts[1] == "projects":
            pid = int(parts[2]) if len(parts) > 2 and re.fullmatch(r"\d{1,9}", parts[2]) else None
            if len(parts) == 2 and method == "GET":
                return list_projects(adm, conn, s, a, q, flash)
            if len(parts) == 3 and parts[2] == "bulk" and method == "POST":
                return bulk_projects(conn, form)
            if len(parts) == 3 and pid is not None:
                return save_project(conn, pid, form) if method == "POST" else edit_project(adm, conn, s, a, pid, flash)
            if len(parts) == 4 and pid is not None and parts[3] == "scan" and method == "POST":
                return scan_now(conn, [pid], [], f"/admin/repositories/projects/{pid}")
            return _nf()
        if method == "POST" and len(parts) > 1 and parts[1] == "bulk":
            return bulk_repos(conn, form)
        if ident is not None and action == "scan" and method == "POST":
            return scan_now(conn, [], [ident], f"/admin/repositories/{ident}")
        if ident is not None and not action:
            return save_repo(conn, ident, form) if method == "POST" else edit_repo(adm, conn, s, a, ident, flash)
        if len(parts) == 1 and method == "GET":
            return list_repos(adm, conn, s, a, q, flash)
    return _nf()


def _heavy_state() -> str:
    from .ai import heavy_allowed
    return ("allowed on this appliance" if heavy_allowed() else
            "off on this appliance: set CZ_LLM_HEAVY=true in /etc/containerizer/appliance.env and reboot")


def _grafana(adm) -> str:
    url = getattr(adm, "grafana_url", "")
    return (f" Progress, results over time and the worker's machine: <a href='{e(url)}' rel='noopener noreferrer'"
            f" target='_blank'>Grafana dashboard ↗</a>.") if url else ""


def _nf() -> Response:
    return Response(404, page("Not found", "<h1>Not found</h1>"))


# --------------------------------------------------------------------------- organization scans

def _scans(conn) -> list[dict]:
    cur = conn.cursor(as_dict=True)
    cur.execute("""SELECT s.*, x.RunId, x.Status AS RunStatus, x.StartedAt, x.FinishedAt, x.RequestedAt, x.Message,
                          x.ReposDone, x.ReposTotal,
                          x.Kind,
                          (SELECT COUNT(*) FROM cz.vOrgRepository r WHERE r.ScanId = s.ScanId AND r.RemovedAt IS NULL AND r.Active = 1) AS ReposOn,
                          (SELECT COUNT(*) FROM cz.vOrgRepository r WHERE r.ScanId = s.ScanId AND r.RemovedAt IS NULL AND r.Active = 0) AS ReposOff
                   FROM cz.OrgScan s
                   OUTER APPLY (SELECT TOP (1) * FROM cz.OrgScanRun r WHERE r.ScanId = s.ScanId ORDER BY r.RunId DESC) x
                   ORDER BY s.Name""")
    return cur.fetchall()


def _next(scan: dict, kind: str = "full") -> str:
    from .worker import aware, next_run, utcnow
    if not scan["Enabled"]:
        return "paused"
    col, days, minute = (("NextRunAt", "ScheduleDays", "ScheduleMinute") if kind == "full" else
                         ("NextDiscoveryAt", "DiscoveryDays", "DiscoveryMinute"))
    if not scan.get(days) and kind != "full":
        return ""
    n = aware(scan[col]) if scan.get(col) else next_run(scan.get(days) or 0, scan.get(minute) or 0, utcnow())
    return f"next {_d(n.replace(tzinfo=None))}" if n else ""


def discovery_text(scan: dict) -> str:
    """The discovery schedule (schema 59): empty when there is none."""
    from .worker import schedule_text
    if not scan.get("DiscoveryDays"):
        return ""
    return "Discovery: " + schedule_text(scan["DiscoveryDays"], scan.get("DiscoveryMinute") or 0).replace("Every day", "every day")


def list_scans(adm, conn, s, a, flash: str) -> Response:
    from .worker import schedule_text
    from .credentials import load
    creds = load(conn)
    rows = []
    for r in _scans(conn):
        missing = " <span class='st st-bad' title='Add the token under Source control'>Token missing</span>" \
            if creds.problems(r) else ""
        last = "<span class='muted'>never run</span>"
        if r["RunId"]:
            when = r["FinishedAt"] or r["StartedAt"] or r["RequestedAt"]
            prog = f" {int(r['ReposDone'] or 0)}/{int(r['ReposTotal'] or 0)}" if r["RunStatus"] == "running" else ""
            kind = " <span class='muted small'>discovery</span>" if r["Kind"] == "discovery" else ""
            if prog and r["Kind"] != "discovery":
                prog = f" <a href='/admin/scans/{int(r['ScanId'])}/runs/{int(r['RunId'])}'>{e(prog.strip())} · progress</a>"
            else:
                prog = e(prog)
            last = f"{run_chip(r['RunStatus'])}{kind}{prog} <span class='muted small'>{_d(when)}</span>" \
                   f"<div class='muted small'>{e(r['Message'] or '')}</div>"
        rows.append(
            f"<tr><td><a href='/admin/scans/{int(r['ScanId'])}'>{e(r['Name'])}</a>{'' if r['Enabled'] else PAUSED}{missing}</td>"
            f"<td>{e(PROVIDERS.get(r['Provider'], r['Provider']))}: <b>{e(r['Organization'])}</b>"
            f"<div class='muted small'>{e(r['ApiUrl'] or '')}</div></td>"
            f"<td>{e(schedule_text(r['ScheduleDays'], r['ScheduleMinute']))}<div class='muted small'>{e(_next(r))}</div>"
            + (f"<div class='small'>{e(discovery_text(r))}</div><div class='muted small'>{e(_next(r, 'discovery'))}</div>"
               if r.get("DiscoveryDays") else "") + "</td>"
            f"<td>{last}</td>"
            f"<td class='num'><a href='/admin/repositories?scan={int(r['ScanId'])}&amp;show=enabled'>{int(r['ReposOn'])}</a> / "
            f"<a href='/admin/repositories?scan={int(r['ScanId'])}&amp;show=disabled'>{int(r['ReposOff'])}</a></td></tr>")
    body = (f"<p class='muted'>Organization scans run <code>containerizer org</code> on every repository of an Azure DevOps "
            f"organization, GitHub organization or GitLab group, on the days and at the time you choose. The scan worker "
            f"(<code>containerizer worker</code>) runs them and keeps the repositories' clones between runs. Start a new "
            f"scan with <b>Discover</b>: it only lists the projects, repositories and latest commits, so you can disable "
            f"deprecated ones before the first full scan.{_grafana(adm)}</p>"
            f"<p><a class='chip' href='/admin/scans/new'>+ Add an organization scan</a></p>"
            f"<table><thead><tr><th>Scan</th><th>Organization</th><th>Schedule</th><th>Latest run</th>"
            f"<th class='num'>Repositories<div class='small'>enabled / disabled</div></th></tr></thead>"
            f"<tbody>{''.join(rows) or '<tr><td colspan=5 class=muted>No organization scans yet.</td></tr>'}</tbody></table>")
    return Response(200, adm._shell(s, a, "Organization scans", "scans", body, flash))


def _local(adm) -> str | None:
    """The local registry on the appliance (it has one), else None."""
    return LOCAL_REGISTRY if getattr(adm, "system", None) else None


def _output_repos(conn) -> list[str]:
    """The repositories with an enabled write token (Source control): what a scan can commit its results to."""
    from .credentials import load
    return sorted({c.scope for c in load(conn).items if c.purpose == "write" and c.enabled}, key=str.casefold)


def _output_select(current: str, repos: list[str]) -> str:
    """The output repository: one with a write token, or none. A saved URL without a token stays selectable."""
    from .credentials import repo_key
    cur = (current or "").strip()
    known = {repo_key(r) for r in repos}
    opts = [("", "none: the results are kept on the worker")] + [(r, r) for r in repos]
    if cur and repo_key(cur) not in known:
        opts.append((cur, f"{cur} (no write token)"))
    sel = next((v for v, _ in opts if v and cur and repo_key(v) == repo_key(cur)), "")
    html = "".join(f"<option value='{e(v)}'{' selected' if v == sel else ''}>{e(t)}</option>" for v, t in opts)
    hint = "" if repos else (" <a href='/admin/source-control'>Register one</a> under Source control with a write token.")
    return (f"<label for='OutputRepo'>Output repository <span class=muted>(the Dockerfiles, manifests and "
            f"Flux files are committed to it; the repositories with a write token under Source control)</span></label>"
            f"<select id='OutputRepo' name='OutputRepo'>{html}</select>"
            + (f"<p class='muted small'>No repository has a write token yet.{hint}</p>" if hint else ""))


def _slots() -> int:
    from .org import repo_slots
    return repo_slots()


def _cores() -> str:
    import os
    n = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else (os.cpu_count() or 0)
    return f"{n} CPU core{'s' if n != 1 else ''}" if n else "unknown CPU cores"


def _scan_form(adm, s, scan: dict, ident, repos: list[str] | None = None) -> str:
    from .worker import DAYS
    v = {k: ("" if scan.get(k) is None else scan.get(k)) for k in SCAN_COLS}

    def inp(name, label, help="", required=False, ph="", maxlen=400, typ="text"):
        return (f"<label for='{name}'>{label}{f' <span class=muted>({help})</span>' if help else ''}</label>"
                f"<input id='{name}' name='{name}' type='{typ}' maxlength='{maxlen}'{' required' if required else ''}"
                f" placeholder='{e(ph)}' value='{e(str(v[name]))}'>")

    def chk(name, label):
        return f"<label class='check'><input type='checkbox' name='{name}' value='1'{' checked' if v[name] else ''}> {label}</label>"
    prov = "".join(f"<option value='{k}'{' selected' if v['Provider'] == k else ''}>{t}</option>" for k, t in PROVIDERS.items())
    modes = "".join(f"<option value='{k}'{' selected' if (v['LlmMode'] or 'inline') == k else ''}>{e(t)}</option>"
                    for k, t in LLM_MODES.items())
    days = "".join(f"<label class='check day'><input type='checkbox' name='day' value='{i}'"
                   f"{' checked' if int(v['ScheduleDays'] or 0) & (1 << i) else ''}> {d}</label>" for i, d in enumerate(DAYS))
    minute = int(v["ScheduleMinute"] if v["ScheduleMinute"] != "" else 120)
    ddays = "".join(f"<label class='check day'><input type='checkbox' name='dday' value='{i}'"
                    f"{' checked' if int(v['DiscoveryDays'] or 0) & (1 << i) else ''}> {d}</label>" for i, d in enumerate(DAYS))
    dminute = int(v["DiscoveryMinute"] if v["DiscoveryMinute"] != "" else 60)
    new_on = v.get("NewReposEnabled", True) not in (False, 0, "0")
    new_opts = "".join(f"<option value='{k}'{' selected' if (k == '1') == new_on else ''}>{t}</option>"
                       for k, t in (("1", "Enabled by default: the scan decides (automatic)"),
                                    ("0", "Disabled by default: an administrator enables them")))
    action = f"/admin/scans/{ident}" if ident else "/admin/scans/new"
    return f"""<form method='post' action='{action}' class='edit'>{adm._csrf(s)}
<label for='Name'>Name</label><input id='Name' name='Name' required maxlength='200' value='{e(str(v['Name']))}'>
<h3>Organization</h3>
<label for='Provider'>Provider</label><select id='Provider' name='Provider'>{prov}</select>
{inp('Organization', 'Organization', 'Azure DevOps organization or collection, GitHub organization, GitLab group path', True, 'contoso', 200)}
{inp('ApiUrl', 'Server', 'self-hosted only: https://ghe.example.com/api/v3, https://gitlab.example.com, https://tfs.example.com/tfs', ph='https://', typ='url')}
<p class='muted small'>The scan reads the organization with the read-only token registered for it under
<a href='/admin/source-control'>Source control</a>; an organization without one is not scanned.</p>
{inp('IncludeRegex', 'Only repositories matching', 'regular expression on project/repository; empty: all', ph='^Billing/')}
{inp('ExcludeRegex', 'Leave out repositories matching', 'regular expression on project/repository', ph='(^|/)(sandbox|playground)')}
{chk('SkipForks', 'Skip forks')}
{inp('StaleDays', 'Skip repositories not updated for', 'days; 0 keeps all', maxlen=4, typ='number')}
<label for='NewReposEnabled'>New repositories</label><select id='NewReposEnabled' name='NewReposEnabled'>{new_opts}</select>
<p class='muted small'>Disabled: every repository the scan finds from now on (the first discovery too) starts disabled, and
the full scan leaves it out until you enable it under <a href='/admin/repositories'>Repositories</a>. Repositories
already found keep their setting.</p>
<h3>Results</h3>
<p class='muted small'>Images go to the appliance's own registry (<code>{LOCAL_REGISTRY}</code>), which serves the
sandbox cluster and needs no credentials.</p>
{_output_select(str(v['OutputRepo']), repos or [])}
{inp('OutputBranch', 'Output branch', '', maxlen=200)}
<p class='muted small'>Pushing uses the write token registered for this repository URL under Source control, never the
organization's read-only token. The output repository is never scanned.</p>
<p class='muted small'>Repositories are scanned several at a time, each in its own process, shared by every run going
at once: 80% of the machine's {_cores()} by default. <code>CONTAINERIZER_PARALLEL_REPOS</code> in the worker's
environment chooses another number, also above the cores, since a repository spends much of its time waiting
(the LLM, image pulls and builds). Each one also needs memory (about 1 GB, more with Build and run) and asks the
LLM on its own.</p>
{chk('Verify', 'Build and run every component before rating it')}
<p class='muted small'>Slow: every component is built and started in a container, and with "Ask the LLM" each failure is
diagnosed by the LLM too. Off (the default for new scans): the rating comes
from the rules alone.</p>
{chk('Gate', 'Security gate: lint, image vulnerability scan, hardened run (recommended)')}
{chk('UseAi', 'Ask the LLM about uncertain components and unexplained failures')}
<label for='LlmMode'>LLM reviews</label><select id='LlmMode' name='LlmMode'>{modes}</select>
<p class='muted small'>Queued: the scan asks the LLM nothing, so a slow self-hosted LLM does not hold it up. The
component reviews wait in the <a href='/admin/llm-queue'>LLM queue</a> (uncertain components first, then a second
opinion on blockers and rewrites); each answer is used by the next scan of its repository. Failures are not diagnosed
by the LLM in this mode.</p>
{chk('LlmHeavy', 'LLM-heavy mode: platform migrations and the sandbox tester ask the LLM as often as they need')}
<p class='muted small'>LLM-heavy mode needs "Ask the LLM" with inline reviews and is used only when the appliance allows it
({_heavy_state()}). It makes many more LLM calls; their tokens and estimated cost are on the Grafana dashboard.
Repositories with a Dockerfile are migrated from Docker Swarm, Nomad, Azure Container Apps or ECS when you enable them
under <a href='/admin/repositories'>Repositories</a>.</p>
<h3>Schedule</h3>
<div class='days'>{days}</div>
<label for='At'>At <span class='muted'>(UTC; no day selected: only on demand)</span></label>
<input id='At' name='At' type='time' value='{minute // 60:02d}:{minute % 60:02d}'>
<h3>Discovery schedule</h3>
<p class='muted small'>A discovery only asks the provider's API: the new and removed repositories, each one's latest
commit and the application ID in its <code>metadata.json</code>. Nothing is cloned or built. At the end the applications
are mapped to products by those IDs, so a <code>metadata.json</code> added since the last full scan maps its
application overnight. A discovery due while another run of the scan is on is skipped (a full scan reads the same).</p>
<div class='days'>{ddays}</div>
<label for='DiscoveryAt'>At <span class='muted'>(UTC; no day selected: no scheduled discovery)</span></label>
<input id='DiscoveryAt' name='DiscoveryAt' type='time' value='{dminute // 60:02d}:{dminute % 60:02d}'>
{chk('Enabled', 'Enabled (unchecked: paused, no runs)')}
<div><button>{'Save' if ident else 'Add'}</button> <a href='/admin/scans'>Cancel</a></div></form>"""


def edit_scan(adm, conn, s, a, ident, flash: str, q: dict) -> Response:
    from .worker import check_scan, schedule_text
    if ident is None:
        # a new scan: build and run on, LLM reviews queued, no schedule (on demand) and new repositories disabled until
        # an administrator enables them
        scan = {"Provider": "github", "OutputBranch": "main", "Registry": LOCAL_REGISTRY, "SkipForks": True, "StaleDays": 183, "Verify": True,
                "Gate": True, "PushImages": True, "UseAi": False, "LlmMode": "queued", "LlmHeavy": False, "ScheduleDays": 0, "ScheduleMinute": 120, "Enabled": True,
                "NewReposEnabled": False, "DiscoveryDays": 127, "DiscoveryMinute": 60}
        return Response(200, adm._shell(s, a, "New organization scan", "scans", _scan_form(adm, s, scan, None, _output_repos(conn)), flash))
    cur = conn.cursor(as_dict=True)
    cur.execute("SELECT * FROM cz.OrgScan WHERE ScanId = %s", (ident,))
    scan = cur.fetchone()
    if not scan:
        return _nf()
    cur.execute("SELECT TOP (30) * FROM cz.OrgScanRun WHERE ScanId = %s ORDER BY RunId DESC", (ident,))
    runs = cur.fetchall()
    active = next((r for r in runs if r["Status"] in ("queued", "running")), None)
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    notes = []
    from . import credentials as cr
    from .admin_credentials import _key, scan_tokens
    problems = check_scan(scan, None, cr.load(conn), _key(adm)[1])
    if problems:
        notes.append("This scan cannot run: " + "; ".join(problems))
    if active and active["Status"] == "queued" and active["RequestedAt"] < now - timedelta(minutes=3):
        notes.append("The queued run has not been picked up for a few minutes: is the scan worker "
                     "(containerizer worker) running?")
    if active and active["Status"] == "running" and active["HeartbeatAt"] and active["HeartbeatAt"] < now - timedelta(minutes=3):
        notes.append(f"The worker running it has not reported since {_d(active['HeartbeatAt'])}.")
    rows = []
    for r in runs:
        who = "schedule" if r["TriggeredBy"] == "schedule" else f"Run now by {r['RequestedBy'] or '?'}"
        scope = _scope_text(r.get("Scope"))
        took = ""
        if r["StartedAt"]:
            took = _secs(((r["FinishedAt"] or now) - r["StartedAt"]).total_seconds())
        counts = ""
        if r["ReposTotal"] is not None:
            counts = (f"{int(r['ReposDone'] or 0)} of {int(r['ReposTotal'])}<div class='muted small'>"
                      f"{int(r['ReposDeployed'] or 0)} deployed · {int(r['ReposSkipped'] or 0)} skipped · "
                      f"{int(r['ReposErrors'] or 0)} failed · {int(r['ReposNew'] or 0)} new</div>")
        cancel = ""
        if r["Status"] in ("queued", "running") and not r["CancelRequested"]:
            cancel = (f"<form method='post' action='/admin/scans/{ident}/cancel' class='inline'>{adm._csrf(s)}"
                      f"<input type='hidden' name='RunId' value='{int(r['RunId'])}'><button class='link'>Cancel</button></form>")
        elif r["CancelRequested"] and r["Status"] == "running":
            cancel = "<div class='muted small'>cancelling now: the repositories in progress are ended</div>"
        current = ""
        if r["Status"] == "running":
            current = "".join(f"<div class='muted small'>{e(x['repo'])}: {e(x.get('step') or 'starting')}</div>"
                              for x in _activity(r).get("active", [])[:3]) or \
                (f"<div class='muted small'>now: {e(r['CurrentRepo'])}</div>" if r["CurrentRepo"] else "")
        progress = (f"<div class='small'><a href='/admin/scans/{ident}/runs/{int(r['RunId'])}'>Progress</a></div>"
                    if r["StartedAt"] and (r.get("Kind") or "full") == "full" else "")
        kind = KIND_TEXT.get(r.get("Kind") or "full", r.get("Kind")) + (f": {scope}" if scope else "")
        rows.append(f"<tr><td class='num'>{int(r['RunId'])}</td><td>{run_chip(r['Status'])}{progress}"
                    f"<div class='muted small'>{e(kind)}</div>{current}{cancel}</td>"
                    f"<td class='nowrap'>{_d(r['StartedAt'] or r['RequestedAt'])}<div class='muted small'>{e(who)}"
                    f"{' · ' + e(r['Worker']) if r['Worker'] else ''}</div></td><td class='num'>{took}</td>"
                    f"<td>{counts}</td><td class='small'>{e(r['Message'] or '')}</td></tr>")
    runbtn = ""
    if scan["Enabled"] and not active and not problems:
        runbtn = (f"<form method='post' action='/admin/scans/{ident}/discover' class='inline'>{adm._csrf(s)}"
                  f"<button class='secondary' title='List the projects, repositories and latest commits only: nothing is "
                  f"cloned or assessed'>Discover</button></form> "
                  f"<form method='post' action='/admin/scans/{ident}/run' class='inline'>{adm._csrf(s)}"
                  f"<button>Run full scan</button></form>")
    if not any(r.get("Kind") == "discovery" for r in runs) and not any(r["Status"] == "succeeded" for r in runs):
        notes.append("Not scanned yet: press Discover first. It lists the projects, repositories and their latest "
                     "commits without cloning anything, so you can disable deprecated ones (Repositories, Projects) "
                     "before the first full scan.")
    delete = (f"<form method='post' action='/admin/scans/{ident}/delete' class='danger'>{adm._csrf(s)}"
              f"<button>Delete {e(scan['Name'])}</button></form>" if not runs else
              "<p class='muted small'>A scan that has run is kept with its history: pause it instead (uncheck Enabled).</p>")
    body = (f"{''.join(f'<p class=note>{e(n)}</p>' for n in notes)}"
            f"<div class='formrow'>{runbtn}<span>{e(schedule_text(scan['ScheduleDays'], scan['ScheduleMinute']))}"
            f"{' · ' + e(_next(scan)) if _next(scan) else ''}"
            f"{' · ' + e(discovery_text(scan)) if discovery_text(scan) else ''}"
            f"{' · ' + e(_next(scan, 'discovery')) if _next(scan, 'discovery') else ''}</span> · <a href='/admin/repositories?scan={ident}'>Repositories</a> · "
            f"<a href='/admin/repositories/projects?scan={ident}'>Projects</a></div>"
            f"{scan_tokens(conn, scan)}"
            f"<h2>Runs</h2><table><thead><tr><th class='num'>#</th><th>Status</th><th>Started</th><th class='num'>Took</th>"
            f"<th>Repositories</th><th>Result</th></tr></thead>"
            f"<tbody>{''.join(rows) or '<tr><td colspan=6 class=muted>Not run yet.</td></tr>'}</tbody></table>"
            f"<h2>Settings</h2>{_scan_form(adm, s, scan, ident, _output_repos(conn))}{delete}"
            f"<h2>Changes</h2>{adm._history(conn, 'OrgScan', ident)}")
    return Response(200, adm._shell(s, a, scan["Name"], "scans", body, flash))


# --------------------------------------------------------------------------- progress of a run

REFRESH = 10            # seconds between reloads of a running scan's progress page
SLOW_STEP = 15 * 60     # a step this long is marked: is it stuck, or is that repository just big?


def _activity(run: dict) -> dict:
    try:
        return json.loads(run.get("Activity") or "{}") or {}
    except ValueError:
        return {}


def run_progress(adm, conn, s, a, ident: int, run_id: int, flash: str) -> Response:
    """One run of an organization scan: the repositories in progress and the step each one is on (cloning,
    assessing, LLM review, verifying, the security gate, pushing, ...), how long they have been on it, an estimate
    of the end, where the time goes (each step's total over the repositories), and the slowest and latest ones.
    Reloads itself every REFRESH seconds while the run is queued or running."""
    import time as _time
    cur = conn.cursor(as_dict=True)
    cur.execute("SELECT r.*, s.Name AS ScanName, s.Parallel FROM cz.OrgScanRun r JOIN cz.OrgScan s ON s.ScanId = r.ScanId "
                "WHERE r.RunId = %s AND r.ScanId = %s", (run_id, ident))
    run = cur.fetchone()
    if not run:
        return _nf()
    live = run["Status"] in ("queued", "running")
    act = _activity(run)
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    t_now = _time.time()
    done, total = int(run["ReposDone"] or 0), run["ReposTotal"]
    took = ((run["FinishedAt"] or now) - run["StartedAt"]).total_seconds() if run["StartedAt"] else 0
    facts = [("Status", run_chip(run["Status"]) + (" <span class='muted small'>cancelling now: the repositories in "
                                                    "progress are ended</span>" if run["CancelRequested"] and live else "")),
             ("Started", f"{_d(run['StartedAt'] or run['RequestedAt'])}" + (f" · {e(run['Worker'])}" if run["Worker"] else "")),
             ("Took" if not live else "Running for", _secs(took) if run["StartedAt"] else "")]
    if total is not None:
        pct = f" ({round(100 * done / total)} %)" if total else ""
        facts.append(("Repositories", f"{done} of {int(total)} done{pct} · {int(run['ReposDeployed'] or 0)} deployed · "
                                      f"{int(run['ReposSkipped'] or 0)} skipped · {int(run['ReposErrors'] or 0)} failed"))
        if done and took:
            facts.append(("Pace", f"{_secs(took / done)} a repository on average"
                                  + (f", several at a time (the worker's limit, shared by the runs going)" if _slots() > 1 else "")))
        if live and done and total > done:
            left = took / done * (total - done)
            end = now + timedelta(seconds=left)
            facts.append(("Estimated end", f"{_d(end)} <span class='muted small'>(in about {_secs(left)}, at the pace "
                                           f"so far)</span>"))
    if live and act.get("phase") and act["phase"] != "Scanning the repositories":     # that one: In progress says it
        facts.append(("Now", f"{e(act['phase'])} <span class='muted small'>for "
                             f"{_secs(t_now - (act.get('phase_since') or t_now))}</span>"))
    if run["HeartbeatAt"] and live and run["HeartbeatAt"] < now - timedelta(minutes=3):
        facts.append(("Worker", f"<span class='st st-bad'>No report since {_d(run['HeartbeatAt'])}</span>"))
    if run["Message"]:
        facts.append(("Result", e(run["Message"])))
    meta = "".join(f"<div><span class='label'>{k}</span> {v}</div>" for k, v in facts if v)

    active = act.get("active", []) if run["Status"] == "running" else []
    rows = []
    for x in sorted(active, key=lambda x: x.get("started") or 0):
        on = t_now - (x.get("since") or t_now)
        slow = " <span class='st st-warn' title='More than 15 minutes on this step: the line below says what it is doing'>slow</span>" if on > SLOW_STEP else ""
        det = ""
        if x.get("detail"):
            det = (f"<div class='muted small'>{e(x['detail'])}"
                   + (f" · {_secs(t_now - x['detail_since'])}" if x.get("detail_since") else "") + "</div>")
        rows.append(f"<tr><td class='num'>{int(x.get('n') or 0)}</td><td>{e(x.get('repo', ''))}</td>"
                    f"<td>{e(x.get('step') or 'starting')}{slow}{det}</td><td class='num'>{_secs(on)}</td>"
                    f"<td class='num'>{_secs(t_now - (x.get('started') or t_now))}</td></tr>")
    in_progress = ""
    if run["Status"] == "running":
        in_progress = (f"<h2>In progress</h2><table><thead><tr><th class='num'>#</th><th>Repository</th><th>Step</th>"
                       f"<th class='num'>On this step</th><th class='num'>Repository so far</th></tr></thead><tbody>"
                       f"{''.join(rows) or '<tr><td colspan=5 class=muted>No repository right now.</td></tr>'}</tbody></table>")

    # where the time goes: the finished steps, and the ones in progress so far
    steps = {k: {"seconds": float(v.get("seconds") or 0), "repos": int(v.get("repos") or 0)}
             for k, v in (act.get("steps") or {}).items()}
    for x in active:
        if x.get("step"):
            t = steps.setdefault(x["step"], {"seconds": 0.0, "repos": 0})
            t["seconds"] += max(0.0, t_now - (x.get("since") or t_now))
            t["repos"] += 1
    spent = sum(v["seconds"] for v in steps.values()) or 1
    trows = "".join(
        f"<tr><td>{e(k)}</td><td class='num'>{_secs(v['seconds'])}</td><td class='num'>{round(100 * v['seconds'] / spent)} %</td>"
        f"<td class='num'>{v['repos']}</td><td class='num'>{_secs(v['seconds'] / v['repos']) if v['repos'] else ''}</td></tr>"
        for k, v in sorted(steps.items(), key=lambda kv: -kv[1]["seconds"]))
    where = ""
    if trows:
        where = (f"<h2>Where the time goes</h2><p class='muted small'>Each step's time over the repositories of this run"
                 f"{' (summed over the repositories scanned at the same time)' if _slots() > 1 else ''}.</p>"
                 f"<table><thead><tr><th>Step</th><th class='num'>Time</th><th class='num'>Share</th>"
                 f"<th class='num'>Repositories</th><th class='num'>Average</th></tr></thead><tbody>{trows}</tbody></table>")

    def _reason(r: dict) -> str:
        return (f"<div class='muted small'>{e((r['LastReason'] or '')[:160])}</div>"
                if r["LastStatus"] == "error" and r["LastReason"] else "")

    def repo_rows(order: str) -> str:
        cur.execute(f"SELECT TOP (10) RepositoryId, ProjectName, Name, LastStatus, LastReason, LastSeconds, LastScannedAt "
                    f"FROM cz.OrgRepository WHERE ScanId = %s AND LastRunId = %s ORDER BY {order}", (ident, run_id))
        return "".join(
            f"<tr><td><a href='/admin/repositories/{int(r['RepositoryId'])}'>{e(_repo_name(r))}</a></td>"
            f"<td>{e(LAST_TEXT.get(r['LastStatus'], r['LastStatus'] or ''))}"
            f"{_reason(r)}</td>"
            f"<td class='num'>{_secs(r['LastSeconds']) if r['LastSeconds'] is not None else ''}</td>"
            f"<td class='nowrap'>{_d(r['LastScannedAt'])}</td></tr>" for r in cur.fetchall())
    head = ("<table><thead><tr><th>Repository</th><th>Result</th><th class='num'>Took</th><th>Finished</th></tr></thead>"
            "<tbody>{}</tbody></table>")
    slowest, latest = repo_rows("LastSeconds DESC"), repo_rows("LastScannedAt DESC, RepositoryId DESC")
    lists = ""
    if latest:
        lists = (f"<h2>Finished most recently</h2>{head.format(latest)}"
                 f"<h2>Slowest</h2>{head.format(slowest)}")
    note = (f"<p class='muted small'>This page reloads every {REFRESH} seconds while the run is in progress.</p>"
            if live else "")
    body = (f"<div class='formrow'><a href='/admin/scans/{ident}'>← {e(run['ScanName'])}</a> · "
            f"<a href='/admin/repositories?scan={ident}'>Repositories</a></div>{note}"
            f"<div class='meta'>{meta}</div>{in_progress}{where}{lists}")
    return Response(200, adm._shell(s, a, f"{run['ScanName']}: run #{run_id}", "scans", body, flash,
                                    refresh=REFRESH if live else 0))


def validate_scan(form: dict, local_registry: str | None = None) -> tuple[dict, list[str]]:
    """The scan settings from the form. local_registry (the appliance): the registry when the form names none."""
    errors, v = [], {}

    def text(k, label, required=False, n=400, rx=None, msg=""):
        val = " ".join(form.get(k, [""])[0].split())
        if not val:
            if required:
                errors.append(f"{label} is required")
            v[k] = None
            return
        if len(val) > n:
            errors.append(f"{label} is longer than {n} characters")
        elif rx is not None and not rx.fullmatch(val):
            errors.append(msg or f"{label} is not valid")
        v[k] = val
    text("Name", "Name", True, 200)
    v["Provider"] = form.get("Provider", [""])[0]
    if v["Provider"] not in PROVIDERS:
        errors.append("Choose a provider")
    text("Organization", "Organization", True, 200, ORG_RE, "Organization: letters, digits, space, . _ - and / only")
    text("ApiUrl", "Server", n=400, rx=URL_RE, msg="Server must be a plain https:// address")
    v["Registry"] = LOCAL_REGISTRY             # always the appliance's own registry: pushed, no pull secret
    text("OutputRepo", "Output repository", n=400, rx=URL_RE, msg="Output repository must be a plain https:// address")
    text("OutputBranch", "Output branch", n=200, rx=BRANCH_RE, msg="Output branch is not a valid branch name")
    v["OutputBranch"] = v["OutputBranch"] or "main"
    v["ImagePullSecret"] = None
    for k, label in (("IncludeRegex", "Only repositories matching"), ("ExcludeRegex", "Leave out repositories matching")):
        text(k, label, n=400)
        if v[k]:
            try:
                re.compile(v[k])
            except re.error as ex:
                errors.append(f"{label}: {ex}")
    sd = form.get("StaleDays", ["183"])[0].strip() or "0"
    if not re.fullmatch(r"\d{1,4}", sd) or int(sd) > 3650:
        errors.append("Skip repositories not updated for: 0 to 3650 days")
        sd = "0"
    v["StaleDays"] = int(sd)
    for k in FLAGS:
        v[k] = form.get(k, [""])[0] == "1"
    v["PushImages"] = True
    v["NewReposEnabled"] = form.get("NewReposEnabled", ["1"])[0] != "0"
    if v["LlmHeavy"] and not v["UseAi"]:
        errors.append("LLM-heavy mode needs \"Ask the LLM\" too")
    v["LlmMode"] = form.get("LlmMode", ["inline"])[0] or "inline"
    if v["LlmMode"] not in LLM_MODES:
        errors.append("LLM reviews: inline or queued")
        v["LlmMode"] = "inline"
    if v["LlmHeavy"] and v["LlmMode"] != "inline":
        errors.append("LLM-heavy mode needs inline LLM reviews: it asks the LLM during the scan")
    v["ScheduleDays"] = sum(1 << int(d) for d in set(form.get("day", [])) if re.fullmatch(r"[0-6]", d))
    m = TIME_RE.fullmatch(form.get("At", ["02:00"])[0].strip())
    if not m:
        errors.append("At: a time as HH:MM")
    v["ScheduleMinute"] = int(m[1]) * 60 + int(m[2]) if m else 120
    v["DiscoveryDays"] = sum(1 << int(d) for d in set(form.get("dday", [])) if re.fullmatch(r"[0-6]", d))
    m = TIME_RE.fullmatch(form.get("DiscoveryAt", ["01:00"])[0].strip() or "01:00")
    if not m:
        errors.append("Discovery at: a time as HH:MM")
    v["DiscoveryMinute"] = int(m[1]) * 60 + int(m[2]) if m else 60
    return v, errors


def save_scan(conn, ident, form: dict, local_registry: str | None = None) -> Response:
    v, errors = validate_scan(form, local_registry)
    back = f"/admin/scans/{ident}" if ident else "/admin/scans/new"
    if errors:
        return _back(back, "; ".join(errors))
    cur = conn.cursor()
    try:
        if ident:
            cur.execute("UPDATE cz.OrgScan SET " + ", ".join(f"{k} = %s" for k in SCAN_COLS) + ", NextRunAt = NULL, "
                        "NextDiscoveryAt = NULL WHERE ScanId = %s", (*(v[k] for k in SCAN_COLS), ident))
            if cur.rowcount == 0:
                conn.rollback()
                return _nf()
        else:
            cur.execute(f"INSERT cz.OrgScan ({', '.join(SCAN_COLS)}) VALUES ({', '.join(['%s'] * len(SCAN_COLS))}); "
                        "SELECT CAST(SCOPE_IDENTITY() AS int)", tuple(v[k] for k in SCAN_COLS))
            ident = cur.fetchone()[0]
        conn.commit()
    except Exception as ex:
        conn.rollback()
        if _code(ex) in (2601, 2627):
            return _back(back, f"There already is a scan named {v['Name']}.")
        raise
    return _back(f"/admin/scans/{ident}", "Saved. The worker picks up the new settings at the next run.")


def run_now(conn, ident: int, kind: str = "full") -> Response:
    cur = conn.cursor()
    cur.execute("EXEC cz.QueueOrgScanRun @ScanId = %s, @TriggeredBy = N'manual', @Kind = %s", (ident, kind))
    rid = cur.fetchone()[0]
    conn.commit()
    if not rid:
        return _back(f"/admin/scans/{ident}", "Not queued: the scan is paused, or a run is already queued or running.")
    if kind == "discovery":
        return _back(f"/admin/scans/{ident}", f"Discovery #{rid} queued. The worker lists the projects and repositories "
                                              "within a minute; then disable the ones the full scan should leave out.")
    return _back(f"/admin/scans/{ident}", f"Run #{rid} queued. The worker starts it within a minute.")


def cancel_run(conn, ident: int, form: dict) -> Response:
    rid = form.get("RunId", [""])[0]
    if not re.fullmatch(r"\d{1,9}", rid):
        return _back(f"/admin/scans/{ident}", "No run selected.")
    cur = conn.cursor()
    cur.execute("SELECT ScanId FROM cz.OrgScanRun WHERE RunId = %s", (int(rid),))
    row = cur.fetchone()
    if not row or row[0] != ident:
        return _nf()
    cur.execute("EXEC cz.CancelOrgScanRun @RunId = %s", (int(rid),))
    n = cur.fetchone()[0]
    conn.commit()
    return _back(f"/admin/scans/{ident}", f"Run #{rid}: cancelled." if n else f"Run #{rid} had already finished.")


def delete_scan(conn, ident: int) -> Response:
    try:
        conn.cursor().execute("DELETE cz.OrgScan WHERE ScanId = %s", (ident,))
        conn.commit()
    except Exception as ex:
        conn.rollback()
        if _code(ex) == 547:
            return _back(f"/admin/scans/{ident}", "It has runs or repositories: pause it instead.")
        raise
    return _back("/admin/scans", "Deleted.")


# --------------------------------------------------------------------------- repositories

REPO_SHOW = {"all": ("All", "r.RemovedAt IS NULL"), "enabled": ("Enabled", "r.RemovedAt IS NULL AND r.Active = 1"),
             "disabled": ("Disabled", "r.RemovedAt IS NULL AND r.Active = 0"),
             "new": ("New", f"r.RemovedAt IS NULL AND r.FirstSeenAt > DATEADD(day, -{NEW_DAYS}, SYSUTCDATETIME())"),
             "unscanned": ("Not scanned", "r.RemovedAt IS NULL AND r.Active = 1 AND r.LastStatus IS NULL"),
             "failed": ("Failed", "r.RemovedAt IS NULL AND r.LastStatus = N'error'"),
             "active": ("Commit in 6 months", "r.RemovedAt IS NULL AND r.LatestCommitAt >= DATEADD(month, -6, SYSUTCDATETIME())"),
             "hidden": ("Hidden", "r.RemovedAt IS NULL AND (r.IsHidden = 1 OR r.ProjectState = N'disabled')"),
             "removed": ("Removed", "r.RemovedAt IS NOT NULL")}


def list_repos(adm, conn, s, a, q: dict, flash: str) -> Response:
    # Enabled by default; a project's repositories (its page links here) all, hidden and disabled ones too
    default = "all" if _q(q, "project") else "enabled"
    show = _q(q, "show", default)
    show = show if show in REPO_SHOW else default
    scan = _q(q, "scan")
    scan_id = int(scan) if re.fullmatch(r"\d{1,9}", scan) else None
    text = " ".join(_q(q, "q").split())
    project = _q(q, "project")
    # latest commit first; unknown ones last
    order = ("CASE WHEN r.LatestCommitAt IS NULL THEN 1 ELSE 0 END, r.LatestCommitAt DESC, s.Name, r.ProjectName, r.Name"
             if _q(q, "sort") == "commit" else "s.Name, r.ProjectName, r.Name")
    cur = conn.cursor(as_dict=True)
    cur.execute("SELECT ScanId, Name FROM cz.OrgScan ORDER BY Name")
    scans = cur.fetchall()
    where, params = [REPO_SHOW[show][1]], []
    if scan_id is not None:
        where.append("r.ScanId = %s")
        params.append(scan_id)
    if text:
        # also the latest result's reason: Failed + "TypeError" finds the repositories one error failed
        where.append("(r.Name LIKE %s ESCAPE '\\' OR r.ProjectName LIKE %s ESCAPE '\\' OR r.LastReason LIKE %s ESCAPE '\\')")
        like = "%" + re.sub(r"([%_\[\\])", r"\\\1", text) + "%"
        params += [like, like, like]
    hidden = 0
    if project:
        where.append("r.ProjectName = %s")
        params.append(project)
    elif show not in ("removed", "hidden"):
        # hidden repositories and a disabled project's ones: under Hidden (and Projects -> the project), in no other view
        cur.execute(f"""SELECT COUNT(*) AS N FROM cz.vOrgRepository r WHERE {' AND '.join(where)}
                        AND (r.IsHidden = 1 OR r.ProjectState = N'disabled')""", tuple(params) or None)
        hidden = int(cur.fetchone()["N"] or 0)
        where.append("r.IsHidden = 0 AND (r.ProjectState IS NULL OR r.ProjectState <> N'disabled')")
    cur.execute(f"""SELECT TOP (2000) r.*, s.Name AS ScanName FROM cz.vOrgRepository r JOIN cz.OrgScan s ON s.ScanId = r.ScanId
                    WHERE {' AND '.join(where)} ORDER BY {order}""", tuple(params) or None)
    repos = cur.fetchall()
    base = {"scan": scan_id} if scan_id is not None else {}
    if text:
        base["q"] = text
    if project:
        base["project"] = project
    if _q(q, "sort") == "commit":
        base["sort"] = "commit"
    chips = " ".join(f"<a class='chip{' on' if k == show else ''}' href='/admin/repositories?"
                     f"{e(urlencode({**base, 'show': k}))}'>{t}</a>" for k, (t, _) in REPO_SHOW.items())
    scan_opts = "<option value=''>All scans</option>" + "".join(
        f"<option value='{int(x['ScanId'])}'{' selected' if x['ScanId'] == scan_id else ''}>{e(x['Name'])}</option>"
        for x in scans)
    search = (f"<form method='get' action='/admin/repositories' class='formrow'><select name='scan' aria-label='Scan'>"
              f"{scan_opts}</select><input type='hidden' name='show' value='{e(show)}'>"
              + (f"<input type='hidden' name='project' value='{e(project)}'>" if project else "")
              + (f"<input type='hidden' name='sort' value='commit'>" if base.get("sort") else "") +
              f"<input name='q' value='{e(text)}' placeholder='Repository, project or error' aria-label='Search'>"
              f"<button>Filter</button></form>")
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    rows = []
    for r in repos:
        state, who, reason = repo_state(r)
        new = r["FirstSeenAt"] > now - timedelta(days=NEW_DAYS) and not r["RemovedAt"]
        link = (f" <a class='ext small' href='{e(r['WebUrl'])}' rel='noopener noreferrer' target='_blank'>open ↗</a>"
                if r["WebUrl"] and URL_RE.fullmatch(r["WebUrl"]) else "")
        last = ""
        if r["LastStatus"]:
            rating = f" · rated {e(r['LastRating'])}" if r["LastRating"] else ""
            last = (f"{e(LAST_TEXT.get(r['LastStatus'], r['LastStatus']))}{rating}"
                    f"<div class='muted small'>{_d(r['LastScannedAt'])}</div>")
            if r["LastStatus"] == "error":
                last += f"<div class='small'>{e((r['LastReason'] or '')[:300])}</div>"
        rid = int(r["RepositoryId"])
        proj = (f" · <a href='/admin/repositories/projects/{int(r['ProjectId'])}'>{e(r['ProjectName'])}</a>"
                if r["ProjectName"] != "_" and r.get("ProjectId") else
                (" · " + e(r["ProjectName"]) if r["ProjectName"] != "_" else ""))
        commit = _d(r["LatestCommitAt"]) if r.get("LatestCommitAt") else "<span class='muted'>unknown</span>"
        rows.append(
            f"<tr><td><input type='checkbox' name='repo' value='{rid}' aria-label='Select {e(_repo_name(r))}'></td>"
            f"<td><a href='/admin/repositories/{rid}'>{e(r['Name'])}</a>{NEW_CHIP if new else ''}"
            f"{link}<div class='muted small'>{e(r['ScanName'])}{proj}</div></td>"
            f"<td class='nowrap small'>{commit}</td>"
            f"<td>{state_chip(state, who)}</td><td class='small'>{e(reason)}</td><td>{last}</td></tr>")
    actions = ("<div class='formrow'><span>With the selected:</span>"
               "<button name='action' value='enable'>Enable</button>"
               "<button name='action' value='disable'>Disable</button>"
               "<button name='action' value='auto' class='secondary'>Automatic</button>"
               "<button name='action' value='hide' class='secondary' title='Deprecated: disabled, and listed only under "
               "Hidden'>Hide</button>"
               "<button name='action' value='scan' class='secondary' title='A full scan of the selected repositories now, "
               "outside the schedule'>Scan now</button>"
               "<input name='Note' maxlength='400' placeholder='Note (optional), e.g. why' aria-label='Note'></div>")
    sort = {k: v for k, v in base.items() if k != "sort"}
    sort_link = (f"<a class='chip' href='/admin/repositories?{e(urlencode({**sort, 'show': show}))}'>Sort by name</a>"
                 if base.get("sort") else
                 f"<a class='chip' href='/admin/repositories?{e(urlencode({**base, 'show': show, 'sort': 'commit'}))}'>"
                 f"Latest commit first</a>")
    scoped = f" in project <b>{e(project)}</b> (<a href='/admin/repositories?{e(urlencode({'show': show}))}'>all</a>)" \
        if project else ""
    body = (f"<p class='muted'>Every repository the organization scans have found{scoped}. A scan skips repositories that "
            f"already have a Dockerfile, have no application code, have not been updated recently, are archived, empty "
            f"or forks: they show as <b>disabled</b> with the reason, and are checked again at every run. Enable one to "
            f"process it anyway, disable one to leave it out, or set it back to automatic. <b>Hide</b> a deprecated one: it "
            f"is disabled and listed only under <b>Hidden</b> and on its project's page, as are the archived, empty, forked, "
            f"stale and filtered-out ones (each with its reason) unless enabled. A disabled repository is not "
            f"cloned by the full scan and its results are hidden from the results pages. Whole projects are disabled "
            f"under <a href='/admin/repositories/projects'>Projects</a>. <b>Not scanned</b> lists the enabled ones no "
            f"run has processed yet: select them all and <b>Scan now</b>. <b>Discover</b> on the scan's page fills this "
            f"list with the latest commits without a full scan.</p>"
            + (f"<p class='muted small'>{hidden} hidden repositor{'y' if hidden == 1 else 'ies'} (hidden by an administrator, archived, empty, forks, not updated recently, filtered out or with no access to their content, or of disabled projects) not listed: "
               f"<a href='/admin/repositories?{e(urlencode({**base, 'show': 'hidden'}))}'>Hidden</a>.</p>" if hidden else "")
            + f"{search}"
            f"<nav class='chips'>{chips} {sort_link}</nav>"
            f"<form method='post' action='/admin/repositories/bulk'>{adm._csrf(s)}{_view_field({**base, 'show': show})}"
            f"{actions}"
            f"<table><thead><tr><th>{SELECT_ALL.format(name='repo', what='repositories')}</th><th>Repository</th><th>Latest commit</th><th>State</th><th>Reason</th>"
            f"<th>Latest result</th></tr></thead>"
            f"<tbody>{''.join(rows) or '<tr><td colspan=6 class=muted>Nothing here.</td></tr>'}</tbody></table></form>"
            + ("<p class='muted small'>Showing the first 2000.</p>" if len(repos) == 2000 else ""))
    return Response(200, adm._shell(s, a, "Repositories", "repositories", body, flash))


ACTIONS = {"enable": "enabled", "disable": "disabled", "auto": None, "hide": "disabled"}


def bulk_repos(conn, form: dict) -> Response:
    ids = [int(x) for x in form.get("repo", []) if re.fullmatch(r"\d{1,9}", x)][:2000]
    action = form.get("action", [""])[0]
    back = _view(form, "/admin/repositories")          # the view it was sent from, not the default one
    if action == "scan":
        return scan_now(conn, [], ids, back) if ids else _back(back, "Select at least one repository.")
    if action not in ACTIONS:
        return _back(back, "Choose Enable, Disable, Automatic or Hide.")
    if not ids:
        return _back(back, "Select at least one repository.")
    note = " ".join(form.get("Note", [""])[0].split())[:400] or None
    cur = conn.cursor()
    n = 0
    for i in range(0, len(ids), 500):
        part = ids[i:i + 500]
        cur.execute(f"UPDATE cz.OrgRepository SET AdminState = %s, AdminNote = %s, Hidden = %s WHERE RepositoryId IN "
                    f"({', '.join(['%s'] * len(part))})",
                    (ACTIONS[action], note if action != "auto" else None, 1 if action == "hide" else 0, *part))
        n += cur.rowcount
    conn.commit()
    what = {"enable": "enabled", "disable": "disabled", "auto": "set back to automatic",
            "hide": "hidden (disabled; listed under Hidden)"}[action]
    return _back(back, f"{n} repositor{'y' if n == 1 else 'ies'} {what}. The next run follows it.")


def edit_repo(adm, conn, s, a, ident: int, flash: str) -> Response:
    cur = conn.cursor(as_dict=True)
    cur.execute("SELECT r.*, s.Name AS ScanName FROM cz.vOrgRepository r JOIN cz.OrgScan s ON s.ScanId = r.ScanId "
                "WHERE r.RepositoryId = %s", (ident,))
    r = cur.fetchone()
    if not r:
        return _nf()
    apps = []
    if r["RepositoryUrl"]:
        cur.execute("SELECT ApplicationId, COALESCE(DisplayName, Name) AS N FROM cz.Application WHERE RepositoryUrl = %s "
                    "ORDER BY 2", (r["RepositoryUrl"],))
        apps = cur.fetchall()
    state, who, reason = repo_state(r)
    import json
    try:
        detail = json.loads(r["LastDetail"]) if r["LastDetail"] else {}
    except ValueError:
        detail = {}
    comps = "".join(f"<li><b>{e(c.get('component', ''))}</b> <span class='muted small'>{e(c.get('image', ''))}</span></li>"
                    for c in detail.get("components") or [])
    excl = "".join(f"<li>{e(x.get('component', ''))}: {e(x.get('reason', ''))}"
                   + (f"<details class='small gate-detail'><summary>What failed</summary><pre>{e(x['detail'])}</pre></details>"
                      if x.get("detail") else "") + "</li>" for x in detail.get("excluded") or [])
    lab = _lab_section(detail.get("lab_services") or {}) + _migration_section(detail.get("migration") or {}) + \
        _llm_section(detail.get("llm_usage") or {})
    link = (f"<a href='{e(r['WebUrl'])}' rel='noopener noreferrer' target='_blank'>{e(r['WebUrl'])}</a>"
            if r["WebUrl"] and URL_RE.fullmatch(r["WebUrl"]) else e(r["CloneUrl"]))
    facts = [("Scan", f"<a href='/admin/scans/{int(r['ScanId'])}'>{e(r['ScanName'])}</a>"), ("Repository", link),
             ("Default branch", e(r["DefaultBranch"] or "")), ("Sandbox app", e(r["AppName"] or "")),
             ("Project", f"<a href='/admin/repositories/projects/{int(r['ProjectId'])}'>{e(r['ProjectName'])}</a>"
              if r.get("ProjectId") and r["ProjectName"] != "_" else ""),
             ("First seen", _d(r["FirstSeenAt"])), ("Last activity", _d(r["LastActivityAt"]) if r["LastActivityAt"] else ""),
             ("Latest commit", _d(r["LastCommitAt"]) if r.get("LastCommitAt") else "")]
    if r.get("SplitPath"):
        facts.append(("Applications", f"one per folder matching <code>{e(r['SplitPath'])}</code>"))
    if r["LastStatus"]:
        facts += [("Latest result", f"{e(LAST_TEXT.get(r['LastStatus'], r['LastStatus']))}"
                   f"{' · rated ' + e(r['LastRating']) if r['LastRating'] else ''} · {_d(r['LastScannedAt'])}"
                   f"{' · ' + _secs(r['LastSeconds']) if r['LastSeconds'] else ''}"),
                  ("Commit", e((r["LastCommit"] or "")[:12]))]
        if r["LastReason"]:
            facts.append(("Detail", e(r["LastReason"])))
    if apps:
        facts.append(("Results", ", ".join(f"<a href='/app/{int(a['ApplicationId'])}'>{e(a['N'])}</a>" for a in apps)))
    meta = "".join(f"<div><span class='label'>{k}</span> {v}</div>" for k, v in facts if v)
    cur_setting = "hidden" if r.get("Hidden") else r["AdminState"] or "auto"
    opts = "".join(f"<label class='check'><input type='radio' name='Setting' value='{k}'{' checked' if k == cur_setting else ''}> "
                   f"{t}</label>" for k, t in (("auto", "Automatic: the scan decides (skips repositories with a Dockerfile, "
                                                         "without application code, not updated recently, ...)"),
                                              ("enabled", "Enabled: always process it, even when the scan would skip it"
                                                          " (a repository with a Dockerfile is moved from Docker Swarm, "
                                                          "Compose, Nomad, Azure Container Apps or ECS to Kubernetes; "
                                                          "without those, each Dockerfile is built and deployed)"),
                                              ("disabled", "Disabled: never process it (stops deploying it to the sandbox, "
                                                           "hides its results from the results pages)"),
                                              ("hidden", "Hidden: deprecated; disabled, and listed only under Hidden and on "
                                                         "its project's page")))
    split = r.get("SplitPath") or ""
    hint = detail.get("split_hint") or {}
    split_val = split or hint.get("pattern") or ""
    split_opts = "".join(
        f"<label class='check'><input type='radio' name='SplitMode' value='{k}'{' checked' if (k == 'split') == bool(split) else ''}> "
        f"{t}</label>" for k, t in (("whole", "The whole repository is one application"),
                                    ("split", "One application per folder matching the pattern below")))
    parts_form = _parts_section(_known_parts(conn, r, detail), bool(split))
    form = (f"<form method='post' action='/admin/repositories/{ident}' class='edit'>{adm._csrf(s)}{opts}"
            f"<label for='Note'>Note <span class='muted'>(why; shown in the list)</span></label>"
            f"<input id='Note' name='Note' maxlength='400' value='{e(r['AdminNote'] or '')}'>"
            f"<h3 id='applications'>Applications in this repository</h3>{split_opts}"
            f"<label for='SplitPath'>Folder pattern <span class='muted'>(relative to the repository, e.g. "
            f"<code>scenarios/*</code> or <code>services/*</code>; several separated by commas, and one that "
            f"starts with <code>!</code> leaves its folders out: <code>apps/*, tools/*, !apps/shared</code>)</span></label>"
            f"<input id='SplitPath' name='SplitPath' maxlength='200' value='{e(split_val)}' placeholder='apps/*'>"
            f"<p class='muted small'>A repository with several applications (a mono-repo): each folder the pattern matches "
            f"is assessed and deployed as its own application, with its own rating, results page and sandbox namespace. "
            f"The applications assessed as the whole repository before stay in the history (hide them on the "
            f"application page). The next scan of the repository uses it.</p>"
            f"{parts_form}"
            f"<h3 id='files'>Files from the secret store</h3>"
            f"<label class='check'><input type='checkbox' name='FilesOn' value='1'{' checked' if r.get('SecretFilesPath') else ''}> "
            f"Mount each component's files read-only</label>"
            f"<label for='FilesPath'>Folder in the container</label>"
            f"<input id='FilesPath' name='FilesPath' maxlength='200' value='{e(r.get('SecretFilesPath') or '/secrets')}' placeholder='/secrets'>"
            f"<p class='muted small'>For files an application reads that are not in its repository, such as a certificate "
            f"with its private key (.pfx). Each component mounts its Secret <code>&lt;component&gt;-files</code> there: every "
            f"key is a file, its value the file in base64. On the appliance add them in OpenBao, entry "
            f"<code>apps/&lt;namespace&gt;/&lt;component&gt;-files</code>; in another cluster, remote key "
            f"<code>&lt;namespace&gt;--&lt;component&gt;-files</code> of its secret store (it must exist, empty or not). Then point "
            f"the application's setting at the file (<code>/secrets/app.pfx</code>). The next scan of the repository uses it.</p>"
            f"<h3 id='dockerfiles'>Dockerfiles in the repository</h3>"
            f"<input type='hidden' name='DockerfilesForm' value='1'>"
            f"<label class='check'><input type='checkbox' name='IgnoreDockerfiles' value='1'"
            f"{' checked' if r.get('IgnoreDockerfiles') else ''}> Ignore them: they are for development tools</label>"
            f"<p class='muted small'>A repository whose Dockerfiles (and Compose files) only run development tools, a "
            f"database or a build container, while the application itself is not containerized: the scan assesses its "
            f"source code and generates the Dockerfiles, as for a repository without them, instead of skipping it "
            f"(<i>Has a Dockerfile</i>) or building and deploying those Dockerfiles. The next scan of the repository "
            f"uses it.</p>"
            f"<div><button>Save</button> <a href='/admin/repositories?scan={int(r['ScanId'])}'>Back</a></div></form>")
    if hint and not split:
        form = (f"<p class='note'>This repository looks like <b>{int(hint.get('count') or 0)} applications</b>, one in each "
                f"folder matching <code>{e(hint.get('pattern') or '')}</code> (each has its own solution or project root), "
                f"but it is assessed as one. <a href='#applications'>Assess each as its own application</a>: choose "
                f"\"One application per folder\" below and save.</p>" + form)
    if r.get("ProjectState") == "disabled":
        form = (f"<p class='note'>Its project {e(r['ProjectName'])} is disabled: the full scan leaves every repository of "
                f"the project out, whatever is set here. <a href='/admin/repositories/projects/{int(r['ProjectId'])}'>"
                f"Enable the project</a> to let this setting decide again.</p>" + form)
    apps_rows = "".join(
        f"<tr><td><code>{e(x.get('folder', ''))}</code></td><td>{e(LAST_TEXT.get(x.get('status', ''), x.get('status', '')))}"
        f"{'<div class=small>' + e((x.get('reason') or '')[:200]) + '</div>' if x.get('reason') else ''}</td>"
        f"<td>{e(x.get('rating') or '')}</td><td class='small'>{e(', '.join(x.get('components') or []))}</td></tr>"
        for x in detail.get("apps") or [])
    apps_table = (f"<h2>Applications ({len(detail.get('apps') or [])})</h2><table><thead><tr><th>Folder</th><th>Result</th>"
                  f"<th>Rating</th><th>Deployed components</th></tr></thead><tbody>{apps_rows}</tbody></table>"
                  if apps_rows else "")
    body = (f"<div class='formrow'>{state_chip(state, who)}<span>{e(reason)}</span></div><div class='meta'>{meta}</div>"
            + apps_table
            + (f"<h2>Deployed components</h2><ul>{comps}</ul>" if comps and not apps_rows else "")
            + (f"<h2>Not deployed</h2><ul>{excl}</ul>" if excl else "") + lab
            + f"<h2>Settings</h2>{form}<h2>Changes</h2>{adm._history(conn, 'OrgRepository', ident)}")
    if not r["RemovedAt"]:
        body = (f"<form method='post' action='/admin/repositories/{ident}/scan' class='inline'>{adm._csrf(s)}"
                f"<button title='A full scan of this repository now, outside the schedule'>Scan now</button></form>" + body)
    return Response(200, adm._shell(s, a, _repo_name(r), "repositories", body, flash))


def _known_parts(conn, r: dict, detail: dict) -> dict[str, dict]:
    """What "Not in use" lists: application folder ("." for the whole repository) -> {"off": the folder is disabled,
    "components": {project path: {"name", "role", "off"}}}. The components are those of the folder's latest assessment
    and the disabled ones, which that no longer has."""
    from .disabledparts import ALL, folder_key, parse
    off = parse(r.get("DisabledParts"))
    split = bool(r.get("SplitPath"))
    folders = [str(x["folder"]) for x in detail.get("apps") or [] if x.get("folder")] if split else ["."]
    folders += [f for f in off if f not in folders and (f != ".") == split]
    out = {f: {"off": ALL in off.get(f, ()), "components": {}} for f in sorted(folders)}
    names: dict = {}
    if r.get("RepositoryUrl") and out:
        cur = conn.cursor(as_dict=True)
        cur.execute("SELECT a.SourcePath, c.Name, c.ProjectPath, ca.Role FROM cz.Application a "
                    "CROSS APPLY (SELECT TOP (1) x.AssessmentId FROM cz.ApplicationAssessment x WHERE "
                    "x.ApplicationId = a.ApplicationId ORDER BY x.AssessedAt DESC, x.AssessmentId DESC) l "
                    "JOIN cz.ComponentAssessment ca ON ca.AssessmentId = l.AssessmentId "
                    "JOIN cz.Component c ON c.ComponentId = ca.ComponentId WHERE a.RepositoryUrl = %s "
                    "ORDER BY c.Name", (r["RepositoryUrl"],))
        for x in cur.fetchall():
            if (f := folder_key(x["SourcePath"])) in out:
                out[f]["components"][x["ProjectPath"]] = {"name": x["Name"], "role": x["Role"] or "", "off": False}
        cur.execute("SELECT a.SourcePath, c.Name, c.ProjectPath FROM cz.Application a JOIN cz.Component c ON "
                    "c.ApplicationId = a.ApplicationId WHERE a.RepositoryUrl = %s", (r["RepositoryUrl"],))
        names = {(folder_key(x["SourcePath"]), x["ProjectPath"]): x["Name"] for x in cur.fetchall()}
    for f, d in out.items():
        for p in off.get(f, ()):
            if p != ALL:
                c = d["components"].setdefault(p, {"name": names.get((f, p), p), "role": ""})
                c["off"] = True
    return out


def _parts_section(known: dict[str, dict], split: bool) -> str:
    import json

    def box(value: list, on: bool, text: str) -> str:
        return (f"<label class='check'><input type='checkbox' name='NotInUse' value='{e(json.dumps(value, ensure_ascii=False))}'"
                f"{' checked' if on else ''}> {text}</label>")
    rows = ""
    for f, d in known.items():
        comps = "".join("<div>" + box([f, p], c["off"], f"{e(c['name'])} <span class='muted small'>"
                                      f"{e(c['role'] + ' · ' if c['role'] else '')}{e(p)}</span>") + "</div>"
                        for p, c in d["components"].items())
        head = f"<td>{box([f, '*'], d['off'], f'<code>{e(f)}</code>')}</td>" if split else ""
        rows += f"<tr>{head}<td>{comps or chr(8212)}</td></tr>" if split or comps else ""
    if not rows:
        return ""
    return (f"<h3 id='not-in-use'>Not in use</h3><input type='hidden' name='NotInUseForm' value='{'split' if split else 'whole'}'>"
            f"<p class='muted small'>Tick what is in Git but not used any more, such as the Windows client of an application "
            f"that moved to the web. A component not in use counts in neither the rating nor the score, and is not built, "
            f"deployed or given to Make it A (from the next scan)."
            + (" An application not in use is not assessed, leaves the sandbox at the next scan, and its results are hidden "
               "at once." if split else "") + "</p>"
            f"<table><thead><tr>{'<th>Application</th>' if split else ''}<th>Components</th></tr></thead>"
            f"<tbody>{rows}</tbody></table>")


def _not_in_use(conn, ident: int, form: dict) -> tuple[str | None, str]:
    """(OrgRepository.DisabledParts from the form, an error). The boxes of the other mode (split or whole) stay as they
    are; an application folder whose every component is ticked is disabled itself."""
    import json
    from .disabledparts import ALL, dump, parse
    cur = conn.cursor(as_dict=True)
    cur.execute("SELECT RepositoryUrl, SplitPath, DisabledParts, LastDetail FROM cz.OrgRepository WHERE RepositoryId = %s",
                (ident,))
    r = cur.fetchone() or {}
    split = form["NotInUseForm"][0] == "split"
    if split != bool(r.get("SplitPath")):
        return r.get("DisabledParts"), ""                   # the page was opened before the mode changed
    try:
        detail = json.loads(r.get("LastDetail") or "{}")
    except ValueError:
        detail = {}
    known = _known_parts(conn, r, detail)
    parts = {f: v for f, v in parse(r.get("DisabledParts")).items() if f not in known}
    for raw in form.get("NotInUse", []):
        try:
            f, p = json.loads(raw)
        except (ValueError, TypeError):
            continue
        if f in known and (p in known[f]["components"] or (p == ALL and split)):
            parts.setdefault(f, []).append(p)
    for f, d in known.items():
        if d["components"] and set(d["components"]) <= set(parts.get(f, ())):
            if not split:
                return None, "Every component is ticked as not in use: disable the repository instead."
            parts[f].append(ALL)
    return dump(parts), ""


def _lab_section(lab: dict) -> str:
    """Lab services of the latest result: what the app was pointed at, and a warning for what it needs
    that was turned off (Admin -> Lab services)."""
    from .labservices import SERVICES
    if not lab or not (lab.get("needed") or {}):
        return ""
    def title(svc: str) -> str:
        return SERVICES[svc].title if svc in SERVICES else svc
    items = [f"<li>{e(title(svc))}: <span class='st st-ok'>provided</span></li>" for svc in lab.get("provided") or []]
    items += [f"<li>{e(title(svc))}: <span class='st st-bad'>needed, but off</span> "
              f"<span class='muted small'>({e(', '.join((lab.get('needed') or {}).get(svc) or []))})</span></li>"
              for svc in lab.get("missing") or []]
    hint = ("<p class='note'>The app needs a lab service that is turned off. It keeps its own settings until an "
            "administrator turns the service on under Lab services and the repository is scanned again.</p>"
            if lab.get("missing") else "")
    return f"<h2>Lab services</h2>{hint}<ul>{''.join(items)}</ul>"


def _migration_section(m: dict) -> str:
    """Moved from another platform (replatform.py): which, from which files, with or without LLM-heavy mode."""
    from .platforms import PLATFORM_TEXT
    if not m:
        return ""
    plats = ", ".join(PLATFORM_TEXT.get(p, p) for p in m.get("platforms") or []) or "unknown"
    files = "".join(f"<li><code>{e(f)}</code></li>" for f in (m.get("descriptors") or [])[:20])
    return (f"<h2>Platform migration</h2><p>Already containerized: moved to Kubernetes from {e(plats)}"
            f"{' with LLM-heavy mode' if m.get('llm_heavy') else ''}. MIGRATION.md in the output repository lists "
            f"what was carried over.</p>" + (f"<ul>{files}</ul>" if files else ""))


def _llm_section(u: dict) -> str:
    """LLM calls of the latest scan of the repository, by feature (ai.usage_summary)."""
    if not u:
        return ""
    rows = "".join(f"<tr><td>{e(f)}</td><td class='num'>{int(x.get('calls', 0))}</td>"
                   f"<td class='num'>{int(x.get('cached', 0))}</td><td class='num'>{int(x.get('errors', 0))}</td>"
                   f"<td class='num'>{int(x.get('input_tokens', 0)):,}</td><td class='num'>{int(x.get('output_tokens', 0)):,}</td>"
                   f"<td class='num'>${float(x.get('cost_usd', 0)):.4f}</td></tr>" for f, x in sorted(u.items()))
    return ("<h2>LLM usage (latest scan)</h2><table><tr><th>Feature</th><th>Calls</th><th>Cached</th><th>Failed</th>"
            f"<th>Tokens in</th><th>Tokens out</th><th>Estimated cost</th></tr>{rows}</table>")


def save_repo(conn, ident: int, form: dict) -> Response:
    from .org import valid_split
    setting = form.get("Setting", [""])[0]
    if setting not in ("auto", "enabled", "disabled", "hidden"):
        return _back(f"/admin/repositories/{ident}", "Choose automatic, enabled, disabled or hidden.")
    note = " ".join(form.get("Note", [""])[0].split())[:400] or None
    sets, params = "AdminState = %s, AdminNote = %s, Hidden = %s", [
        None if setting == "auto" else "disabled" if setting == "hidden" else setting, note, 1 if setting == "hidden" else 0]
    mode = form.get("SplitMode", [""])[0]
    if mode in ("whole", "split"):                         # the form has it; the list's bulk actions do not
        pattern = form.get("SplitPath", [""])[0].strip().strip("/") if mode == "split" else ""
        if mode == "split" and not valid_split(pattern):
            return _back(f"/admin/repositories/{ident}", "Folder pattern: paths relative to the repository, such as "
                                                         "scenarios/* or apps/*, tools/*, !apps/shared (letters, digits, "
                                                         ". _ - / * ? [ ]; no ..; 200 characters in all).")
        sets += ", SplitPath = %s"
        params.append(pattern or None)
    if "FilesPath" in form:                                  # the form has it; the list's bulk actions do not
        from .org import valid_files_path
        on = form.get("FilesOn", [""])[0] == "1"
        path = form.get("FilesPath", [""])[0].strip().rstrip("/")
        if on and not valid_files_path(path):
            return _back(f"/admin/repositories/{ident}", "Files folder: an absolute folder such as /secrets or /app/certs "
                                                         "(letters, digits, . _ - /; not /app, /tmp or a system folder).")
        sets += ", SecretFilesPath = %s"
        params.append(path if on else None)
    if "DockerfilesForm" in form:                            # the form has it; the list's bulk actions do not
        sets += ", IgnoreDockerfiles = %s"
        params.append(1 if form.get("IgnoreDockerfiles", [""])[0] == "1" else 0)
    if "NotInUseForm" in form:                               # the form has it; the list's bulk actions do not
        parts, error = _not_in_use(conn, ident, form)
        if error:
            return _back(f"/admin/repositories/{ident}", error)
        sets += ", DisabledParts = %s"
        params.append(parts)
    cur = conn.cursor()
    cur.execute(f"UPDATE cz.OrgRepository SET {sets} WHERE RepositoryId = %s", (*params, ident))
    n = cur.rowcount
    conn.commit()
    if not n:
        return _nf()
    return _back(f"/admin/repositories/{ident}", "Saved. The next run follows it.")


# --------------------------------------------------------------------------- projects

PROJECT_SHOW = {"all": ("All", "p.RemovedAt IS NULL"), "enabled": ("Enabled", "p.RemovedAt IS NULL AND p.AdminState IS NULL"),
                "disabled": ("Disabled", "p.RemovedAt IS NULL AND p.AdminState = N'disabled'"),
                "active": ("Commit in 6 months", "p.RemovedAt IS NULL AND EXISTS (SELECT 1 FROM cz.vOrgRepository r "
                           "WHERE r.ScanId = p.ScanId AND r.ProjectName = p.Name AND r.RemovedAt IS NULL "
                           "AND r.LatestCommitAt >= DATEADD(month, -6, SYSUTCDATETIME()))"),
                "removed": ("Removed", "p.RemovedAt IS NOT NULL")}
PROJECT_STATS = """(SELECT COUNT(*) FROM cz.OrgRepository r WHERE r.ScanId = p.ScanId AND r.ProjectName = p.Name
                     AND r.RemovedAt IS NULL) AS Repos,
                   (SELECT COUNT(*) FROM cz.vOrgRepository r WHERE r.ScanId = p.ScanId AND r.ProjectName = p.Name
                     AND r.RemovedAt IS NULL AND r.Active = 1) AS ReposOn,
                   (SELECT MAX(r.LatestCommitAt) FROM cz.vOrgRepository r WHERE r.ScanId = p.ScanId AND r.ProjectName = p.Name
                     AND r.RemovedAt IS NULL) AS LatestCommitAt"""


def project_state(p: dict) -> tuple[str, str]:
    if p.get("RemovedAt"):
        return "Removed", f"no longer in the organization (since {_d(p['RemovedAt'])})"
    note = f" ({p['AdminNote']})" if p.get("AdminNote") else ""
    if p.get("AdminState") == "disabled":
        return "Disabled", "disabled by an administrator: none of its repositories is scanned" + note
    return "Enabled", "each repository's own setting decides" + note


def list_projects(adm, conn, s, a, q: dict, flash: str) -> Response:
    show = _q(q, "show", "all")
    show = show if show in PROJECT_SHOW else "all"
    scan = _q(q, "scan")
    scan_id = int(scan) if re.fullmatch(r"\d{1,9}", scan) else None
    order = ("CASE WHEN x.LatestCommitAt IS NULL THEN 1 ELSE 0 END, x.LatestCommitAt DESC, x.ScanName, x.Name"
             if _q(q, "sort") == "commit" else "x.ScanName, x.Name")
    cur = conn.cursor(as_dict=True)
    cur.execute("SELECT ScanId, Name FROM cz.OrgScan ORDER BY Name")
    scans = cur.fetchall()
    where, params = [PROJECT_SHOW[show][1]], []
    if scan_id is not None:
        where.append("p.ScanId = %s")
        params.append(scan_id)
    # A derived table: ORDER BY cannot use a select alias (LatestCommitAt) inside an expression.
    cur.execute(f"SELECT TOP (2000) x.* FROM (SELECT p.*, s.Name AS ScanName, {PROJECT_STATS} FROM cz.OrgProject p "
                f"JOIN cz.OrgScan s ON s.ScanId = p.ScanId WHERE {' AND '.join(where)}) x ORDER BY {order}",
                tuple(params) or None)
    projects = cur.fetchall()
    base = {"scan": scan_id} if scan_id is not None else {}
    if _q(q, "sort") == "commit":
        base["sort"] = "commit"
    chips = " ".join(f"<a class='chip{' on' if k == show else ''}' href='/admin/repositories/projects?"
                     f"{e(urlencode({**base, 'show': k}))}'>{t}</a>" for k, (t, _) in PROJECT_SHOW.items())
    nosort = {k: v for k, v in base.items() if k != "sort"}
    chips += (f" <a class='chip' href='/admin/repositories/projects?{e(urlencode({**nosort, 'show': show}))}'>Sort by name</a>"
              if base.get("sort") else
              f" <a class='chip' href='/admin/repositories/projects?{e(urlencode({**base, 'show': show, 'sort': 'commit'}))}'>"
              f"Latest commit first</a>")
    scan_opts = "<option value=''>All scans</option>" + "".join(
        f"<option value='{int(x['ScanId'])}'{' selected' if x['ScanId'] == scan_id else ''}>{e(x['Name'])}</option>"
        for x in scans)
    search = (f"<form method='get' action='/admin/repositories/projects' class='formrow'><select name='scan' aria-label='Scan'>"
              f"{scan_opts}</select><input type='hidden' name='show' value='{e(show)}'><button>Filter</button></form>")
    rows = []
    for p in projects:
        state, reason = project_state(p)
        pid = int(p["ProjectId"])
        repos = (f"<a href='/admin/repositories?{e(urlencode({'scan': int(p['ScanId']), 'project': p['Name']}))}'>"
                 f"{int(p['Repos'])}</a>")
        commit = _d(p["LatestCommitAt"]) if p["LatestCommitAt"] else "<span class='muted'>unknown</span>"
        rows.append(f"<tr><td><input type='checkbox' name='project' value='{pid}' aria-label='Select {e(p['Name'])}'></td>"
                    f"<td><a href='/admin/repositories/projects/{pid}'>{e(p['Name'])}</a>"
                    f"<div class='muted small'>{e(p['ScanName'])}</div></td>"
                    f"<td class='num'>{repos}<div class='muted small'>{int(p['ReposOn'])} scanned</div></td>"
                    f"<td class='nowrap small'>{commit}</td><td>{state_chip(state, 'administrator' if state == 'Disabled' else '')}</td>"
                    f"<td class='small'>{e(reason)}</td></tr>")
    actions = ("<div class='formrow'><span>With the selected:</span>"
               "<button name='action' value='disable'>Disable</button>"
               "<button name='action' value='enable' class='secondary'>Enable</button>"
               "<button name='action' value='scan' class='secondary' title='A full scan of the repositories of the selected "
               "projects now, outside the schedule'>Scan now</button>"
               "<input name='Note' maxlength='400' placeholder='Note (optional), e.g. why' aria-label='Note'></div>")
    body = (f"<p class='muted'>The projects of the organization scans: Azure DevOps projects and GitLab subgroups "
            f"(GitHub organizations have none: pause the scan instead). Disable a deprecated project and the full scan "
            f"leaves all its repositories out (nothing is cloned) and their results are hidden from the results pages. "
            f"<b>Discover</b> on the scan's page lists them with their latest commits without a full scan. "
            f"<a href='/admin/repositories'>Repositories</a></p>{search}<nav class='chips'>{chips}</nav>"
            f"<form method='post' action='/admin/repositories/projects/bulk'>{adm._csrf(s)}"
            f"{_view_field({**base, 'show': show})}{actions}"
            f"<table><thead><tr><th>{SELECT_ALL.format(name='project', what='projects')}</th><th>Project</th><th class='num'>Repositories</th><th>Latest commit</th>"
            f"<th>State</th><th>Reason</th></tr></thead>"
            f"<tbody>{''.join(rows) or '<tr><td colspan=6 class=muted>No projects. Run Discover on an organization scan.</td></tr>'}"
            f"</tbody></table></form>" + ("<p class='muted small'>Showing the first 2000.</p>" if len(projects) == 2000 else ""))
    return Response(200, adm._shell(s, a, "Projects", "repositories", body, flash))


PROJECT_ACTIONS = {"disable": "disabled", "enable": None}


def bulk_projects(conn, form: dict) -> Response:
    ids = [int(x) for x in form.get("project", []) if re.fullmatch(r"\d{1,9}", x)][:2000]
    action = form.get("action", [""])[0]
    back = _view(form, "/admin/repositories/projects")
    if action == "scan":
        return scan_now(conn, ids, [], back) if ids else _back(back, "Select at least one project.")
    if action not in PROJECT_ACTIONS:
        return _back(back, "Choose Disable or Enable.")
    if not ids:
        return _back(back, "Select at least one project.")
    note = " ".join(form.get("Note", [""])[0].split())[:400] or None
    cur = conn.cursor()
    n = 0
    for i in range(0, len(ids), 500):
        part = ids[i:i + 500]
        cur.execute(f"UPDATE cz.OrgProject SET AdminState = %s, AdminNote = %s WHERE ProjectId IN "
                    f"({', '.join(['%s'] * len(part))})", (PROJECT_ACTIONS[action], note, *part))
        n += cur.rowcount
    conn.commit()
    return _back(back, f"{n} project{'' if n == 1 else 's'} {'disabled' if action == 'disable' else 'enabled'}. "
                       "The next full scan follows it.")


def edit_project(adm, conn, s, a, ident: int, flash: str) -> Response:
    cur = conn.cursor(as_dict=True)
    cur.execute(f"SELECT p.*, s.Name AS ScanName, {PROJECT_STATS} FROM cz.OrgProject p JOIN cz.OrgScan s "
                f"ON s.ScanId = p.ScanId WHERE p.ProjectId = %s", (ident,))
    p = cur.fetchone()
    if not p:
        return _nf()
    state, reason = project_state(p)
    repos = f"/admin/repositories?{urlencode({'scan': int(p['ScanId']), 'project': p['Name']})}"
    facts = [("Scan", f"<a href='/admin/scans/{int(p['ScanId'])}'>{e(p['ScanName'])}</a>"),
             ("Repositories", f"<a href='{e(repos)}'>{int(p['Repos'])}</a> ({int(p['ReposOn'])} scanned by the full scan)"),
             ("Latest commit", _d(p["LatestCommitAt"]) if p["LatestCommitAt"] else "unknown"),
             ("First seen", _d(p["FirstSeenAt"]))]
    meta = "".join(f"<div><span class='label'>{k}</span> {v}</div>" for k, v in facts if v)
    cur_setting = "disabled" if p["AdminState"] == "disabled" else "enabled"
    opts = "".join(f"<label class='check'><input type='radio' name='Setting' value='{k}'{' checked' if k == cur_setting else ''}> "
                   f"{t}</label>" for k, t in (("enabled", "Enabled: each repository's own setting decides"),
                                              ("disabled", "Disabled: none of its repositories is scanned, they stop "
                                                           "deploying to the sandbox, and their results are hidden from "
                                                           "the results pages")))
    form = (f"<form method='post' action='/admin/repositories/projects/{ident}' class='edit'>{adm._csrf(s)}{opts}"
            f"<label for='Note'>Note <span class='muted'>(why; shown in the lists)</span></label>"
            f"<input id='Note' name='Note' maxlength='400' value='{e(p['AdminNote'] or '')}'>"
            f"<div><button>Save</button> <a href='/admin/repositories/projects?scan={int(p['ScanId'])}'>Back</a></div></form>")
    body = (f"<div class='formrow'>{state_chip(state, 'administrator' if state == 'Disabled' else '')}<span>{e(reason)}</span>"
            f"</div><div class='meta'>{meta}</div><h2>Enabled or disabled</h2>{form}"
            f"<h2>Changes</h2>{adm._history(conn, 'OrgProject', ident)}")
    if not p["RemovedAt"]:
        body = (f"<form method='post' action='/admin/repositories/projects/{ident}/scan' class='inline'>{adm._csrf(s)}"
                f"<button title='A full scan of every repository of this project now, outside the schedule'>Scan now"
                f"</button></form>" + body)
    return Response(200, adm._shell(s, a, f"Project {p['Name']}", "repositories", body, flash))


def save_project(conn, ident: int, form: dict) -> Response:
    setting = form.get("Setting", [""])[0]
    if setting not in ("enabled", "disabled"):
        return _back(f"/admin/repositories/projects/{ident}", "Choose enabled or disabled.")
    note = " ".join(form.get("Note", [""])[0].split())[:400] or None
    cur = conn.cursor()
    cur.execute("UPDATE cz.OrgProject SET AdminState = %s, AdminNote = %s WHERE ProjectId = %s",
                ("disabled" if setting == "disabled" else None, note, ident))
    n = cur.rowcount
    conn.commit()
    if not n:
        return _nf()
    return _back(f"/admin/repositories/projects/{ident}", "Saved. The next full scan follows it.")


# --------------------------------------------------------------------------- scan now

def _scope_text(scope) -> str:
    """"2 projects, 1 repository" for a run limited to chosen ones; "" for the whole organization."""
    if not scope:
        return ""
    try:
        d = json.loads(scope)
    except ValueError:
        return "chosen repositories"
    parts = []
    for k, one, many in (("projects", "project", "projects"), ("repositories", "repository", "repositories")):
        items = d.get(k) or []
        if len(items) == 1:
            parts.append(f"{one} {items[0].removeprefix('_/')}")
        elif items:
            parts.append(f"{len(items)} {many}")
    return ", ".join(parts)


def scan_now(conn, project_ids: list[int], repo_ids: list[int], back: str) -> Response:
    """Queue a full scan, outside the schedule, of only the chosen projects and repositories (one run per
    organization scan). A chosen one an administrator disabled (or that started disabled as a new repository) is
    enabled first, with a note: asking to scan it says it is wanted. Automatic skips (a Dockerfile, no application
    code, ...) stay; Enable overrides those."""
    cur = conn.cursor(as_dict=True)
    enabled = 0
    for ids, sql in ((project_ids, "UPDATE cz.OrgProject SET AdminState = NULL, AdminNote = N'enabled by Scan now' "
                                   "WHERE AdminState = N'disabled' AND RemovedAt IS NULL AND ProjectId IN ({})"),
                     (repo_ids, "UPDATE cz.OrgRepository SET AdminState = N'enabled', AdminNote = N'enabled by Scan now', Hidden = 0 "
                                "WHERE AdminState = N'disabled' AND RemovedAt IS NULL AND RepositoryId IN ({})")):
        for i in range(0, len(ids), 500):
            part = ids[i:i + 500]
            cur.execute(sql.format(", ".join(["%s"] * len(part))), tuple(part))
            enabled += cur.rowcount
    if enabled:
        conn.commit()
    scopes: dict[int, dict] = {}
    for ids, sql, key in ((project_ids, "SELECT ScanId, Name FROM cz.OrgProject WHERE RemovedAt IS NULL AND ProjectId IN ({})",
                           "projects"),
                          (repo_ids, "SELECT ScanId, ProjectName + N'/' + Name AS Name FROM cz.OrgRepository "
                                     "WHERE RemovedAt IS NULL AND RepositoryId IN ({})", "repositories")):
        for i in range(0, len(ids), 500):
            part = ids[i:i + 500]
            cur.execute(sql.format(", ".join(["%s"] * len(part))), tuple(part))
            for r in cur.fetchall():
                scopes.setdefault(r["ScanId"], {"projects": [], "repositories": []})[key].append(r["Name"])
    if not scopes:
        return _back(back, "Nothing to scan: it is no longer in the organization.")
    queued, busy = [], 0
    c = conn.cursor()
    for scan_id, scope in sorted(scopes.items()):
        c.execute("EXEC cz.QueueOrgScanRun @ScanId = %s, @TriggeredBy = N'manual', @Kind = N'full', @Scope = %s",
                  (scan_id, json.dumps(scope)))
        rid = c.fetchone()[0]
        conn.commit()
        if rid:
            queued.append(f"#{rid} ({_scope_text(json.dumps(scope))})")
        else:
            busy += 1
    msg = (f"{enabled} disabled one{'' if enabled == 1 else 's'} enabled. " if enabled else "") + \
        (f"Scan {', '.join(queued)} queued; the worker starts it within a minute, next to the runs already "
         f"going." if queued else "")
    if busy:
        msg += (" " if msg else "") + ("Not queued: the scan is paused, or the same selection is already waiting."
                                       if busy == 1 else f"{busy} scans not queued: paused, or the same selection "
                                                         "already waiting.")
    return _back(back, msg.strip())
