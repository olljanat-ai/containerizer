"""Refactoring patches for B-rated applications (docs/refactoring.md).

An application rated B needs targeted code changes: findings of severity `refactor` (and `config` ones that
are best fixed in code), each with a plain-text `fix:` in its rule. An operator or administrator orders a
refactoring of the application or of one component (Admin → Refactoring, the Refactoring box on the
results page, or `containerizer refactor`); the order is a job of kind `refactor` in the LLM queue
(llmqueue.py), and the queue runner turns it into a git patch:

1. **Source.** A scratch copy of the application's repository at the assessed commit (`git clone --shared`
   of the scan worker's clone, or of the local checkout; never written to). A commit that is gone fails
   the order with a message.
2. **Generate.** One LLM call per affected file (all the findings in that file), never the whole app: the
   rule's fix and why, the evidence lines, the file (or a window around the evidence when it is large),
   the component's target framework and packages, and strict instructions. The LLM answers with
   structured edits, not a diff: `{"edits": [{"file", "search", "replace"}], "new_files": [...],
   "package_changes": [...], "fixed": [...], "not_fixed": [...], "notes"}`. The edits are applied
   deterministically: a search text must occur exactly once in the file; an answer that does not apply
   is asked again once with the errors; one that still does not apply changes nothing.
3. **Patch.** The changes are committed in the scratch copy ("Containerizer: <app>: <findings fixed>",
   author Containerizer <containerizer@localhost>) and written with `git format-patch -1 --stdout`, so
   `git am` applies it.
4. **Verify.** A second, clean scratch copy at the same commit: `git apply --check`, then `git am`; the
   rules run again on the patched copy (which findings the patch resolved, which remain, any new ones);
   then each changed component is built and run with the verify step (verify.py). The patch is
   *verified* (applies, builds and runs), *applies only* (applies, but the build or the run failed or
   could not be done: the log tail says why) or *failed* (does not apply, or no usable edits). A patch
   that does not apply cleanly is never offered.

Delivery is download only: no pull requests; the source credentials stay read-only.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

KIND = "refactor"
FEATURE = "refactor-queued"             # LLM usage feature of the refactoring calls
PRIORITY = 1800                         # a person ordered it: before the automatic reviews (people may move it)
ELIGIBLE = ("refactor", "config")       # severities a refactoring changes code for
MAX_CALLS = 8                           # LLM calls (files) per order; the rest are listed as not attempted
MAX_PROMPT_CHARS = 36000                # with the system prompt and the schema: under ~12K tokens (22K a CPU slot)
DEFAULT_FILE_CHARS = 9000               # estimate of a file not readable when the order is made
EXTRA_FILE_CHARS = 6000                 # the component's appsettings.json is shown when it is at most this long
MAX_NEW_FILE = 100_000
# Output cap of an edit answer (OpenAI-compatible backend; CONTAINERIZER_LLM_MAX_TOKENS still caps it): edits
# repeat only the lines they change, so a few thousand tokens; a runaway answer must not hold a CPU slot for an hour
ANSWER_TOKENS_MIN, ANSWER_TOKENS_MAX = 4096, 8192
STATUSES = ("queued", "generating", "verifying", "deploying", "verified", "applies-only", "failed", "cancelled")
STATUS_TEXT = {"approval": "Waiting for approval", "queued": "Queued", "generating": "Generating", "verifying": "Verifying",
               "deploying": "Deploying to the sandbox", "verified": "Verified",
               "applies-only": "Applies only", "failed": "Failed", "cancelled": "Cancelled"}
AUTHOR = ("Containerizer", "containerizer@localhost")
SOURCES_ENV = "CONTAINERIZER_REFACTOR_SOURCES"   # the scan worker's data folder (its clone cache)
WORK_ENV = "CONTAINERIZER_REFACTOR_WORK"         # where the runner makes its scratch copies
DEFAULT_SOURCES = "/var/lib/containerizer/worker"
# Lab only: the runner may clone a public https repository itself (orders made in development mode, for apps no
# organization scan here holds). Never set on the appliance: a job in the database must not make it fetch URLs.
CLONE_ENV = "CONTAINERIZER_REFACTOR_CLONE"
CLONE_DIR_RE = re.compile(r"scan-\d{1,9}/repos/[A-Za-z0-9][A-Za-z0-9._-]{0,199}")
EVIDENCE_RE = re.compile(r"^(?P<file>[^\n]+?)(?::(?P<line>\d+))?(?:: (?P<text>.*))?$", re.S)
# a fix that only says to keep the component on Windows: nothing to change in code ("..., or keep it on
# Windows" offers the alternative, which is what the LLM is asked to do)
KEEP_ON_WINDOWS = re.compile(r"(?<!or )(?<!otherwise )(?<!otherwise, )\b(keep|leave|stays?)\b[^.;]{0,60}\bwindows\b", re.I)


class RefactorError(RuntimeError):
    """The order cannot be carried out (source gone, nothing to fix): a failed attempt of the job."""


# --------------------------------------------------------------------------- what to fix

def parse_evidence(s: str) -> dict:
    """"src/A.cs:52: using var store = ..." -> {"file", "line", "text"} (line 0 when there is none)."""
    m = EVIDENCE_RE.match(str(s).strip())
    if not m:
        return {"file": str(s), "line": 0, "text": ""}
    return {"file": m["file"].strip(), "line": int(m["line"] or 0), "text": (m["text"] or "").strip()}


def keeps_windows(fix: str) -> bool:
    return bool(KEEP_ON_WINDOWS.search(" ".join(str(fix or "").split())))


# Guardrails of the LLM's code edits, as data (rules/70-refactor.yaml): the findings the platform settles (never
# sent to the LLM) and the changed-line budget per finding (minimal_edit, apply_answer).
SETTINGS_FILE = Path(__file__).resolve().parent.parent / "rules" / "70-refactor.yaml"
DEFAULT_MAX_LINES = 40


def settings() -> dict:
    """The `refactor:` section of rules/70-refactor.yaml (empty when the file is missing or unreadable)."""
    try:
        import yaml
        data = yaml.safe_load(SETTINGS_FILE.read_text()) or {}
    except (OSError, ValueError, ImportError):
        return {}
    return data.get("refactor") or {} if isinstance(data, dict) else {}


def platform_fixes() -> dict[str, str]:
    """{rule id: how the platform settles it}: findings a generator technique or an orchestration option handles,
    so no code change is needed (core-eol: an out-of-support .NET Core / .NET 5-7 app runs as it is)."""
    out = {"core-eol": "the container runs the application on the framework it targets"}
    for rule, how in (settings().get("platform") or {}).items():
        out[str(rule)] = " ".join(str(how or "").split())
    return out


def line_budget(rule: str | None = None) -> int:
    """Changed lines an answer may make per finding of `rule` (minimal_edit, apply_answer)."""
    st = settings()
    by_rule = st.get("max_changed_lines_by_rule") or {}
    try:
        return int(by_rule.get(rule) or st.get("max_changed_lines_per_finding") or DEFAULT_MAX_LINES)
    except (TypeError, ValueError):
        return DEFAULT_MAX_LINES


def task_budget(task: dict) -> int:
    """The changed-line budget of one task (one file): the sum of its findings' budgets."""
    return sum(line_budget(f.get("rule")) for f in task.get("findings") or []) or line_budget()


HANDLED_PREFIX = "handled by configuration: "

# project files whose target framework a refactoring keeps (keep_target_frameworks)
PROJECT_FILES = ("*.csproj", "*.vbproj", "*.fsproj", "Directory.Build.props")
TFM_ELEMENT = re.compile(r"<(TargetFrameworks?)>([^<]*)</\1>")
# .NET Framework and Windows-only targets: a port away from them is what some findings ask for
NETFX_OR_WINDOWS = re.compile(r"^(net[1-4]\d{1,2}|v\d\.\d.*|net\d+\.\d+-windows.*)$", re.I)


def target_frameworks(app_root: Path) -> dict[str, list[str]]:
    """{project file (relative): [its TargetFramework(s) element texts]} of the application."""
    out: dict[str, list[str]] = {}
    for pat in PROJECT_FILES:
        for f in app_root.rglob(pat):
            if any(part in ("bin", "obj", "node_modules") for part in f.relative_to(app_root).parts):
                continue
            try:
                out[f.relative_to(app_root).as_posix()] = [m.group(0) for m in TFM_ELEMENT.finditer(f.read_text(
                    encoding="utf-8-sig", errors="replace"))]
            except OSError:
                pass
    return out


def keep_target_frameworks(app_root: Path, before: dict[str, list[str]]) -> list[str]:
    """Puts back the target framework of each project the edits retargeted, unless it targeted .NET Framework or a
    -windows framework (a port the findings may ask for). A .NET Core / .NET 5+ project keeps its framework: it
    runs in a Linux container as it is (rolled forward when out of support), and moving it to a newer .NET
    changes its packages (a shared library's per-framework package versions) and breaks what worked. Returns
    the project files put back."""
    kept = []
    for rel, old in before.items():
        if not old:
            continue
        f = app_root / rel
        try:
            raw = f.read_bytes()
        except OSError:
            continue
        text = raw.decode("utf-8-sig", errors="replace")
        now = [m.group(0) for m in TFM_ELEMENT.finditer(text)]
        if now == old:
            continue
        old_tfms = [t.strip() for el in old for t in TFM_ELEMENT.match(el).group(2).split(";") if t.strip()]
        if any(NETFX_OR_WINDOWS.match(t) for t in old_tfms):
            continue
        if len(now) != len(old):
            continue                    # elements added or removed: not a plain retarget, left to the verification
        for a, b in zip(now, old):
            text = text.replace(a, b, 1)
        f.write_bytes((b"\xef\xbb\xbf" if raw.startswith(b"\xef\xbb\xbf") else b"") + text.encode("utf-8"))
        kept.append(rel)
    return kept


# Developer-only files: the container never reads them (a Functions host takes its settings from the environment, and
# appsettings.Development.json is left out of the image), so changing them only breaks the developer's machine.
DEV_ONLY_RE = re.compile(r"(?i)(^|/)(local\.settings\.json|launchSettings\.json|[^/]*\.Development\.[^/]+|"
                         r"[^/]*\.Local\.(json|config))$|(^|/)\.(vscode|idea)/")
DEV_ONLY_TEXT = ("only in developer-only files (local.settings.json, *.Development.*, *.Local.json, "
                 "launchSettings.json): the container does not read them")


def dev_only(rel: str) -> bool:
    return bool(DEV_ONLY_RE.search(rel.replace("\\", "/")))


def skip_reason(f: dict) -> str | None:
    """Why a finding is not sent to the LLM (None: it is)."""
    sev = f.get("severity")
    if f.get("dormant"):
        return "dormant: library code the component never reaches"
    if f.get("resolved_by"):                # a platform technique of this component settles it (techniques.py)
        return HANDLED_PREFIX + f"the generated configuration ({f['resolved_by']}) settles it: the code stays as it is"
    if (how := platform_fixes().get(f.get("id"))) is not None:
        return HANDLED_PREFIX + (how or "the generated container configuration settles it")
    if sev in ("blocker", "rewrite"):
        return f"severity {sev}: a port or a component that stays on Windows, not a targeted change"
    if sev not in ELIGIBLE:
        return f"severity {sev}: nothing to change"
    if keeps_windows(f.get("fix", "")):
        return "the fix is to keep this part on Windows"
    if not f.get("fix"):
        return "the rule says nothing about how to fix it"
    return None


def _language(project: str) -> str:
    p = project.lower()
    if p.endswith(".csproj"):
        return "C#"
    if p.endswith(".vbproj"):
        return "VB.NET"
    if p.endswith(".fsproj"):
        return "F#"
    if p.endswith(("pom.xml", ".gradle", ".gradle.kts")):
        return "Java"
    if p.endswith("package.json"):
        return "JavaScript/TypeScript"
    return "code"


NOT_NEEDED_FOR_A = ("configuration finding: it does not keep the application from A (the generated configuration "
                    "is what it needs), so no code is changed for it")


def keeps_from_a(c: dict, f: dict) -> bool:
    """Whether a finding is one of those that keep its application from A: a refactor finding, or what makes a
    component keep its own data where no volume can hold it (the state findings of a `state_unplaced` component)."""
    if f.get("severity") == "refactor":
        return True
    return bool(c.get("state_unplaced")) and state_movable(c) \
        and f.get("id") in {s.get("id") for s in c.get("state") or []} - {None}


def plan_tasks(components: list[dict], include_config: bool = False, for_a: bool = False) -> tuple[list[dict], list[dict]]:
    """The LLM calls of an order, from assessment.json components (AppAssessment.to_dict()["components"]):
    one task per file, with every finding to fix in it. Refactor findings always; config findings when
    `include_config`, or when they are in a file a refactor finding already sends. `for_a` (Make it A): the findings
    that keep the application from A (keeps_from_a) and, as before, the config findings of the files those send;
    every other config finding is left to the generated configuration. Findings whose evidence
    names no file in the application are skipped. Returns (tasks, skipped)."""
    tasks: dict[str, dict] = {}
    skipped: list[dict] = []
    candidates: list[tuple[dict, dict, list[dict]]] = []
    for c in components:
        for f in c.get("findings") or []:
            why = skip_reason(f)
            ident = {"rule": f.get("id"), "title": f.get("title"), "component": c.get("name"), "severity": f.get("severity")}
            if why:
                if f.get("severity") in ("refactor", "config", "rewrite", "blocker"):
                    skipped.append({**ident, "reason": why,
                                    **({"handled": "configuration"} if why.startswith(HANDLED_PREFIX) else {})})
                continue
            ev = [parse_evidence(e) for e in f.get("evidence") or []]
            ev = [e for e in ev if e["file"] and not e["file"].startswith("/") and ".." not in Path(e["file"]).parts]
            if ev and all(dev_only(e["file"]) for e in ev):
                skipped.append({**ident, "reason": DEV_ONLY_TEXT})
                continue
            ev = [e for e in ev if not dev_only(e["file"])]
            seen, uniq = set(), []
            for e in ev:
                if (e["file"], e["line"], e["text"]) not in seen:
                    seen.add((e["file"], e["line"], e["text"]))
                    uniq.append(e)
            if not uniq:
                skipped.append({**ident, "reason": "the evidence names no file to change"})
                continue
            candidates.append((c, f, uniq))
    def must(c: dict, f: dict) -> bool:
        return keeps_from_a(c, f) if for_a else f.get("severity") == "refactor"
    refactor_files = {e["file"] for c, f, ev in candidates if must(c, f) for e in ev}
    for c, f, ev in candidates:
        files = sorted({e["file"] for e in ev}, key=lambda x: [e["file"] for e in ev].index(x))
        if not must(c, f) and not include_config:
            files = [x for x in files if x in refactor_files]
            if not files:
                skipped.append({"rule": f.get("id"), "title": f.get("title"), "component": c.get("name"),
                                "severity": f.get("severity"), "reason": NOT_NEEDED_FOR_A if for_a else
                                "configuration finding: not included "
                                "(order with configuration findings to have code changed for it)"})
                continue
        for file in files:
            t = tasks.setdefault(file, {"file": file, "component": c.get("name"), "project": c.get("project"),
                                        "findings": []})
            if any(x["rule"] == f.get("id") for x in t["findings"]):
                continue
            t["findings"].append({"rule": f.get("id"), "severity": f.get("severity"), "title": f.get("title"),
                                  "why": " ".join(str(f.get("why") or "").split()),
                                  "fix": " ".join(str(f.get("fix") or "").split()),
                                  "component": c.get("name"),
                                  "evidence": [e for e in ev if e["file"] == file][:6]})
    # refactor findings first, then the files with the most findings
    ordered = sorted(tasks.values(), key=lambda t: (not any(x["severity"] == "refactor" for x in t["findings"]),
                                                    -len(t["findings"]), t["file"]))
    return ordered, skipped


def eligible_components(doc: dict) -> list[dict]:
    """Components of an assessment.json entry a refactoring can change: verdict refactor or config, with at
    least one finding that would be sent (refactor, or config ones with a file)."""
    out = []
    for c in doc.get("components") or []:
        if c.get("verdict") not in ELIGIBLE:
            continue
        tasks, _ = plan_tasks([c], include_config=True)
        if tasks:
            out.append(c)
    return out


GOALS = ("fix", "stateless", "repair", "rating-a")
# "Make it A" (goal rating-a, docs/refactoring.md#make-it-a): one order that loops generate, apply, verify, repair
# and re-assess until the patched copy rates A or a limit is reached
MAX_CALLS_A = 16                        # LLM calls of a whole "Make it A" order (every pass and repair round)
MAX_PASSES_A = 2                        # passes over the findings: the first, and one on what still remains
MAX_REPAIRS_A = 2                       # repair rounds per pass when the patched copy does not build or run
REPAIR_RESERVE_A = 4                    # LLM calls a pass leaves for its repair rounds (at most a quarter of them)
# An application in an LLM-heavy window (llmqueue, cz.LlmHeavyWindow): each order may do more, and one that does not
# end with its copy running in the sandbox queues the next (heavy_next) until it does or the window ends
HEAVY_CALLS_A = 40
HEAVY_PASSES_A = 4
HEAVY_REPAIRS_A = 4
HEAVY_MAX_ROUNDS = 30                   # orders in one chain at most, whatever the window
# Orders in a row that fail with the same errors before the chain starts over from the original code (with what
# failed, so the LLM is asked differently, and no answer of the stuck attempt is reused); and how often it may
HEAVY_STUCK = 3
HEAVY_RESTARTS = 2
# A refactoring order of chosen findings in an LLM-heavy window (the whole application or the order's component):
# this many LLM calls (files) instead of MAX_CALLS, and one that leaves findings or does not build or run queues the
# next order (heavy_next_fix) until every finding is fixed and it builds and runs, or the window ends
HEAVY_CALLS = 40

# A compiler error in a build log: /src/<path>(line,col): error CODE: message [project]; or a project's own error,
# without a line (NuGet's NU1605 package downgrade, MSBuild's): /src/<project> : error CODE: message
BUILD_ERROR_RE = re.compile(r"(?:^|\s)/src/(?P<file>[^\s(:]+\.(?:cs|vb|fs|cshtml|razor|csproj|vbproj|fsproj|props|targets))"
                            r"(?:\((?P<line>\d+)(?:,\d+)?\)| ):? error (?P<code>[A-Z]+\d+): (?P<msg>[^\[\n]+)")
from .buildlog import error_lines  # noqa: E402,F401 - moved there; used here and by callers

REPAIR_GUIDANCE = """An earlier change (the patch below) was made to fix the findings, but the result does not build
(or does not run). Fix the errors listed for this file so that the code builds and runs, and keep the intent of
the earlier change. Often another file of the patch changed something this file uses (a constructor, a method, a
setting): adapt this file to it, do not undo the earlier change. A NuGet error that a package or version does not
exist (NU1101, NU1102) is the exception: remove or correct that package reference (on .NET Core 3.0 and later,
the Microsoft.AspNetCore.* namespaces of ASP.NET Core need no package).
Only fix what the earlier change caused. When the error does not come from the file below or from the patch (a
setting, a secret, a command-line argument or a service that is missing where it runs; a package feed, npm or a
certificate that fails), change nothing: answer with empty edits and say in not_fixed what it needs. Never work
around such an error by changing the build (project files, NuGet.Config, package.json, Directory.Build.props)."""


def build_errors(log: str) -> list[dict]:
    """The compiler errors of a build log, one per file and line (the build context's /src is the app's root)."""
    seen, out = set(), []
    for m in BUILD_ERROR_RE.finditer(log or ""):
        rel = safe_rel(m["file"])
        text = " ".join(m["msg"].split())[:300]
        # a project's errors have no line: NuGet writes one error line per dependency path, each says something
        key = (rel, m["line"], m["code"]) if m["line"] else (rel, m["code"], text)
        if rel and key not in seen:
            seen.add(key)
            out.append({"file": rel, "line": int(m["line"] or 0), "code": m["code"], "text": text})
    return out[:40]


DOWNGRADE_RE = re.compile(r"(?:^|\s)/src/(?P<file>[^\s(:]+\.(?:cs|vb|fs)proj) ?: error NU1605: (?:Warning As Error: )?"
                          r"Detected package downgrade: (?P<pkg>[\w.\-]+) from (?P<want>\d[\w\-+]*(?:\.[\w\-+]+)*) "
                          r"to (?P<have>\d[\w\-+]*(?:\.[\w\-+]+)*)")


DOWNGRADE_PATH_RE = re.compile(r"(?:^|\s)/src/(?P<file>[^\s(:]+\.(?:cs|vb|fs)proj) ?: error NU1605:\s+"
                               r"(?P<path>[\w.\-]+(?: [\w.\-+]+)?(?: -> [\w.\-]+(?: [\w.\-+]+)?)*? -> [\w.\-]+ \(>= [\w.\-+]+\))")


def fix_downgrades(app_root: Path, log_text: str, log=print) -> tuple[list[dict], list[str], set]:
    """NuGet's NU1605 "Detected package downgrade: P from B to A" in a build log: the project references P A
    directly, and something it uses needs B. Raises that reference to B, without the LLM. Returns (changes,
    notes, the fixed (project, package) pairs)."""
    changes, notes, fixed = [], [], set()
    found = [(m["file"], m["pkg"], m["want"], m["have"]) for m in DOWNGRADE_RE.finditer(log_text or "")]
    # the dependency paths NuGet lists under it (a log tail may have only these): "App -> P (>= A)" is the direct
    # reference, "App -> Lib 1.0 -> P (>= B)" what something it uses needs
    direct, needed = {}, {}
    for m in DOWNGRADE_PATH_RE.finditer(log_text or ""):
        hops = [h.strip() for h in m["path"].split(" -> ")]
        last = re.fullmatch(r"([\w.\-]+) \(>= ([\w.\-+]+)\)", hops[-1]) if len(hops) >= 2 else None
        if not last or _version_key(last[2]) is None:
            continue
        key = (m["file"], last[1])
        if len(hops) == 2:
            direct[key] = last[2]
        elif key not in needed or _version_key(last[2]) > _version_key(needed[key]):
            needed[key] = last[2]
    found += [(f, pkg, needed[(f, pkg)], have) for (f, pkg), have in direct.items()
              if (f, pkg) in needed and _version_key(have) is not None and _version_key(have) < _version_key(needed[(f, pkg)])]
    for file, pkg, want, have in found:
        m = {"file": file, "pkg": pkg, "want": want, "have": have}
        rel = safe_rel(m["file"])
        key = (rel, m["pkg"].lower())
        if not rel or key in fixed or not (app_root / rel).is_file() \
                or _version_key(m["want"]) is None or _version_key(m["have"]) is None:
            continue
        f = app_root / rel
        text, how = _read_text(f)
        ref = re.compile(r"(<PackageReference\s+Include=\"" + re.escape(m["pkg"]) + r"\"\s+Version=\")"
                         + re.escape(m["have"]) + r"(\")", re.I)
        new, n = ref.subn(lambda x: x[1] + m["want"] + x[2], text)
        if not n:
            continue
        _write_text(f, new, how)
        fixed.add(key)
        changes.append({"file": rel, "kind": "package", "detail": f"raise {m['pkg']} {m['have']} -> {m['want']}"})
        notes.append(f"{rel}: raised {m['pkg']} {m['have']} -> {m['want']}: the build needs at least that version "
                     "(NU1605 package downgrade; no LLM call)")
        log(notes[-1])
    return changes, notes, fixed


# ASP.NET Core assemblies that are part of the shared framework (Microsoft.AspNetCore.App) since .NET Core 3.0:
# their NuGet packages end at 2.x, so a reference with a 3.0+ version does not restore (NU1102) and none is needed
ASPNETCORE_FRAMEWORK_PACKAGES = {p.lower() for p in (
    "Microsoft.AspNetCore", "Microsoft.AspNetCore.Antiforgery", "Microsoft.AspNetCore.Authentication",
    "Microsoft.AspNetCore.Authentication.Cookies", "Microsoft.AspNetCore.Authentication.Core",
    "Microsoft.AspNetCore.Authorization.Policy", "Microsoft.AspNetCore.CookiePolicy", "Microsoft.AspNetCore.Cors",
    "Microsoft.AspNetCore.Diagnostics", "Microsoft.AspNetCore.Diagnostics.HealthChecks", "Microsoft.AspNetCore.Hosting",
    "Microsoft.AspNetCore.Hosting.Abstractions", "Microsoft.AspNetCore.Http", "Microsoft.AspNetCore.Http.Abstractions",
    "Microsoft.AspNetCore.Http.Extensions", "Microsoft.AspNetCore.HttpOverrides", "Microsoft.AspNetCore.HttpsPolicy",
    "Microsoft.AspNetCore.Localization", "Microsoft.AspNetCore.Mvc", "Microsoft.AspNetCore.Mvc.Abstractions",
    "Microsoft.AspNetCore.Mvc.Core", "Microsoft.AspNetCore.Mvc.Formatters.Json", "Microsoft.AspNetCore.Mvc.Razor",
    "Microsoft.AspNetCore.Mvc.ViewFeatures", "Microsoft.AspNetCore.ResponseCaching",
    "Microsoft.AspNetCore.ResponseCompression", "Microsoft.AspNetCore.Rewrite", "Microsoft.AspNetCore.Routing",
    "Microsoft.AspNetCore.Routing.Abstractions", "Microsoft.AspNetCore.Server.IISIntegration",
    "Microsoft.AspNetCore.Server.Kestrel", "Microsoft.AspNetCore.Server.Kestrel.Core", "Microsoft.AspNetCore.Session",
    "Microsoft.AspNetCore.StaticFiles", "Microsoft.AspNetCore.WebUtilities")}

MISSING_PKG_RE = re.compile(r"(?:^|\s)/src/(?P<file>[^\s(:]+\.(?:cs|vb|fs)proj) ?: error (?P<code>NU110[12]): Unable to find "
                            r"package (?P<pkg>[\w\-]+(?:\.[\w\-]+)*)(?: with version \(>= (?P<want>[\w.\-+]+)\))?"
                            r"(?:[^\n]*\n[^\n]*?Nearest version: (?P<near>[\w.\-+]+))?")


def modern_dotnet(project_text: str) -> bool:
    """Whether a project targets .NET Core 3.0 or later (net5.0+, netcoreapp3.x): where ASP.NET Core is a framework."""
    tfms = re.findall(r"<TargetFrameworks?>([^<]+)</TargetFrameworks?>", project_text or "", re.I)
    found = [t.strip().lower() for v in tfms for t in v.split(";") if t.strip()]
    return bool(found) and all(re.fullmatch(r"net(?:[5-9]|\d\d)\.\d+(?:-[\w.]+)?|netcoreapp3\.\d", t) for t in found)


def framework_package(name: str, project_text: str, want: str | None = None, near: str | None = None) -> bool:
    """A Microsoft.AspNetCore.* package that a .NET Core 3.0+ project gets from the shared framework: a known one,
    or one whose newest package (NuGet's nearest version) is 2.x while a 3.0+ version was asked for."""
    if not name.lower().startswith("microsoft.aspnetcore.") or not modern_dotnet(project_text):
        return False
    if name.lower() in ASPNETCORE_FRAMEWORK_PACKAGES:
        return True
    w, n = _version_key(want or ""), _version_key(near or "")
    return bool(w and n and w[0] >= 3 and n[0] < 3)


def fix_framework_packages(app_root: Path, log_text: str, log=print) -> tuple[list[dict], list[str], set]:
    """NuGet's NU1101/NU1102 "Unable to find package Microsoft.AspNetCore.X with version (>= 6.0.0)" for a package
    that is part of the ASP.NET Core shared framework since .NET Core 3.0: removes the reference (and, outside the
    Web SDK, references the framework instead), without the LLM. Returns (changes, notes, fixed (project, package))."""
    changes, notes, fixed = [], [], set()
    for m in MISSING_PKG_RE.finditer(log_text or ""):
        rel = safe_rel(m["file"])
        key = (rel, m["pkg"].lower())
        if not rel or key in fixed or not (app_root / rel).is_file():
            continue
        f = app_root / rel
        text, how = _read_text(f)
        if not framework_package(m["pkg"], text, m["want"], m["near"]):
            continue
        new, err = _csproj_change(text, "remove", m["pkg"], "")
        if err or new is None:
            continue
        if not re.search(r"<Project\s+Sdk=\"Microsoft\.NET\.Sdk\.Web\"", new, re.I) \
                and not re.search(r"<FrameworkReference\s+Include=\"Microsoft\.AspNetCore\.App\"", new, re.I) \
                and "</Project>" in new:
            i = new.rindex("</Project>")
            new = new[:i] + '  <ItemGroup>\n    <FrameworkReference Include="Microsoft.AspNetCore.App" />\n  </ItemGroup>\n' + new[i:]
        _write_text(f, new, how)
        fixed.add(key)
        changes.append({"file": rel, "kind": "package", "detail": f"remove {m['pkg']} (part of ASP.NET Core)"})
        notes.append(f"{rel}: removed the package {m['pkg']}: it is part of the ASP.NET Core shared framework since "
                     f".NET Core 3.0 and has no package for it ({m['code']}; no LLM call)")
        log(notes[-1])
    return changes, notes, fixed


def _original_text(app_root: Path, rel: str) -> str | None:
    """The file as it was assessed: the scratch repository's first commit (None: no repository, or not there)."""
    try:
        root = git(["rev-list", "--max-parents=0", "HEAD"], cwd=app_root, check=False)
        first = root.stdout.decode().split()
        if root.returncode != 0 or not first:
            return None
        p = git(["show", f"{first[-1]}:./{rel}"], cwd=app_root, check=False)
        return p.stdout.decode("utf-8", errors="replace") if p.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def _pkg_version(text: str, package: str) -> str | None:
    m = re.search(r"<PackageReference\s+Include=\"" + re.escape(package) + r"\"[^>]*?\bVersion=\"([^\"]+)\"", text or "", re.I)
    if m:
        return m[1]
    m = re.search(r"<PackageReference\s+Include=\"" + re.escape(package) + r"\"[^>]*>.*?<Version>([^<]+)</Version>",
                  text or "", re.I | re.S)
    return m[1] if m else None


def fix_invented_packages(app_root: Path, log_text: str, log=print) -> tuple[list[dict], list[str], set]:
    """NuGet's NU1101 "Unable to find package P" / NU1102 "... with version (>= V)" for a package reference the LLM
    added or changed (the project as assessed has no such reference, or another version): an invented package
    ("Aspose.Words.CrossPlatform") is removed, an invented version goes back to the one the project had, or to
    NuGet's nearest version for a package the LLM added. Without the LLM. Returns (changes, notes, fixed)."""
    changes, notes, fixed = [], [], set()
    for m in MISSING_PKG_RE.finditer(log_text or ""):
        rel = safe_rel(m["file"])
        key = (rel, m["pkg"].lower())
        if not rel or key in fixed or not (app_root / rel).is_file():
            continue
        orig = _original_text(app_root, rel)
        if orig is None:
            continue
        f = app_root / rel
        text, how = _read_text(f)
        now, before = _pkg_version(text, m["pkg"]), _pkg_version(orig, m["pkg"])
        if now is None or now == before:
            continue                                    # the project's own reference: not the LLM's doing
        if before is not None:
            new = re.sub(r"(<PackageReference\s+Include=\"" + re.escape(m["pkg"]) + r"\"[^>]*?\bVersion=\")[^\"]+(\")",
                         lambda x: x[1] + before + x[2], text, count=1, flags=re.I)
            what = f"{m['pkg']} back to {before}, the version the project had"
        elif m["code"] == "NU1102" and m["near"]:
            new = re.sub(r"(<PackageReference\s+Include=\"" + re.escape(m["pkg"]) + r"\"[^>]*?\bVersion=\")[^\"]+(\")",
                         lambda x: x[1] + m["near"] + x[2], text, count=1, flags=re.I)
            what = f"{m['pkg']} {now} does not exist: {m['near']}, the nearest version"
        else:
            new, err = _csproj_change(text, "remove", m["pkg"], "")
            if err or new is None:
                continue
            what = f"removed {m['pkg']}: no package with this id exists"
        if new == text:
            continue
        _write_text(f, new, how)
        fixed.add(key)
        changes.append({"file": rel, "kind": "package", "detail": what})
        notes.append(f"{rel}: {what} (the LLM's package reference, {m['code']}; no LLM call)")
        log(notes[-1])
    return changes, notes, fixed


FREE_ROUNDS = 2         # build rounds a Make it A order adds for fixes without the LLM (fix_packages)


def fix_packages(app_root: Path, log_text: str, log=print) -> tuple[list[dict], list[str], set]:
    """The NuGet errors of a build log that need no LLM: package downgrades, ASP.NET Core framework packages and
    packages or versions the LLM invented."""
    c1, n1, f1 = fix_downgrades(app_root, log_text, log)
    c2, n2, f2 = fix_framework_packages(app_root, log_text, log)
    c3, n3, f3 = fix_invented_packages(app_root, log_text, log)
    return c1 + c2 + c3, n1 + n2 + n3, f1 | f2 | f3


def without_fixed(errors: list[dict], fixed: set) -> list[dict]:
    """The build errors that fix_packages did not take care of."""
    def named(e: dict) -> bool:
        return any(e.get("file") == f and pkg in str(e.get("text") or "").lower() for f, pkg in fixed)
    missing = ("NU1101", "NU1102")
    # NuGet's lines under a missing package ("- Found 39 version(s) ...") name no package: they go with it when
    # every missing package of that project was taken care of
    left = {e.get("file") for e in errors if e.get("code") in missing
            and str(e.get("text") or "").startswith("Unable to find package") and not named(e)}
    return [e for e in errors if not (e.get("code") in ("NU1605",) + missing and named(e)) and not (
        e.get("code") in missing and not str(e.get("text") or "").startswith("Unable to find package")
        and e.get("file") not in left and any(e.get("file") == f for f, _ in fixed))]


# an earlier patch a new "Make it A" order starts from (admin_refactor.reusable_patch); the orders that follow it
# (repair rounds, the LLM-heavy chain) carry its result in base_patch instead
REUSE_KEYS = ("reuse_patch", "reuse_job", "reuse_commit")


def rebuild_payload(payload: dict, result: dict, base_job: int) -> dict:
    """"Build again (no LLM)": a Make it A order whose patch is the earlier order's, as it is: applied, built, run,
    assessed and, when it rates A and runs, deployed to the sandbox, without an LLM call (max_calls 0) and outside
    any LLM-heavy chain. For a build that failed for a reason outside the code (a firewall rule, a package mirror),
    once that is fixed."""
    if payload.get("goal") != "rating-a":
        raise RefactorError("only a Make it A order can be built again")
    if not result.get("patch"):
        raise RefactorError("the earlier order has no patch to build again")
    drop = ("deadline", "base_patch", "sandbox_errors", "errors", "log_tail", "base_status", "base_subject") + REUSE_KEYS
    keep = {k: v for k, v in payload.items() if k not in drop and not k.startswith("heavy_")}
    return {**keep, "base_patch": result["patch"], "base_job": int(base_job), "rebuild": True,
            "max_calls": 0, "max_passes": 1, "max_repairs": 0}


def repair_payload(payload: dict, result: dict, base_job: int) -> dict:
    """An order that repairs the patch of an earlier one whose build or run failed: the same source and
    commit, the earlier patch applied first, and the errors of its verification."""
    if not result.get("patch"):
        raise RefactorError("the earlier order has no patch to repair")
    logs = "\n".join(str(v.get("log_tail") or v.get("detail") or "") for v in result.get("verification") or [])
    errors = build_errors(logs)
    if payload.get("goal") == "rating-a":
        # a Make it A order goes on as one: from its patch, with its own repair rounds (and their LLM-heavy limits),
        # then the sandbox, and in an LLM-heavy window the chain until it runs there (heavy_next)
        keep_a = {k: v for k, v in payload.items() if k not in ("deadline", "base_patch", "sandbox_errors", "heavy_same")
                  + REUSE_KEYS}
        if result.get("baseline"):
            keep_a["baseline"] = result["baseline"]
        return {**keep_a, "base_patch": result["patch"], "base_job": int(base_job), "errors": errors,
                "heavy_parent": int(base_job), "heavy_round": int(payload.get("heavy_round") or 1) + 1}
    keep = ("version", "app", "rating", "application_id", "assessment_id", "source_key", "commit", "source",
            "component", "components", "verify")
    return {**{k: payload.get(k) for k in keep}, "goal": "repair", "base_job": int(base_job),
            "base_patch": result["patch"], "base_status": result.get("status"),
            "base_subject": _patch_subject(result["patch"]),
            "errors": errors, "log_tail": logs[-4000:], "tasks": [], "skipped": [], "include_config": False,
            "max_calls": max(4, len({e["file"] for e in errors}) or 4)}


def _patch_subject(patch: str) -> str:
    """The subject of a format-patch, unfolded (git folds a long one onto lines that start with a space)."""
    lines = str(patch or "").split("\n")
    for i, l in enumerate(lines):
        if l.startswith("Subject: [PATCH] "):
            out = l[len("Subject: [PATCH] "):]
            for nxt in lines[i + 1:]:
                if not nxt.startswith(" "):
                    break
                out += nxt
            return out.strip()
    return ""


def repair_tasks(payload: dict, app_root: Path, changed: list[str]) -> list[dict]:
    """One task per file with compiler errors; without any (it built, but did not run), the patch's files."""
    comp = (payload.get("components") or [{}])[0]
    by_file: dict[str, list[dict]] = {}
    for err in payload.get("errors") or []:
        if (app_root / err["file"]).is_file():
            by_file.setdefault(err["file"], []).append(err)
    if not by_file:
        tail = error_lines(str(payload.get("log_tail") or ""))
        by_file = {f: [{"file": f, "line": 0, "code": "run", "text": "the patched component does not run: " + tail}]
                   for f in changed if (app_root / f).is_file()}
    return [{"file": f, "component": comp.get("name"), "project": comp.get("project"), "findings": [{
        "rule": "build-error", "severity": "refactor",
        "title": "; ".join(f"{x['code']}: {x['text']}" for x in errs)[:300],
        "why": "The patched code does not build (or run).", "fix": "Fix these errors; keep the earlier change.",
        "component": comp.get("name"),
        "evidence": [{"file": f, "line": x["line"] or None, "text": f"{x['code']}: {x['text']}"} for x in errs[:6]]}]}
        for f, errs in by_file.items()]



def stateful_components(doc: dict) -> list[dict]:
    """Server components that keep their own data (assessment.json `stateless: false`): what keeps an otherwise
    ready application from rating A."""
    return [c for c in doc.get("components") or [] if c.get("stateless") is False
            and c.get("tier") in ("server", "platform", None) and c.get("verdict") in ("info", "config", "refactor")]


def state_movable(c: dict) -> bool:
    """Whether the move of a component's embedded database to SQL Server can be ordered: .NET components only.
    The move is written for them (STATE_GUIDANCE, state_tasks: Entity Framework Core, SqliteConnection, the
    project file's packages). For a Node.js or Java component the LLM was shown package.json alone, swapped the
    database package there and left the code that imports it: a patch that cannot start."""
    return str(c.get("project") or "").lower().endswith(("proj", ".sln"))


def unplaced_components(doc: dict) -> list[dict]:
    """Stateful components whose data is in a folder the generator cannot put a volume on (`state_unplaced`): the
    only ones whose data keeps the application from A (one with a volume rates A, marked stateful)."""
    return [c for c in stateful_components(doc) if c.get("state_unplaced")]


def rating_a_components(doc: dict) -> list[dict]:
    """What keeps a B-rated application from A, by component: the server components with refactor findings to
    change in code, and those that keep their own data in a folder no volume can be put on (in assessment.json
    order, once each). The rating is the worst verdict of the server components (AppAssessment.rating), and
    configuration findings rate A: a component with only those, or one that is no server component (a desktop
    client, a tool), is left as it is. Data a volume holds is not moved: that would be a code change A does
    not need. Nor is the data of a component the move is not written for (state_movable): that application
    stays B until its data folder is known."""
    seen, out = set(), []
    blocking = [c for c in doc.get("components") or [] if c.get("verdict") == "refactor"
                and c.get("tier") in ("server", "platform", None) and plan_tasks([c], for_a=True)[0]]
    for c in [*blocking, *[c for c in unplaced_components(doc) if state_movable(c)]]:
        if c.get("name") not in seen:
            seen.add(c.get("name"))
            out.append(c)
    order = [c.get("name") for c in doc.get("components") or []]
    return sorted(out, key=lambda c: order.index(c.get("name")) if c.get("name") in order else len(order))


def not_sendable(doc: dict) -> str:
    """Why Make it A has nothing to send although the application is not A: the refactor findings of its server
    components that are not sent to the LLM, each with the reason (for the error an order is refused with)."""
    out = []
    for c in doc.get("components") or []:
        if c.get("verdict") != "refactor" or c.get("tier") not in ("server", "platform", None):
            continue
        for x in plan_tasks([c], for_a=True)[1]:
            if x.get("severity") == "refactor" and (x.get("rule"), x.get("reason")) not in [(o[0], o[2]) for o in out]:
                out.append((x.get("rule"), c.get("name"), x.get("reason")))
    if not out:
        return ""
    return ("; what keeps it from A is not sent to the LLM: "
            + "; ".join(f"{r} ({n}): {why}" for r, n, why in out[:5]))[:700]


def build_payload(doc: dict, source: dict, commit: str | None, component: str | None = None,
                  include_config: bool = False, application_id: int | None = None, assessment_id: int | None = None,
                  source_key: str | None = None, verify: bool = True, max_calls: int | None = None,
                  goal: str = "fix") -> dict:
    """The job's payload from an assessment.json entry: what the runner needs and nothing it must look up.
    `component` is a component name or project path (None: every component that needs changes).
    `goal`: 'fix' (the refactor findings) or 'stateless' (move the components' own data out, to SQL Server: the
    state findings and configuration ones; the runner also adds the files that use the embedded database)."""
    if goal not in GOALS:
        raise RefactorError(f"unknown goal {goal!r}")
    if max_calls is None:
        max_calls = MAX_CALLS_A if goal == "rating-a" else MAX_CALLS
    comps = [c for c in doc.get("components") or [] if c.get("verdict") in ELIGIBLE]
    if goal == "rating-a":
        # what keeps it from A: the refactor findings of the server components and the state no volume can hold
        # (with the configuration findings of the same files). Every other configuration finding rates A as it is:
        # the generated configuration settles it, and an edit for it only risks the build
        include_config = False
        comps = rating_a_components(doc)
        if not comps:
            raise RefactorError("nothing to change: no finding of this application can be fixed in code and no "
                                "component keeps its own data" + not_sendable(doc))
    if goal == "stateless":
        include_config = True
        comps = [c for c in stateful_components(doc) if state_movable(c)]
        if not comps:
            raise RefactorError("nothing to change: no .NET component keeps its own data (the move to SQL Server "
                                "is made for .NET components)")
    if component:
        comps = [c for c in comps if component in (c.get("name"), c.get("project"))]
        if not comps:
            raise RefactorError(f"no component {component!r} in {doc.get('name')}"
                                + (" that keeps its own data" if goal == "stateless" else ""))
    tasks, skipped = plan_tasks(comps, include_config, for_a=goal == "rating-a")
    if not tasks and goal == "rating-a" and not any(c.get("state_unplaced") and state_movable(c) for c in comps):
        raise RefactorError("nothing to change: no finding of this application can be fixed in code" + not_sendable(doc))
    if not tasks and goal not in ("stateless", "rating-a"):
        raise RefactorError("nothing to change: no refactor finding (or configuration finding with a file) "
                            "to send to the LLM" + (" in " + component if component else ""))
    return {"version": 1, "app": doc.get("name"), "rating": doc.get("rating"), "application_id": application_id,
            "assessment_id": assessment_id, "source_key": source_key, "commit": commit, "source": source,
            "component": component,
            "components": [{"name": c.get("name"), "project": c.get("project"), "role": c.get("role"),
                            "verdict": c.get("verdict"), "tfm": list(c.get("tfm") or []),
                            "language": _language(str(c.get("project") or "")),
                            "rules": sorted({f.get("id") for f in c.get("findings") or [] if not f.get("dormant")})}
                           for c in comps],
            "tasks": tasks, "skipped": skipped, "include_config": bool(include_config), "verify": bool(verify),
            "max_calls": int(max_calls), "goal": goal,
            "state": [{"component": c.get("name"), "state": [s.get("title") for s in c.get("state") or []]}
                      for c in comps if c.get("stateless") is False
                      and state_movable(c) and (goal != "rating-a" or c.get("state_unplaced"))],
            **({"max_passes": MAX_PASSES_A, "max_repairs": MAX_REPAIRS_A, "deploy": True} if goal == "rating-a" else {})}


def dedupe_key(payload: dict) -> str:
    """One waiting order per application, commit, components and findings."""
    basis = json.dumps([payload.get("source_key") or payload.get("app"), payload.get("commit"),
                        sorted(c["project"] or "" for c in payload["components"]), payload.get("include_config"),
                        payload.get("goal", "fix"),
                        [(t["file"], [f["rule"] for f in t["findings"]]) for t in payload["tasks"]]]
                       + ([payload["heavy_parent"], payload.get("heavy_round")] if payload.get("heavy_parent") else []),
                       sort_keys=True)
    return hashlib.sha256(basis.encode()).hexdigest()


def slug(s: str | None) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", str(s or "")).strip("-.")[:80] or "app"


def patch_filename(app: str | None, component: str | None) -> str:
    return f"{slug(app)}-{slug(component or 'all')}-containerizer.patch"


# --------------------------------------------------------------------------- the prompt

SYSTEM = """You are a senior software engineer who makes the smallest safe code change that lets an application
run in a Linux container on Kubernetes while it keeps working on Windows, where it runs today: the same code
must run on both. You are called by a migration tool once per source file, with the
findings its rules made in that file. You change only what the findings need, keep the code style, never
reformat or reorder code, and answer only with JSON matching the requested schema."""

EDIT_SCHEMA = {
    "type": "object",
    "properties": {
        "edits": {"type": "array", "items": {"type": "object", "properties": {
            "file": {"type": "string"}, "search": {"type": "string"}, "replace": {"type": "string"}},
            "required": ["file", "search", "replace"]}},
        "new_files": {"type": "array", "items": {"type": "object", "properties": {
            "file": {"type": "string"}, "content": {"type": "string"}}, "required": ["file", "content"]}},
        "package_changes": {"type": "array", "items": {"type": "object", "properties": {
            "action": {"type": "string", "enum": ["add", "remove"]}, "package": {"type": "string"},
            "version": {"type": "string"}}, "required": ["action", "package", "version"]}},
        "fixed": {"type": "array", "items": {"type": "string"}},
        "not_fixed": {"type": "array", "items": {"type": "object", "properties": {
            "rule": {"type": "string"}, "reason": {"type": "string"}}, "required": ["rule", "reason"]}},
        "notes": {"type": "string"},
    },
    "required": ["edits", "new_files", "package_changes", "fixed", "not_fixed", "notes"],
}

INSTRUCTIONS = """Rules for your answer:
- Fix each finding the way its "Fix" says. Make the smallest change that does it; change nothing else.
- "edits": each "search" is text copied EXACTLY from a file shown below (same spaces, indentation and
  punctuation), whole lines, long enough to occur exactly once in that file (usually 1 to 6 lines);
  "replace" is the new text for those lines. Do not repeat the whole file. Only edit the files shown.
- The code must keep working on Windows AND run on Linux: never replace something Windows-only with
  something Linux-only (for example a hard-coded C:\\ path with a hard-coded /data path). Make it portable:
  - Paths, certificates, URLs and credentials come from configuration (appsettings.json, overridden by
    environment variables such as Section__Key), keeping the setting names the code already uses. Move a
    hard-coded value into appsettings.json with today's value, so Windows keeps working unchanged; a
    container sets its own value through an environment variable (say which in notes). Where the code needs
    a default, use one that works on both systems: Path.Combine(AppContext.BaseDirectory, ...),
    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), Path.GetTempPath().
  - Build paths with Path.Combine, never by joining with "\\" or "/"; file names are case-sensitive on Linux.
  - A Windows-only API: use a cross-platform equivalent (for example ILogger to the console instead of the
    Event Log, a certificate file instead of the certificate store) when it behaves the same; otherwise keep
    the Windows code behind OperatingSystem.IsWindows() and add the cross-platform path next to it.
- Never remove a feature to make a finding go away: keep every Directory.CreateDirectory, file write, file move,
  scheduled job and database setup the code has, unless the finding is about exactly that line. If a finding
  cannot be fixed without removing what the application does, leave it, and put it in not_fixed with the reason.
- Never write a user name or a password into a file, not even an example one (sa, your_password, changeme):
  credentials come from configuration that a secret sets (ConnectionStrings__<Name>, Section__Key). For Windows
  integrated security (Integrated Security, Trusted_Connection) in a connection string: leave the setting as it
  is for Windows, and say in notes that the container gets its connection string, with SQL or Entra
  credentials, from the secret ConnectionStrings__<Name>.
- "new_files": only when a new file is really needed (path relative to the application folder, next to the
  project); otherwise an empty list.
- "package_changes": NuGet/Maven/npm packages to add or remove for the component's project, with a version
  that supports its target framework; do not edit the project file for it yourself. Usually empty. On .NET
  Core 3.0 and later, ASP.NET Core itself (Microsoft.AspNetCore.HttpOverrides, .Http, .Mvc, .Hosting and the
  other parts of the framework) needs no package: a "using" is enough.
- "fixed": the rule ids your edits fix. "not_fixed": the ones you did not fix, each with the reason (for
  example: nothing to change in code, it is a deployment setting; or it cannot be fixed safely here).
- "notes": one or two sentences for the reviewer (what to configure, what to test).
- Use only APIs that exist in the component's target framework and packages (for example no .NET 9 API in a
  net6.0 project, even when the Fix names one: then use the older equivalent).
- Never change a project's target framework (TargetFramework, TargetFrameworks), its SDK or the versions of the
  packages it already uses: the application runs in the container on the framework it targets today, even an
  out-of-support one, and upgrading it is a separate project. Only a finding that is itself about the target
  framework (a .NET Framework port, a -windows framework) may change it.
- Never remove functionality, never disable security checks, never add secrets or passwords to code.
- If unsure, change less and explain in not_fixed."""


def _read_text(path: Path) -> tuple[str, dict]:
    """A source file as text with its line endings normalized to \\n, and how to write it back
    (encoding, BOM, CRLF)."""
    raw = path.read_bytes()
    bom = raw.startswith(b"\xef\xbb\xbf")
    try:
        text, enc = raw.decode("utf-8-sig" if bom else "utf-8"), "utf-8"
    except UnicodeDecodeError:
        text, enc = raw.decode("cp1252", errors="replace"), "cp1252"
    crlf = "\r\n" in text
    return text.replace("\r\n", "\n"), {"encoding": enc, "bom": bom, "crlf": crlf}


def _write_text(path: Path, text: str, how: dict) -> None:
    if how.get("crlf"):
        text = text.replace("\r\n", "\n").replace("\n", "\r\n")
    data = text.encode(how.get("encoding") or "utf-8", errors="replace")
    path.write_bytes((b"\xef\xbb\xbf" if how.get("bom") else b"") + data)


def _packages(project_file: Path) -> list[str]:
    try:
        text = project_file.read_text(errors="replace")
    except OSError:
        return []
    if project_file.suffix.lower().endswith("proj"):
        return [f"{m[1]} {m[2] or ''}".strip() for m in
                re.finditer(r"<PackageReference\s+Include=\"([^\"]+)\"(?:\s+Version=\"([^\"]*)\")?", text)][:40]
    if project_file.name == "package.json":
        try:
            d = json.loads(text)
            return [f"{k} {v}" for k, v in (d.get("dependencies") or {}).items()][:40]
        except ValueError:
            return []
    return []


def referenced_packages(project_file: Path, limit: int = 40) -> list[str]:
    """The packages (with versions) of the projects a .NET project references, transitively."""
    if not project_file.is_file() or not project_file.suffix.lower().endswith("proj"):
        return []
    out, seen, todo = {}, {project_file.resolve()}, []

    def refs(f: Path) -> list[Path]:
        try:
            text = f.read_text(errors="replace")
        except OSError:
            return []
        return [(f.parent / m[1].replace("\\", "/")).resolve()
                for m in re.finditer(r"<ProjectReference\s+Include=\"([^\"]+)\"", text, re.I)]

    todo = refs(project_file)
    while todo:
        q = todo.pop(0)
        if q in seen or not q.is_file():
            continue
        seen.add(q)
        todo += refs(q)
        for x in _packages(q):
            out.setdefault(x.split()[0].lower(), x)
    return sorted(out.values())[:limit]


def window(text: str, lines: list[int | None], budget: int) -> tuple[str, int, int]:
    """The file, or the part around the evidence lines that fits `budget` characters:
    (text, first line, last line), 1-based."""
    all_lines = text.split("\n")
    if len(text) <= budget or not all_lines:
        return text, 1, len(all_lines)
    # an evidence line may be None (a finding about the whole file): "'<' not supported between 'int' and
    # 'NoneType'" failed Make it A on a file bigger than the budget
    hits = [n for n in lines if isinstance(n, int) and 0 < n <= len(all_lines)] or [1]
    for ctx in (80, 40, 20, 10, 5, 2, 1, 0):
        lo, hi = max(1, min(hits) - ctx), min(len(all_lines), max(hits) + ctx)
        part = "\n".join(all_lines[lo - 1:hi])
        if len(part) <= budget:
            return part, lo, hi
    return part[:budget], lo, hi                       # evidence lines far apart, or one huge line: cut


STATE_CODE_RE = re.compile(r"UseSqlite|SqliteConnection|Microsoft\.Data\.Sqlite|System\.Data\.SQLite|LiteDatabase|"
                           r"LiteDB|UseInMemoryDatabase|Data Source=[^;\"]*\.(db|sqlite3?|litedb)", re.I)
STATE_GUIDANCE = """The goal of this change: make the component stateless, so it can run as several replicas
that can be replaced at any time. Its data must live in an external database, not in a file inside the container.
Being stateless means the data is kept elsewhere; it never means the data, or the code that writes it, is dropped.
- Move the embedded database (SQLite or LiteDB) to Microsoft SQL Server. With Entity Framework Core: replace the
  package Microsoft.EntityFrameworkCore.Sqlite with Microsoft.EntityFrameworkCore.SqlServer (the same version as
  the other EF Core packages; use package_changes), UseSqlite(...) with UseSqlServer(...), SqliteConnection with
  SqlConnection (package Microsoft.Data.SqlClient).
- Keep the application's own database setup exactly as it is: EnsureCreated, Migrate, a DbInitializer or a seed
  method stay, called the same way. Do not replace one with another.
- The connection string comes from configuration (ConnectionStrings in appsettings.json, overridden by the
  environment variable ConnectionStrings__<Name>, which the container gets from a secret), never a file path.
  Keep its name. Never write a user name or a password into a settings file, not even an example one such as
  sa or your_password: use "Server=sqlserver;Database=<App>;TrustServerCertificate=True" and say in notes that
  the container's connection string, with its credentials, comes from the secret ConnectionStrings__<Name>.
- Only the code that creates the folder of the embedded database FILE (the .db, .sqlite or .litedb file) is no
  longer needed: remove just that. Keep every other Directory.CreateDirectory: folders for uploads, photos,
  exports, reports, locks and state still need it.
- Never delete code that writes data the application reads back later (a last-run date, a counter, a state or
  marker file), and never replace it with a log line: keep it, with its folder from configuration (a volume in
  the container), or move that value into the database.
- EF Core migrations generated for SQLite must be generated again for SQL Server: do not edit them; say so in notes.
- Log to the console (stdout) instead of files. Files the application must keep (uploads, exports) go to a
  configurable folder; say in notes that it must be a shared volume or object storage.
- In notes, also say how to move the existing data (export from the SQLite file, import into SQL Server).
"""


def state_tasks(payload: dict, app_root: Path, limit: int = 6) -> list[dict]:
    """The goal 'stateless': files of the stateful components that use the embedded database (the findings name
    only the project file), as tasks with one finding that carries the goal."""
    have = {t["file"] for t in payload.get("tasks") or []}
    out: list[dict] = []
    for c in payload.get("components") or []:
        proj = app_root / (c.get("project") or "")
        folder = proj.parent if proj.suffix else proj
        if not folder.is_dir():
            continue
        for path in sorted(folder.rglob("*")):
            if len(out) >= limit:
                return out
            if path.is_symlink() or not path.is_file() or path.suffix.lower() not in (".cs", ".vb", ".fs", ".json") \
                    or any(part in ("bin", "obj", "node_modules", ".git", "Migrations") for part in path.parts) \
                    or path.stat().st_size > 400_000:
                continue
            rel = path.relative_to(app_root).as_posix()
            if rel in have or (path.suffix.lower() == ".json" and not path.name.lower().startswith("appsettings")):
                continue
            text, _ = _read_text(path)
            hits = [(i, line.strip()) for i, line in enumerate(text.splitlines(), 1) if STATE_CODE_RE.search(line)]
            if not hits:
                continue
            out.append({"file": rel, "component": c["name"], "project": c.get("project"), "findings": [{
                "rule": "move-state-out", "severity": "config",
                "title": "Move the embedded database to SQL Server",
                "why": "The component keeps its data in a file inside the container: it cannot run as several "
                       "replicas, and the data is lost when the container is replaced.",
                "fix": "Use SQL Server with the connection string from configuration (see the goal above).",
                "component": c["name"],
                "evidence": [{"file": rel, "line": i, "text": t[:200]} for i, t in hits[:6]]}]})
    return out


def task_prompt(payload: dict, task: dict, app_root: Path) -> tuple[str, list[str]]:
    """The question for one file, and the files it shows (the ones the answer may edit)."""
    comp = next((c for c in payload["components"] if c["name"] == task["component"]), payload["components"][0])
    proj = app_root / (task.get("project") or comp.get("project") or "")
    pk = _packages(proj) if proj.is_file() else []
    head = [f"Application {payload.get('app')}, component {comp['name']} ({comp.get('project')}): "
            f"{comp.get('language')}, role {comp.get('role')}, target framework {', '.join(comp.get('tfm') or []) or 'unknown'}.",
            f"Packages: {', '.join(pk) if pk else 'none listed'}.",
            *([f"Packages it gets from the projects it references (already available: do not add them to this "
               f"project; if you must, use exactly these versions): {', '.join(rp)}."] if (rp := referenced_packages(proj)) else []),
            "",
            "The assessment found these in the file below; they keep it from running in a Linux container:"]
    for i, f in enumerate(task["findings"], 1):
        head.append(f"{i}. [{f['severity']}] {f['rule']}: {f['title']}")
        head.append(f"   Why: {f['why']}")
        head.append(f"   Fix: {f['fix']}")
        for e in f["evidence"]:
            head.append(f"   Evidence: line {e['line']}: {e['text']}" if e["line"] else f"   Evidence: {e['text'] or e['file']}")
    if payload.get("goal") == "stateless" or (payload.get("goal") == "rating-a" and (
            any(f["rule"] == "move-state-out" for f in task["findings"])
            or any(x.get("component") == task["component"] for x in payload.get("state") or []))):
        head += ["", STATE_GUIDANCE]
    if payload.get("goal") == "repair":
        diff = str(payload.get("base_patch") or "")
        diff = diff[diff.find("diff --git"):] if "diff --git" in diff else diff
        head += ["", REPAIR_GUIDANCE, "", "The earlier patch (already applied to the file below):",
                 "```diff", diff[:12000] + ("\n... (cut)" if len(diff) > 12000 else ""), "```"]
    if payload.get("heavy_avoid"):
        head += ["", "An earlier attempt at this change, from the same original code, failed again and again with "
                 "these errors. Do it differently, so that they do not happen:", str(payload["heavy_avoid"])[:1500]]
    head += ["", INSTRUCTIONS, ""]
    shown = [task["file"]]
    parts = []
    extra = proj.parent / "appsettings.json" if proj.name else None
    extra_rel = None
    if extra is not None and extra.is_file() and extra.stat().st_size <= EXTRA_FILE_CHARS:
        try:
            extra_rel = extra.relative_to(app_root).as_posix()
        except ValueError:
            extra_rel = None
    if extra_rel and extra_rel != task["file"]:
        etext, _ = _read_text(extra)
        parts.append(f"File {extra_rel} (the component's settings, complete):\n```\n{etext}\n```")
        shown.append(extra_rel)
    text, _ = _read_text(app_root / task["file"])
    used = len("\n".join(head)) + sum(len(p) for p in parts) + 200
    body, lo, hi = window(text, [e["line"] for f in task["findings"] for e in f["evidence"]],
                          max(2000, MAX_PROMPT_CHARS - used))
    n = text.count("\n") + 1
    what = "complete" if (lo, hi) == (1, n) or len(body) == len(text) else \
        f"lines {lo} to {hi} of {n}; only this part is shown: copy search text from it"
    parts.insert(0, f"File {task['file']} ({what}):\n```\n{body}\n```")
    return "\n".join(head) + "\n" + "\n\n".join(parts), shown


# --------------------------------------------------------------------------- the same code, changed once

SHARED_ENV = "CONTAINERIZER_REFACTOR_SHARED"


def shared_dir() -> Path:
    """Where the answers for a file's code are kept for other orders: next to the LLM answer cache."""
    if os.environ.get(SHARED_ENV):
        return Path(os.environ[SHARED_ENV])
    from . import ai
    return Path(ai.CACHE) / "refactor-shared"


def share_key(payload: dict, task: dict, app_root: Path) -> str | None:
    """What the LLM's answer for one file depends on: the file's text, the findings in it (rule, why, fix, evidence),
    the component's settings file shown with it, its language, target framework and packages, and whether the data
    guidance applies. Not the application, the component's name or where the file is: the same library code in
    another component, application or repository gets the same key, and the LLM is asked about it once.
    None: not shared (a repair answers a patch of its own)."""
    if payload.get("goal") == "repair":
        return None
    comp = next((c for c in payload["components"] if c["name"] == task["component"]), payload["components"][0])
    proj = app_root / (task.get("project") or comp.get("project") or "")
    path = app_root / task["file"]
    if not path.is_file():
        return None
    extra = proj.parent / "appsettings.json" if proj.name else None
    state = payload.get("goal") == "stateless" or (payload.get("goal") == "rating-a" and (
        any(f["rule"] == "move-state-out" for f in task["findings"])
        or any(x.get("component") == task["component"] for x in payload.get("state") or [])))
    doc = {"v": 1, "text": _read_text(path)[0],
           "extra": _read_text(extra)[0] if extra is not None and extra.is_file() and extra.resolve() != path.resolve()
           and extra.stat().st_size <= EXTRA_FILE_CHARS else None,
           "findings": [[f["rule"], f["severity"], f["why"], f["fix"], [[e["line"], e["text"]] for e in f["evidence"]]]
                        for f in task["findings"]],
           "language": comp.get("language"), "tfm": sorted(comp.get("tfm") or []),
           "packages": _packages(proj) if proj.is_file() else [], "state": bool(state)}
    return hashlib.sha256(json.dumps(doc, sort_keys=True).encode()).hexdigest()


def _moved(answer: dict, old: str, new: str) -> dict:
    """An answer given for `old` (a path in another application), for the same file at `new`: the folders in front of
    the part both paths share are swapped in every file the answer names."""
    o, n = Path(old).parts, Path(new).parts
    k = 0
    while k < min(len(o), len(n)) and o[len(o) - 1 - k] == n[len(n) - 1 - k]:
        k += 1
    o_pre, n_pre = "/".join(o[:len(o) - k]), "/".join(n[:len(n) - k])

    def fix(p: str) -> str:
        p = str(p or "")
        if not o_pre:
            return f"{n_pre}/{p}" if n_pre else p
        return n_pre + p[len(o_pre):] if p == o_pre or p.startswith(o_pre + "/") else p
    if old == new:
        return answer
    return {**answer, "edits": [{**e, "file": fix(e.get("file"))} for e in answer.get("edits") or []],
            "new_files": [{**f, "file": fix(f.get("file"))} for f in answer.get("new_files") or []]}


def shared_answer(key: str | None) -> dict | None:
    if not key:
        return None
    f = shared_dir() / f"{key}.json"
    try:
        doc = json.loads(f.read_text())
        return doc if isinstance(doc.get("answer"), dict) and doc.get("file") else None
    except (OSError, ValueError):
        return None


def keep_answer(key: str | None, answer: dict, file: str, app: str | None) -> None:
    """Keep an answer that applied cleanly, for the next order with the same code (best effort)."""
    if not key:
        return
    try:
        d = shared_dir()
        d.mkdir(parents=True, exist_ok=True)
        tmp = d / f".{key}.{os.getpid()}.tmp"
        tmp.write_text(json.dumps({"answer": answer, "file": file, "app": app}))
        os.replace(tmp, d / f"{key}.json")
    except OSError as ex:
        print(f"warning: the answer for {file} is not kept for other orders: {ex}", file=sys.stderr)


def estimate_chars(payload: dict, app_root: Path | None = None) -> int:
    """Characters sent to the LLM for the order (system, prompts, schema), for the queue's token estimate:
    the real prompts when the source is readable, else the findings' texts and a typical file size."""
    total = 0
    fixed = len(SYSTEM) + len(json.dumps(EDIT_SCHEMA)) + 120
    for t in payload["tasks"][:payload.get("max_calls", MAX_CALLS)]:
        size = None
        if app_root is not None:
            try:
                size = len(task_prompt(payload, t, app_root)[0])
            except OSError:
                size = None
        if size is None:
            size = len(INSTRUCTIONS) + 400 + sum(len(f["why"]) + len(f["fix"]) + len(f["title"]) + 80
                                                 + sum(len(e["text"]) + 20 for e in f["evidence"])
                                                 for f in t["findings"]) + DEFAULT_FILE_CHARS
        total += fixed + min(size, MAX_PROMPT_CHARS)
    return total


def order_chars(payload: dict, app_root: Path | None = None) -> int:
    """estimate_chars, with the files that move a component's data out (state_tasks: found when the order runs,
    a typical file each) for the goals that move it: what the queue's estimate of the order is made from."""
    extra = 6000 * len(payload.get("state") or []) if payload.get("goal") in ("stateless", "rating-a") else 0
    return estimate_chars(payload, app_root) + extra


# --------------------------------------------------------------------------- applying the answer

def safe_rel(p: str) -> str | None:
    """A relative path inside the application (forward slashes), or None."""
    p = str(p or "").strip().replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    parts = [x for x in p.split("/") if x not in ("", ".")]
    if not parts or p.startswith("/") or re.match(r"^[A-Za-z]:", p) or ".." in parts or parts[0] == ".git" \
            or any(x == ".git" for x in parts):
        return None
    return "/".join(parts)


PKG_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.\-]{0,199}")
VER_RE = re.compile(r"[0-9][0-9A-Za-z.\-+*]{0,63}")


def _csproj_change(text: str, action: str, package: str, version: str) -> tuple[str | None, str | None]:
    """(new project text, error)."""
    ref = re.compile(r"[ \t]*<PackageReference\s+Include=\"" + re.escape(package) + r"\"[^>]*?(/>|>.*?</PackageReference>)[ \t]*\n?",
                     re.S | re.I)
    if action == "remove":
        new, n = ref.subn("", text)
        return (new, None) if n else (None, f"package {package} is not referenced")
    if ref.search(text):
        return text, None                                  # already there
    line = f'<PackageReference Include="{package}" Version="{version}" />'
    m = re.search(r"(<ItemGroup[^>]*>)((?:(?!</ItemGroup>).)*?<PackageReference\b(?:(?!</ItemGroup>).)*?)(\n([ \t]*)</ItemGroup>)",
                  text, re.S)
    if m:
        indent = re.search(r"\n([ \t]*)<PackageReference", m[2])
        ind = indent[1] if indent else "    "
        return text[:m.end(2)] + f"\n{ind}{line}" + text[m.end(2):], None
    if "</Project>" not in text:
        return None, "no </Project> in the project file"
    i = text.rindex("</Project>")
    return text[:i] + f"  <ItemGroup>\n    {line}\n  </ItemGroup>\n" + text[i:], None


def _backslash_match(text: str, search: str, replace: str) -> str | None:
    """LLMs often get backslashes wrong when they write code into JSON (`"LocalMachine\\\\My"` in C# comes
    back as `LocalMachine\\My`), and the other way round: escape them once more than the file has them (the
    JSON-escaped UNC path `"\\\\\\\\fsfile01\\\\Photos"` in appsettings.json came back with every run doubled). When the
    search text matches exactly once with every run of backslashes `k` times as long as in the file (the same k
    everywhere: a whole number, or 1/d with every run of the search and of the replacement d times as long as
    in the file, so that the replacement was evidently escaped the same way), the edit applies with the
    replacement's backslash runs scaled the same way. Returns the new text, or None."""
    if "\\" not in search:
        return None
    parts = [p for p in re.split(r"(\\+)", search) if p]
    rx = "".join(r"(\\+)" if p.startswith("\\") else re.escape(p) for p in parts)
    rx = (r"(?<!\\)" if parts[0].startswith("\\") else "") + rx + (r"(?!\\)" if parts[-1].startswith("\\") else "")
    found = list(re.finditer(rx, text))
    if len(found) != 1:
        return None
    m = found[0]
    runs = [len(p) for p in parts if p.startswith("\\")]
    have = [len(g) for g in m.groups()]
    if all(g % r == 0 for g, r in zip(have, runs)) and len({g // r for g, r in zip(have, runs)}) == 1:
        k = have[0] // runs[0]
        new = re.sub(r"\\+", lambda r: "\\" * (len(r[0]) * k), replace)
    elif all(r % g == 0 for g, r in zip(have, runs)) and len({r // g for g, r in zip(have, runs)}) == 1:
        d = runs[0] // have[0]
        if any(len(r) % d for r in re.findall(r"\\+", replace)):
            return None                         # the replacement was not escaped the same way: ambiguous
        new = re.sub(r"\\+", lambda r: "\\" * (len(r[0]) // d), replace)
    else:
        return None
    return text[:m.start()] + new + text[m.end():]


def _trailing_space_match(text: str, search: str, replace: str) -> str | None:
    """LLMs sometimes end lines with a space the file does not have (`using System; `). When the search text's
    lines, without the spaces and tabs at their ends, match exactly once, the edit applies there with the
    replacement's line ends trimmed the same way. Returns the new text, or None."""
    want = [ln.rstrip(" \t") for ln in search.split("\n")]
    while want and not want[-1]:
        want.pop()
    if not want or want == search.split("\n"):
        return None
    lines = text.split("\n")
    have = [ln.rstrip(" \t") for ln in lines]
    at = [i for i in range(len(lines) - len(want) + 1) if have[i:i + len(want)] == want]
    if len(at) != 1:
        return None
    i = at[0]
    new = [ln.rstrip(" \t") for ln in replace.split("\n")]
    if search.endswith("\n") and new and new[-1] == "":
        new.pop()
    return "\n".join(lines[:i] + new + lines[i + len(want):])


def _indent_match(text: str, search: str, replace: str) -> str | None:
    """LLMs re-indent what they copy (spaces for the file's tabs, the first line without its indentation). When the
    search text's lines, without the spaces and tabs at both ends, match exactly once, the edit applies there with
    the replacement moved to the file's indentation. Returns the new text, or None."""
    want = [ln.strip(" \t") for ln in search.split("\n")]
    while want and not want[-1]:
        want.pop()
    while want and not want[0]:
        want.pop(0)
    if not want:
        return None
    lines = text.split("\n")
    have = [ln.strip(" \t") for ln in lines]
    at = [i for i in range(len(lines) - len(want) + 1) if have[i:i + len(want)] == want]
    if len(at) != 1:
        return None
    i = at[0]
    first = next(ln for ln in search.split("\n") if ln.strip(" \t"))
    s_ind = first[:len(first) - len(first.lstrip(" \t"))]
    f_ind = lines[i][:len(lines[i]) - len(lines[i].lstrip(" \t"))]
    rep = replace.split("\n")
    if search.endswith("\n") and rep and rep[-1] == "":
        rep.pop()
    new = []
    for ln in rep:
        if not ln.strip(" \t"):
            new.append("")
        elif s_ind and ln.startswith(s_ind):
            new.append(f_ind + ln[len(s_ind):])
        elif not s_ind:
            new.append(f_ind + ln)
        else:
            new.append(f_ind + ln.lstrip(" \t"))
    return "\n".join(lines[:i] + new + lines[i + len(want):])


ESCAPED_RE = re.compile(r"\\[nt\"]")


def _unescaped(s: str) -> str:
    return s.replace("\\n", "\n").replace("\\t", "\t").replace('\\"', '"')


def _escaped_match(text: str, search: str, replace: str) -> str | None:
    """LLMs sometimes escape their JSON twice: the search text then has the two characters \\n where the file has a
    line break (and \\t, \\"). When the search text with those undone matches (exactly, with other indentation or
    trailing spaces) and the file does not itself have them there, the edit applies with the replacement undone
    the same way. Returns the new text, or None."""
    if not ESCAPED_RE.search(search):
        return None
    s2, r2 = _unescaped(search), _unescaped(replace)
    if text.count(s2) == 1:
        return text.replace(s2, r2, 1)
    return _trailing_space_match(text, s2, r2) or _indent_match(text, s2, r2)


def _first_mismatch(text: str, search: str) -> str:
    """Where a search text that was not found goes wrong: its first line that is not in the file, and the
    file's closest line, so the retry can copy it exactly."""
    import difflib
    lines = text.split("\n")
    for n, ln in enumerate(search.split("\n"), 1):
        if ln.strip() and ln not in text:
            close = difflib.get_close_matches(ln, lines, n=1, cutoff=0.6)
            return (f"line {n} of the search text is not in the file: {ln.strip()[:120]!r}"
                    + (f"; the file has {close[0].strip()[:160]!r}" if close else ""))
    return f"its lines are in the file, but not one after the other as given (it starts with {search.strip()[:80]!r})"


# What an edit may not take away (the code still needs it), and what it may not add (credentials in a file).
# Folder creation of the embedded database file may go (STATE_GUIDANCE): a line that names the database.
KEEP_RE = {
    "Directory.CreateDirectory": re.compile(r"\bDirectory\.CreateDirectory\s*\("),
    "a file write": re.compile(r"\bFile\.(?:Write|Append)\w*\s*\(|\bFile\.(?:Create|Move|Copy)\s*\(|\bnew\s+(?:FileStream|StreamWriter)\s*\("),
}
DB_FILE_RE = re.compile(r"sqlite|litedb|\.db\b|database|dbpath|db_path|datasource|data source", re.I)
CREDENTIAL_RE = re.compile(r"\b(?:password|pwd)\s*=\s*(?![\s;\"'<{$%]|\*{3})[^;\"'\s]+|"
                           r"\b(?:user\s*id|uid|user(?:name)?)\s*=\s*sa\b", re.I)


def harmful_edit(rel: str, search: str, replace: str) -> list[str]:
    """Why an edit (search -> replace) removes what the application does or adds a credential (empty: it does not).
    The model is asked again with these reasons; a second answer that still does it is not applied."""
    out = []
    for what, rx in KEEP_RE.items():
        before = [l.strip() for l in search.splitlines() if rx.search(l)]
        if len(before) <= len(rx.findall(replace)):
            continue                            # as many as before (kept, or rewritten)
        kept = {l.strip() for l in replace.splitlines()}
        gone = [l for l in before if l not in kept and not DB_FILE_RE.search(l)]
        if gone:
            out.append(f"{rel}: the edit removes {what} ({gone[0][:120]}); the application still needs it: keep it "
                       "(its folder can come from configuration)")
    old = {m.group(0).lower() for m in CREDENTIAL_RE.finditer(search)}
    for m in CREDENTIAL_RE.finditer(replace):
        if m.group(0).lower() not in old:
            out.append(f"{rel}: the edit writes a credential ({m.group(0)[:40]}) into a file; credentials come from "
                       "a secret (ConnectionStrings__<Name>): leave them out")
            break
    return out


# --------------------------------------------------------------------------- minimal diffs

# What an edit may change only when its finding is about it: the lines below are put back as they were (minimal_edit)
USING_RE = re.compile(r"^\s*(?:using\s+(?:static\s+)?[\w.]+(?:\s*=\s*[\w.<>, ]+)?\s*;|global\s+using\s+[\w.=\s]+;|"
                      r"Imports\s+[\w.=\s]+|import\s+(?:static\s+)?[\w.*]+\s*;)\s*$")
COMMENT_RE = re.compile(r"^\s*(?://|/\*|\*|'|REM\b|<!--)")
VERSION_ATTR_RE = re.compile(r"(<PackageReference\s+Include=\"(?P<pkg>[^\"]+)\"[^>]*?\bVersion=\")(?P<ver>[^\"]+)(\")", re.I)
INDENT_SENSITIVE = (".yaml", ".yml", ".py", "makefile")


def _key(line: str) -> str:
    return " ".join(line.split())


def changed_lines(old: str, new: str) -> int:
    """Lines an edit changes: per differing block of lines, the larger of the removed and the added count."""
    import difflib
    a, b = old.split("\n"), new.split("\n")
    return sum(max(i2 - i1, j2 - j1) for tag, i1, i2, j1, j2 in
               difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes() if tag != "equal")


def minimal_edit(rel: str, search: str, replace: str) -> tuple[str, list[str]]:
    """The replacement with what the findings do not need put back as it was in `search`: whitespace-only changes
    (reformatting, re-indentation; not in YAML or Python, where indentation is syntax), removed or reordered
    using/import directives (added and removed ones stay), rewritten or removed comments, removed or added blank lines, and changed
    versions of packages the project already references. Returns (replacement, what was put back)."""
    import difflib
    a, b = search.split("\n"), replace.split("\n")
    keep_ws = rel.lower().endswith(INDENT_SENSITIVE) or rel.lower().rsplit("/", 1)[-1] in INDENT_SENSITIVE
    old_usings = {_key(l) for l in a if USING_RE.match(l)}
    new_usings = {_key(l) for l in b if USING_RE.match(l)}
    old_versions = {m["pkg"].lower(): m["ver"] for l in a for m in VERSION_ATTR_RE.finditer(l)}
    sm = difflib.SequenceMatcher(None, [_key(l) for l in a] if not keep_ws else a,
                                 [_key(l) for l in b] if not keep_ws else b, autojunk=False)
    out: list[str] = []
    back: set[str] = set()
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        old, new = a[i1:i2], b[j1:j2]
        if tag == "equal":
            out += old                              # the same but for whitespace: as it was
            if old != new:
                back.add("whitespace")
            continue
        head, old, new, tail = _trim(old, new, keep_ws, back)
        out += head
        if not old and new and all(not l.strip() for l in new):
            back.add("blank lines")                 # only blank lines added
            new = []
        kept = [l for l in old if USING_RE.match(l) and _key(l) in new_usings]
        if kept:
            back.add("using directives")            # moved (reordered): it stays where it was
        new_kept = []
        for l in new:
            if USING_RE.match(l) and _key(l) in old_usings:
                back.add("using directives")
                continue                            # the moved copy (or a duplicate) is left out
            m = VERSION_ATTR_RE.search(l)
            if m and (was := old_versions.get(m["pkg"].lower())) and was != m["ver"]:
                l = l[:m.start("ver")] + was + l[m.end("ver"):]
                back.add("package versions")
            new_kept.append(l)
        out += kept + new_kept + tail
    return "\n".join(out), sorted(back)


def _comment_run(lines: list[str]) -> int:
    """Leading lines that are comments or blank, when at least one is a comment (0: none)."""
    n = 0
    while n < len(lines) and (not lines[n].strip() or COMMENT_RE.match(lines[n])):
        n += 1
    return n if any(COMMENT_RE.match(l) for l in lines[:n]) else 0


def _trim(old: list[str], new: list[str], keep_ws: bool, back: set) -> tuple[list, list, list, list]:
    """Strips from both ends of a differing block what is churn, keeping the old lines for it: comments rewritten or
    removed (a leading/trailing comment run on the old side; added comments stay), lines joined or split
    differently (brace style, wrapping), and the new lines' indentation where it differs from the old block's.
    Returns (old lines to keep before, old, new, old lines to keep after)."""
    head: list[str] = []
    tail: list[str] = []
    for rev in (False, True):
        o, n = (old[::-1], new[::-1]) if rev else (old, new)
        kept: list[str] = []
        while o:
            if k := _comment_run(o):                # rewritten (the new side's comments go) or removed: kept
                kept += o[:k]
                o, n = o[k:], n[_comment_run(n):]
                back.add("comments")
                continue
            if not keep_ws and n:
                same, o2, n2 = _rewrapped(o, n, reverse=rev)
                if same:
                    kept += same
                    o, n = o2, n2
                    back.add("whitespace")
                    continue
            break
        if rev:
            old, new, tail = o[::-1], n[::-1], kept[::-1]
        else:
            old, new, head = o, n, kept
    if not keep_ws and old and new:             # the new lines indented as the old ones they replace
        ind_o = old[0][:len(old[0]) - len(old[0].lstrip())]
        ind_n = new[0][:len(new[0]) - len(new[0].lstrip())]
        if ind_o != ind_n and all(l.startswith(ind_n) or not l.strip() for l in new):
            new = [ind_o + l[len(ind_n):] if l.strip() else l for l in new]
            back.add("whitespace")
    return head, old, new, tail


def _rewrapped(old: list[str], new: list[str], reverse: bool = False) -> tuple[list[str], list[str], list[str]]:
    """The longest leading run of `old` lines that `new` has the same but for whitespace and line breaks (the
    lines joined or split differently): (that run of old lines, the old lines after it, the new lines after it).
    With `reverse` the lists are given backwards (a trailing run), so each line's text is reversed too."""
    best = (0, 0)
    acc_a, acc_b, i, j = "", "", 0, 0
    flat = (lambda l: "".join(l.split())[::-1]) if reverse else (lambda l: "".join(l.split()))
    while i < len(old) or j < len(new):
        if acc_a and acc_a == acc_b:
            best = (i, j)
        if (len(acc_a) <= len(acc_b) and i < len(old)) or j >= len(new):
            acc_a += flat(old[i])
            i += 1
        else:
            acc_b += flat(new[j])
            j += 1
        if not (acc_a.startswith(acc_b) or acc_b.startswith(acc_a)):
            break
    else:
        if acc_a and acc_a == acc_b:
            best = (i, j)
    return old[:best[0]], old[best[0]:], new[best[1]:]


def without_credentials(search: str, replace: str) -> str:
    """The replacement with the credentials it adds cut out (`User ID=sa;`, `Password=...;` in a connection
    string): the rest of the edit is right, and the sandbox gives the connection string with its credentials
    from a secret (ConnectionStrings__<Name>)."""
    old = {m.group(0).lower() for m in CREDENTIAL_RE.finditer(search)}

    def cut(m):
        return m.group(0) if m.group(1).lower() in old else ""
    return re.sub(r"(" + CREDENTIAL_RE.pattern + r")[ \t]*;?[ \t]*", cut, replace, flags=re.I)


def apply_answer(app_root: Path, answer: dict, shown: list[str], project: str | None,
                 budget: int | None = None) -> tuple[list[dict], list[str]]:
    """Apply one answer: every edit's search text must occur exactly once (in the file as changed by the
    edits before it), and only the files shown may be edited. All or nothing: on any error nothing is written (an
    edit or package change that changes nothing is left out, not an error; a credential an edit adds is cut out of
    it). Each edit is made minimal first (minimal_edit: reformatting, using churn, comment rewrites, package version
    changes put back); with `budget`, an answer that still changes more lines of the existing files than that is an
    error. Each change carries the lines it changes ("lines"). Returns (changes, errors)."""
    errors: list[str] = []
    lines_by_file: dict[str, int] = {}
    files: dict[str, tuple[str, dict]] = {}
    changes: list[dict] = []
    root = app_root.resolve()
    allowed = set(shown)
    for i, ed in enumerate(answer.get("edits") or [], 1):
        rel = safe_rel(ed.get("file"))
        if rel is None:
            errors.append(f"edit {i}: {ed.get('file')!r} is not a path inside the application")
            continue
        if rel not in allowed:
            how = ("to add or remove a package, use package_changes instead of editing the project file" if
                   rel.lower().endswith(("proj", "packages.config", "package.json")) else
                   "if the fix belongs there and not in the files shown, make no edit and say so in not_fixed")
            errors.append(f"edit {i}: {rel} may not be edited (only the files shown: {', '.join(shown)}); {how}")
            continue
        if dev_only(rel):
            continue                # a developer-only file: left out, the container does not read it
        path = root / rel
        if path.is_symlink() or not path.resolve().is_relative_to(root) or not path.is_file():
            errors.append(f"edit {i}: {rel} is not a file of the application")
            continue
        if rel not in files:
            files[rel] = _read_text(path)
        text, how = files[rel]
        search = str(ed.get("search") or "").replace("\r\n", "\n")
        replace = str(ed.get("replace") or "").replace("\r\n", "\n")
        if not search.strip():
            errors.append(f"edit {i} ({rel}): the search text is empty")
            continue
        if search == replace:
            continue                # changes nothing: left out, so that the answer's other edits still apply
        replace, put_back = minimal_edit(rel, search, replace)
        if search == replace:
            continue                # only churn (reformatting, comments, using order): left out
        how_edit = {"detail": "put back unrelated changes: " + ", ".join(put_back)} if put_back else {}
        harm = harmful_edit(rel, search, replace)
        if harm and (clean := without_credentials(search, replace)) != replace and not harmful_edit(rel, search, clean):
            replace, harm = clean, []
            how_edit = {"detail": "; ".join(filter(None, ["credential left out (it comes from a secret)",
                                                          how_edit.get("detail")]))}
        n = text.count(search)
        if n == 1:
            fixed = text.replace(search, replace, 1)
        elif n == 0:
            if (fixed := _backslash_match(text, search, replace)) is not None:
                slip = "backslashes as in the file"         # the same text but for JSON escaping
            elif (fixed := _trailing_space_match(text, search, replace)) is not None:
                slip = "trailing spaces as in the file"     # the same lines but for spaces at their ends
            elif (fixed := _indent_match(text, search, replace)) is not None:
                slip = "indentation as in the file"         # the same lines but for their indentation
            elif (fixed := _escaped_match(text, search, replace)) is not None:
                slip = "line breaks and quotes as in the file"  # \n, \t, \" escaped once more than JSON needs
            else:
                errors.append(f"edit {i} ({rel}): the search text was not found in the file; copy it exactly from "
                              f"the file shown ({_first_mismatch(text, search)})")
                continue
            how_edit = {"detail": "; ".join(filter(None, [slip, how_edit.get("detail")]))}
        else:
            errors.append(f"edit {i} ({rel}): the search text occurs {n} times; include more of the surrounding lines "
                          "so that it occurs exactly once")
            continue
        if harm:
            errors += [f"edit {i}: {h}" for h in harm]
            continue
        n_lines = changed_lines(search, replace)
        lines_by_file[rel] = lines_by_file.get(rel, 0) + n_lines
        files[rel] = (fixed, how)
        changes.append({"file": rel, "kind": "edit", "lines": n_lines, **how_edit})
    new_files: dict[str, str] = {}
    for i, nf in enumerate(answer.get("new_files") or [], 1):
        rel = safe_rel(nf.get("file"))
        content = str(nf.get("content") or "")
        if rel is None:
            errors.append(f"new file {i}: {nf.get('file')!r} is not a path inside the application")
        elif (root / rel).exists() or rel in new_files:
            errors.append(f"new file {i}: {rel} already exists; edit it instead")
        elif not content.strip() or len(content) > MAX_NEW_FILE:
            errors.append(f"new file {i}: {rel} is empty or too large")
        elif not (root / rel).parent.resolve().is_relative_to(root):
            errors.append(f"new file {i}: {rel} is outside the application")
        elif (harm := harmful_edit(rel, "", content)) and harmful_edit(rel, "", without_credentials("", content)):
            errors += [f"new file {i}: {h}" for h in harm]
        else:
            content = without_credentials("", content)
            if "\n" not in content.strip() and content.count("\\n") >= 2:
                # the whole file on one line with the two characters \n where its line breaks are: JSON escaped
                # twice (a NuGet.Config written this way was "not valid XML ... Line 1, position 39")
                content = _unescaped(content)
            new_files[rel] = content
            changes.append({"file": rel, "kind": "new", "lines": content.rstrip("\n").count("\n") + 1})
    pkgs = [p for p in answer.get("package_changes") or [] if isinstance(p, dict)]
    if pkgs:
        rel = safe_rel(project or "")
        path = root / rel if rel else None
        if path is None or not path.is_file() or not path.suffix.lower().endswith("proj"):
            for p in pkgs:
                changes.append({"file": project or "", "kind": "package-manual",
                                "detail": f"{p.get('action')} {p.get('package')} {p.get('version')}".strip()})
        else:
            text, how = files.get(rel) or _read_text(path)
            for i, p in enumerate(pkgs, 1):
                name, ver, act = str(p.get("package") or ""), str(p.get("version") or ""), p.get("action")
                if not PKG_RE.fullmatch(name) or act not in ("add", "remove") or (act == "add" and not VER_RE.fullmatch(ver)):
                    errors.append(f"package change {i}: {act} {name!r} {ver!r} is not a package name and version")
                    continue
                if act == "add" and framework_package(name, text, ver):
                    continue                # in the ASP.NET Core shared framework: no package (it would not restore)
                new, err = _csproj_change(text, act, name, ver)
                if err and act == "remove" and err.endswith("is not referenced"):
                    continue                # already not there: what the change wants
                if err:
                    errors.append(f"package change {i}: {err}")
                    continue
                if new != text:
                    text = new
                    changes.append({"file": rel, "kind": "package", "detail": f"{act} {name} {ver}".strip()})
            files[rel] = (text, how)
    for rel, (text, _how) in files.items():
        # a JSON file that was valid stays valid: an edit with a literal \n in package.json left a project the
        # scan could no longer read ("not a deployable component any more"), and the application rated E
        if rel.lower().endswith(".json"):
            try:
                json.loads(_read_text(root / rel)[0])
            except (OSError, ValueError):
                continue                    # not strict JSON before either (comments in appsettings.json)
            try:
                json.loads(text)
            except ValueError as ex:
                errors.append(f"{rel} is not valid JSON after the edits ({str(ex)[:120]}): write real line breaks, "
                              "not \\n, and keep the commas and quotes of the lines around the change")
    if budget is not None and (total := sum(lines_by_file.values())) > budget:
        errors.append(f"the edits change {total} lines (" + ", ".join(f"{f}: {n}" for f, n in lines_by_file.items())
                      + f"), more than the {budget} the findings allow: change only the lines the findings need; "
                      "do not reformat, rename, reorder, rewrite comments or touch code the findings do not name")
    if errors:
        return [], errors
    for rel, (text, how) in files.items():
        _write_text(root / rel, text, how)
    for rel, content in new_files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(content)
    return changes, []


def _names(rule: str, number: int, said: list[str]) -> bool:
    """Whether the LLM's list names the finding: its rule id, the id with a prefix it made up
    ("config-os-drive-path-default"), or its number in the prompt."""
    for s in said:
        s = s.strip().strip("[]").strip()
        if s == rule or s.endswith("-" + rule) or s.endswith(" " + rule) or s == str(number):
            return True
    return False


def answer_tokens(prompt: str) -> int:
    """The output cap of one edit answer: 4096 tokens plus half the prompt's (a larger file may need larger
    edits), at most 8192."""
    from .llmqueue import estimate_tokens
    return max(ANSWER_TOKENS_MIN, min(ANSWER_TOKENS_MAX, ANSWER_TOKENS_MIN + estimate_tokens(prompt) // 2))


def retry_prompt(prompt: str, answer: dict, errors: list[str]) -> str:
    return (prompt + "\n\nYour previous answer could not be applied, so nothing was changed:\n"
            + "\n".join(f"- {e}" for e in errors[:10])
            + "\nYour previous answer was:\n" + json.dumps(answer, indent=1)[:12000]
            + "\nAnswer again with the complete set of edits; copy every search text exactly from the file shown.")


# --------------------------------------------------------------------------- git

def _git_env() -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0",
               GIT_AUTHOR_NAME=AUTHOR[0], GIT_AUTHOR_EMAIL=AUTHOR[1], GIT_COMMITTER_NAME=AUTHOR[0],
               GIT_COMMITTER_EMAIL=AUTHOR[1])
    return env


GIT_SAFE = ["-c", "core.hooksPath=/dev/null", "-c", "core.symlinks=false", "-c", "core.quotepath=off",
            "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false", "-c", "submodule.recurse=false"]


def git(args: list[str], cwd: Path | None = None, check: bool = True, input: bytes | None = None,
        timeout: int = 600, safe_dir: Path | None = None) -> subprocess.CompletedProcess:
    extra = ["-c", f"safe.directory={safe_dir}"] if safe_dir else []
    p = subprocess.run(["git", *GIT_SAFE, *extra, *args], cwd=cwd, env=_git_env(), capture_output=True,
                       input=input, timeout=timeout)
    if check and p.returncode != 0:
        raise RefactorError(f"git {args[0]}: {(p.stderr or p.stdout).decode(errors='replace').strip()[-600:]}")
    return p


def resolve_source(source: dict) -> tuple[Path, str, bool]:
    """(folder to copy from, the application's folder inside it, whether it is a git repository)."""
    kind = source.get("type")
    subdir = source.get("subdir") or "."
    if subdir != "." and safe_rel(subdir) is None:
        raise RefactorError(f"bad application folder {subdir!r}")
    if kind == "git-url":
        url = str(source.get("url") or "")
        if os.environ.get(CLONE_ENV) != "1":
            raise RefactorError(f"this runner does not clone repositories ({CLONE_ENV}=1 allows it in a lab): "
                                "scan the repository with an organization scan on this machine instead")
        if not re.fullmatch(r"https://[A-Za-z0-9.-]+(:\d+)?/[A-Za-z0-9._~/-]+", url) or ".." in url:
            raise RefactorError(f"not an https repository URL: {url!r}")
        cache = Path(os.environ.get(WORK_ENV) or tempfile.gettempdir()) / "clones" / hashlib.sha256(url.encode()).hexdigest()[:16]
        if (cache / ".git").exists():
            git(["fetch", "--quiet", "origin"], cwd=cache, safe_dir=cache)
        else:
            cache.parent.mkdir(parents=True, exist_ok=True)
            git(["clone", "--quiet", "--no-checkout", url, str(cache)])
        return cache, subdir, True
    if kind == "org-clone":
        base = Path(os.environ.get(SOURCES_ENV) or DEFAULT_SOURCES).resolve()
        d = str(source.get("dir") or "")
        if not CLONE_DIR_RE.fullmatch(d):
            raise RefactorError(f"bad clone folder {d!r}")
        top = (base / d).resolve()
        if not top.is_relative_to(base) or not (top / ".git").exists():
            raise RefactorError(f"the scan worker's clone of this repository is not at {top} (set {SOURCES_ENV} to "
                                "the worker's data folder, or scan the repository again)")
        return top, subdir, True
    if kind == "local":
        p = Path(str(source.get("path") or "")).resolve()
        # A runner that serves the scan worker's clones (the appliance) takes no other folder: a job in the
        # database must not make it read (and build) any folder of the machine.
        if os.environ.get(SOURCES_ENV) and not p.is_relative_to(Path(os.environ[SOURCES_ENV]).resolve()):
            raise RefactorError(f"this runner only reads the scan worker's clones ({SOURCES_ENV}), not {p}: "
                                "run `containerizer refactor` on that machine without --queue")
        if not p.is_dir():
            raise RefactorError(f"the source folder {p} does not exist")
        return p, subdir, bool(source.get("git", True))
    raise RefactorError(f"no source for this application ({kind or 'none'}): order it with `containerizer refactor` "
                        "on a checkout")


def checkout(source: dict, commit: str | None, dest: Path) -> tuple[Path, Path]:
    """A scratch git repository with the application's source at `commit` (never writes to the source).
    Returns (repository root, application folder)."""
    top, subdir, is_git = resolve_source(source)
    if dest.exists():
        shutil.rmtree(dest)
    if is_git:
        git(["clone", "--quiet", "--shared", "--no-checkout", str(top), str(dest)], safe_dir=top)
        if not commit:
            raise RefactorError("the assessment recorded no commit: scan the repository again")
        p = git(["checkout", "--quiet", "--detach", commit], cwd=dest, check=False)
        if p.returncode != 0:
            raise RefactorError(f"commit {commit[:12]} is no longer in the clone of {source.get('dir') or top}: the "
                                "repository moved on since this assessment. Scan it again and order a new refactoring.")
    else:
        shutil.copytree(top, dest, symlinks=True, ignore=shutil.ignore_patterns(".git"))
        git(["init", "--quiet"], cwd=dest)
        git(["add", "-A"], cwd=dest)
        git(["commit", "--quiet", "--allow-empty", "-m", "Containerizer: the source as assessed"], cwd=dest)
    app = (dest / subdir).resolve() if subdir != "." else dest.resolve()
    if not app.is_dir():
        raise RefactorError(f"the application folder {subdir} is not in commit {str(commit)[:12]}")
    return dest.resolve(), app


def make_patch(repo: Path, subject: str, body: str) -> bytes | None:
    """Commit everything changed in the scratch repository; the commit as a `git am` patch (None: no change)."""
    git(["add", "-A"], cwd=repo)
    if git(["diff", "--cached", "--quiet"], cwd=repo, check=False).returncode == 0:
        return None
    git(["commit", "--quiet", "-F", "-"], cwd=repo, input=(subject + "\n\n" + body).encode())
    return git(["format-patch", "-1", "--stdout", "--binary", "--no-signature", "HEAD"], cwd=repo).stdout


def apply_patch(repo: Path, patch: bytes) -> tuple[bool, str]:
    """`git apply --check`, then `git am --keep-cr`, on a clean scratch copy."""
    f = repo.parent / (repo.name + ".patch")
    f.write_bytes(patch)
    p = git(["apply", "--check", str(f)], cwd=repo, check=False)
    log = (p.stdout + p.stderr).decode(errors="replace")
    if p.returncode != 0:
        return False, "git apply --check:\n" + log
    p = git(["am", "--quiet", "--keep-cr", str(f)], cwd=repo, check=False)
    log += (p.stdout + p.stderr).decode(errors="replace")
    if p.returncode != 0:
        git(["am", "--abort"], cwd=repo, check=False)
        return False, "git am:\n" + log
    return True, log


def reuse_files(repo: Path, app_root: Path, text: str) -> tuple[list[str], list[str]]:
    """An earlier "Make it A" patch (made for another commit) applied to the edit copy file by file, with a 3-way
    merge where git has the blobs: (the files it changed cleanly, the files it did not), relative to the
    application. A file that does not apply, or applies only with conflicts, is put back as it was: the LLM
    edits it afresh. Files outside the application are left out. Nothing is committed."""
    f = repo.parent / (repo.name + ".reuse.patch")
    f.write_text(text if text.endswith("\n") else text + "\n", encoding="utf-8")
    applied: list[str] = []
    failed: list[str] = []
    for d in diffstat(text):
        path = d["file"]
        try:
            rel = (repo / path).resolve().relative_to(app_root.resolve()).as_posix()
        except ValueError:
            continue
        p = git(["apply", "--3way", "--include", path, str(f)], cwd=repo, check=False)
        if p.returncode == 0:
            applied.append(rel)
            continue
        failed.append(rel)
        tracked = git(["cat-file", "-e", f"HEAD:{path}"], cwd=repo, check=False).returncode == 0
        git(["reset", "-q", "--", path], cwd=repo, check=False)
        if tracked:
            git(["checkout", "HEAD", "--", path], cwd=repo, check=False)
        else:
            (repo / path).unlink(missing_ok=True)
    git(["reset", "-q"], cwd=repo, check=False)
    f.unlink(missing_ok=True)
    return applied, failed


# --------------------------------------------------------------------------- the patch as data

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")


def parse_patch(text: str) -> dict:
    """A format-patch (or plain git diff) as {"header": [...lines], "files": [{"old", "new", "status",
    "binary", "added", "removed", "hunks": [{"head", "lines": [(kind, old_no, new_no, text)]}]}]}.
    Hunks are read by their line counts, so the "-- " signature after the last one is not taken for a
    removed line."""
    lines = text.replace("\r\n", "\n").split("\n")
    out = {"header": [], "files": []}
    i, cur = 0, None
    while i < len(lines):
        ln = lines[i]
        if ln.startswith("diff --git "):
            m = re.match(r"diff --git a/(.*) b/(.*)$", ln)
            cur = {"old": m[1] if m else ln[11:], "new": m[2] if m else ln[11:], "status": "modified",
                   "binary": False, "added": 0, "removed": 0, "hunks": []}
            out["files"].append(cur)
            i += 1
            continue
        if cur is None:
            out["header"].append(ln)
            i += 1
            continue
        if ln.startswith("new file mode"):
            cur["status"] = "added"
        elif ln.startswith("deleted file mode"):
            cur["status"] = "deleted"
        elif ln.startswith("rename from "):
            cur["status"] = "renamed"
        elif ln.startswith("GIT binary patch") or ln.startswith("Binary files "):
            cur["binary"] = True
        m = HUNK_RE.match(ln)
        if m:
            old_no, new_no = int(m[1]), int(m[3])
            old_left = int(m[2]) if m[2] is not None else 1
            new_left = int(m[4]) if m[4] is not None else 1
            h = {"head": ln, "lines": []}
            cur["hunks"].append(h)
            i += 1
            while i < len(lines) and (old_left > 0 or new_left > 0):
                t = lines[i]
                if t.startswith("\\"):
                    h["lines"].append(("note", None, None, t))
                elif t.startswith("+"):
                    h["lines"].append(("add", None, new_no, t[1:]))
                    new_no += 1
                    new_left -= 1
                    cur["added"] += 1
                elif t.startswith("-"):
                    h["lines"].append(("del", old_no, None, t[1:]))
                    old_no += 1
                    old_left -= 1
                    cur["removed"] += 1
                else:
                    h["lines"].append(("ctx", old_no, new_no, t[1:] if t.startswith(" ") else t))
                    old_no += 1
                    new_no += 1
                    old_left -= 1
                    new_left -= 1
                i += 1
            while i < len(lines) and lines[i].startswith("\\"):
                h["lines"].append(("note", None, None, lines[i]))
                i += 1
            continue
        i += 1
    return out


def app_files(repo: Path, app_root: Path, text: str) -> list[str]:
    """The files a patch changes, relative to the application folder (the tasks', the findings' and the build
    errors' paths): a patch names them from the repository's root, which differs for an application in a folder
    of its repository (a mono-repo split into applications). Files outside the application are left out."""
    out = []
    for d in diffstat(text):
        try:
            rel = (repo / d["file"]).resolve().relative_to(app_root.resolve()).as_posix()
        except ValueError:
            continue
        out.append(rel)
    return out


def diffstat(text: str) -> list[dict]:
    return [{"file": f["new"] if f["status"] != "deleted" else f["old"], "status": f["status"], "added": f["added"],
             "removed": f["removed"], "binary": f["binary"]} for f in parse_patch(text)["files"]]


# --------------------------------------------------------------------------- statuses

OK_VERIFY = ("ok", "ok-external")
FAILED_VERIFY = ("build-failed", "run-failed")
# what is compared with the unpatched code: a failed build or run, and a run that ends in a finding (a Windows-only
# API the rules did not see: "PlatformNotSupportedException"), which the application has without the patch too
BASELINE_VERIFY = FAILED_VERIFY + ("finding",)


def verification_status(applies: bool, changes: int, verify: list[dict] | None) -> str:
    """verified: applies, and every changed component built and ran, or fails exactly as it does without the
    patch (`same_before`, mark_before: the patch did not break it) while at least one does build and run;
    applies-only: applies, but a build or run failed or could not be done (or verification was off); failed: does
    not apply or changes nothing."""
    if not applies or not changes:
        return "failed"
    if verify and any(v.get("status") in OK_VERIFY for v in verify) \
            and all(v.get("status") in OK_VERIFY or v.get("same_before") for v in verify):
        return "verified"
    return "applies-only"


# ---- the same failure without the patch
_VOLATILE_RE = re.compile(r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b|\b[0-9a-f]{12,}\b|\d+", re.I)


def failure_of(v: dict, names: tuple = ()) -> dict:
    """What one component's verification failed with, comparable between two copies of the code: its status, the
    compiler/NuGet errors by file and code, and its error lines without what changes from run to run (numbers,
    ids, the copies' names)."""
    log = str(v.get("log_tail") or v.get("detail") or "")
    text = error_lines(log, 600)
    for n in sorted((x for x in names if x), key=len, reverse=True):
        text = text.replace(n, "APP")
    return {"status": v.get("status"), "errors": sorted({f"{e['file']}:{e['code']}" for e in build_errors(log)}),
            "text": _VOLATILE_RE.sub("#", text)[-600:]}


def same_failure(now: dict, before: dict) -> bool:
    """Whether a patched component fails the way the unpatched one does (failure_of of both): the same step, and no
    compiler or NuGet error the unpatched build does not have; without such errors, about the same error lines."""
    if now.get("status") not in BASELINE_VERIFY or now.get("status") != before.get("status"):
        return False
    a, b = set(now.get("errors") or []), set(before.get("errors") or [])
    if a or b:
        return bool(a) and a <= b
    import difflib
    x, y = str(now.get("text") or ""), str(before.get("text") or "")
    return x == y or difflib.SequenceMatcher(None, x, y, autojunk=False).ratio() >= 0.8


def mark_before(verification: list[dict], baseline: dict, names: tuple = ()) -> list[dict]:
    """Each failed row of a verification with how the component does without the patch (`baseline`: component ->
    failure_of of the unpatched build): `before` (its status there) and `same_before` (it fails the same way, so
    the patch did not break it and no repair can fix it)."""
    for v in verification or []:
        b = baseline.get(v.get("component"))
        if b and v.get("status") in BASELINE_VERIFY:
            v["before"] = b.get("status")
            v["same_before"] = same_failure(failure_of(v, names), b)
    return verification


def bad_text(verification: list[dict]) -> str:
    """The reason of an order that is not verified: each component that did not build or run, and whether it does
    without the patch."""
    out = []
    for v in verification or []:
        if v.get("status") in OK_VERIFY:
            continue
        out.append(f"{v.get('component')}: {v.get('status')}" + (f" ({v['detail']})" if v.get("detail") else "")
                   + (" [the same without the patch]" if v.get("same_before") else ""))
    return "; ".join(out)[:600]


# What a patch that applies but is not verified needs, by its verification (what the pages show)
APPLIES_TEXT = {"build": ("Does not build", "The patch applies to the commit, but the component does not compile "
                          "with it: the errors are under Verification. Fix it with the LLM, or by hand."),
                "run": ("Does not start", "The patch applies and the component builds, but its container does not "
                        "start or answer: the log is under Verification. Fix it with the LLM, or by hand."),
                "none": ("Not built", "The patch applies to the commit, but it was not built and run (verification "
                         "was off, Docker was not available, or no component it changes can be built here): build "
                         "and test it yourself.")}


def status_label(status: str, verify_statuses=()) -> tuple[str, str]:
    """(label, explanation) of an order's status; 'applies-only' says what went wrong."""
    if status != "applies-only":
        return STATUS_TEXT.get(status, status), ""
    vs = [v for v in verify_statuses if v]
    kind = "build" if "build-failed" in vs else "run" if "run-failed" in vs else "none"
    return APPLIES_TEXT[kind]


def order_status(job_status: str, summary: str | None = None, patch_status: str | None = None) -> str:
    """The status of an order from its LLM queue job: queued, generating, verifying, verified, applies-only,
    failed, cancelled."""
    if job_status in ("queued", "approval"):
        return job_status
    if job_status == "running":
        text = str(summary or "")
        return "verifying" if text.startswith("verifying") else "deploying" if text.startswith("deploying") else "generating"
    if job_status == "answered":
        return patch_status if patch_status in ("verified", "applies-only", "failed") else "failed"
    if job_status == "skipped":
        return "cancelled"
    return "failed"


# --------------------------------------------------------------------------- the run

def _tail(text: str, n: int = 60) -> str:
    return "\n".join(str(text or "").splitlines()[-n:])[-6000:]


def _build_tail(log: str) -> str:
    """A failed build's log for the page and the repair: its error lines (each once, the last 40), then its end."""
    seen, errs = set(), []
    for line in str(log or "").splitlines():
        key = re.sub(r"^#\d+\s+[\d.]+\s+|^[\d.]+\s+", "", line).strip()
        if re.search(r"\berror\b", key, re.I) and not key.startswith(("ERROR: failed to solve", ">>>")) \
                and key not in seen:
            seen.add(key)
            errs.append(line)
    end = _tail(log, 20)
    return (("\n".join(errs[-40:]) + "\n------\n") if errs else "")[-4000:] + end[-2000:]


def rules_after(payload: dict, app_root: Path) -> tuple[dict, list[dict]]:
    """Run the rules on the patched copy: for each (component, rule) sent, 'resolved', 'partly' (fewer
    places) or 'still found'; and findings of the changed components that were not there before."""
    from .assess import assess
    a = assess(app_root)
    by_project = {c.project.rel: c for c in [*a.components, *a.libraries, *a.tests]}
    out: dict = {}
    new: list[dict] = []
    for comp in payload["components"]:
        c = by_project.get(comp.get("project"))
        found = {}
        for f in c.findings if c else []:
            if not f.dormant:
                found.setdefault(f.rule.id, []).extend(str(e) for e in f.evidence)
        for t in payload["tasks"]:
            for f in t["findings"]:
                if f["component"] != comp["name"]:
                    continue
                # the same rule may have places in other files: only the ones in this task's file count
                now = {(e["file"], e["text"]) for e in map(parse_evidence, found.get(f["rule"], [])) if e["file"] == t["file"]}
                before = {(e["file"], e["text"]) for e in f["evidence"]}
                state = "resolved" if not now else ("partly" if len(now) < len(before) else "still found")
                out[f"{comp['name']}|{f['rule']}|{t['file']}"] = state
        for rid in sorted(set(found) - set(comp.get("rules") or [])):
            new.append({"component": comp["name"], "rule": rid})
    return out, new


def _version_key(v: str) -> tuple | None:
    """A plain NuGet version (1.2.3, 1.2.3-rc.1) as a sortable key; None for ranges and wildcards."""
    m = re.fullmatch(r"(\d+(?:\.\d+){0,3})(-[0-9A-Za-z.\-]+)?", v.strip())
    if not m:
        return None
    nums = tuple(int(x) for x in m[1].split("."))
    nums += (0,) * (4 - len(nums))
    return nums + ((1, "") if not m[2] else (0, m[2]))     # a release sorts after its pre-releases


PKG_VERSION_RE = re.compile(r"(<PackageReference\s+Include=\"(?P<pkg>[^\"]+)\"\s+Version=\")(?P<ver>[^\"]+)(\")", re.I)


def align_package_versions(app_root: Path, log=print) -> list[str]:
    """Raise a project's direct package reference to the version a project it references asks for (NuGet's
    NU1605 "Detected package downgrade", an error: an edit added `X 8.0.0` where a referenced project has `X 8.0.11`).
    The LLM sees only the file it edits, not the referenced projects. Returns notes of what was raised."""
    projects = {f.resolve(): f for f in app_root.rglob("*.csproj")
                if not any(part in ("bin", "obj", "node_modules", ".git") for part in f.parts)}

    def refs(f: Path) -> list[Path]:
        try:
            text = f.read_text(errors="replace")
        except OSError:
            return []
        out = []
        for m in re.finditer(r"<ProjectReference\s+Include=\"([^\"]+)\"", text, re.I):
            q = (f.parent / m[1].replace("\\", "/")).resolve()
            if q in projects:
                out.append(q)
        return out

    def versions(f: Path) -> dict[str, str]:
        try:
            text = f.read_text(errors="replace")
        except OSError:
            return {}
        return {m["pkg"].lower(): m["ver"] for m in PKG_VERSION_RE.finditer(text)}

    def wanted(f: Path) -> dict[str, str]:
        """The highest version of each package that the projects f references (transitively) ask for."""
        best: dict[str, str] = {}
        seen, todo = {f}, list(refs(f))
        while todo:
            q = todo.pop()
            if q in seen:
                continue
            seen.add(q)
            todo += refs(q)
            for pkg, v in versions(q).items():
                k = _version_key(v)
                if k is not None and (pkg not in best or k > _version_key(best[pkg])):
                    best[pkg] = v
        return best

    notes = []
    for real, f in sorted(projects.items()):
        best = wanted(real)
        if not best:
            continue
        text, how = _read_text(f)
        raised = []

        def bump(m):
            want = best.get(m["pkg"].lower())
            have, need = _version_key(m["ver"]), _version_key(want) if want else None
            if have is None or need is None or have >= need:
                return m[0]
            raised.append(f"{m['pkg']} {m['ver']} -> {want}")
            return m[1] + want + m[4]

        new = PKG_VERSION_RE.sub(bump, text)
        if raised:
            _write_text(f, new, how)
            rel = f.relative_to(app_root).as_posix()
            notes.append(f"{rel}: raised {', '.join(raised)} to the version a referenced project uses "
                         "(a lower one is a package downgrade, NU1605)")
            log(notes[-1])
    return notes


def verify_components(payload: dict, app_root: Path, work: Path, timeout: int = 900, name: str | None = None,
                      files: list[str] | None = None, only: set | None = None) -> list[dict]:
    """Build and run each changed component of the patched copy (verify.verify_component): those of the payload's
    tasks and those whose project folder holds a file the patch changes (`files`, relative to the application: a
    repair, or an order that continues an earlier patch, has no tasks of its own). `name`: the application's name
    for the image tags (variant_name; default the folder's name). `only`: these components instead (the build of
    the unpatched code, for the components that fail with the patch)."""
    from .assess import assess
    from .generate import buildable
    from .rules import load_rules
    from . import verify as vf
    a = assess(app_root)
    if name:
        a.repo.name = name
    by_project = {c.project.rel: c for c in a.components}
    rules = load_rules()
    try:
        vf._run(["docker", "info"], 60)
    except Exception as ex:  # noqa: BLE001 - DockerUnavailable, OSError
        return [{"component": c["name"], "status": "not-built", "detail": f"Docker is not available: {ex}"[:400]}
                for c in payload["components"]]
    out = []
    changed = {t["component"] for t in payload.get("tasks") or []}
    changed |= {_component_of(payload["components"], f).get("name") for f in files or []}
    if only is not None:
        changed = set(only)
    for comp in payload["components"]:
        if comp["name"] not in changed:
            continue
        c = by_project.get(comp.get("project"))
        if c is None:
            # the payload's components were deployable when the application was assessed: the patch changed that
            out.append({"component": comp["name"], "status": "not-built", "lost": only is None,
                        "detail": "not a deployable component" + (
                            " any more: the patch changed its project so that it is no longer one" if only is None else "")})
            continue
        if not buildable(c):
            out.append({"component": comp["name"], "status": "not-built",
                        "detail": f"cannot be built in a Linux container as it is (verdict {c.verdict}, role {c.role})"})
            continue
        try:
            r = vf.verify_component(a, c, rules, timeout=timeout, work=work)
        except Exception as ex:  # noqa: BLE001
            out.append({"component": comp["name"], "status": "error", "detail": f"{type(ex).__name__}: {ex}"[:400]})
            continue
        wd = work / "verify" / a.name / vf.k8s_name(c.name)
        last = (r.get("attempts") or [{}])[-1]
        log = last.get("log_tail") or ""
        if r["status"] == "build-failed" and (wd / "build.log").exists():
            # the whole log's end, not the attempt's last 1,500 characters: NuGet's "Detected package downgrade"
            # line and the compiler errors come before Docker's own report of the failed step
            log = (wd / "build.log").read_text(errors="replace")
        for name in (("build.log",) if r["status"] == "build-failed" else ("run.log", "build.log")):
            if not log and (wd / name).exists():
                log = (wd / name).read_text(errors="replace")
        out.append({"component": comp["name"], "status": r["status"], "mode": r.get("mode"),
                    "detail": "; ".join(str(h.get("rule") or h.get("status")) for h in r.get("attempts") or []),
                    "seconds": r.get("seconds"),
                    "finding": (r.get("finding") or {}).get("title") if r.get("finding") else None,
                    "log_tail": "" if r["status"] == "ok" else
                    _build_tail(log) if r["status"] == "build-failed" else _tail(log)})
    return out


def generate(payload: dict, tasks: list[dict], app_root: Path, ask, limit: int, progress, log,
             label: str = "", budget: int | None = None) -> tuple[list[dict], int, list[dict], list[str]]:
    """Ask the LLM about each task's file (the first `limit` files; with `budget`, also at most that many calls,
    retries included: the rest are not attempted) and apply its answers to the edit copy. Returns (a row per
    finding and file, LLM calls made, changes, notes)."""
    findings: list[dict] = []
    notes: list[str] = []
    changes_all: list[dict] = []
    calls = 0
    deadline = _deadline(payload.get("deadline"))
    tfms_before = target_frameworks(app_root)
    for n, t in enumerate(tasks, 1):
        rows = [{"rule": f["rule"], "title": f["title"], "severity": f["severity"], "component": f["component"],
                 "file": t["file"], "status": "not-fixed", "reason": ""} for f in t["findings"]]
        findings += rows
        if deadline is not None and datetime.now(timezone.utc) >= deadline:
            for r in rows:
                r.update(status="skipped", reason="not attempted: the LLM-heavy window ended")
            continue
        if n > limit or (budget is not None and calls >= budget):
            cap = limit if n > limit else (payload.get("max_calls") or budget)
            for r in rows:
                r.update(status="skipped", reason=f"not attempted: an order makes at most {cap} LLM calls")
            continue
        if not (app_root / t["file"]).is_file():
            for r in rows:
                r["reason"] = f"{t['file']} is not in the source at this commit"
            continue
        progress(f"generating: {label}file {n} of {min(len(tasks), limit)}: {t['file']}")
        prompt, shown = task_prompt(payload, t, app_root)
        answer, errors, changes = None, [], []
        key = share_key(payload, t, app_root)
        kept = None if payload.get("heavy_avoid") else shared_answer(key)     # starting over: no reuse
        if kept:                                        # the same code was changed by an earlier order: no LLM call
            reuse = _moved(kept["answer"], kept["file"], t["file"])
            changes, errors = apply_answer(app_root, reuse, shown, t.get("project"), task_budget(t))
            if not errors:
                answer = reuse
                log(f"{t['file']}: the same code was changed before ({kept.get('app') or 'another order'}): "
                    f"its change is reused, the LLM is not asked")
                notes.append(f"{t['file']}: the change made for the same code in {kept.get('app') or 'an earlier order'} "
                             f"was reused (no LLM call)")
                for r in rows:
                    r["shared"] = kept.get("app") or True
        if answer is None:
            log(f"asking about {t['file']} ({', '.join(f['rule'] for f in t['findings'])})")
        for attempt in ((1, 2) if answer is None else ()):
            if attempt == 2 and budget is not None and calls >= budget:
                break                                   # no call left for the retry: the errors stand
            q = prompt if attempt == 1 else retry_prompt(prompt, answer, errors)
            try:
                calls += 1
                answer = ask(q, EDIT_SCHEMA)
            except Exception as ex:  # noqa: BLE001 - the LLM failed on this file: the others still go
                for r in rows:
                    r.update(status="llm-error", reason=f"{type(ex).__name__}: {ex}"[:400])
                answer = None
                break
            changes, errors = apply_answer(app_root, answer, shown, t.get("project"), task_budget(t))
            if not errors:
                break
        if answer is None:
            continue
        if errors:
            for r in rows:
                r["reason"] = "the edits did not apply: " + "; ".join(errors)[:600]
            continue
        changes_all += changes
        if answer.get("notes"):
            notes.append(f"{t['file']}: {' '.join(str(answer['notes']).split())[:600]}")
        said_fixed = [str(x) for x in answer.get("fixed") or []]
        reasons = {str(x.get("rule")): str(x.get("reason") or "") for x in answer.get("not_fixed") or [] if isinstance(x, dict)}
        code_changes = [c for c in changes if c["kind"] != "package-manual"]
        n_lines = sum(int(c.get("lines") or 0) for c in code_changes)   # this file's answer, appsettings.json too
        put_back = sorted({c["detail"] for c in code_changes if str(c.get("detail") or "").startswith("put back")})
        for r in rows:
            r.update(lines=n_lines, shared_with=len(rows))
            if put_back:
                r["put_back"] = "; ".join(put_back)
        for k, r in enumerate(rows, 1):
            # a repair has one finding, the tool's own "build-error": the answer names the compiler's code instead
            # ("CS0103"), so whatever it lists as fixed is this one
            said = _names(r["rule"], k, said_fixed) or (r["rule"] == "build-error" and len(rows) == 1
                                                        and bool(said_fixed) and not reasons)
            why = next((v for s, v in reasons.items() if _names(r["rule"], k, [s])), None)
            if code_changes and (said or (not said_fixed and why is None)):
                r.update(status="fixed", reason="")
            else:
                r["reason"] = why or ("no change made" if not code_changes else "the LLM did not say this one is fixed")
        # kept for other orders only when it fixed everything in the file: a partial answer is asked again
        if code_changes and all(r["status"] == "fixed" for r in rows) and not any(r.get("shared") for r in rows):
            keep_answer(key, answer, t["file"], payload.get("app"))
    if changes_all:
        notes += align_package_versions(app_root, log)
    for c in changes_all:
        if c["kind"] == "package-manual":
            notes.append(f"package change to make by hand in {c['file'] or 'the project'}: {c['detail']}")
    kept = keep_target_frameworks(app_root, tfms_before)
    if kept:
        notes.append("kept the target framework of " + ", ".join(kept) + ": the LLM changed it, but a container runs "
                     "the application on the framework it targets (an upgrade is a separate project)")
        log("refactoring: kept the target framework of " + ", ".join(kept))
    return findings, calls, changes_all, notes


def lines_text(r: dict) -> str:
    """'12 lines changed' of a finding row (with how many findings of its file share them)."""
    if r.get("lines") is None:
        return ""
    n, k = int(r.get("lines") or 0), int(r.get("shared_with") or 1)
    return f"{n} line{'s' if n != 1 else ''} changed" + (f" for {k} findings in the file" if k > 1 else "")


def patch_findings(fixed: list[dict], skipped: list[dict]) -> str:
    """The patch header's list: per fixed finding its file, the lines changed and why a code change was needed
    (no platform alternative), then the findings the platform settles instead (no code change)."""
    out = [f"- {r['rule']} in {r['file']} ({r['component']}): {r['title']}"
           + (f"; {lines_text(r)}" if lines_text(r) else "") for r in fixed]
    if fixed:
        out.insert(0, "Changed in code (no platform alternative: the generated Dockerfile and manifests cannot "
                      "settle these):")
    handled = [x for x in skipped if x.get("handled") == "configuration"]
    if handled:
        out += ["", "Handled by configuration (no code change):"]
        out += [f"- {x.get('rule')} ({x.get('component')}): {str(x.get('reason') or '').removeprefix(HANDLED_PREFIX)}"
                for x in handled]
    return "\n".join(out)


def variant_name(app: str | None, job) -> str:
    """The folder of an order's patched copy in the runner's work folder: `<app>-refactor-<job>`, a DNS label (at
    most 63 characters). The verify step's local image tags derive from it, so parallel orders and the application's
    own scan never share them. The sandbox deployment of a "Make it A" copy does not: it runs in place, under the
    application's own name and namespace (variant.py)."""
    from .org import _dns
    suffix = "-refactor-" + (re.sub(r"[^a-z0-9]+", "", str(job).lower())[:12] or "0")
    base = re.sub(r"-{2,}", "-", _dns(str(app or ""))).strip("-") or "app"
    return (base[:63 - len(suffix)].rstrip("-") or "app") + suffix


def run_order(payload: dict, work: Path, ask=None, progress=None, verify: bool | None = None, log=None,
              name: str = "check") -> dict:
    """Carry out one order: generate, patch, apply to a clean copy, rules again, build and run.
    `ask(prompt, schema)` asks the LLM (default ai.ask_json with this module's system prompt). `name` is the
    folder of the clean copy (variant_name: the verify step's image tags are made from it).
    Returns the job's result (JSON-ready)."""
    if payload.get("goal") == "rating-a":
        return run_rating_a(payload, work, ask, progress, verify, log, name)
    from . import ai
    ask = ask or (lambda prompt, schema: ai.ask_json(prompt, schema, feature=FEATURE, system=SYSTEM,
                                                     max_tokens=answer_tokens(prompt)))
    progress = progress or (lambda text: None)
    log = log or (lambda text: None)
    verify = payload.get("verify", True) if verify is None else verify
    work.mkdir(parents=True, exist_ok=True)
    progress("generating: preparing the source")
    repo, app_root = checkout(payload["source"], payload.get("commit"), work / "edit")
    try:
        model = ai.model_name()
    except Exception:  # noqa: BLE001
        model = None
    findings: list[dict] = []
    notes: list[str] = []
    changes_all: list[dict] = []
    tasks = list(payload["tasks"])
    base_patch = str(payload.get("base_patch") or "")
    if base_patch:          # a repair, or an LLM-heavy order that continues the earlier one (heavy_next_fix)
        ok, alog = apply_patch(repo, base_patch.encode("utf-8"))
        if not ok:
            raise RefactorError("the earlier patch no longer applies to the commit: " + alog[-400:])
    if payload.get("goal") == "stateless":
        tasks += state_tasks(payload, app_root)
    pre_changes, pre_notes = [], []
    if payload.get("goal") == "repair":
        changed = app_files(repo, app_root, base_patch)
        pre_changes, pre_notes, fixed = fix_packages(app_root, str(payload.get("log_tail") or ""), log)
        if fixed:
            payload = {**payload, "errors": without_fixed(payload.get("errors") or [], fixed)}
        if not (pre_changes and not payload.get("errors")):
            tasks += repair_tasks(payload, app_root, changed)
    if not tasks and payload.get("goal") == "repair" and not pre_changes:
        raise RefactorError("nothing to repair: the build or run errors name no file of the application, and the "
                            "earlier patch changes none")
    if not tasks and not pre_changes:           # (NuGet's downgrades only: raised, nothing to ask the LLM)
        raise RefactorError("nothing to change: no file of the component uses an embedded database or names a finding")
    limit = int(MAX_CALLS if payload.get("max_calls") is None else payload["max_calls"])
    findings, calls, changes_all, notes = generate(payload, tasks, app_root, ask, limit, progress, log)
    changes_all, notes = pre_changes + changes_all, pre_notes + notes
    # The rules are the better judge than the LLM's own list: a finding the edits removed from a file they changed
    # is fixed even when the answer did not name it (and the commit message lists it too).
    changed = {c["file"] for c in changes_all if c["kind"] != "package-manual"}
    if changed and any(r["status"] != "fixed" and r["file"] in changed for r in findings):
        try:
            states, _ = rules_after(payload, app_root)
            for r in findings:
                if r["status"] not in ("fixed", "skipped") and r["file"] in changed \
                        and states.get(f"{r['component']}|{r['rule']}|{r['file']}") == "resolved":
                    r.update(status="fixed", reason="", confirmed_by="rules")
        except Exception as ex:  # noqa: BLE001 - only an upgrade of the LLM's own claims
            notes.append(f"the rules could not run on the edited copy: {type(ex).__name__}: {ex}"[:400])
    fixed = [r for r in findings if r["status"] == "fixed"]
    # the component in the file name only for an order of one component ("all" otherwise)
    comp_name = payload["components"][0]["name"] if payload.get("component") and payload["components"] else None
    result = {"status": "failed", "app": payload.get("app"), "component": comp_name, "commit": payload.get("commit"),
              "model": model, "calls": calls, "findings": findings, "skipped": payload.get("skipped") or [],
              "notes": notes, "filename": patch_filename(payload.get("app"), comp_name), "patch": None, "files": [],
              "apply_log": "", "verification": [], "new_findings": [], "verify": bool(verify)}
    rule_ids = sorted({r["rule"] for r in fixed})
    subject = f"Containerizer: {payload.get('app')}: " + (", ".join(rule_ids) if rule_ids else "refactoring")
    if len(subject) > 120:
        subject = subject[:117] + "..."
    body = ("Code changes generated by Containerizer (LLM: " + (model or "unknown") + ") for the findings of the\n"
            "assessment of commit " + str(payload.get("commit") or "?")[:12] + ". Review them before you merge.\n\n"
            + patch_findings(fixed, payload.get("skipped") or [])
            + ("\n\nNotes:\n" + "\n".join(f"- {x}" for x in notes) if notes else "") + "\n")
    if payload.get("goal") == "repair" and changes_all:
        # one patch with the earlier change and its repair, for the assessed commit
        subject = (payload.get("base_subject") or subject.replace("build-error", "refactoring")).strip() + " (repaired)"
        body = body.replace("Code changes generated", f"Repairs order #{payload.get('base_job')}: code changes generated", 1)
        git(["reset", "--soft", str(payload.get("commit"))], cwd=repo)
    elif base_patch and changes_all:
        # an LLM-heavy order that continues the earlier one: one patch with both changes, for the assessed commit
        first = _patch_subject(base_patch).removesuffix(" (continued)").removesuffix(" (repaired)")
        subject = (first or subject) + " (continued)"
        body = body.replace("Code changes generated",
                            f"Continues order #{payload.get('heavy_parent')}: code changes generated", 1)
        git(["reset", "--soft", str(payload.get("commit"))], cwd=repo)
    patch = make_patch(repo, subject, body) if fixed or changes_all else None
    if patch is None:
        result["reason"] = "no usable edits: " + ("; ".join(f"{r['rule']}: {r['reason']}" for r in findings if r["reason"])[:800]
                                                  or "the LLM changed nothing")
        return result
    text = patch.decode("utf-8", errors="replace")
    result.update(patch=text, files=diffstat(text))
    if text.encode("utf-8") != patch:
        result["patch_b64"] = base64.b64encode(patch).decode()
    _stop_if_cancelled()
    progress("verifying: applying the patch to a clean copy")
    check_repo, check_app = checkout(payload["source"], payload.get("commit"), work / name)
    ok, alog = apply_patch(check_repo, patch)
    result["apply_log"] = _tail(alog, 40)
    if not ok:
        result.update(status="failed", reason="the patch does not apply cleanly to the commit")
        result["patch"] = None
        result.pop("patch_b64", None)
        return result
    progress("verifying: running the rules on the patched copy")
    try:
        states, new = rules_after(payload, check_app)
        for r in findings:
            r["rules_after"] = states.get(f"{r['component']}|{r['rule']}|{r['file']}")
        result["new_findings"] = new
    except Exception as ex:  # noqa: BLE001
        notes.append(f"the rules could not run on the patched copy: {type(ex).__name__}: {ex}"[:400])
    if verify:
        progress("verifying: building and running the changed components")
        result["verification"] = verify_components(payload, check_app, work / "verify-work", name=name,
                                                   files=app_files(check_repo, check_app, text))
    result["status"] = verification_status(True, len(changes_all), result["verification"] if verify else None)
    if not verify:
        result["reason"] = "verification was off: the patch applies, it was not built"
    elif result["status"] != "verified":
        bad = [v for v in result["verification"] if v.get("status") not in ("ok", "ok-external")]
        result["reason"] = "; ".join(f"{v['component']}: {v['status']}" + (f" ({v['detail']})" if v.get("detail") else "")
                                     for v in bad)[:600] or "no component could be built"
    return result


# --------------------------------------------------------------------------- "Make it A": the loop

def _component_of(components: list[dict], rel: str) -> dict:
    """The component whose project folder holds a file (the deepest one), else the first."""
    best, depth = None, -1
    for c in components:
        d = Path(str(c.get("project") or "")).parent.as_posix()
        d = "" if d == "." else d
        if (not d or rel.startswith(d + "/")) and len(d) > depth:
            best, depth = c, len(d)
    return best or (components[0] if components else {})


def _stateful_only(payload: dict) -> dict:
    """The payload with only the components that keep their own data (what state_tasks looks through)."""
    names = {x.get("component") for x in payload.get("state") or []}
    return {**payload, "components": [c for c in payload.get("components") or [] if c.get("name") in names]}


def _broken(verification: list[dict]) -> list[dict]:
    """The components of a verification that did not build or run (what a repair round fixes): not those that
    fail the same way without the patch (mark_before), which no change of the patch can repair."""
    return [v for v in verification or [] if v.get("status") in FAILED_VERIFY and not v.get("same_before")]


RUN_REPAIR_FILES = 3    # files a repair round asks about per component that builds but does not run


def repair_plan(rp: dict, comps: list[dict], app_root: Path, broken: list[dict], changed: list[str],
                fixed: set = frozenset()) -> list[dict]:
    """The tasks of a repair round of a Make it A order, per broken component: the files its compiler errors
    name; without any (it builds but does not run, or the build fails outside the code), the files the patch
    changed in that component, at most RUN_REPAIR_FILES, each with that component's own errors. Before, every file
    of the patch was asked about the errors of every component: 30 LLM calls for one missing setting."""
    out, seen = [], set()
    for v in broken:
        vlog = str(v.get("log_tail") or v.get("detail") or "")
        errs = without_fixed(build_errors(vlog), fixed)
        own = [f for f in changed if _component_of(comps, f).get("name") == v.get("component")]
        code = [f for f in own if f.lower().endswith((".cs", ".vb", ".fs", ".cshtml", ".razor"))]
        files = ((code + [f for f in own if f not in code]) or changed)[:RUN_REPAIR_FILES]    # when no error names a file
        for t in repair_tasks({**rp, "errors": errs, "log_tail": vlog[-4000:]}, app_root, files):
            if t["file"] not in seen:
                seen.add(t["file"])
                out.append(t)
    return out


def still_stateful(doc: dict) -> list[dict]:
    """[{"component", "state": [titles]}] of the components of an assessment that still keep their own data where no
    volume can hold it (what still keeps it from A)."""
    return [{"component": c.get("name"), "state": [s.get("title") for s in c.get("state") or []]}
            for c in unplaced_components(doc)]


def remaining_findings(doc: dict) -> list[dict]:
    """What still keeps an assessment from A that a refactoring could change: (component, rule, title, severity)
    of the findings a 'rating-a' order would send (with the configuration findings of the same files)."""
    tasks, _ = plan_tasks(rating_a_components(doc), for_a=True)
    seen, out = set(), []
    for t in tasks:
        for f in t["findings"]:
            if (f["component"], f["rule"]) not in seen:
                seen.add((f["component"], f["rule"]))
                out.append({"component": f["component"], "rule": f["rule"], "title": f["title"],
                            "severity": f["severity"]})
    return out


def _combined_patch(repo: Path, base: str, payload: dict, findings: list[dict], notes: list[str],
                    model: str | None) -> bytes | None:
    """Everything changed so far as one commit on the assessed commit (as a repair does)."""
    git(["reset", "--soft", base], cwd=repo)
    fixed = [r for r in findings if r["status"] == "fixed"]
    rule_ids = sorted({r["rule"] for r in fixed})
    subject = f"Containerizer: {payload.get('app')}: make it A" + (f" ({', '.join(rule_ids)})" if rule_ids else "")
    if len(subject) > 120:
        subject = subject[:117] + "..."
    body = ("Code changes generated by Containerizer (LLM: " + (model or "unknown") + ") so that the application\n"
            "rates A (container-ready, stateless), for the assessment of commit " + str(payload.get("commit") or "?")[:12]
            + ". Review them before you merge.\n\n"
            + patch_findings(fixed, payload.get("skipped") or [])
            + ("\n\nNotes:\n" + "\n".join(f"- {x}" for x in notes) if notes else "") + "\n")
    return make_patch(repo, subject, body)


def run_rating_a(payload: dict, work: Path, ask=None, progress=None, verify: bool | None = None, log=None,
                 name: str = "check") -> dict:
    """"Make it A" (goal rating-a): one job that loops until the patched copy rates A or a limit is reached.

    Each pass asks the LLM about every file with findings (refactor, configuration with a file, and the state
    move of stateful components), applies the answers to the edit copy and makes one combined patch for the
    assessed commit. The patch is applied to a clean copy (`work/<name>`), the rules run on it, and the changed
    components are built and run; when a build or run fails, a repair round (the errors, the files they are in
    and the patch: repair_tasks) changes the edit copy again and the combined patch is verified again (at most
    `max_repairs` rounds a pass). Then the patched copy is assessed again with every rule: its rating is the
    result. Still B with findings left and calls left: one more pass on what remains (at most `max_passes`).
    Every LLM call of the job counts against `max_calls`, and each pass leaves REPAIR_RESERVE_A of them for its
    repair rounds.

    An LLM-heavy order (heavy_next) continues an earlier one: `base_patch` (its patch) is applied to the edit copy
    first, `sandbox_errors` (why its copy failed in the sandbox) start a repair round even when the copy builds and
    runs here, and no LLM call starts after `deadline` (the end of the window, ISO UTC)."""
    from . import ai
    from .assess import assess
    ask = ask or (lambda prompt, schema: ai.ask_json(prompt, schema, feature=FEATURE, system=SYSTEM,
                                                     max_tokens=answer_tokens(prompt)))
    progress = progress or (lambda text: None)
    log = log or (lambda text: None)
    verify = payload.get("verify", True) if verify is None else verify
    budget = MAX_CALLS_A if payload.get("max_calls") is None else int(payload["max_calls"])   # 0: no LLM (rebuild)
    passes = max(1, int(payload.get("max_passes") or MAX_PASSES_A))
    repairs = max(0, int(MAX_REPAIRS_A if payload.get("max_repairs") is None else payload["max_repairs"]))
    work.mkdir(parents=True, exist_ok=True)
    progress("generating: preparing the source")
    repo, app_root = checkout(payload["source"], payload.get("commit"), work / "edit")
    base = git(["rev-parse", "HEAD"], cwd=repo).stdout.decode().strip()
    try:
        model = ai.model_name()
    except Exception:  # noqa: BLE001
        model = None
    deadline = _deadline(payload.get("deadline"))

    def late() -> bool:
        return deadline is not None and datetime.now(timezone.utc) >= deadline
    base_files: list[str] = []
    if payload.get("base_patch"):                 # an LLM-heavy order continues from the earlier one's patch
        ok, blog = apply_patch(repo, str(payload["base_patch"]).encode("utf-8"))
        if not ok:
            raise RefactorError("the earlier patch no longer applies to the commit: " + blog[-400:])
        base_files = app_files(repo, app_root, str(payload["base_patch"]))
    reused: list[str] = []
    reuse_failed: list[str] = []
    if not base_files and payload.get("reuse_patch"):
        # the application's earlier working patch, made for another commit: what still applies is kept, and the
        # LLM is asked only about the rest (the files it did not change, and the ones it no longer applies to)
        progress("generating: applying the earlier patch")
        reused, reuse_failed = reuse_files(repo, app_root, str(payload["reuse_patch"]))
        log(f"earlier patch (order #{payload.get('reuse_job')}): {len(reused)} file(s) applied, "
            f"{len(reuse_failed)} not")
    sandbox_errors = str(payload.get("sandbox_errors") or "")
    comps = list(payload.get("components") or [])
    # how the components that fail with the patch do without it (component -> failure_of): built once, and carried
    # by the orders that continue this one. A component that fails the same way was not broken by the patch
    baseline: dict = {str(k): v for k, v in (payload.get("baseline") or {}).items() if isinstance(v, dict)}
    base_name = name[:58].rstrip("-") + "-base"

    def with_baseline(verification: list[dict], all_payload: dict) -> list[dict]:
        need = {v["component"] for v in verification if v.get("status") in BASELINE_VERIFY} - set(baseline)
        if need:
            progress(f"verifying: building {len(need)} failing component(s) without the patch")
            try:
                _, base_app = checkout(payload["source"], payload.get("commit"), work / base_name)
                for b in verify_components({**all_payload, "tasks": []}, base_app, work / "verify-base",
                                           name=base_name, only=need):
                    if b.get("component") in need and b.get("status") in OK_VERIFY + BASELINE_VERIFY:
                        baseline[b["component"]] = failure_of(b, (base_name, name))   # (not "not-built": no Docker)
                    log(f"without the patch: {b.get('component')}: {b.get('status')}")
            except Exception as ex:  # noqa: BLE001 - no baseline: every failure counts as the patch's
                notes.append(f"the unpatched code could not be built for comparison: {type(ex).__name__}: {ex}"[:300])
            finally:
                shutil.rmtree(work / base_name, ignore_errors=True)
        return mark_before(verification, baseline, (base_name, name))
    rows: dict[tuple, dict] = {}                  # (component, rule, file) -> the latest attempt
    repair_rows: list[dict] = []
    notes: list[str] = []
    changes_all: list[dict] = ([{"file": f, "kind": "base"} for f in base_files]
                               + [{"file": f, "kind": "reused"} for f in reused])
    if reused or reuse_failed:
        notes.append(f"reused order #{payload.get('reuse_job')}'s patch (commit "
                     f"{str(payload.get('reuse_commit') or '')[:12]}): {len(reused)} file(s) as they were"
                     + (f"; edited again: {', '.join(reuse_failed[:10])}" if reuse_failed else ""))
    attempted: list[dict] = []                    # every task sent, for the rules and the build
    loop: list[dict] = []
    calls = 0
    reserve = min(REPAIR_RESERVE_A, budget // 4) if verify and repairs else 0
    verification: list[dict] = []
    patch = None
    check_app = None
    doc_after: dict = {}
    alog = ""
    new_findings: list[dict] = []
    apply_failed = False
    current = {**payload}
    tasks = [] if base_files else list(payload.get("tasks") or []) + state_tasks(_stateful_only(payload), app_root)
    if reused:                                    # done by the earlier patch: the rules after it say what is left
        tasks = [t for t in tasks if t.get("file") not in set(reused)]
    if not tasks and not base_files and not reused:
        raise RefactorError("nothing to change: no file names a finding or uses an embedded database")
    p = 0
    for p in range(1, passes + 1):
        _stop_if_cancelled()
        if late():
            notes.append("the LLM-heavy window ended: no further LLM calls")
            break
        found, n, changes, nt = generate(current, tasks, app_root, ask, len(tasks), progress, log,
                                         label=f"pass {p}: ", budget=max(0, budget - calls - reserve))
        calls += n
        for r in found:
            key = (r["component"], r["rule"], r["file"])
            if r["status"] == "skipped" and key in rows:
                continue                          # not attempted again: the earlier attempt stands
            if key in rows and rows[key].get("lines"):     # lines changed for it so far, every pass
                r = {**r, "lines": int(r.get("lines") or 0) + int(rows[key]["lines"])}
            rows[key] = {**r, "pass": p}
        attempted += tasks
        changes_all += changes
        notes += nt
        loop.append({"pass": p, "round": 0, "kind": "generate", "files": len(tasks), "calls": n,
                     "changes": len(changes)})
        if not changes_all or (p > 1 and not changes):
            break                                 # nothing changed in this pass: the last verification stands
        all_payload = {**payload, "components": comps, "tasks": attempted}
        rnd, free = 0, 0                # free: rounds after a fix without the LLM (NuGet), beyond the repair rounds
        while rnd < repairs + 1 + free:
            rnd += 1
            patch = _combined_patch(repo, base, payload, list(rows.values()), notes, model)
            if patch is None:
                break
            _stop_if_cancelled()
            progress(f"verifying: pass {p}, round {rnd}: applying the patch to a clean copy")
            check_repo, check_app = checkout(payload["source"], payload.get("commit"), work / name)
            ok, alog = apply_patch(check_repo, patch)
            if not ok:
                patch, apply_failed = None, True
                break
            verification = []
            if verify:
                progress(f"verifying: pass {p}, round {rnd}: building and running the changed components")
                verification = verify_components(all_payload, check_app, work / "verify-work", name=name,
                                                 files=app_files(check_repo, check_app,
                                                                 patch.decode("utf-8", errors="replace")))
            # NuGet's package errors need no LLM: fixed also when the repair rounds or the LLM calls are used up (the
            # last round's build failed only on a framework package an LLM added: verify again, at most FREE_ROUNDS)
            failed = [v for v in verification if v.get("status") in FAILED_VERIFY]
            flogs = "\n".join(str(v.get("log_tail") or v.get("detail") or "") for v in failed)
            dchanges, dnotes, fixed = fix_packages(app_root, flogs, log) if failed and not late() else ([], [], set())
            notes += dnotes
            changes_all += dchanges
            if dchanges and not without_fixed(build_errors(flogs), fixed):
                # NuGet's package errors only: fixed without the LLM, verify again
                loop[-1]["verification"] = [{"component": v.get("component"), "status": v.get("status")}
                                            for v in verification]
                loop.append({"pass": p, "round": rnd, "kind": "repair", "files": len({c["file"] for c in dchanges}),
                             "calls": 0, "changes": len(dchanges)})
                if rnd >= repairs + 1 + free and free < FREE_ROUNDS:
                    free += 1
                continue
            # what still fails: does it without the patch too? Then the patch did not break it, and it is not repaired
            if verify and any(v.get("status") in BASELINE_VERIFY for v in verification):
                verification = with_baseline(verification, all_payload)
            loop[-1]["verification"] = [{"component": v.get("component"), "status": v.get("status"),
                                         **({"same_before": True} if v.get("same_before") else {})}
                                        for v in verification]
            broken = _broken(verification)
            logs = "\n".join(str(v.get("log_tail") or v.get("detail") or "") for v in broken)
            if not broken and sandbox_errors and p == 1 and rnd == 1:
                logs = sandbox_errors                 # it runs here, but failed in the sandbox: repair that once
                broken = [{"component": "sandbox", "log_tail": sandbox_errors}]
            if not broken or late():
                break
            # a repair round, in this job: the errors of the build or the run, the files they are in, the patch
            text = patch.decode("utf-8", errors="replace")
            rp = {**payload, "goal": "repair", "base_patch": text, "errors": without_fixed(build_errors(logs), fixed),
                  "log_tail": logs[-4000:], "components": comps}
            if rnd > repairs + free or calls >= budget:
                break
            rtasks = repair_plan(rp, comps, app_root, broken, app_files(repo, app_root, text), fixed)
            for t in rtasks:
                c = _component_of(comps, t["file"])
                t.update(component=c.get("name"), project=c.get("project"))
                for f in t["findings"]:
                    f["component"] = c.get("name")
            log(f"pass {p}: repair round {rnd}: {len(rtasks)} file(s) with errors")
            found, n, changes, nt = generate(rp, rtasks, app_root, ask, len(rtasks), progress, log,
                                             label=f"pass {p}, repair {rnd}: ", budget=budget - calls)
            calls += n
            repair_rows += [{**r, "pass": p, "round": rnd} for r in found]
            notes += nt
            changes_all += changes
            loop.append({"pass": p, "round": rnd, "kind": "repair", "files": len(rtasks), "calls": n,
                         "changes": len(changes)})
            if not changes:
                break
        if patch is None or check_app is None:
            break
        progress(f"verifying: pass {p}: assessing the patched copy again")
        try:
            doc_after = assess(check_app).to_dict()
        except Exception as ex:  # noqa: BLE001
            notes.append(f"the patched copy could not be assessed again: {type(ex).__name__}: {ex}"[:400])
            doc_after = {}
            break
        loop[-1]["rating"] = doc_after.get("rating")
        if doc_after.get("rating") == "A" or p == passes or calls >= budget or _broken(verification):
            break
        # still B: one more pass on what remains (the findings still found, the state still kept)
        try:
            nxt = build_payload(doc_after, payload["source"], payload.get("commit"), goal="rating-a",
                                max_calls=budget)
        except RefactorError:
            break
        known = {c.get("name") for c in comps}
        comps += [c for c in nxt["components"] if c.get("name") not in known]
        current = {**payload, "components": comps, "state": nxt["state"]}
        tasks = list(nxt["tasks"]) + state_tasks(_stateful_only(nxt), app_root)
        if not tasks:
            break
        log(f"pass {p}: rated {doc_after.get('rating')}; {len(tasks)} file(s) for pass {p + 1}")
    findings = list(rows.values())
    result = {"status": "failed", "goal": "rating-a", "app": payload.get("app"), "component": None,
              "commit": payload.get("commit"), "model": model, "calls": calls, "findings": findings,
              "repairs": repair_rows, "skipped": payload.get("skipped") or [], "notes": notes,
              "filename": patch_filename(payload.get("app"), "make-it-a"), "patch": None, "files": [],
              "apply_log": _tail(alog, 40), "verification": verification, "new_findings": [], "verify": bool(verify),
              "rating_before": payload.get("rating") or "B", "rating_after": doc_after.get("rating"),
              "heavy_round": int(payload.get("heavy_round") or 0) or None,
              "rating_reached": doc_after.get("rating") == "A", "passes": p, "loop": loop,
              "reused": ({"job": payload.get("reuse_job"), "commit": payload.get("reuse_commit"), "files": reused,
                          "edited": reuse_failed} if reused or reuse_failed else None),
              "still_state": still_stateful(doc_after) if doc_after else [],
              "remaining": remaining_findings(doc_after) if doc_after else [],
              "baseline": baseline,
              "limits": {"max_calls": budget, "max_passes": passes, "max_repairs": repairs}}
    if not changes_all or patch is None:
        result["rating_reached"] = False
        result["reason"] = ("the patch does not apply cleanly to the commit" if apply_failed else
                            "no usable edits: the changes cancel out" if changes_all else
                            "no usable edits: " + ("; ".join(f"{r['rule']}: {r['reason']}" for r in findings
                                                             if r["reason"])[:800] or "the LLM changed nothing"))
        return result
    # the rules on the final patched copy: per finding, and the LLM's claims upgraded where the rules agree
    changed = {c["file"] for c in changes_all if c["kind"] != "package-manual"}
    try:
        states, new_findings = rules_after({**payload, "components": comps, "tasks": attempted}, check_app)
        gone = {c.get("name") for c in (doc_after.get("components") or []) if c.get("stateless") is not False}
        for r in findings:
            st = states.get(f"{r['component']}|{r['rule']}|{r['file']}")
            if r["rule"] == "move-state-out":
                st = "resolved" if r["component"] in gone else "still found"
            r["rules_after"] = st
            if st == "resolved" and r["status"] not in ("fixed", "skipped") and r["file"] in changed:
                r.update(status="fixed", reason="", confirmed_by="rules")
    except Exception as ex:  # noqa: BLE001
        notes.append(f"the rules could not run on the patched copy: {type(ex).__name__}: {ex}"[:400])
    text = patch.decode("utf-8", errors="replace")
    result.update(patch=text, files=diffstat(text), new_findings=new_findings)
    if text.encode("utf-8") != patch:
        result["patch_b64"] = base64.b64encode(patch).decode()
    result["status"] = verification_status(True, len(changes_all), verification if verify else None)
    # A is reached when the rules rate the patched copy A and it builds and runs (or verification was off). A
    # component that fails the same way without the patch does not count against it (verification_status)
    result["rating_reached"] = doc_after.get("rating") == "A" and (result["status"] == "verified" or not verify)
    lost = [v["component"] for v in verification if v.get("lost")]
    if lost:
        notes.append(f"the patch made {', '.join(lost[:8])} no longer a deployable component (its project file was "
                     "changed so that it is not one): the rating after the patch does not count it, and the patch "
                     "is not verified")
    same = [v["component"] for v in verification if v.get("same_before")]
    if same:
        notes.append(f"{len(same)} component(s) fail the same way without the patch ({', '.join(same[:8])}"
                     f"{', ...' if len(same) > 8 else ''}): the patch did not break them and no code change of this "
                     "order repairs them. Their build or run has to work first (a package feed, a setting, a service "
                     "they need): see their logs under Verification.")
    if not verify:
        result["reason"] = "verification was off: the patch applies, it was not built"
    elif result["status"] != "verified":
        result["reason"] = bad_text(verification) or "no component could be built"
    return result


def _deadline(v) -> datetime | None:
    if not v:
        return None
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def rating_text(result: dict) -> str:
    """"B → A: Rating A reached" or "B → B" (and what keeps it there: the data it still keeps)."""
    before, after = result.get("rating_before") or "B", result.get("rating_after") or "?"
    if result.get("rating_reached"):
        return f"{before} → A: Rating A reached"
    if after == "A":
        return f"{before} → A by the rules, but not verified"
    return f"{before} → {after}"


def summary(result: dict) -> str:
    fx = [f for f in result.get("findings") or [] if f.get("status") == "fixed"]
    n = len([f for f in result.get("findings") or [] if f.get("status") != "skipped"])
    left = len(result.get("findings") or []) - n
    st = status_label(result.get("status") or "?", [v.get("status") for v in result.get("verification") or []])[0].lower()
    if result.get("status") == "failed":
        return f"{st}: {result.get('reason') or 'no patch'}"[:400]
    files = len(result.get("files") or [])
    if result.get("goal") == "rating-a":
        out = (f"{st}: {rating_text(result)}; {len(fx)} of {n} fixed, {files} file{'s' if files != 1 else ''} changed"
               + (f" ({left} not attempted: call limit)" if left else ""))
        if not result.get("rating_reached") and result.get("still_state"):
            out += "; still keeps data in " + ", ".join(
                f"{x['component']}" + (f" ({', '.join(x['state'])})" if x.get("state") else "") for x in result["still_state"])
        elif not result.get("rating_reached") and result.get("remaining"):
            out += f"; {len(result['remaining'])} finding(s) still found"
        sb = result.get("sandbox") or {}
        if sb.get("status"):
            from .variant import STATUS_TEXT as SANDBOX_TEXT
            out += "; " + SANDBOX_TEXT.get(sb["status"], sb["status"]).lower()
        hv = result.get("heavy") or {}
        if hv.get("next_job"):
            out += f"; LLM-heavy: continues as #{int(hv['next_job'])}"
        elif hv.get("stopped"):
            out += f"; LLM-heavy: stopped: {hv['stopped']}"
        return out[:400]
    hv = result.get("heavy") or {}
    return (f"{st}: {len(fx)} of {n} finding{'s' if n != 1 else ''} fixed, {files} file{'s' if files != 1 else ''} changed"
            + (f" ({left} not attempted: {not_attempted_reason(result)})" if left else "")
            + (f"; LLM-heavy: continues as #{int(hv['next_job'])}" if hv.get("next_job") else
               f"; LLM-heavy: {hv['done']}" if hv.get("done") else
               f"; LLM-heavy: stopped: {hv['stopped']}" if hv.get("stopped") else ""))[:400]


def not_attempted_reason(result: dict) -> str:
    """Why findings were not attempted: the call limit, or the end of the LLM-heavy window."""
    why = {str(f.get("reason") or "") for f in result.get("findings") or [] if f.get("status") == "skipped"}
    return "the LLM-heavy window ended" if why and all("window ended" in w for w in why) else "call limit"


def heavy_window(job: dict) -> datetime | None:
    """When the LLM-heavy window of the job's application (the whole application, or the order's one component:
    its ProjectPath) ends (cz.fnLlmJobHeavy), or None."""
    connect = job.get("_connect")
    if not connect or not (job.get("ApplicationId") or job.get("SourceKey")):
        return None
    try:
        conn = connect()
        try:
            cur = conn.cursor()
            # the whole application's window, or (an order of one component) that component's
            cur.execute("SELECT TOP (1) h.EndsAt FROM cz.fnLlmJobHeavy(%s, %s, %s) h",
                        (job.get("ApplicationId"), job.get("SourceKey"), job.get("ProjectPath")))
            row = cur.fetchone()
        finally:
            conn.close()
    except Exception:  # noqa: BLE001 - an older schema: not heavy
        return None
    if not row or not row[0]:
        return None
    d = row[0] if isinstance(row[0], datetime) else _deadline(row[0])
    return d.replace(tzinfo=timezone.utc) if d and d.tzinfo is None else d


def heavy_payload(payload: dict, ends: datetime) -> dict:
    """An order in an LLM-heavy window: higher limits, and no LLM call after the window ends."""
    if payload.get("goal") != "rating-a":
        return {**payload, "deadline": ends.isoformat(timespec="seconds"),
                "max_calls": max(int(payload.get("max_calls") or 0), HEAVY_CALLS)}
    return {**payload, "deadline": ends.isoformat(timespec="seconds"),
            "max_calls": max(int(payload.get("max_calls") or 0), HEAVY_CALLS_A),
            "max_passes": max(int(payload.get("max_passes") or 0), HEAVY_PASSES_A),
            "max_repairs": max(int(payload.get("max_repairs") or 0), HEAVY_REPAIRS_A)}


def sandbox_errors(sb: dict) -> str:
    """Why a variant failed in the sandbox, for the next order's repair round: each component's state and log."""
    out = []
    for h in sb.get("health") or []:
        if h.get("status") != "healthy":
            out.append(f"{h.get('component')}: {h.get('status')}: {h.get('reason') or ''}\n{h.get('log_tail') or ''}")
    return ("\n".join(out) or str(sb.get("reason") or ""))[-4000:]


def failure_signature(result: dict) -> str:
    """What an order's verification failed with, without the numbers that change from run to run (times, line
    numbers): the same signature on orders in a row means the chain is stuck on the same errors."""
    parts = []
    for v in result.get("verification") or []:
        if v.get("lost"):                   # the patch made it no component: the same every round until it is undone
            parts.append(f"{v.get('component')}=lost")
            continue
        if v.get("status") in ("ok", "ok-external", "not-built") or v.get("same_before"):
            continue
        log = str(v.get("log_tail") or v.get("detail") or "")
        errs = sorted({f"{e['file']}:{e['code']}" for e in build_errors(log)})
        text = ",".join(errs) if errs else re.sub(r"\d+", "#", error_lines(log, 300))
        parts.append(f"{v.get('component')}={v.get('status')}:{text}")
    sb = result.get("sandbox") or {}
    if sb.get("status") == "failing":
        parts.append("sandbox:" + re.sub(r"\d+", "#", sandbox_errors(sb)[:300]))
    return " | ".join(sorted(parts))[:2000]


def heavy_stuck(payload: dict, result: dict) -> tuple[dict, str | None]:
    """The chain's record of the same failure (heavy_fail, heavy_stuck), and whether the next order starts over:
    (the keys for the next order, the reason to start over or None)."""
    sig = failure_signature(result)
    if not sig:
        return {"heavy_fail": "", "heavy_stuck": 0}, None
    stuck = int(payload.get("heavy_stuck") or 0) + 1 if sig == payload.get("heavy_fail") else 1
    keys = {"heavy_fail": sig, "heavy_stuck": stuck}
    if stuck < HEAVY_STUCK or not (payload.get("base_patch") or result.get("patch")):
        return keys, None
    return keys, f"{stuck} orders in a row failed with the same errors"


def heavy_avoid(result: dict) -> str:
    """The errors of the stuck attempt, for the prompt of the order that starts over."""
    logs = "\n".join(str(v.get("log_tail") or v.get("detail") or "") for v in result.get("verification") or []
                     if v.get("status") not in ("ok", "ok-external", "not-built") and not v.get("same_before"))
    sb = result.get("sandbox") or {}
    if sb.get("status") == "failing":
        logs += "\n" + sandbox_errors(sb)
    return error_lines(logs, 1200)


def heavy_next(job: dict, payload: dict, result: dict, ends: datetime, work: Path, now: datetime | None = None,
               queue=None) -> dict:
    """In an LLM-heavy window: the order's copy runs in the sandbox (done), or the next order is queued, continuing
    from this one's patch with what went wrong (its build, its run or the sandbox), until the window ends, the chain
    has HEAVY_MAX_ROUNDS orders or two orders in a row changed nothing. A copy that failed in the sandbox is taken
    out first (the scan's output goes back; the next order deploys its own). Returns result["heavy"]."""
    now = now or datetime.now(timezone.utc)
    jid = int(job.get("JobId") or 0)
    rnd = int(payload.get("heavy_round") or 1)
    sb = result.get("sandbox") or {}
    out = {"round": rnd, "until": ends.isoformat(timespec="seconds")}
    if sb.get("status") == "running":
        return {**out, "done": "running in the sandbox"}
    if now >= ends:
        return {**out, "stopped": "the LLM-heavy window ended"}
    if rnd >= HEAVY_MAX_ROUNDS:
        return {**out, "stopped": f"{HEAVY_MAX_ROUNDS} orders in a row: the limit of one chain"}
    patch = result.get("patch") or payload.get("base_patch")
    same = int(payload.get("heavy_same") or 0) + 1 if not result.get("patch") or result.get("patch") == payload.get(
        "base_patch") else 0
    if same >= 2:
        return {**out, "stopped": "two orders in a row changed nothing"}
    ver = result.get("verification") or []
    if result.get("rating_after") == "A" and result.get("status") != "verified" and sb.get("status") != "failing" \
            and ver and not _broken(ver) and not any(v.get("lost") for v in ver) \
            and any(v.get("same_before") for v in ver):
        return {**out, "stopped": "the patched copy rates A, and what does not build or run fails the same way "
                                  "without the patch: nothing is left for the LLM"}
    stuck_keys, restart = heavy_stuck(payload, result)
    restarts = int(payload.get("heavy_restarts") or 0)
    if restart and restarts >= HEAVY_RESTARTS:
        return {**out, "stopped": f"{restart}, after {restarts} fresh start{'s' if restarts != 1 else ''}"}
    errors = sandbox_errors(sb) if sb.get("status") == "failing" else ""
    if sb.get("status") in ("failing", "deployed") and job.get("_connect"):
        from . import variant
        try:
            result["sandbox"] = variant.remove(job["_connect"], job.get("_key"), jid, payload, sb, work / "remove",
                                               by="LLM-heavy mode (tried again)")
        except Exception as ex:  # noqa: BLE001 - it expires on its own
            out["note"] = f"the failing variant was not removed: {type(ex).__name__}"
    keep = {k: v for k, v in payload.items() if k not in ("deadline", "base_patch", "sandbox_errors") + REUSE_KEYS}
    if result.get("baseline"):              # the unpatched builds: the same commit, not built again
        keep["baseline"] = result["baseline"]
    nxt = {**keep, "heavy_round": rnd + 1, "heavy_parent": jid, "heavy_same": same, **stuck_keys,
           **({"base_patch": patch} if patch else {}), **({"sandbox_errors": errors} if errors else {})}
    if restart:                     # from the original code again, told what failed
        for k in ("base_patch", "sandbox_errors", "base_job"):
            nxt.pop(k, None)
        nxt.update(heavy_restarts=restarts + 1, heavy_avoid=heavy_avoid(result), heavy_fail="", heavy_stuck=0,
                   heavy_same=0)
    if queue is None:
        if not job.get("_connect"):
            return {**out, "stopped": "no results database to queue the next order in"}
        from .llmqueue import SqlJobQueue
        queue = SqlJobQueue(job["_connect"])
    try:
        nid = queue.add(queue_job(nxt, order_chars(nxt), requested_by=f"LLM-heavy: after #{jid}"))
    except Exception as ex:  # noqa: BLE001
        return {**out, "stopped": f"the next order could not be queued: {type(ex).__name__}: {str(ex)[:200]}"}
    if restart:
        return {**out, "next_job": int(nid or 0), "next": f"start over from the original code ({restart})"}
    return {**out, "next_job": int(nid or 0), "next": "repair in the sandbox" if errors else
            "repair the build or run" if patch and result.get("status") != "verified" else "the findings left"}


HEAVY_DROP = ("deadline", "base_patch", "base_job", "base_status", "base_subject", "errors", "log_tail", "heavy_tasks",
              "heavy_goal", "sandbox_errors") + REUSE_KEYS


def remaining_tasks(payload: dict, result: dict) -> list[dict]:
    """The tasks of an order whose findings are not all fixed (call limit, not fixed, LLM error), and those a repair
    order carries for after the repair (heavy_tasks): what the next LLM-heavy order asks about."""
    left = {f.get("file") for f in result.get("findings") or []
            if f.get("status") != "fixed" and f.get("rule") != "build-error"}
    out, seen = [], set()
    for t in [*(t for t in payload.get("tasks") or [] if t.get("file") in left), *(payload.get("heavy_tasks") or [])]:
        if t.get("file") not in seen:
            seen.add(t.get("file"))
            out.append(t)
    return out


def heavy_next_fix(job: dict, payload: dict, result: dict, ends: datetime, now: datetime | None = None,
                   queue=None) -> dict:
    """A refactoring order of chosen findings in an LLM-heavy window: done when every finding is fixed and the
    patched copy builds and runs; otherwise the next order is queued (approved and first, as LLM-heavy jobs are):
    a repair when the patch does not build or run (repair_payload, carrying the findings left for after it), else
    the findings left, continuing from this order's patch. The chain ends as heavy_next's does: the window ends,
    HEAVY_MAX_ROUNDS orders, or two orders in a row that changed nothing. Returns result["heavy"]."""
    now = now or datetime.now(timezone.utc)
    jid = int(job.get("JobId") or 0)
    rnd = int(payload.get("heavy_round") or 1)
    out = {"round": rnd, "until": ends.isoformat(timespec="seconds")}
    builds = result.get("status") == "verified" or (result.get("status") == "applies-only" and not result.get("verify"))
    todo = remaining_tasks(payload, result)
    if builds and not todo:
        return {**out, "done": "every finding fixed" + (", it builds and runs" if result.get("verify") else "")}
    if now >= ends:
        return {**out, "stopped": "the LLM-heavy window ended"}
    if rnd >= HEAVY_MAX_ROUNDS:
        return {**out, "stopped": f"{HEAVY_MAX_ROUNDS} orders in a row: the limit of one chain"}
    patch = result.get("patch") or payload.get("base_patch")
    same = int(payload.get("heavy_same") or 0) + 1 if not result.get("patch") or result.get("patch") == payload.get(
        "base_patch") else 0
    if same >= 2:
        return {**out, "stopped": "two orders in a row changed nothing"}
    goal = payload.get("heavy_goal") or (payload.get("goal") if payload.get("goal") != "repair" else "fix")
    origin = payload.get("heavy_origin") or {"goal": goal, "tasks": payload.get("tasks") or []}
    stuck_keys, restart = heavy_stuck(payload, result)
    restarts = int(payload.get("heavy_restarts") or 0)
    if restart and restarts >= HEAVY_RESTARTS:
        return {**out, "stopped": f"{restart}, after {restarts} fresh start{'s' if restarts != 1 else ''}"}
    chain = {"heavy_round": rnd + 1, "heavy_parent": jid, "heavy_same": same, "heavy_goal": goal,
             "heavy_origin": origin, **stuck_keys, "heavy_restarts": restarts}
    if restart and origin["tasks"]:
        keep = {k: v for k, v in payload.items() if k not in HEAVY_DROP}
        nxt = {**keep, **chain, "goal": origin["goal"], "tasks": origin["tasks"], "heavy_restarts": restarts + 1,
               "heavy_avoid": heavy_avoid(result), "heavy_fail": "", "heavy_stuck": 0, "heavy_same": 0}
        what = f"start over from the original code ({restart})"
    elif result.get("patch") and not builds:
        nxt = {**repair_payload(payload, result, jid), **chain, "heavy_tasks": todo}
        what = "repair the build or run"
    elif todo:
        keep = {k: v for k, v in payload.items() if k not in HEAVY_DROP}
        nxt = {**keep, **chain, "goal": goal, "tasks": todo, **({"base_patch": patch} if patch else {})}
        what = f"the findings left ({len(todo)} file{'s' if len(todo) != 1 else ''})"
    else:
        return {**out, "stopped": "nothing left to try"}
    if queue is None:
        if not job.get("_connect"):
            return {**out, "stopped": "no results database to queue the next order in"}
        from .llmqueue import SqlJobQueue
        queue = SqlJobQueue(job["_connect"])
    try:
        nid = queue.add(queue_job(nxt, order_chars(nxt), requested_by=f"LLM-heavy: after #{jid}"))
    except Exception as ex:  # noqa: BLE001
        return {**out, "stopped": f"the next order could not be queued: {type(ex).__name__}: {str(ex)[:200]}"}
    return {**out, "next_job": int(nid or 0), "next": what}


def _stop_if_cancelled() -> None:
    """Cancel on the order (Admin → LLM queue): no further step (a build, the sandbox, the next order)."""
    from . import ai
    if ai.cancelled():
        raise ai.Cancelled("cancelled: the order was cancelled")


def handler(job: dict) -> dict:
    """The LLM queue's handler of `refactor` jobs."""
    pl = job["Payload"]
    base = Path(os.environ.get(WORK_ENV) or tempfile.gettempdir())
    base.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix=f"refactor-{int(job.get('JobId') or 0)}-", dir=base))
    progress = job.get("_progress") or (lambda text: None)
    name = variant_name(pl.get("app"), int(job.get("JobId") or 0))
    ends = None if pl.get("rebuild") else heavy_window(job)     # a rebuild makes no LLM call and starts no chain
    run_pl = heavy_payload(pl, ends) if ends else pl
    try:
        from .disabledparts import for_order, leaving_out
        with leaving_out(for_order(job.get("_connect"), pl)):
            result = run_order(run_pl, work, progress=progress, name=name)
        _stop_if_cancelled()                # cancelled while it verified: nothing deployed, no next order
        if pl.get("goal") == "rating-a":
            # a patched copy that rates A and verifies runs in the sandbox in place of the scan's output (variant.py)
            from . import variant
            result["sandbox"] = variant.after_order(job, pl, result, work, name, progress)
            if ends:
                result["heavy"] = heavy_next(job, pl, result, ends, work)
        elif ends:
            result["heavy"] = heavy_next_fix(job, pl, result, ends)
        snapshot = code_snapshot(pl, result, work)
    finally:
        if not os.environ.get("CONTAINERIZER_KEEP_REFACTOR_WORK"):
            shutil.rmtree(work, ignore_errors=True)
    note = None
    if result["status"] == "applies-only":
        note = "the patch applies; " + (result.get("reason") or "it was not verified")
    return {"result": result, "summary": summary(result), "note": note[:400] if note else None, "snapshot": snapshot}


def code_snapshot(pl: dict, result: dict, work: Path) -> bytes | None:
    """The order's code browser snapshot (codebrowse.py): the application's files at the commit and with the patch.
    None without a patch, or when it cannot be made (the order does not fail for it)."""
    if not result.get("patch") or result.get("status") not in ("verified", "applies-only"):
        return None
    try:
        from . import codebrowse
        patch = base64.b64decode(result["patch_b64"]) if result.get("patch_b64") else result["patch"].encode("utf-8")
        repo, app = checkout(pl["source"], result.get("commit") or pl.get("commit"), work / "browse")
        ok, _ = apply_patch(repo, patch)
        return codebrowse.build(repo, app) if ok else None
    except Exception:  # noqa: BLE001
        return None


# --------------------------------------------------------------------------- queueing

def queue_job(payload: dict, input_chars: int, requested_by: str | None = None) -> dict:
    """The LLM queue job of an order (JobQueue.add / cz.QueueLlmJob columns)."""
    comps = payload["components"]
    one = comps[0] if len(comps) == 1 and payload.get("component") else None
    return {"Kind": KIND, "Reason": None, "App": payload.get("app"), "SourceKey": payload.get("source_key"),
            "ApplicationId": payload.get("application_id"), "AssessmentId": payload.get("assessment_id"),
            "Component": one["name"] if one else None, "ProjectPath": one["project"] if one else None,
            "RuleVerdict": one["verdict"] if one else None, "Priority": PRIORITY, "DedupeKey": dedupe_key(payload),
            "Model": None, "RequestedBy": requested_by, "InputChars": int(input_chars), "Payload": payload}


# --------------------------------------------------------------------------- the command line

def cli(args) -> int:
    """`containerizer refactor <app-path> [--component NAME] [--out DIR] [--queue]`."""
    from .assess import assess
    from .sqlstore import source_info
    from .llmqueue import estimate_tokens
    path = Path(args.path).resolve()
    if not path.is_dir():
        print(f"error: {path} is not a folder", file=sys.stderr)
        return 2
    a = assess(path)
    doc = a.to_dict()
    info = source_info(path, a.name)
    top = None
    if info.get("commit"):
        top = Path(git(["rev-parse", "--show-toplevel"], cwd=path, safe_dir=path).stdout.decode().strip())
        source = {"type": "local", "path": str(top), "subdir": info.get("path") or ".", "git": True}
    else:
        source = {"type": "local", "path": str(path), "subdir": ".", "git": False}
    if doc.get("rating") != "B":
        print(f"note: {a.name} is rated {doc.get('rating')}; refactoring patches are meant for B-rated applications "
              "(targeted code changes)", file=sys.stderr)
    try:
        payload = build_payload(doc, source, info.get("commit"), component=args.component,
                                include_config=args.include_config, source_key=info.get("key"),
                                verify=not args.no_verify, max_calls=args.max_calls,
                                goal=getattr(args, "goal", None) or "fix")
    except RefactorError as ex:
        print(f"error: {ex}", file=sys.stderr)
        return 2
    if info.get("commit"):
        dirty = git(["status", "--porcelain"], cwd=top, safe_dir=top).stdout.strip()
        if dirty:
            print(f"note: {top} has uncommitted changes; the patch is made for commit {info['commit'][:12]}",
                  file=sys.stderr)
    chars = order_chars(payload, path)
    n = min(len(payload["tasks"]), payload["max_calls"])
    print(f"{a.name}: {n} LLM call{'s' if n != 1 else ''} ({sum(len(t['findings']) for t in payload['tasks'])} findings in "
          f"{len(payload['tasks'])} file{'s' if len(payload['tasks']) != 1 else ''}), "
          f"~{estimate_tokens('x' * chars):,} input tokens", file=sys.stderr)
    for s in payload["skipped"]:
        print(f"  skipped {s['component']}/{s['rule']}: {s['reason']}", file=sys.stderr)
    if args.queue:
        from .llmqueue import FileJobQueue, SqlJobQueue
        cs = args.sql or os.environ.get("CONTAINERIZER_SQL")
        if cs:
            from .sqlstore import connect
            q = SqlJobQueue(lambda: connect(cs))
        else:
            out = Path(args.out or ".")
            q = FileJobQueue(out / "llm-queue.json")
        job = queue_job(payload, chars, requested_by="command line")
        jid = q.add(job)
        where = "SQL Server" if cs else str(q.path)
        if jid:
            print(f"queued as job #{jid} in {where}" + ("" if cs else f": run `containerizer llm-queue --file {q.path}`"))
        else:
            print(f"an identical order is already waiting in {where}")
        return 0
    out = Path(args.out or ".").resolve()
    out.mkdir(parents=True, exist_ok=True)
    if os.environ.get(WORK_ENV):
        Path(os.environ[WORK_ENV]).mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="refactor-", dir=os.environ.get(WORK_ENV) or None))
    try:
        result = run_order(payload, work, progress=lambda t: print(t, file=sys.stderr, flush=True),
                           log=lambda t: print("  " + t, file=sys.stderr, flush=True),
                           name=variant_name(payload.get("app"), f"cli{os.getpid()}"))
    finally:
        if not os.environ.get("CONTAINERIZER_KEEP_REFACTOR_WORK"):
            shutil.rmtree(work, ignore_errors=True)
    patch_file = out / result["filename"]
    if result.get("patch"):
        data = base64.b64decode(result["patch_b64"]) if result.get("patch_b64") else result["patch"].encode()
        patch_file.write_bytes(data)
    stem = result["filename"][:-len(".patch")]
    (out / f"{stem}.json").write_text(json.dumps({**result, "payload": payload}, indent=1, default=str) + "\n")
    print(summary(result))
    if result.get("patch"):
        print(f"patch: {patch_file}")
        print(f"apply: git checkout -b containerizer-refactor {str(result.get('commit') or 'HEAD')[:12]} && "
              f"git am --keep-cr < {patch_file.name}")
    print(f"summary: {out / (stem + '.json')}")
    return 0 if result["status"] != "failed" else 1
