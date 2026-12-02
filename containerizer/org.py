"""Organization-wide run: every Git repository of one Azure DevOps, GitHub or GitLab organization.

For each repository: clone (shallow, read-only token), skip it when it has not changed for
`stale_days` or already has a Dockerfile, run the one-shot `analyze` (assess, build and run every
feasible component, learn, re-assess), keep only the components rated A (container-ready,
confirmed by the build-and-run when verification is on), pass them through the security gate (lint,
image scan, hardened run), push their images to the registry and write the generated files to the
output Git repository at

    <Organization>/<Project>/<Repository>/<component>/

GitHub has no project level and GitLab projects can sit directly in the group: those use the
project folder `_`. GitLab subgroups become one folder (`team/sub` -> `team--sub`).

The output repository also gets `sandbox/`: a Flux root Kustomization that deploys every generated app to a sandbox cluster through the per-app GitOps files,
and `clusters/<name>/` (development, acceptance and production by default, clusters.py): the same apps for the real
clusters, each with its own settings.
"""
from __future__ import annotations

import contextlib
import dataclasses
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from . import progress
from .appoutput import moved_to
from .credentials import in_org, same_repo
from .orgsource import (NO_PROJECT, REDACT, SourceError, SourceRepo, clone, code_summary, existing_dockerfiles, git,
                        head_commit, provider, read_token, strip_userinfo, update_clone)

OK_VERIFY = ("ok", "ok-external")
SANDBOX = "clusters/sandbox"     # the sandbox's cluster folder (sandbox/ before 0.41.0)
OLD_SANDBOX = "sandbox"          # the sandbox's folder before 0.41.0 (a pointer to clusters/sandbox until 0.44.0)
SANDBOX_HEALTH_FILES = ("HEALTH.md", "health.json")   # written by the sandbox health check (sandbox.write_health)
GIT_USER = ("containerizer", "containerizer@users.noreply.invalid")



# Organization scans (and the "Make it A" patches deployed in their folders) push to the appliance's own registry: the
# worker pushes and k3s pulls without credentials (docs/appliance-admin.md#local-registry-and-the-sandbox-cluster).
# External registries are for the CI pipelines generated for the real environment (pipelines.py), not for scans.
SANDBOX_REGISTRY = "localhost:5000/sandbox"

@dataclass
class OrgOptions:
    provider: str
    org: str
    registry: str
    api_url: str | None = None
    token_env: str | None = None
    token: str | None = None            # the organization's read-only token (worker: registered credential);
                                        # None: from token_env or the provider's usual environment variables
    output_repo: str | None = None
    output_dir: str | None = None
    output_branch: str = "main"
    output_token_env: str = "OUTPUT_GIT_TOKEN"
    output_token: str | None = None     # write token of the output repository (worker: registered credential)
    output_username: str = "x-access-token"
    push: bool = True                   # push commits of the output repository
    push_images: bool = True
    tag: str | None = None
    image_pull_secret: str | None = None
    cosign_key: str | None = None
    include: str | None = None
    exclude: str | None = None
    skip_forks: bool = False
    stale_days: int = 183
    max_repos: int = 0
    ai: bool = False
    model: str | None = None
    verify: bool = True
    gate: bool = True
    scanner: str | None = None
    fail_on: str | None = None
    timeout: int = 1800
    pin: bool = False
    verify_commits: bool = False
    ingress_domain: str | None = None   # wildcard domain for the HTTPS Ingresses (None: the appliance's setting)
    sandbox_idp: bool = True            # with a domain: components that sign in use the sandbox IdP (idp.py)
    sql: str | None = None
    work_dir: str = ".work/org"
    keep_work: bool = False
    cache_dir: str | None = None        # keep clones here and only pull the newest commit on later runs
    secret_seed_dir: str | None = None  # the appliance: the secret settings' values of the apps' own settings files,
                                        # outside Git, for OpenBao's empty placeholders (write_secret_seed)
    skip_no_code: bool = True           # skip repositories without application code (docs, config, libraries only)
    dry_run: bool = False
    now: datetime | None = None
    state: object = None                # RepoState store (worker.SqlRepoStore): admin enable/disable, repo history
    hooks: object = None                # progress callbacks (worker): start, repo_done, git, should_stop
    allowed_hosts: object = None        # worker: hosts the tokens may be sent to (API, clone and output URLs)
    on_listed: object = None            # worker: (provider, number of repositories) after the listing
    verify_sandbox: bool = False        # after the run: wait for the GitOps sync and read back pod health
    kubeconfig: str | None = None
    kube_context: str | None = None
    sandbox_timeout: int = 900
    local_images: bool | None = None    # the cluster shares the builder's image store (local_images); None: the env
    lab: set | None = None              # lab services that are on (labservices.py); None: from CONTAINERIZER_LAB_SERVICES
    only_projects: set | None = None    # "Scan now" on the admin pages: only these projects ...
    only_repos: set | None = None       # ... and these repositories (project/name); None: every repository
    migrate_containerized: bool = False # CLI: repositories with a Dockerfile are migrated, not skipped (the worker:
                                        # an administrator enables them one by one)
    llm_heavy: bool = False             # platform migrations and the sandbox tester ask the LLM as often as they need
                                        # (replatform.py); the worker sets it only when the appliance allows it
    files_mounts: dict | None = None    # project/repository -> folder where each component mounts its files from the
                                        # secret store (OrgRepository.SecretFilesPath; generate.files_plan)
    ignore_dockerfiles: set | None = None  # project/repository whose Dockerfiles are for development tools only: assessed
                                        # and generated as without them (the worker: OrgRepository.IgnoreDockerfiles)
    disabled_parts: dict | None = None  # project/repository -> {application folder: components not in use}
                                        # (disabledparts.py; the worker: OrgRepository.DisabledParts)
    splits: dict | None = None          # project/repository -> folder pattern ("apps/*"): one application per
                                        # folder (the worker: OrgRepository.SplitPath from the state's sync)
    parallel: int = 1                   # repositories processed at the same time, each in its own process (1..MAX_PARALLEL * MAX_OVERSUBSCRIBE)
    heavy_windows: dict | None = None   # Application.SourceKey -> ["*"] or ProjectPaths: LLM-heavy windows an administrator
                                        # opened (llmqueue.heavy_windows); the worker sets it only when the appliance
                                        # allows LLM-heavy mode and the scan asks the LLM. Those applications get
                                        # LLM-heavy mode in this scan, even one with queued LLM reviews
    sandbox_off: set | None = None      # SourceKeys and ApplicationIds of the applications whose sandbox an administrator
                                        # turned off (Admin -> Applications, load_sandbox_off): assessed, not built or
                                        # deployed; their folders stay in the output repository, out of sandbox/
    sandbox_switches: object = None     # callable returning sandbox_off as it is now: a scan runs for hours and writes
                                        # sandbox/ after every repository; with the set read at its start it took
                                        # out the debug patches (or an off switch) an administrator made meanwhile
    review_queue: object = None         # with ai: queued LLM reviews (llmqueue.ReviewQueue): the scan asks the LLM
                                        # nothing, component reviews wait in the LLM review queue (no LLM-heavy mode,
                                        # no failure diagnosis or dev database questions either)


@dataclass
class RepoResult:
    provider: str
    org: str
    project: str
    repo: str
    status: str                       # deployed | no-a-components | skipped-* | disabled | error
    reason: str = ""
    web_url: str = ""
    clone_url: str = ""
    branch: str = ""
    commit: str = ""
    last_commit: str = ""
    app: str = ""                     # namespace / application name in the cluster
    path: str = ""                    # folder in the output repository
    rating: str = ""
    components: list = field(default_factory=list)
    excluded: list = field(default_factory=list)
    processed_at: str = ""
    overridden: list = field(default_factory=list)   # automatic skips an administrator overrode (enabled)
    seconds: float = 0.0
    source_key: str = ""              # Application.SourceKey in the results database
    dev_database: dict = field(default_factory=dict)   # the uploaded dev database restored next to it, if any
    lab_services: dict = field(default_factory=dict)   # lab services needed, provided and turned off (labservices.py)
    migration: dict = field(default_factory=dict)      # moved from another platform (replatform.py): platforms, files
    llm_usage: dict = field(default_factory=dict)      # LLM calls for this repository, by feature (ai.usage_summary)
    apps: list = field(default_factory=list)           # a repository split into applications (OrgRepository.SplitPath):
                                                       # one entry per folder (folder, app, status, rating, ...)
    split_hint: dict = field(default_factory=dict)     # a whole repository that looks like several applications
    patched: dict = field(default_factory=dict)        # the folder runs a "Make it A" patch (variant.py): its order,
                                                       # source commit and the output repository's commit before it
    external_app_id: str | None = None  # metadata.json's applicationId (appmeta.py): "" none; None not read (no clone)

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


# --------------------------------------------------------------------------- naming

def segment(s: str) -> str:
    """A folder name from an organization, project or repository name (spaces kept, no path tricks)."""
    s = re.sub(r"[^\w .\-]", "_", s.replace("/", "--")).strip().strip(".")
    return s or "_"


def _dns(s: str) -> str:
    return re.sub(r"[^a-z0-9-]+", "-", s.lower().replace(".", "-").replace("_", "-")).strip("-")


def app_name(project: str, repo: str) -> str:
    """Stable, cluster-unique app name (Kubernetes namespace): <project>-<repo>, or <repo> without a project."""
    base = _dns(repo) if project == NO_PROJECT else _dns(f"{project}-{repo}")
    base = re.sub(r"-{2,}", "-", base) or "app"
    from .generate import reserved_namespace
    if reserved_namespace(base):
        base = f"app-{base}"
    if len(base) > 63:
        h = hashlib.sha1(f"{project}/{repo}".encode()).hexdigest()[:8]
        base = f"{base[:54].rstrip('-')}-{h}"
    return base


def unique_names(repos: list[SourceRepo]) -> dict[str, str]:
    """key -> app name; names that would collide (a-b/c vs a/b-c) get a hash suffix."""
    names = {r.key: app_name(r.project, r.name) for r in repos}
    seen: dict[str, list[str]] = {}
    for k, n in names.items():
        seen.setdefault(n, []).append(k)
    for n, keys in seen.items():
        if len(keys) > 1:
            for k in keys:
                h = hashlib.sha1(k.encode()).hexdigest()[:8]
                names[k] = f"{n[:54].rstrip('-')}-{h}"
    return names


def default_tag(now: datetime) -> str:
    """Semver tag for this run (the GitOps image automation ranges are semver): 1.<yyyymmdd>.<hhmm>."""
    return f"1.{now:%Y%m%d}.{int(now.strftime('%H%M'))}"


# --------------------------------------------------------------------------- selection

def component_rating(a, c) -> str:
    """The app rating of a one-component app: the same A-E scale (incl. the cap for local data no volume can hold)."""
    return dataclasses.replace(a, components=[c]).rating


def stateful_ready(a, c) -> bool:
    """A component rated A that keeps its own data: it runs as it is with persistent volumes and one replica
    (generate.state_plan), no code change."""
    return getattr(c, "stateless", True) is False and component_rating(a, c) == "A"


STATEFUL_NOTE = "runs with a persistent volume, one replica"


def select_components(a, verified: bool) -> tuple[list, list[dict]]:
    """Components rated A (those that keep their own data are deployed with persistent volumes, one replica:
    stateful_ready) that a Linux image can be generated for (and that built and ran, when verified)."""
    from .generate import buildable
    ver = {r.get("component"): r for r in (getattr(a, "verification", None) or [])}
    keep, excluded = [], []
    for c in a.components:
        if c.tier != "server":
            continue
        rating = component_rating(a, c)
        why = ""
        if rating != "A":
            why = f"rated {rating} ({c.verdict})"
            if getattr(c, "state_unplaced", False) and c.verdict in ("info", "config"):
                # no folder to put a volume on: the read-only root would fail its writes
                why = "keeps local state in a folder Containerizer could not find (its findings say what it writes)"
        elif not buildable(c):
            why = "no Linux container build for this component"
        elif verified and (ver.get(c.name) or {}).get("status") not in OK_VERIFY:
            why = f"build-and-run: {(ver.get(c.name) or {}).get('status', 'not run')}"
        if why:
            excluded.append({"component": c.name, "reason": why})
        else:
            keep.append(c)
    return keep, excluded


def vulnerabilities_block() -> bool:
    """Whether vulnerabilities keep a component out of the sandbox (rules/60-security.yaml scan.block_deploy, off by
    default). Containerizer's aim is the application running in containers with as few changes as possible; its
    developers fix vulnerable packages on the new platform, so the scan reports them (SECURITY.md) and the component
    is deployed. `containerizer gate`, a CI check, still fails on them."""
    from .harden import security
    try:
        return bool((security().get("scan") or {}).get("block_deploy", False))
    except Exception:  # noqa: BLE001 - the rules cannot be read: as by default
        return False


def gate_failure(comp: dict, vulnerabilities: bool | None = None) -> str:
    """Why the security gate keeps a component out of the sandbox, or "". `vulnerabilities`: whether a vulnerability
    scan that did not pass counts (default: vulnerabilities_block)."""
    if comp.get("build_error"):
        return "image build failed" + (f": {comp['build_failure']}" if comp.get("build_failure") else "")
    errs = [v for v in comp.get("lint", []) if v.get("severity") == "error"]
    if errs:
        return f"manifest/Dockerfile lint: {errs[0].get('check')}: {errs[0].get('message')}"[:300]
    if vulnerabilities is None:
        vulnerabilities = vulnerabilities_block()
    for s in comp.get("scans", []) if vulnerabilities else []:
        if not s.get("passed"):
            if s.get("error"):
                return f"{s.get('kind', 'image')} scan failed: {s['error']}"[:300]
            return vulnerability_reason(s)
    run = comp.get("run") or {}
    if run.get("status") == "hardening-failure":
        from .imagescan import hardening_lines
        lines = hardening_lines(str(run.get("log") or ""), 1) or [str(x) for x in run.get("errors") or []][:1]
        return f"{HARDENED_RUN}: {lines[0]}"[:400] if lines else HARDENED_RUN
    return ""


HARDENED_RUN = "does not run with the hardened pod security context"
DETAIL_MAX = 3000           # characters of a left-out component's gate output kept for its results page


def gate_detail(comp: dict) -> str:
    """What the gate saw of a component it left out, for the results page's "What failed": the end of the build
    log, the lint errors, the hardened run's errors and the end of its log (secrets are not in them: the gate runs
    the image with the manifests' plain settings only)."""
    from .orgsource import REDACT
    parts = []
    if comp.get("build_error"):
        parts.append("Image build, the end of its log:\n" + str(comp["build_error"])[-2000:])
    errs = [v for v in comp.get("lint") or [] if v.get("severity") == "error"]
    if errs:
        parts.append("Lint errors:\n" + "\n".join(f"- {v.get('check')}: {v.get('message')}" for v in errs[:10]))
    run = comp.get("run") or {}
    if run.get("status") == "hardening-failure":
        parts.append("Run with the pod's security context (non-root, read-only root file system, no capabilities): "
                     + "; ".join(str(x) for x in run.get("errors") or []) + ("\n" + str(run.get("log") or "")[-1500:]
                                                                         if run.get("log") else ""))
    for sc in comp.get("scans") or []:
        if not sc.get("passed") and sc.get("error"):
            parts.append(f"{sc.get('kind', 'image')} scan: {sc['error']}")
    return REDACT("\n\n".join(parts))[-DETAIL_MAX:]


def vulnerability_reason(scan: dict) -> str:
    """Why a scan stops a component, with what to upgrade: "2 fixable vulnerabilities at or above the gate threshold
    in the application's packages: Refit 6.3.2 (fixed in 7.2.22), ..." (the count alone does not say that the
    packages to upgrade are the application's, not a stale base image's)."""
    blocking = [b for b in scan.get("blocking") or [] if isinstance(b, dict)]
    where = {"app": "in the application's packages", "base": "in the base image"}
    origins = {b.get("origin") for b in blocking}
    head = f"{len(blocking)} fixable vulnerabilities at or above the gate threshold"
    if len(origins) == 1 and next(iter(origins)) in where:
        head += f" {where[next(iter(origins))]}"
    else:
        head += f" ({scan.get('kind')})"
    pkgs: dict = {}
    for b in blocking:
        name = str(b.get("package") or b.get("pkg") or "").strip()
        if name and name not in pkgs:
            pkgs[name] = f"{name} {b.get('installed') or ''}".strip() + (f" (fixed in {b['fixed']})" if b.get("fixed") else "")
    if not pkgs:
        return head
    out, more = head + ": ", 0
    for i, text in enumerate(pkgs.values()):
        if len(out) + len(text) > 290:
            more = len(pkgs) - i
            break
        out += ("" if out.endswith(": ") else ", ") + text
    return out + (f" and {more} more" if more else "")


# --------------------------------------------------------------------------- images

class Registry:
    """docker push with credentials kept out of ~/.docker: REGISTRY_USERNAME/REGISTRY_PASSWORD go to
    a temporary --config directory (password on stdin), removed at the end."""

    def __init__(self, registry: str):
        self.registry = registry.rstrip("/")
        self.host = self.registry.split("/", 1)[0]
        self.config: str | None = None
        user, pw = os.environ.get("REGISTRY_USERNAME"), os.environ.get("REGISTRY_PASSWORD")
        if user and pw:
            REDACT.add(pw)
            self.config = tempfile.mkdtemp(prefix="cz-docker-")
            os.chmod(self.config, 0o700)
            p = subprocess.run(["docker", "--config", self.config, "login", self.host, "--username", user,
                                "--password-stdin"], input=pw, capture_output=True, text=True)
            if p.returncode != 0:
                self.close()
                raise SourceError(f"docker login {self.host}: {REDACT(p.stderr.strip())[-300:]}")

    def _docker(self, *args: str, timeout: int = 1800) -> subprocess.CompletedProcess:
        cfg = ["--config", self.config] if self.config else []
        return subprocess.run(["docker", *cfg, *args], capture_output=True, text=True, timeout=timeout, errors="replace")

    def push(self, local: str, ref: str, extra_tags: list[str] = ()) -> str:
        """Tag and push; returns the pushed digest."""
        digest = ""
        for r in [ref, *extra_tags]:
            if subprocess.run(["docker", "tag", local, r], capture_output=True).returncode != 0:
                raise SourceError(f"docker tag {local} {r} failed")
            p = self._docker("push", r)
            if p.returncode != 0:
                raise SourceError(f"docker push {r}: {REDACT((p.stderr or p.stdout).strip())[-400:]}")
            m = re.search(r"digest: (sha256:[0-9a-f]{64})", p.stdout)
            digest = digest or (m.group(1) if m else "")
        return digest

    def sign(self, ref: str, digest: str, key: str) -> str:
        if not shutil.which("cosign"):
            return "cosign not installed"
        env = {**os.environ, **({"DOCKER_CONFIG": self.config} if self.config else {})}
        p = subprocess.run(["cosign", "sign", "--yes", "--key", key, f"{ref.rsplit(':', 1)[0]}@{digest}"],
                           capture_output=True, text=True, env=env, timeout=600)
        return "signed" if p.returncode == 0 else f"cosign failed: {REDACT(p.stderr.strip())[-200:]}"

    def close(self) -> None:
        if self.config:
            shutil.rmtree(self.config, ignore_errors=True)
            self.config = None


# --------------------------------------------------------------------------- output repository

PULL_SECRET_PATCHES = [("Deployment", "/spec/template/spec"), ("StatefulSet", "/spec/template/spec"),
                       ("Job", "/spec/template/spec"), ("CronJob", "/spec/jobTemplate/spec/template/spec")]


def add_pull_secret(kustomization: Path, secret: str) -> None:
    """imagePullSecrets on every workload, as kustomize patches (the $imagepolicy comments stay intact)."""
    text = kustomization.read_text()
    if re.search(r"^patches:", text, re.M):
        raise SourceError(f"{kustomization} already has patches; add imagePullSecrets by hand")
    lines = ["patches:"]
    for kind, path in PULL_SECRET_PATCHES:
        lines += [f"  - target:", f"      kind: {kind}", "    patch: |-", "      - op: add",
                  f"        path: {path}/imagePullSecrets", "        value:", f"          - name: {secret}"]
    kustomization.write_text(text.rstrip("\n") + "\n" + "\n".join(lines) + "\n")


def gitops_kustomizations(app_dir: Path) -> None:
    """Kustomizations over the per-app GitOps files, so sandbox/ can include each app as a directory."""
    g = app_dir / "gitops"
    k = {"apiVersion": "kustomize.config.k8s.io/v1beta1", "kind": "Kustomization"}
    if (g / "argocd").is_dir():          # made before 0.9.2: Flux is the only GitOps tool
        shutil.rmtree(g / "argocd")
    if (g / "flux" / "tenant.yaml").exists():
        (g / "flux" / "kustomization.yaml").write_text(yaml.safe_dump(
            {**k, "resources": ["tenant.yaml", "git/sync.yaml"]}, sort_keys=False))


def _apps_in(root: Path) -> list[tuple[str, Path, dict]]:
    """(relative app folder, folder, containerizer.json) of every deployed app in the output repository."""
    out = []
    for meta in sorted(root.glob("*/*/*/containerizer.json")):
        if meta.parts[len(root.parts)] == "clusters":
            continue
        try:
            doc = json.loads(meta.read_text())
        except ValueError:
            continue
        if (meta.parent / "gitops" / "flux" / "kustomization.yaml").exists():
            out.append((meta.parent.relative_to(root).as_posix(), meta.parent, doc))
    return out


def idp_entries(gen: Path, comps: list) -> list[dict]:
    """Rows for the results database from the components' idp.json (written by the generator)."""
    rows = []
    for c in comps:
        from .generate import k8s_name, app_ns
        f = gen / k8s_name(c.name) / "idp.json"
        if not f.is_file():
            continue
        d = json.loads(f.read_text())
        for cl in d.get("clients") or []:
            rows.append({"project": c.project.rel, "protocol": cl["protocol"], "idp_url": d["idp"], "app_url": cl["url"],
                         "identifier": cl["identifier"], "metadata_url": cl["metadata_url"],
                         "settings": {"env": cl.get("env") or {}, "secret": cl.get("secret_env") or "",
                                      "section": cl.get("section") or ""},
                         "notes": cl.get("notes") or []})
        if not d.get("clients") and d.get("notes"):
            rows.append({"project": c.project.rel, "protocol": "none", "idp_url": d["idp"], "notes": d["notes"]})
    return rows


def write_idp(root: Path, apps) -> str:
    """sandbox/idp/: the sandbox identity provider and every component registered at it (each
    component's idp.json in the output repository). Returns the IdP URL, or "" when no component uses it."""
    from collections import Counter
    from .idp import Sandbox, config, sandbox_files
    found = []
    for rel, d, _ in apps:
        for f in sorted(d.glob("*/idp.json")):
            try:
                found.append(json.loads(f.read_text()))
            except ValueError:
                continue
    found = [x for x in found if x.get("applications")]
    if not found:
        return ""
    # one IdP: the domain most components were generated with (an app generated before the domain changed
    # is registered again by its next run)
    prefix = f"https://{config()['host_label']}."
    domains = Counter(x["idp"][len(prefix):] for x in found if str(x.get("idp", "")).startswith(prefix))
    if not domains:
        return ""
    domain = sorted(domains.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
    sb = Sandbox(domain)
    defs = {a["name"]: a for x in found if x["idp"] == sb.url for a in x["applications"]}
    for rel, content in sandbox_files(sb, defs).items():
        p = root / SANDBOX / "idp" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    return sb.url


def sandbox_excluded(doc: dict, off) -> bool:
    """An app folder (its containerizer.json) of an application whose sandbox is turned off: by its SourceKey, or by
    the application id of the Make it A patch it runs (`patched`; `variant`: a variant folder of 0.10.0 and before, where the
    patched copy had a folder of its own). `off` holds both (load_sandbox_off)."""
    if not off:
        return False
    return doc.get("source_key") in off or any((doc.get(k) or {}).get("application_id") in off
                                               for k in ("patched", "variant"))


def kept_patch(dest: Path, res: "RepoResult") -> "RepoResult | None":
    """A scan leaves an application's folder as it is when it runs a "Make it A" patch made for the commit the scan
    assessed (variant.py: the patch is newer than what the scan would write); the result says what runs there.
    None: the scan writes its own output (no patch there, or a patch made for other code: the order's state becomes
    outdated)."""
    try:
        doc = json.loads((dest / "containerizer.json").read_text())
    except (OSError, ValueError):
        return None
    m = doc.get("patched") if isinstance(doc, dict) else None
    if not isinstance(m, dict) or not m.get("job") or not res.commit:
        return None
    from .variant import _same_commit
    if not _same_commit(str(m.get("commit") or ""), res.commit):
        return None
    from .disabledparts import current
    if any(c.get("project") in current() for c in doc.get("components") or []):
        return None                 # it deploys a component disabled since: the scan's output replaces it
    res.status, res.path = "deployed", str(doc.get("path") or "")
    res.components, res.excluded = list(doc.get("components") or []), list(doc.get("excluded") or [])
    res.lab_services = doc.get("lab_services") or {}
    res.patched = m
    res.reason = f"runs the Make it A patch of order #{m['job']} for this commit: the scan left its folder as it is"
    return res


def load_sandbox_off(conn) -> set:
    """The SourceKeys and ApplicationIds of the applications whose sandbox is turned off (Application.SandboxEnabled
    = 0, schema 35). Empty on an older schema."""
    try:
        cur = conn.cursor()
        cur.execute("SELECT ApplicationId, SourceKey FROM cz.Application WHERE SandboxEnabled = 0")
        rows = cur.fetchall()
    except Exception:  # noqa: BLE001 - before schema 35: every application is in the sandbox
        try:
            conn.rollback()
        except Exception:  # noqa: BLE001
            pass
        return set()
    from .sandboxdebug import Switches
    return Switches({int(r[0]) for r in rows} | {str(r[1]) for r in rows}, load_sandbox_debug(conn),
                    load_telemetry(conn))


def load_telemetry(conn) -> set:
    """The SourceKeys and ApplicationIds of the applications with OpenTelemetry turned on (Make it A+:
    Application.Telemetry = 1, schema 63; telemetry.py). Empty on an older schema."""
    try:
        cur = conn.cursor()
        cur.execute("SELECT ApplicationId, SourceKey FROM cz.Application WHERE Telemetry = 1")
        rows = cur.fetchall()
    except Exception:  # noqa: BLE001 - before schema 63: no application has it
        try:
            conn.rollback()
        except Exception:  # noqa: BLE001
            pass
        return set()
    return {int(r[0]) for r in rows} | {str(r[1]) for r in rows}


def load_sandbox_debug(conn) -> set:
    """The SourceKeys and ApplicationIds of the applications in debug mode (Application.SandboxDebug = 1, schema 49;
    sandboxdebug.py). Empty on an older schema."""
    try:
        cur = conn.cursor()
        cur.execute("SELECT ApplicationId, SourceKey FROM cz.Application WHERE SandboxDebug = 1")
        rows = cur.fetchall()
    except Exception:  # noqa: BLE001 - before schema 49: no application is in debug mode
        try:
            conn.rollback()
        except Exception:  # noqa: BLE001
            pass
        return set()
    return {int(r[0]) for r in rows} | {str(r[1]) for r in rows}


def _app_docs(folder: Path) -> list[dict]:
    """Every document the app folder's kustomization.yaml lists (what its Flux Kustomization applies)."""
    from .manifests import component_docs
    try:
        res = (yaml.safe_load((folder / "kustomization.yaml").read_text()) or {}).get("resources") or []
    except (OSError, yaml.YAMLError):
        return []
    docs = []
    for r in res:
        f = folder / str(r)
        if f.is_dir() and (f / "kustomization.yaml").is_file():     # a component split into a file per kind
            docs += component_docs(f)
            continue
        if f.is_file() and f.suffix in (".yaml", ".yml"):
            try:
                docs += [d for d in yaml.safe_load_all(f.read_text()) if isinstance(d, dict)]
            except yaml.YAMLError:
                continue
    return docs


def _sync_has_patches(folder: Path) -> bool:
    """The app's Flux Kustomization (gitops/flux/git/sync.yaml) has a spec.patches list (generated ones do)."""
    try:
        docs = list(yaml.safe_load_all((folder / "gitops" / "flux" / "git" / "sync.yaml").read_text()))
    except (OSError, yaml.YAMLError):
        return True
    return any(isinstance(d, dict) and d.get("kind") == "Kustomization" and isinstance((d.get("spec") or {}).get("patches"), list)
               for d in docs)


def write_secret_seed(base: Path, ns: str, comps) -> None:
    """<base>/<namespace>/<component>.json (owner only): the values the component's own settings files give the
    settings it reads from the secret store (connection strings, secret settings, secret-looking token settings),
    the development values a developer runs it with, and its certificate files in the repository (base64, under
    their Secret key: generate.cert_plan). Never in the output repository: the appliance's OpenBao sync fills its
    empty placeholders with them once (openbao.py)."""
    import base64
    import os
    from .facts import secret_starts
    from .generate import cert_plan, k8s_name
    d = base / ns
    if d.exists():
        shutil.rmtree(d)
    for c in comps:
        f = c.facts or {}
        keys = [f"ConnectionStrings:{k}" for k in f.get("connection_strings") or []] + list(f.get("secret_settings") or []) \
            + list(f.get("token_secret_settings") or [])
        values = secret_starts(c.project, list(dict.fromkeys(keys))) if keys and c.project.kind_hint == "dotnet" else {}
        plan: dict = {}
        cert_plan(c, plan)
        files = {}                                          # the files entry: <component>-files
        for cf in plan.get("cert_files") or []:
            try:
                raw = (c.project.dir / cf["path"]).read_bytes()
            except OSError:
                continue
            if len(raw) <= 64 * 1024:                       # a certificate, not something else with that name
                files[cf["key"]] = base64.b64encode(raw).decode()
        for entry, vals in ((k8s_name(c.name), values), (f"{k8s_name(c.name)}-files", files)):
            if not vals:
                continue
            d.mkdir(parents=True, exist_ok=True, mode=0o700)
            base.chmod(0o700)
            fd = os.open(d / f"{entry}.json", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write(json.dumps(vals))


SANDBOX_OVERLAY = "gitops/sandbox"      # an app folder's overlay of its gitops/flux for the sandbox


def write_sandbox_overlay(folder: Path, patch: dict | None) -> None:
    """<app>/gitops/sandbox/kustomization.yaml: the app's Flux objects (../flux) with the sandbox's patch of its Flux
    Kustomization (sandbox_wait_patch). The sandbox's flux/apps lists these folders."""
    d = folder / SANDBOX_OVERLAY
    d.mkdir(parents=True, exist_ok=True)
    k = {"apiVersion": "kustomize.config.k8s.io/v1beta1", "kind": "Kustomization", "resources": ["../flux"]}
    if patch:
        k["patches"] = readable_patches([patch])
    (d / "kustomization.yaml").write_text(
        "# The sandbox's copy of this app's Flux objects (generated by containerizer; the next scan rewrites it).\n"
        "# The patch changes the sandbox's copy of the app's Flux Kustomization only: wait for the workloads and the\n"
        "# Secrets they need, not for every object; the Gateway API routes left out (the sandbox has its own ingress);\n"
        "# each component's settings read every key the secret store has (filled in OpenBao). The app's own\n"
        "# gitops/flux stays as it is for the real environments.\n" + readable_yaml(k))


def sandbox_wait_patch(folder: Path, doc: dict, debug_image: str | None = None,
                       telemetry: list | None = None) -> dict | None:
    """kustomize patch for the sandbox's copy of an app's Flux Kustomization: wait for the app's workloads and the
    Secrets they need (gitops.sandbox_health_checks), not for every object. The generated ExternalSecrets of
    settings, secret files and keytabs read remote keys that nobody fills in the sandbox; their references are
    optional, so the pods run, but with `wait: true` Flux waited for those ExternalSecrets and the Kustomization never
    became Ready. The app folder's own gitops/flux/git/sync.yaml keeps `wait: true` for the real environment, where a
    secret missing from the store should stop the rollout.
    `telemetry` (a list): the application has OpenTelemetry turned on (Make it A+, telemetry.py): its workloads are
    instrumented, and the list receives the plan of each component."""
    from .gitops import KUSTOMIZE_API, sandbox_health_checks
    ns = doc.get("app") or ""
    if not ns:
        return None
    docs = _app_docs(folder)
    ops = [{"op": "add", "path": "/spec/wait", "value": False},
           {"op": "add", "path": "/spec/healthChecks", "value": sandbox_health_checks(docs, ns)}]
    if any(d.get("kind") == "HTTPRoute" for d in docs):
        # the HTTPRoutes are for the real environment's Gateway: the sandbox routes with its Traefik Ingress
        # (sandbox_https.py) and may not have the Gateway API CRDs at all
        from .gateway import ROUTE_API
        ops.append({"op": "add", "path": "/spec/patches/-", "value": {
            "patch": f"$patch: delete\napiVersion: {ROUTE_API}\nkind: HTTPRoute\nmetadata:\n  name: any\n",
            "target": {"group": ROUTE_API.split("/")[0], "kind": "HTTPRoute"}}})
    # each component's settings read every key the store has (openbao.sandbox_patches: a value nobody filled yet is
    # not set, the others are), and in debug mode the pods sleep, with a shell (sandboxdebug.py)
    from .openbao import sandbox_patches
    from .sandboxdebug import component_ops, workload_patches
    ops += component_ops(folder, doc, lambda docs, dockerfile: sandbox_patches(docs) + (
        workload_patches(docs, dockerfile, debug_image) if debug_image else []))
    if telemetry is not None:
        from . import telemetry as _telemetry
        t_ops, plans = _telemetry.ops(folder, doc)
        ops += t_ops
        telemetry[:] = plans
    if any(o["path"] == "/spec/patches/-" for o in ops) and not _sync_has_patches(folder):
        ops.insert(2, {"op": "add", "path": "/spec/patches", "value": []})     # appending needs the list
    group, version = KUSTOMIZE_API.split("/")
    return {"target": {"group": group, "version": version, "kind": "Kustomization", "name": ns, "namespace": ns},
            "patch": json.dumps(ops)}


CLUSTER = "cluster"
IMAGE_RE = re.compile(r"^[\s-]*image:\s*['\"]?([^\s'\"@:]+)/[^/\s'\"@:]+[:@]", re.M)


PLATFORM = "platform"          # clusters/<name>/platform/: the cluster-level kit of a real cluster


def cluster_kit_files(root: Path) -> dict[str, str]:
    """The cluster-level kit for every app of the repository, {file name: text}: the API server's audit policy, the
    ClusterSecretStore, one Kyverno policy admitting only signed images of the apps' image paths in the namespaces
    Containerizer manages. clusters.write_cluster puts it in each real cluster's `platform/` (Flux does not apply
    it). The kit at the repository root (`cluster/`, before 0.44.0) and in app folders (before 0.11.1) is removed."""
    from . import eso
    from .generate import _yaml_docs
    from .harden import cluster_kit
    from .manifests import component_docs
    refs = set()
    for _rel, folder, _doc in _apps_in(root):
        for f in folder.glob("*/k8s.yaml"):
            refs |= {f"{m}/*" for m in IMAGE_RE.findall(f.read_text(errors="replace"))}
        for f in folder.glob("*/kustomization.yaml"):
            refs |= {f"{m}/*" for m in IMAGE_RE.findall(_yaml_docs(component_docs(f.parent)))}
        old = folder / CLUSTER
        if old.is_dir():
            shutil.rmtree(old)
    if (root / CLUSTER).is_dir():
        shutil.rmtree(root / CLUSTER)
    files = {rel.rsplit("/", 1)[-1]: _yaml_docs(docs) for rel, docs in cluster_kit(None, "registry.local", sorted(refs)).items()}
    files["secret-store.yaml"] = _yaml_docs(eso.secret_store())
    files["README.md"] = """# Platform

Cluster-level settings for every app of this repository in this cluster. Flux does not apply this folder: apply
what fits your cluster once, as a cluster admin. Generated by `containerizer org`; the next run rewrites it.

- `secret-store.yaml`: the `ClusterSecretStore` the apps' ExternalSecrets read (docs/external-secrets.md). Each
  app's own read access to its keys is in its `gitops/flux/tenant.yaml`. Needed before the first sync.
- `verify-images.yaml`: Kyverno admits only images signed with your key, from the apps' image paths, in the
  namespaces Containerizer manages (label `app.kubernetes.io/managed-by: containerizer`). Put your cosign
  public key in it. Needs Kyverno.
- `audit-policy.yaml`: the API server's audit policy (NSA/CISA), `--audit-policy-file`.
"""
    return files


def write_sandbox(root: Path, git_url: str, branch: str, off=None, telemetry_reports: dict | None = None) -> list[str]:
    """sandbox/: the Flux root Kustomization over every app in the repository, except the ones of applications
    whose sandbox is turned off (`off`, load_sandbox_off): their folders stay, the cluster prunes them, and turning
    the sandbox on again brings the same manifests and images back without a build. Also clusters/: the other
    clusters of the repository (clusters.py; the sandbox's `off` does not apply there). The Argo CD files of app
    folders made before 0.9.2 are removed: Flux is the only GitOps tool.
    The applications with OpenTelemetry turned on (`off.telemetry`: Make it A+, telemetry.py) get their
    instrumentation patches; `telemetry_reports` (a dict) receives, by SourceKey and by the application id of a Make
    it A patch, (namespace, the plan of each component)."""
    from .gitops import FLUX_NS, KUSTOMIZE_API, SOURCE_API
    # applications deployed with the shared Helm chart (before 0.43.0) as plain manifests again, charts/ removed
    from .helmchart import unchart_repository
    for done in unchart_repository(root, _apps_in(root)):
        print(f"{done}: converted from the shared Helm chart to manifests", file=sys.stderr)
    for old in root.glob("*/*/*/gitops/argocd"):
        if old.parts[len(root.parts)] not in (OLD_SANDBOX, "clusters") and old.is_dir():
            shutil.rmtree(old)
    from .generate import reserved_namespace
    apps, every = [], []
    for x in _apps_in(root):
        ns = str(x[2].get("namespace") or "")
        if reserved_namespace(ns):          # never deployed into a namespace of the cluster or the platform
            print(f"warning: {x[0]}: namespace {ns} is reserved; left out of the sandbox", file=sys.stderr)
            continue
        if not x[2].get("variant"):         # a variant folder (0.10.0 and before) is a sandbox-only copy
            every.append(x)
        if not sandbox_excluded(x[2], off):
            apps.append(x)
    sb = root / SANDBOX
    # the sandbox health check's report (sandbox.write_health) is not regenerated here: kept, or a scan pushed
    # next to a health run deletes what that run modified (a merge conflict -X cannot resolve)
    kept = {f: (sb / f).read_bytes() for f in SANDBOX_HEALTH_FILES if (sb / f).is_file()}
    if sb.exists():
        shutil.rmtree(sb)
    (sb / "flux" / "apps").mkdir(parents=True)
    for f, data in kept.items():
        (sb / f).write_bytes(data)
    old = root / OLD_SANDBOX                 # the sandbox's folder before 0.41.0, then a pointer here until 0.44.0
    if old.is_dir() and {p.relative_to(old).as_posix() for p in old.rglob("*") if p.is_file()} <= {
            "README.md", "flux/apps/kustomization.yaml", "flux/bootstrap.yaml", "namespaces.txt", "verify-rbac.yaml",
            *SANDBOX_HEALTH_FILES}:
        shutil.rmtree(old)
    k = {"apiVersion": "kustomize.config.k8s.io/v1beta1", "kind": "Kustomization"}
    labels = {"app.kubernetes.io/part-of": "containerizer-sandbox", "app.kubernetes.io/managed-by": "containerizer"}
    name = "containerizer-sandbox"

    def dump(docs):
        return "---\n".join(yaml.safe_dump(d, sort_keys=False) for d in docs)

    idp_url = write_idp(root, apps)
    from . import sandboxdebug
    debug = sandboxdebug.debug_of(off)
    tools = {id(doc): sandboxdebug.tools_ref(sandboxdebug.registry_of(doc)) for _, _, doc in apps
             if sandboxdebug.in_debug(doc, debug)}
    for _, _, doc in apps:
        if id(doc) in tools and not tools[id(doc)]:
            print(f"warning: {doc.get('app')}: debug mode is on, but this machine has no static bash-static and "
                  "busybox for the tools image: deployed as usual", file=sys.stderr)
    # each app's sandbox overlay in its own folder (gitops/sandbox): its Flux objects with the sandbox's patch
    for _, d, doc in every:
        if not any(d == x[1] for x in apps) and (d / SANDBOX_OVERLAY).is_dir():
            shutil.rmtree(d / SANDBOX_OVERLAY)       # its sandbox is off: the cluster prunes it
    from . import telemetry as _telemetry
    for _, d, doc in apps:
        plans = [] if _telemetry.on(doc, off) else None
        write_sandbox_overlay(d, sandbox_wait_patch(d, doc, tools.get(id(doc)), plans))
        if plans is not None and telemetry_reports is not None:
            keys = [doc.get("source_key")] + [(doc.get(k) or {}).get("application_id") for k in ("patched", "variant")]
            for key in keys:
                if key:
                    telemetry_reports[key] = (str(doc.get("app") or ""), plans)
    up = "../" * (SANDBOX.count("/") + 3)          # from <sandbox>/flux/apps to the repository's root
    (sb / "flux" / "apps" / "kustomization.yaml").write_text(
        "# The sandbox's apps (generated by containerizer; the next scan rewrites it): each app folder's\n"
        f"# {SANDBOX_OVERLAY}/, its Flux objects with what the sandbox changes about them.\n"
        + readable_yaml({**k, "resources": [f"{up}{rel}/{SANDBOX_OVERLAY}" for rel, _, _ in apps]
                         + (["../../idp"] if idp_url else [])}))
    (sb / "flux" / "bootstrap.yaml").write_text(dump(sandbox_credentials(FLUX_NS, name, labels) + [
        {"apiVersion": SOURCE_API, "kind": "GitRepository",
         "metadata": {"name": name, "namespace": FLUX_NS, "labels": labels},
         "spec": {"interval": "5m", "url": git_url, "ref": {"branch": branch}, "secretRef": {"name": f"{name}-git"}}},
        {"apiVersion": KUSTOMIZE_API, "kind": "Kustomization",
         "metadata": {"name": name, "namespace": FLUX_NS, "labels": labels},
         "spec": {"interval": "10m", "retryInterval": "2m", "timeout": "5m", "prune": True, "wait": False,
                  "sourceRef": {"kind": "GitRepository", "name": name}, "path": f"./{SANDBOX}/flux/apps"}},
    ]))
    namespaces = sorted({doc.get("app") for _, _, doc in apps if doc.get("app")})
    (sb / "namespaces.txt").write_text("".join(f"{n}\n" for n in namespaces))
    from .sandbox import verify_rbac
    (sb / "verify-rbac.yaml").write_text(
        "# Read-only access for `containerizer sandbox verify`. Apply it as a\n"
        "# cluster admin after the namespaces exist; it grants nothing cluster-wide and no access to Secrets.\n"
        + dump(verify_rbac(namespaces)))
    (sb / "README.md").write_text(sandbox_readme(git_url, branch, apps, idp_url,
                                                 debug={doc.get("app") for _, _, doc in apps if tools.get(id(doc))}))
    from .clusters import write_clusters
    write_clusters(root, git_url, branch, every, cluster_kit_files(root))
    return namespaces


class _BlockDumper(yaml.SafeDumper):
    """YAML with multi-line strings as literal blocks (|), so the patches in a kustomization read as YAML."""


def _block_str(dumper, s: str):
    return dumper.represent_scalar("tag:yaml.org,2002:str", s, style="|" if "\n" in s else None)


_BlockDumper.add_representer(str, _block_str)


def readable_yaml(doc) -> str:
    return yaml.dump(doc, Dumper=_BlockDumper, sort_keys=False, default_flow_style=False, width=120, allow_unicode=True)


def readable_patches(x):
    """kustomize patches with every `patch` that is JSON (a JSON 6902 list, a strategic merge object), also the
    ones nested in another patch's values, written as YAML text: kustomize reads both the same."""
    if isinstance(x, list):
        return [readable_patches(v) for v in x]
    if not isinstance(x, dict):
        return x
    out = {}
    for k, v in x.items():
        if k == "patch" and isinstance(v, str):
            try:
                parsed = json.loads(v)
            except ValueError:
                parsed = None
            out[k] = readable_yaml(readable_patches(parsed)) if isinstance(parsed, (list, dict)) else v
        else:
            out[k] = readable_patches(v)
    return out


def sandbox_credentials(namespace: str, name: str, labels: dict) -> list[dict]:
    """The read-only Git credential of the root sync, as an ExternalSecret from the secret store (remote
    key `<namespace>--cz-git`), with the namespace's store reader and its access."""
    from . import eso
    remote = eso.remote_key(namespace, eso.GIT)
    es = eso.external_secret(f"{name}-git", namespace, remote, labels=labels, set_namespace=True,
                             comment=f"read-only token of the output repository (username + password), "
                                     f"remote key {remote} in the secret store")
    es.pop("_comment")
    return eso.store_access(namespace, [remote], labels) + \
        [eso.reader_service_account(namespace, labels, set_namespace=True), es]


def sandbox_readme(git_url: str, branch: str, apps, idp_url: str = "", debug=()) -> str:
    rows = "\n".join(f"| `{doc.get('app')}`{' (debug mode)' if doc.get('app') in debug else ''} | "
                     f"[{rel}]({rel.replace(' ', '%20')}/) | "
                     f"{', '.join(c['component'] for c in doc.get('components', []))} |" for rel, _, doc in apps)
    debug_text = ("" if not debug else
                  "\nIn **debug mode** (an administrator turned it on: Admin → Applications → Sandbox) an application's "
                  "pods do not start\nthe application: they run `sleep` with a shell at `/cz-debug/shell` and the "
                  "application's start command as\n`/cz-debug/start`. Only this folder's patches say so; the "
                  "application's own folder is as always.\n")
    if idp_url:
        idp_text = (f"\nThe components that sign users in with OpenID Connect, SAML 2.0 or WS-Federation are registered at\n"
                    f"the sandbox identity provider (WSO2 Identity Server) at {idp_url}/. Flux applies `{SANDBOX}/idp`\n"
                    f"with the apps. Clients, test users and passwords: `{SANDBOX}/idp/README.md` (docs/sandbox-idp.md).\n")
    else:
        idp_text = ("\nNo component signs users in with OpenID Connect, SAML 2.0 or WS-Federation, or no sandbox domain\n"
                    "was set (`--ingress-domain`), so no identity provider is deployed.\n")
    return f"""# Sandbox deployment

Every app in this repository that has components rated **A** (container-ready, built,
run and passed the security gate), deployed with Flux. Generated by
`containerizer org`; do not edit, the next run rewrites this folder.

| Namespace | Folder | Components |
| --- | --- | --- |
{rows}
{debug_text}
Credentials come from External Secrets Operator: nothing in this repository is a Secret. Install ESO
and a `ClusterSecretStore` named `app-secrets` first (`clusters/<cluster>/platform/secret-store.yaml`;
docs/external-secrets.md shows Vault, Azure Key Vault and AWS Secrets Manager). Then put the read-only
token of this repository in the store as `username` + `password` under these remote keys:

| Remote key | For |
| --- | --- |
| `flux-system--cz-git` | Flux: the root `GitRepository` |
| `<namespace>--cz-git`, for every line of `namespaces.txt` | Flux: each app's own `GitRepository` |

With the default kubernetes provider the store reads Secrets in namespace `containerizer-secrets`, so:

```sh
kubectl -n containerizer-secrets create secret generic flux-system--cz-git \\
  --from-literal=username=git --from-literal=password=<read-only token>
```

The containerizer appliance does this by itself from `sandbox.env`.

## Flux

```sh
kubectl apply -f {SANDBOX}/flux/bootstrap.yaml
```

The root Kustomization applies each app's `gitops/flux/tenant.yaml` (namespace with Pod Security
"restricted", ServiceAccount, namespace-only RoleBinding) and `gitops/flux/git/sync.yaml`. Image
automation (`gitops/flux/git/image-automation.yaml`) is left out: it needs a write key. The tenant also
lets the app's namespace read its own keys from the store.

`flux/apps/kustomization.yaml` lists each app's `gitops/sandbox/`, whose patch makes the app's Kustomization wait for its Deployments, StatefulSets and
the ExternalSecrets of Secrets a pod cannot start without (`wait: false` with `healthChecks`), not for the
ExternalSecrets of the components' own settings: their references are optional and the sandbox's secret
store usually has no values for them. Outside the sandbox `gitops/flux/git/sync.yaml` keeps `wait: true`.

## Identity provider
{idp_text}
## Health read-back

`containerizer org --verify-sandbox` (or `containerizer sandbox verify` on a checkout of this repository)
waits until Flux has synced the commit, reads back rollout, readiness, restarts and Warning
events of every component and writes `{SANDBOX}/HEALTH.md` and `{SANDBOX}/health.json`. It only reads the
cluster, as ServiceAccount `containerizer-verifier` with the Roles in `verify-rbac.yaml`:

```sh
kubectl apply -f {SANDBOX}/verify-rbac.yaml        # after the namespaces exist; again when apps are added
kubectl -n containerizer-verify create token containerizer-verifier --duration=1h   # short-lived token
```

## Cluster prerequisites

- Pulling images: if the registry is private, the run's `--image-pull-secret` is an ExternalSecret in each
  app; put a `.dockerconfigjson` with a read-only registry credential in the store as `<namespace>--cz-registry`,
  or give the nodes registry credentials.
- Secrets: the apps read them through External Secrets from the `ClusterSecretStore` `app-secrets`
  (remote keys `<namespace>--<component>`), see each app's `HARDENING.md`.
- Signed images: `clusters/<cluster>/platform/verify-images.yaml` (Kyverno) only admits images signed with your
  cosign key; images were signed only if the run had `--cosign-key`.
"""


def org_index(root: Path, org_dir: Path, results: list[dict], run: dict) -> None:
    """<Organization>/README.md and org-run.json: every repository and what happened to it."""
    index = org_dir / "org-run.json"
    prev = {}
    if index.exists():
        try:
            prev = {(r["project"], r["repo"]): r for r in json.loads(index.read_text()).get("repositories", [])}
        except (ValueError, KeyError):
            prev = {}
    for r in results:
        prev[(r["project"], r["repo"])] = r
    repos = sorted(prev.values(), key=lambda r: (r["project"].lower(), r["repo"].lower()))
    org_dir.mkdir(parents=True, exist_ok=True)
    index.write_text(json.dumps({"run": run, "repositories": repos}, indent=2, default=str) + "\n")
    count = {}
    for r in repos:
        count[r["status"]] = count.get(r["status"], 0) + 1
    lines = [f"# {run['org']} ({run['provider']})", "",
             f"Last run {run['started']} with tag `{run['tag']}`, images in `{run['registry']}`. "
             "Only components rated A are deployed.", "",
             " · ".join(f"{k}: {v}" for k, v in sorted(count.items())), "",
             "| Project | Repository | Status | Rating | Components deployed | Not deployed |",
             "| --- | --- | --- | --- | --- | --- |"]
    for r in repos:
        comps = ", ".join(f"`{c['component']}`" for c in r.get("components", []))
        exc = "; ".join(f"{e['component']}: {e['reason']}" for e in r.get("excluded", []))
        repo = f"[{r['repo']}]({r['web_url']})" if r.get("web_url") else r["repo"]
        status = f"[{r['status']}]({r['path'].split('/', 1)[1].replace(' ', '%20')}/)" if r.get("path") and \
            r["status"] == "deployed" else r["status"]
        reason = f" ({r['reason']})" if r.get("reason") else ""
        lines.append(f"| {r['project']} | {repo} | {status}{reason} | {r.get('rating', '')} | {comps} | "
                     f"{exc.replace('|', '/')} |")
    (org_dir / "README.md").write_text("\n".join(lines) + "\n")


# What git says when the output repository's server refused the write token (git then asks for a user name, which
# is turned off) and when it failed for a while (an outage, a dropped connection): the first is said plainly and not
# tried again, the second is tried again after a pause.
AUTH_FAILED_RE = re.compile(r"could not read Username|Authentication failed|HTTP 401|HTTP 403|"
                            r"Write access to repository not granted|Permission to \S+ denied|returned error: 40[13]", re.I)
TRANSIENT_RE = re.compile(r"Internal Server Error|HTTP 50[0234]|returned error: 50[0234]|\b50[0234] (?:Bad Gateway|"
                          r"Service Unavailable|Gateway Time-?out)|remote rejected\].*\((?:failure|Internal Server Error)\)|"
                          r"Connection (?:reset|refused|timed out)|Could not resolve host|early EOF|RPC failed|"
                          r"unexpected disconnect|Operation timed out", re.I)
OUTPUT_RETRY_PAUSES = (10, 30, 90)          # seconds before the 2nd, 3rd and 4th try


def output_git_error(url: str, e: SourceError) -> SourceError:
    """A git error of the output repository, with a token the server refused said plainly."""
    if AUTH_FAILED_RE.search(str(e)):
        host = re.sub(r"^https?://", "", url).split("/", 1)[0]
        return SourceError(f"{host} refused the write token for {url}: it is expired, revoked, or has no write access "
                           f"to this repository (Admin → Source control). git: {str(e)[-300:]}")
    return e


PUSH_ATTEMPTS = 6
REJECTED_RE = re.compile(r"\[rejected\]|non-fast-forward|fetch first|stale info|failed to push some refs|"
                         r"cannot lock ref|incorrect old value", re.I)
_PUSH_LOCKS: dict[str, threading.Lock] = {}
_PUSH_LOCKS_GUARD = threading.Lock()


def _push_lock(key: str) -> threading.Lock:
    """One push at a time to an output repository's branch from this process (runs side by side: worker.py)."""
    with _PUSH_LOCKS_GUARD:
        return _PUSH_LOCKS.setdefault(key, threading.Lock())


def _retry(url: str, what, sleep=None, before_retry=None):
    """Run `what()`; after a transient failure (an outage, a dropped connection: TRANSIENT_RE) wait and try again
    (OUTPUT_RETRY_PAUSES), calling `before_retry()` first. A refused token or another error is raised at once."""
    import time
    sleep = sleep or time.sleep
    for i in range(len(OUTPUT_RETRY_PAUSES) + 1):
        try:
            return what()
        except SourceError as e:
            if AUTH_FAILED_RE.search(str(e)) or not TRANSIENT_RE.search(str(e)) or i == len(OUTPUT_RETRY_PAUSES):
                raise output_git_error(url, e) from None
            print(f"output repository: {REDACT(str(e))[-200:]}; trying again in {OUTPUT_RETRY_PAUSES[i]}s",
                  file=sys.stderr)
            sleep(OUTPUT_RETRY_PAUSES[i])
            if before_retry:
                before_retry()


class Output:
    """The output Git repository: cloned with its own write token (never the organization's read-only
    token; the header is scoped to this repository's URL) or a local folder."""

    def __init__(self, o: OrgOptions, work: Path):
        self.o = o
        self.header = ""
        self.push = o.push
        self.refresh = None             # rewrites the files every run regenerates, after another run's push (commit)
        if o.output_repo:
            self.url = strip_userinfo(o.output_repo)
            tok = o.output_token if o.output_token is not None else read_token("", o.output_token_env)
            if tok:
                import base64
                REDACT.add(tok, o.output_username)
                self.header = "Authorization: Basic " + base64.b64encode(f"{o.output_username}:{tok}".encode()).decode()
            self.root = work / "output"
            if self.root.exists():
                shutil.rmtree(self.root)
            def fresh():
                shutil.rmtree(self.root, ignore_errors=True)
            try:
                _retry(self.url, lambda: clone(self.url, self.root, o.output_branch, self.header), before_retry=fresh)
            except SourceError as e:
                if "not found in upstream" not in str(e) and "Remote branch" not in str(e):
                    raise
                fresh()                                           # new branch in an existing (maybe empty) repo
                _retry(self.url, lambda: clone(self.url, self.root, "", self.header), before_retry=fresh)
                git(["checkout", "-B", o.output_branch], cwd=self.root)
            self.git = True
        else:
            self.root = Path(o.output_dir or "containerizer-org").resolve()
            self.root.mkdir(parents=True, exist_ok=True)
            self.git = (self.root / ".git").exists()
            remote = git(["remote", "get-url", "origin"], cwd=self.root, check=False).strip() if self.git else ""
            self.url = strip_userinfo(remote) if remote else "https://git.example.com/platform/sandbox-deployments.git"
            self.push = self.push and bool(remote)

    def commit(self, message: str) -> bool:
        """Commit everything and push it. Runs of other organization scans may push to the same repository at the same
        time (the worker runs an administrator's runs side by side; other workers too): on this worker they push one at
        a time, and when the remote branch moved on (another run pushed), this commit goes on top of theirs (this
        commit's version wins in a file both changed), the files every run regenerates are rewritten from the combined
        tree (`refresh`: the sandbox index), and the push is tried again."""
        if not self.git:
            return False
        with _push_lock(f"{self.url}#{self.o.output_branch}") if self.push else contextlib.nullcontext():
            git(["add", "-A"], cwd=self.root)
            if not git(["status", "--porcelain"], cwd=self.root).strip():
                return False
            git([*self._who(), "commit", "-q", "-m", message], cwd=self.root)
            self._message = message
            if self.push:
                def push():
                    git(["push", "-q", "origin", f"HEAD:{self.o.output_branch}"], cwd=self.root, url=self.url,
                        header=self.header)
                for attempt in range(PUSH_ATTEMPTS):
                    try:
                        _retry(self.url, push)
                        break
                    except SourceError as e:
                        if attempt == PUSH_ATTEMPTS - 1 or AUTH_FAILED_RE.search(str(e)) \
                                or "refused the write token" in str(e) or not REJECTED_RE.search(str(e)):
                            raise
                        if attempt:                     # not in step with the other run
                            import random
                            import time
                            time.sleep(random.uniform(0.2, 1.0) * attempt)
                        self._integrate()
                # the sandbox's Flux reconciles now instead of at its next poll (fluxhook.py; a no-op off the appliance)
                from .fluxhook import notify
                notify(message.splitlines()[0] if message else "")
        return True

    def _who(self) -> list[str]:
        name = os.environ.get("GIT_AUTHOR_NAME") or GIT_USER[0]
        email = os.environ.get("GIT_AUTHOR_EMAIL") or GIT_USER[1]
        return ["-c", f"user.name={name}", "-c", f"user.email={email}"]

    def _integrate(self) -> None:
        """This clone's commits on top of the remote branch: a rebase, this side winning in a file both changed
        (-X theirs: the commit being replayed), else a merge the same way; then `refresh` the files every run
        regenerates (the sandbox index lists the other run's apps too) and fold them into the last commit."""
        _retry(self.url, lambda: git(["fetch", "-q", "--depth", "50", "origin", self.o.output_branch], cwd=self.root,
                                     url=self.url, header=self.header))
        git([*self._who(), "rebase", "-q", "-X", "theirs", "FETCH_HEAD"], cwd=self.root, check=False)
        if (self.root / ".git" / "rebase-merge").exists() or (self.root / ".git" / "rebase-apply").exists():
            git(["rebase", "--abort"], cwd=self.root, check=False)
            try:
                git([*self._who(), "merge", "-q", "--no-edit", "-X", "theirs", "FETCH_HEAD"], cwd=self.root)
            except SourceError:
                # left by -X: a file one side deleted and the other changed. The changed one is kept (a file every
                # run regenerates is rewritten by `refresh` below, after the merge)
                left = git(["diff", "--name-only", "--diff-filter=U"], cwd=self.root).split()
                if not left or git(["ls-files", "-u", "--", *left], cwd=self.root).count("\n") > 2 * len(left) \
                        or any(not (self.root / f).exists() for f in left):
                    git(["merge", "--abort"], cwd=self.root, check=False)
                    raise
                git(["add", "--", *left], cwd=self.root)
                git([*self._who(), "commit", "-q", "--no-edit"], cwd=self.root)
        # the rebase drops this commit when the other run pushed the same changes: HEAD is then theirs, never amended
        ours = git(["rev-parse", "HEAD"], cwd=self.root).strip() != git(["rev-parse", "FETCH_HEAD"], cwd=self.root).strip()
        refresh = getattr(self, "refresh", None)
        if refresh:
            refresh()
            git(["add", "-A"], cwd=self.root)
            if git(["status", "--porcelain"], cwd=self.root).strip():
                if ours:
                    git([*self._who(), "commit", "-q", "--amend", "--no-edit", "--allow-empty"], cwd=self.root)
                else:
                    git([*self._who(), "commit", "-q", "-m", getattr(self, "_message", "") or "containerizer"],
                        cwd=self.root)
                    ours = True
        # a commit (not a merge) left with no change of its own: dropped, nothing to push
        if ours and len(git(["rev-list", "--parents", "-n", "1", "HEAD"], cwd=self.root).split()) == 2 and \
                git(["rev-parse", "HEAD^{tree}"], cwd=self.root).strip() == \
                git(["rev-parse", "HEAD^^{tree}"], cwd=self.root).strip():
            git(["reset", "-q", "--soft", "HEAD^"], cwd=self.root)


# --------------------------------------------------------------------------- one repository

def _clean_generated(d: Path) -> None:
    for f in list(d.rglob("*.log")):
        f.unlink()


def host_allowed(url: str, allowed) -> bool:
    """`allowed` is None (no restriction) or a set of host names, `*.example.com` for subdomains."""
    if allowed is None:
        return True
    import urllib.parse
    host = (urllib.parse.urlsplit(url if "://" in url else "https://" + url).hostname or "").lower()
    return bool(host) and any(host == h or (h.startswith("*.") and host.endswith(h[1:])) for h in allowed)


NO_CODE_STATUS = ("skipped-no-code", "skipped-unsupported", "skipped-no-app")


def no_code_reason(src: Path) -> tuple[str, str]:
    """(status, reason) when a repository has nothing the tool can containerize, ("", "") when it has:
    skipped-no-code: no source code at all (documentation, configuration, pipelines, SQL or shell scripts);
    skipped-unsupported: source code, but no project the tool can build (a language it does not handle,
    or loose files without a project file); skipped-no-app: projects, but only libraries, tests and tools."""
    from .assess import assess
    from .scan import scan
    repo = scan(src)
    if not repo.projects:
        s = code_summary(src)
        n = s["files"]
        if not n:
            return "skipped-no-code", "no files on the default branch"
        files = f"{n} file{'s' if n != 1 else ''} ({', '.join(f'{x} {c}' for x, c in s['top'])})"
        if s["languages"]:
            langs = ", ".join(f"{lang} ({c} file{'s' if c != 1 else ''})" for lang, c in s["languages"][:3])
            return ("skipped-unsupported", f"{langs}, but no project the tool can build (.NET project, package.json, "
                    f"requirements.txt or pyproject.toml, pom.xml or build.gradle, go.mod); {files}")
        return "skipped-no-code", f"{files}, no source code"
    a = assess(src, repo=repo)
    if not a.components:
        kinds = sorted({c.role for c in a.libraries + a.tests} or {p.kind_hint for p in repo.projects})
        n = len(repo.projects)
        return "skipped-no-app", f"only {', '.join(kinds)}: {n} project{'s' if n != 1 else ''}, nothing that runs on its own"
    return "", ""


def repo_label(r: SourceRepo) -> str:
    return r.name if r.project in ("", NO_PROJECT) else f"{r.project}/{r.name}"


# --------------------------------------------------------------------------- repositories with several applications

SPLIT_RE = re.compile(r"(?!/)(?!.*(^|/)\.\.?(/|$))[\w .\-/*?\[\]]{1,200}")
SPLIT_MAX = 200
# what makes a folder an application of its own: a solution, or a top-level Node, Java, Go or Python project
APP_MARKERS = ("*.sln", "*.slnx", "package.json", "pom.xml", "build.gradle", "build.gradle.kts", "go.mod", "pyproject.toml")
SKIP_DIRS = {".git", "node_modules", "bin", "obj", "target", "dist", "build", "vendor", "packages", ".vs", ".idea"}


FILES_PATH_RE = re.compile(r"/[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*")
# folders a mount must not hide: the system's, the app's own (/app) and its home
FILES_PATH_DENY = {"/app", "/bin", "/boot", "/dev", "/etc", "/home", "/home/app", "/lib", "/lib64", "/opt", "/proc",
                   "/root", "/run", "/sbin", "/srv", "/sys", "/tmp", "/usr", "/var"}


def valid_files_path(path: str) -> bool:
    """Where a repository's components mount their files (OrgRepository.SecretFilesPath): an absolute folder, at most
    200 characters, no `..`, not a folder of the system or of the app itself (/app/certs is fine, /app is not)."""
    return (bool(path) and len(path) <= 200 and bool(FILES_PATH_RE.fullmatch(path)) and ".." not in path.split("/")
            and path.rstrip("/") not in FILES_PATH_DENY)


def split_patterns(pattern: str) -> tuple[list[str], list[str]]:
    """(the patterns folders are taken from, the ones they are left out by) of a folder pattern: several patterns
    are separated by commas, and one that starts with `!` leaves its folders out (`apps/*, tools/*, !apps/shared`)."""
    parts = [p.strip().strip("/") for p in (pattern or "").split(",")]
    return [p for p in parts if p and not p.startswith("!")], [p[1:].strip().strip("/") for p in parts if p.startswith("!")]


def valid_split(pattern: str) -> bool:
    """Folder patterns relative to the repository (split_patterns): no absolute paths, no `..`, at most 200
    characters in all, and at least one that takes folders in."""
    raw = [p.strip().removeprefix("!").strip() for p in (pattern or "").split(",")]
    if not pattern or len(pattern) > 200 or any(not p or p.startswith("/") for p in raw):
        return False
    take, leave = split_patterns(pattern)
    return bool(take) and all(bool(SPLIT_RE.fullmatch(p)) and not p.startswith("/") for p in take + leave)


def split_folders(src: Path, pattern: str) -> list[str]:
    """The folders (relative, posix) the pattern matches in the clone (split_patterns: several patterns, and ones
    that leave folders out): real folders inside it, not symlinks or hidden ones, each once, at most SPLIT_MAX."""
    if not valid_split(pattern):
        return []
    root = src.resolve()
    take, leave = split_patterns(pattern)
    out = {d for p in leave for d in src.glob(p)}
    found = []
    for d in sorted({d for p in take for d in src.glob(p)} - out):
        rel = d.relative_to(src)
        if not d.is_dir() or d.is_symlink() or any(p.startswith(".") for p in rel.parts) or rel.parts == ():
            continue
        try:
            d.resolve().relative_to(root)
        except ValueError:
            continue
        found.append(rel.as_posix())
        if len(found) >= SPLIT_MAX:
            break
    return found


def folder_segments(folders: list[str]) -> dict[str, str]:
    """folder -> the name of its output folder suffix and application: its last part, or the whole path when two
    folders share the last part."""
    leaf = {f: f.rsplit("/", 1)[-1] for f in folders}
    dup = {n for n in leaf.values() if list(leaf.values()).count(n) > 1}
    return {f: segment(f if leaf[f] in dup else leaf[f]) for f in folders}


def split_app_name(app: str, seg: str) -> str:
    """The application (namespace) of one folder of a split repository: <app>-<folder>, at most 63 characters."""
    from .generate import reserved_namespace
    base = re.sub(r"-{2,}", "-", _dns(f"{app}-{seg}")) or app
    if reserved_namespace(base):            # repository flux, folder system: not flux-system
        base = f"app-{base}"
    if len(base) > 63:
        h = hashlib.sha1(f"{app}/{seg}".encode()).hexdigest()[:8]
        base = f"{base[:54].rstrip('-')}-{h}"
    return base


def split_dirs(root: Path, rel: str) -> list[Path]:
    """The <repo>@<folder> folders of a repository split into applications, in the output repository."""
    base = root / rel
    if not base.parent.is_dir():
        return []
    return sorted(d for d in base.parent.iterdir() if d.name.startswith(base.name + "@") and d.is_dir())


def repo_dirs(root: Path, rel: str) -> list[Path]:
    """All of a repository's folders in the output repository: <repo> (whole) and <repo>@<folder> (split). The stubs
    of applications moved to their own output repository (appoutput.py) are not among them: a scan never removes
    or replaces them."""
    base = root / rel
    return [d for d in ([base] if base.exists() else []) + split_dirs(root, rel) if not moved_to(d)]


def suggest_split(src: Path, limit: int = 20000) -> dict:
    """A whole repository that looks like several applications: folders at the same level that each hold their
    own application root (a solution, or a top-level package.json, pom.xml, ...), at least 3 of them and nearly
    every root in the repository. {"pattern": "apps/*", "count": 12} or {} (one application). A hint only: the
    administrator sets the pattern."""
    roots: list[tuple[str, ...]] = []
    seen = 0
    for dirpath, dirnames, filenames in os.walk(src):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        seen += 1
        if seen > limit:
            break
        rel = Path(dirpath).relative_to(src).parts
        if any(fnmatch.fnmatch(f, m) for f in filenames for m in APP_MARKERS):
            if not any(rel[:len(x)] == x for x in roots):      # under another root: part of that application
                roots.append(rel)
    if len(roots) < 3:
        return {}
    best = {}
    for depth in (1, 2, 3):
        groups: dict[tuple, set] = {}
        for x in roots:
            if len(x) >= depth:
                groups.setdefault(x[:depth - 1], set()).add(x[depth - 1])
        for prefix, leaves in groups.items():
            covered = sum(1 for x in roots if len(x) >= depth and x[:depth - 1] == prefix)
            if len(leaves) >= 3 and covered >= 0.8 * len(roots) and len(leaves) > best.get("count", 0):
                best = {"pattern": "/".join((*prefix, "*")), "count": len(leaves)}
        if best:
            break
    return best


def merge_lab_services(reports: list) -> dict:
    """The lab services of a repository split into applications: what any of them needs, was given or went
    without (Admin -> Lab services lists the applications that need a service that is off; each application's
    own report stays in LastDetail apps[].lab_services)."""
    needed: dict[str, set] = {}
    provided, missing = set(), set()
    for r in reports:
        r = r or {}
        for svc, comps in (r.get("needed") or {}).items():
            needed.setdefault(svc, set()).update(comps or [])
        provided.update(r.get("provided") or [])
        missing.update(r.get("missing") or [])
    if not (needed or provided or missing):
        return {}
    return {"needed": {k: sorted(v) for k, v in sorted(needed.items())}, "provided": sorted(provided),
            "missing": sorted(missing)}


def combine_split(res: RepoResult, subs: list, pattern: str) -> RepoResult:
    """The repository's result from its applications: deployed when one is, the best rating, every component."""
    order = "ABCDE"
    res.apps = [{"folder": f, "app": s.app, "status": s.status, "reason": s.reason, "rating": s.rating,
                 "path": s.path, "source_key": s.source_key, "components": [c["component"] for c in s.components],
                 "lab_services": s.lab_services or {}}
                for f, s in subs]
    res.lab_services = merge_lab_services([s.lab_services for _, s in subs])
    res.components = [{**c, "application": f} for f, s in subs for c in s.components]
    res.excluded = [{**x, "component": f"{f}: {x.get('component', '')}"} for f, s in subs for x in s.excluded]
    statuses = [s.status for _, s in subs]
    n = {k: sum(1 for x in statuses if x == k) for k in ("deployed", "no-a-components", "error")}
    skipped = sum(1 for x in statuses if x.startswith("skipped-"))
    off = statuses.count("disabled")                # folders an administrator disabled (disabledparts.py)
    used = [x for x in statuses if x != "disabled"]
    if n["deployed"]:
        res.status = "deployed"
    elif n["no-a-components"]:
        res.status = "no-a-components"
    elif (only := [x for x in statuses if x in ("moved", SANDBOX_OFF)]) and not n["error"]:
        res.status = only[0]                    # assessed only: moved to its own repository, or its sandbox off
    elif skipped and not n["error"]:
        res.status = used[0] if len(set(used)) == 1 else "skipped-no-app"
    elif off and not used:
        res.status = "disabled"
    else:
        res.status = "error"
    rated = [s.rating for _, s in subs if s.rating in order]
    res.rating = min(rated, key=order.index) if rated else ""
    res.reason = (f"{len(subs)} applications ({pattern}): {n['deployed']} deployed, {n['no-a-components']} not rated A, "
                  f"{skipped} skipped, {n['error']} failed" + (f", {off} not in use" if off else ""))
    res.path = ""
    return res


def process_repo(r: SourceRepo, prov, o: OrgOptions, app: str, out: Output, work: Path, reg: Registry | None,
                 tag: str, cutoff: datetime | None, rules_reset, admin: str | None = None,
                 split: str | None = None) -> RepoResult:
    """One repository (_process_repo), with the LLM calls made for it tagged with its name and summed up
    in RepoResult.llm_usage."""
    from .ai import LISTENERS, usage_scope, usage_summary
    used: list[dict] = []
    LISTENERS.append(used.append)
    try:
        with usage_scope(repo=repo_label(r)):
            res = _process_repo(r, prov, o, app, out, work, reg, tag, cutoff, rules_reset, admin, split)
    finally:
        LISTENERS.remove(used.append)
    res.llm_usage = usage_summary(used) if used else {}
    return res


def _process_repo(r: SourceRepo, prov, o: OrgOptions, app: str, out: Output, work: Path, reg: Registry | None,
                  tag: str, cutoff: datetime | None, rules_reset, admin: str | None = None,
                  split: str | None = None) -> RepoResult:
    """One repository. `admin` is an administrator's decision from the worker's repository list:
    "disabled" (never processed, stops deploying), "project-disabled" (the same, for every repository
    of a project an administrator disabled), "enabled" (processed even when an automatic skip
    applies: stale, fork, Dockerfile, no application code) or None (automatic). An enabled repository
    with a Dockerfile and a deployment descriptor (Swarm, Compose, Nomad, Azure Container Apps, ECS) is
    moved from that platform to Kubernetes (replatform.py) instead of being containerized again.

    `split` (OrgRepository.SplitPath): a folder pattern; each folder it matches is assessed and deployed as its own
    application (<app>-<folder>, output folder <repo>@<folder>), and the repository's result sums them up."""
    from .analyze import analyze_app
    from .generate import generate_app, k8s_name, app_ns
    from .gitops import GitOpsOptions

    org_seg, proj_seg, repo_seg = segment(o.org), segment(r.project), segment(r.name)
    rel = f"{org_seg}/{proj_seg}/{repo_seg}"
    dest = out.root / rel
    res = RepoResult(provider=r.provider, org=o.org, project=r.project, repo=r.name, status="error",
                     web_url=r.web_url, clone_url=r.clone_url, branch=r.default_branch, app=app,
                     processed_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    hooks = o.hooks
    parts = (o.disabled_parts or {}).get(r.key) or {}

    def stop(status: str, reason: str) -> RepoResult:
        res.status, res.reason = status, reason
        if not o.dry_run:                                          # it no longer qualifies: stop deploying it
            for d in repo_dirs(out.root, rel):
                shutil.rmtree(d)
        return res

    def skip(status: str, reason: str) -> RepoResult | None:
        """An automatic skip; None when an administrator enabled the repository anyway."""
        if admin == "enabled":
            res.overridden.append({"status": status, "reason": reason})
            return None
        return stop(status, reason)

    def assess_tree(path: Path, name: str, trel: str, tdest: Path, tres: RepoResult, rename: bool) -> RepoResult:
        """assess_one, with its LLM calls tagged with the application (its SourceKey: llmusage.py)."""
        from .ai import usage_scope
        from .sqlstore import source_info
        from .disabledparts import components_of, leaving_out
        info = source_info(path, name)
        folder = path.relative_to(src).as_posix()
        with usage_scope(source_key=info["key"]), leaving_out(components_of(parts, folder)):
            return assess_one(path, name, trel, tdest, tres, rename)

    def assess_one(path: Path, name: str, trel: str, tdest: Path, tres: RepoResult, rename: bool) -> RepoResult:
        """One application: the whole repository, or one folder of a split repository (rename: its name is
        <app>-<folder>, not the folder's own)."""
        def tstop(status: str, reason: str) -> RepoResult:
            tres.status, tres.reason = status, reason
            if tdest.exists() and not moved_to(tdest):          # it no longer qualifies: stop deploying it
                shutil.rmtree(tdest)
            return tres

        def tskip(status: str, reason: str) -> RepoResult | None:
            if admin == "enabled":
                tres.overridden.append({"status": status, "reason": reason})
                return None
            return tstop(status, reason)

        dockerfiles = existing_dockerfiles(path)
        if dockerfiles and f"{r.project}/{r.name}" in (o.ignore_dockerfiles or ()):
            # Admin -> Repositories: its Dockerfiles are for development tools; the application is assessed and
            # its Dockerfiles generated as in a repository without them
            print(f"{name}: ignoring the repository's Dockerfiles ({', '.join(dockerfiles[:3])}): an administrator's "
                  "setting", flush=True)
            dockerfiles = []
        if dockerfiles and not o.migrate_containerized and (x := tskip("skipped-dockerfile", "found " + ", ".join(dockerfiles[:3])
                                      + (" ..." if len(dockerfiles) > 3 else ""))):
            return x
        from .sandbox_https import configured_domain, normalize_domain
        domain = normalize_domain(o.ingress_domain) if o.ingress_domain else configured_domain()
        gitops = GitOpsOptions(git_url=out.url, branch=o.output_branch, path=trel, verify_commits=o.verify_commits,
                               image_pull_secret=o.image_pull_secret or "", ingress_domain=domain,
                               sandbox_idp=o.sandbox_idp)
        if dockerfiles:
            # already containerized and enabled by an administrator: move it from its current platform
            from .replatform import migrate_repo
            from .sqlstore import source_info
            tres.source_key = source_info(path, name)["key"]
            if m := moved_to(tdest):
                return moved_result(tres, m)
            if sandbox_off(o, tres.source_key):
                return sandbox_off_result(tres, tdest)
            mo = o
            if not o.llm_heavy and heavy_for(o, tres.source_key):
                mo = dataclasses.replace(o, llm_heavy=True)    # an administrator's LLM-heavy window for this app
                print(f"{name}: LLM-heavy mode on (an administrator's LLM-heavy window)", flush=True)
            progress.step(progress.REPLATFORM)
            mres = migrate_repo(path, mo, tres, name, trel, tdest, work / "gen" / name, reg, tag, gitops,
                                existing_dockerfiles(path, limit=200))
            if mres is not None:
                if mres.status == "deployed":
                    (tdest / "containerizer.json").write_text(json.dumps(mres.to_dict(), indent=2, default=str) + "\n")
                if mres.status in ("deployed", "no-a-components") and (mres.components or mres.excluded) \
                        and (o.sql or os.environ.get("CONTAINERIZER_SQL")):
                    # on the results pages like any other application (its sandbox checks attach to it)
                    from .replatform import assessment
                    from .sqlstore import connect, store_assessment
                    conn = connect(o.sql)
                    try:
                        store_assessment(conn, assessment(mres), {**source_info(path, name), "key": tres.source_key})
                    finally:
                        conn.close()
                return mres
        if o.skip_no_code:
            progress.step(progress.CODE)
            rules_reset()
            status, why = no_code_reason(path)
            if status and (x := tskip(status, why)):
                return x
        scratch = work / "analyze"
        if scratch.exists():
            shutil.rmtree(scratch)
        rules_reset()
        queue = o.review_queue.for_repo(r.project, r.name, repo_label(r)) if o.ai and o.review_queue is not None else None
        a = analyze_app(path, scratch, ai=o.ai, model=o.model, verify=o.verify, registry=o.registry, pin=o.pin,
                        timeout=o.timeout, gitops=gitops, sql=o.sql, review_queue=queue)
        if rename:
            a.repo.name = name                                 # namespace, images and results: <app>-<folder>
        tres.rating = a.rating
        from .sqlstore import source_info
        tres.source_key = source_info(path, a.name)["key"]
        assessment_id = None
        if o.sql or os.environ.get("CONTAINERIZER_SQL"):
            from .sqlstore import store_results
            assessment_id = store_results(o.sql, [a], [path])[0]
        return deploy_app(a, path, trel, o, out, reg, tag, gitops, tres, work, name, assessment_id=assessment_id)

    if o.output_repo and same_repo(r.clone_url, o.output_repo):
        # the generated files live here: never scanned, and its write token is never used for scanning
        return stop("skipped-output", "the output repository of this scan (generated files)")
    if not in_org(r.clone_url, o.provider, o.org, o.api_url):
        res.reason = (f"clone URL {strip_userinfo(r.clone_url)} is outside the organization {o.org}: "
                      "the organization's token is not sent with it")
        return res
    if admin == "disabled":
        return stop("disabled", "disabled by an administrator")
    if admin == "project-disabled":
        return stop("disabled", f"project {r.project} disabled by an administrator")
    if r.archived:
        return stop("skipped-archived", "archived or disabled")
    if r.empty:
        return stop("skipped-empty", "empty repository")
    if o.skip_forks and r.fork and (x := skip("skipped-fork", "forked from another repository")):
        return x
    if cutoff and r.last_activity and r.last_activity < cutoff:
        # the provider's activity date covers every push, so the default branch is at least as old
        if x := skip("skipped-stale", f"no update since {r.last_activity:%Y-%m-%d}"):
            return x
    elif cutoff and not r.last_activity:
        try:
            lc = prov.last_commit(r)
        except SourceError:
            lc = None
        if lc and lc < cutoff:
            res.last_commit = lc.isoformat()
            if x := skip("skipped-stale", f"last commit {lc:%Y-%m-%d}"):
                return x
    if o.dry_run:
        res.status, res.reason = "would-process", ""
        return res
    if not host_allowed(r.clone_url, o.allowed_hosts):
        res.reason = f"clone URL host is not in the worker's allowed hosts (CONTAINERIZER_WORKER_HOSTS): {r.clone_url}"
        return res

    cached = bool(o.cache_dir)
    src = Path(o.cache_dir) / app if cached else work / "src" / app
    if not cached and src.exists():
        shutil.rmtree(src)
    src.parent.mkdir(parents=True, exist_ok=True)
    import time as _time
    t0 = _time.monotonic()
    op = "pull" if cached and (src / ".git").is_dir() else "clone"
    progress.step(progress.PULL if op == "pull" else progress.CLONE)
    try:
        if cached:
            op = "pull" if update_clone(r.clone_url, src, r.default_branch, prov.git_header()) == "pulled" else "clone"
        else:
            clone(r.clone_url, src, r.default_branch, prov.git_header())
    except SourceError as e:
        if hooks and hasattr(hooks, "git"):
            hooks.git(op, _time.monotonic() - t0, False)
        res.reason = str(e)
        if (why := no_access(str(e))) is not None:
            # listed, but its content is closed to the scan's token (a project's or repository's own permissions):
            # an automatic skip, hidden; every scan tries again, so it comes back once the token may read it
            res.status, res.reason = "skipped-no-access", why
        return res                               # keep whatever was deployed before
    if hooks and hasattr(hooks, "git"):
        hooks.git(op, _time.monotonic() - t0, True)
    try:
        res.commit, when = head_commit(src)
        res.last_commit = when.isoformat() if when else ""
        from .appmeta import read_metadata
        res.external_app_id = read_metadata(src)      # the application's ID in another system, if the repository says
        if cutoff and when and when < cutoff and \
                (x := skip("skipped-stale", f"last commit on {r.default_branch or 'default branch'} {when:%Y-%m-%d}")):
            return x
        if not split:
            for d in split_dirs(out.root, rel):             # the applications it was split into before
                shutil.rmtree(d)
            try:
                res.split_hint = suggest_split(src)
            except OSError:
                res.split_hint = {}
            return assess_tree(src, app, rel, dest, res, rename=False)
        from .disabledparts import folder_off
        folders = split_folders(src, split)
        if not folders:
            res.reason = (f"no folder matches {split!r} (Applications in this repository, Admin -> Repositories): "
                          "nothing was assessed, and what was deployed before stays")
            return res
        if dest.exists():                                      # deployed as one application before
            shutil.rmtree(dest)
        segs = folder_segments(folders)
        subs = []
        for f in folders:
            sub_app = split_app_name(app, segs[f])
            sub_rel = f"{rel}@{segs[f]}"
            sres = RepoResult(provider=r.provider, org=o.org, project=r.project, repo=r.name, status="error",
                              web_url=r.web_url, clone_url=r.clone_url, branch=r.default_branch, app=sub_app,
                              processed_at=res.processed_at, commit=res.commit, last_commit=res.last_commit)
            if folder_off(parts, f):                           # not in use: not assessed, stops deploying
                sres.status, sres.reason = "disabled", "not in use (disabled by an administrator)"
                sdest = out.root / sub_rel
                if sdest.exists() and not moved_to(sdest):
                    shutil.rmtree(sdest)
                subs.append((f, sres))
                continue
            try:
                sub = assess_tree(src / f, sub_app, sub_rel, out.root / sub_rel, sres, rename=True)
            except Exception as e:                             # one application must not stop the others
                sres.status, sres.reason = "error", REDACT(f"{type(e).__name__}: {e}")[:500]
                sub = sres
            subs.append((f, sub))
        keep = {f"{repo_seg}@{segs[f]}" for f in folders}
        for d in split_dirs(out.root, rel):                 # folders that no longer match
            if d.name not in keep:
                shutil.rmtree(d)
        return combine_split(res, subs, split)
    finally:
        if not o.keep_work and not cached:
            shutil.rmtree(src, ignore_errors=True)


LOCAL_IMAGES_ENV = "CONTAINERIZER_LOCAL_IMAGES"


def local_images(o: "OrgOptions") -> bool:
    """The sandbox cluster shares the image builder's Docker image store (a lab: k3s with `--docker` on the
    machine that builds): with Push images off, each image is tagged with its deploy reference and nothing is
    pushed or pulled (the manifests pull with IfNotPresent). OrgOptions.local_images, else
    CONTAINERIZER_LOCAL_IMAGES=1. Never with Push images on."""
    if o.push_images:
        return False
    if o.local_images is not None:
        return bool(o.local_images)
    return os.environ.get(LOCAL_IMAGES_ENV) == "1"


def scan_pushes() -> bool:
    """Whether organization scans (and Make it A patches) push to SANDBOX_REGISTRY: always, except in a lab whose
    cluster shares the builder's image store (CONTAINERIZER_LOCAL_IMAGES=1: tagged, not pushed)."""
    return os.environ.get(LOCAL_IMAGES_ENV) != "1"


def tag_local(local: str, ref: str) -> None:
    """`docker tag` the built image with its deploy reference (local images: no push)."""
    p = subprocess.run(["docker", "tag", local, ref], capture_output=True, text=True, errors="replace")
    if p.returncode != 0:
        raise SourceError(f"docker tag {local} {ref}: {(p.stderr or p.stdout).strip()[-300:]}")


def deploy_app(a, src: Path, rel: str, o: "OrgOptions", out: "Output", reg: "Registry | None", tag: str, gitops,
               res: RepoResult, work: Path, app: str, assessment_id: int | None = None,
               dev_database: bool = True, connectivity_from: Path | None = None,
               keep_patched: bool = True, gate_waive: set | None = None) -> RepoResult:
    """Deploy an assessed application to the sandbox through the output repository: the components rated A
    (buildable, verified when verification is on) through the security gate (or generated without it), their
    images built and pushed under <registry>/<namespace>/<component>:<tag> (or tagged locally: local_images),
    the generated files copied to <output>/<rel> with containerizer.json (RepoResult.to_dict). The namespace,
    image paths, Ingress hosts and IdP clients derive from app_ns(a.name), the source folder's name.
    The organization scan calls it for each repository (with its assessment id: IdP clients go to
    the results database); the refactoring runner for a patched copy ("Make it A", variant.py: into the same folder,
    no assessment id, no uploaded dev database, `keep_patched` off). The caller commits. Returns `res` (status
    deployed or no-a-components). With `keep_patched` (a scan), a folder that runs a Make it A patch made for the
    commit the scan assessed stays as it is (kept_patch).

    The application's connectivity.yaml (connectivity.py) is read first, from its folder or `connectivity_from`:
    its approved entries are kept, as they are, in the new file, and its confirmed links stay open in the
    regenerated NetworkPolicies."""
    from . import connectivity
    from .generate import generate_app, k8s_name, app_ns
    dest = out.root / rel
    if m := moved_to(dest):
        return moved_result(res, m)
    if sandbox_off(o, res.source_key):
        return sandbox_off_result(res, dest)
    if keep_patched and (kept := kept_patch(dest, res)):
        return kept
    existing = connectivity.read(dest) or (connectivity.read(connectivity_from) if connectivity_from else None)
    approved = connectivity.approved_entries(existing)
    linked = connectivity.linked_entries(existing)
    local_mode = local_images(o)
    keep, res.excluded = select_components(a, o.verify)
    lab = _lab_services(o)
    lab_report: dict = {}
    if keep and dev_database:
        progress.step(progress.DEVDB)
    dd, dd_row = (_dev_database(o, res, a, keep, work, reg, tag, lab) if keep and dev_database else (None, None))
    gen = work / "gen" / app
    names = {k8s_name(c.name): c for c in keep}
    waived: dict = {}
    g = None
    mount = (o.files_mounts or {}).get(f"{res.project}/{res.repo}")
    for c in keep:                          # Admin -> Repositories -> Files from the secret store (generate.files_plan)
        if mount:
            c.facts["files_mount"] = mount
        else:
            c.facts.pop("files_mount", None)
    while keep:
        if gen.exists():
            shutil.rmtree(gen)
        fa = dataclasses.replace(a, components=keep)
        fa.verification = getattr(a, "verification", None)    # the measured memory (generate.measured_memory)
        if not o.gate:
            progress.step(progress.GENERATE)
            generate_app(fa, gen, registry=o.registry, pin=o.pin, gitops=gitops, tag=tag, devdb=dd, lab=lab,
                         lab_report=lab_report, approved_egress=approved, links=linked, ci_provider=o.provider)
            break
        from .harden import security
        from .imagescan import gate_app
        progress.step(progress.GATE)
        progress.detail(f"{len(keep)} component{'' if len(keep) == 1 else 's'}: " + ", ".join(c.name for c in keep[:5])
                        + (" ..." if len(keep) > 5 else ""))
        from .imagescan import scans_enabled
        g = gate_app(fa, gen, build=True, scan=scans_enabled(), run=True, registry=o.registry, pin=o.pin, gitops=gitops,
                     tag=tag, scanner=o.scanner or security()["scan"].get("default_scanner", "auto"),
                     fail_on=o.fail_on, devdb=dd, lab=lab, lab_report=lab_report, approved_egress=approved, links=linked,
                     ci_provider=o.provider)
        failed = {c["component"]: gate_failure(c) for c in g["components"] if gate_failure(c)}
        for c in g["components"]:       # gate_waive: the hardened run of a component deployed as it is (variant.py)
            cname = c["component"]
            if cname in failed and failed[cname].startswith(HARDENED_RUN) and cname in names and names[cname].name in (gate_waive or ()):
                waived[names[cname].name] = failed.pop(cname)
        if not failed:
            break
        comps_by = {c["component"]: c for c in g["components"]}
        for cname, why in failed.items():
            res.excluded.append({"component": names[cname].name if cname in names else cname,
                                 "reason": f"security gate: {why}", "detail": gate_detail(comps_by.get(cname) or {})})
        keep = [c for c in keep if k8s_name(c.name) not in failed]
    if not keep:
        res.status = "no-a-components"
        res.reason = (f"none of {len(res.excluded)} server components qualifies: "
                      + "; ".join(f"{x['component']}: {x['reason']}" for x in res.excluded)[:700] if res.excluded
                      else "no server component")
        if dest.exists():                                      # it no longer qualifies: stop deploying it
            shutil.rmtree(dest)
        return res

    if o.secret_seed_dir and not o.dry_run:
        try:
            write_secret_seed(Path(o.secret_seed_dir), app_ns(a.name), keep)
        except OSError as ex:
            print(f"warning: {a.name}: secret starting values not written: {ex}", file=sys.stderr)

    # images: built by the gate (or here), pushed under <registry>/<app>/<component>:<tag>
    from .imagescan import build_image
    from .sandbox import serves_pages
    comps = []
    for c in keep:
        cn = k8s_name(c.name)
        cdir = gen / cn
        local = f"containerizer/{app_ns(a.name)}-{cn}:gate"
        if not o.gate and (o.push_images or local_mode):
            progress.step(progress.BUILD)
            progress.detail(c.name)
            ok, tail = build_image(src, cdir, local, timeout=o.timeout)
            if not ok:
                from .buildlog import failure_text
                raise SourceError(f"{c.name}: image build failed: {failure_text(tail, 600)}")
        ref = f"{o.registry.rstrip('/')}/{app_ns(a.name)}/{cn}:{tag}"
        entry = {"component": c.name, "folder": cn, "image": ref, "rating": component_rating(a, c), "verdict": c.verdict,
                 "role": c.role, "project": c.project.rel,
                 "project_name": c.project.name,
                 "ui": serves_pages(c.role, c.project.files),      # the "Open" link (sandbox.main_url)
                 "verification": next((v.get("status") for v in getattr(a, "verification", None) or [] if v.get("component") == c.name),
                                      "not run")}
        if stateful_ready(a, c):
            entry["stateful"] = STATEFUL_NOTE
        from .telemetry import has_sdk
        if has_sdk(a.repo, c):                  # Make it A+ gives it the collector's address, no agent (telemetry.py)
            entry["otel_sdk"] = True
        if c.name in waived:
            entry["gate_waived"] = (f"{waived[c.name]}: waived, the component is deployed as before (the patch does not "
                                    f"change it, and it passed the gate when the scan deployed it)")
        if o.push_images and reg:
            progress.step(progress.PUSH)
            progress.detail(f"{c.name} to {o.registry}")
            entry["digest"] = reg.push(local, ref, [f"{ref.rsplit(':', 1)[0]}:git-{res.commit[:12]}"]
                                       if res.commit else [])
            if o.cosign_key and entry["digest"]:
                entry["signature"] = reg.sign(ref, entry["digest"], o.cosign_key)
        elif local_mode:
            # the cluster runs the builder's own image: no registry, so no digest or signature
            tag_local(local, ref)
            entry["image_source"] = "local"
            entry["note"] = "local image (shared Docker image store): not pushed, so no digest or signature"
        comps.append(entry)
    res.components = comps
    progress.step(progress.OUTPUT)
    idp_rows = idp_entries(gen, keep)
    if assessment_id and idp_rows:
        from .sqlstore import connect, store_idp_clients
        try:
            conn = connect(o.sql)
            try:
                store_idp_clients(conn, assessment_id, idp_rows)
            finally:
                conn.close()
        except Exception as e:
            print(f"warning: sandbox IdP registrations not written to SQL Server: {type(e).__name__}: "
                  f"{REDACT(str(e))[:300]}", file=sys.stderr)

    if lab is not None:
        res.lab_services = lab_report
    if dd is not None and (gen / "devdb").is_dir():
        from .devdb import readme
        (gen / "devdb" / "README.md").write_text(readme(app_ns(a.name), dd, dd_row))
    _clean_generated(gen)
    # the pushed digests into kustomization.yaml: the sandbox runs by digest from the first deploy
    pushed = {e["image"].rsplit(":", 1)[0]: e["digest"] for e in comps + [res.dev_database or {}]
              if e.get("image") and e.get("digest")}
    # a file per kind and a kustomization.yaml in each component's folder (manifests.py)
    from .manifests import split_app
    split_app(gen, [e["folder"] for e in comps])
    if pushed and (gen / "kustomization.yaml").exists():
        from .gitops import set_image_digests
        set_image_digests(gen / "kustomization.yaml", pushed)
    if o.image_pull_secret and (gen / "kustomization.yaml").exists():
        add_pull_secret(gen / "kustomization.yaml", o.image_pull_secret)
    gitops_kustomizations(gen)
    res.status, res.path = "deployed", rel
    if dest.exists():
        shutil.rmtree(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(gen, dest)
    (dest / "containerizer.json").write_text(json.dumps(res.to_dict(), indent=2, default=str) + "\n")
    try:                    # what the scan infers, with the approved and observed entries of the file before
        doc = connectivity.model(app_ns(a.name), fa_network(a, keep), existing=existing, namespace=app_ns(a.name),
                                 sandbox=published_urls(dest, keep))
        connectivity.write_files(dest, doc)
    except Exception as e:  # noqa: BLE001 - documentation: the deployment stands
        print(f"warning: {rel}: connectivity.yaml not written: {type(e).__name__}: {e}", file=sys.stderr)
    return res


def published_urls(dest: Path, keep: list) -> list[dict]:
    """The components' HTTPS URLs from their generated Ingresses ([{ComponentName, Url}], the shape of a sandbox row)."""
    import yaml
    from .generate import k8s_name, app_ns
    from .sandbox import _published
    out = []
    from .manifests import component_docs
    for c in keep:
        docs = component_docs(dest / k8s_name(c.name))
        url = _published(docs)[0] if docs else ""
        if url:
            out.append({"ComponentName": c.name, "Url": url})
    return out


def fa_network(a, keep: list) -> dict:
    """The assessment's network needs of the deployed components only."""
    names = {c.name for c in keep}
    net = a.network() if hasattr(a, "network") else {}
    return {**net, "components": [c for c in net.get("components") or [] if c.get("name") in names]}


# --------------------------------------------------------------------------- the run

def _lab_services(o: OrgOptions) -> set | None:
    """The lab services that are on: OrgOptions.lab, else lab-services.json on the appliance
    (CONTAINERIZER_LAB_SERVICES), read for each repository so a change applies to the next one."""
    if o.lab is not None:
        return set(o.lab)
    from .labservices import LabError, enabled_from_env
    try:
        return enabled_from_env()
    except LabError as ex:
        print(f"warning: lab services not used: {ex}", file=sys.stderr)
        return None


def _dev_database(o: OrgOptions, res: RepoResult, a, comps: list, work: Path, reg: "Registry | None", tag: str,
                  lab: set | None = None):
    """The dev database an operator uploaded for this application (admin pages): its image built and
    pushed next to the application's, and the settings that point the application at it.
    (None, None) when there is none, or when it cannot be prepared (the reason is in res.dev_database).
    On the appliance, the engine turned off under Lab services turns these off too."""
    from . import devdb
    from .generate import k8s_name, app_ns
    settings = devdb.Settings.from_env(os.environ)
    if settings is None or not (o.sql or os.environ.get("CONTAINERIZER_SQL")) or not res.source_key:
        return None, None
    try:
        row = devdb.lookup(o.sql, res.source_key)
    except Exception as ex:                                  # e.g. a database from before the DevDatabase table
        res.dev_database = {"status": "error", "reason": f"could not read the dev database settings: {str(ex)[:200]}"}
        return None, None
    if not row:
        return None, None
    if lab is not None and row["Engine"] not in lab:
        from .labservices import SERVICES
        title = SERVICES[row["Engine"]].title if row["Engine"] in SERVICES else row["Engine"]
        res.dev_database = {"engine": row["Engine"], "database": row["DatabaseName"], "file": row["FileName"],
                            "status": "disabled", "reason": f"{title} is turned off under Admin -> Lab services"}
        return None, None
    ns = app_ns(a.name)
    image = f"{o.registry.rstrip('/')}/{ns}/devdb:{tag}"
    local = f"containerizer/{ns}-devdb:gate"
    info = {"engine": row["Engine"], "database": row["DatabaseName"], "file": row["FileName"], "sha256": row["Sha256"],
            "image": image}
    try:
        db = devdb.prepare(row, a, comps, settings, image, local, work, ai=o.ai and o.review_queue is None, model=o.model,
                           timeout=max(o.timeout, 1800))
        if o.push_images and reg:
            info["digest"] = reg.push(local, image, [f"{image.rsplit(':', 1)[0]}:sha-{row['Sha256'][:12]}"])
        elif local_images(o):
            tag_local(local, image)
    except (devdb.DevDbError, SourceError, OSError, ValueError) as ex:
        res.dev_database = {**info, "status": "error", "reason": str(ex)[:500]}
        return None, None
    res.dev_database = {**info, "status": "deployed", "settings": db.source,
                        "components": {c: [e["name"] for e in env] for c, env in db.env.items()}}
    return db, row


def run_org(o: OrgOptions, log=print) -> list[RepoResult]:
    from .confidence import reset_cache

    now = o.now or datetime.now(timezone.utc)
    tag = o.tag or default_tag(now)
    cutoff = now - timedelta(days=o.stale_days) if o.stale_days else None
    if o.review_queue is not None and o.llm_heavy:
        log("LLM-heavy mode is off: this scan queues its LLM reviews and asks the LLM nothing while it runs")
        o.llm_heavy = False
    token = o.token if o.token is not None else read_token(o.provider, o.token_env)
    if not token:
        from .orgsource import TOKEN_ENVS
        # no anonymous access: only organizations someone gave a token for are listed and cloned
        raise SourceError(f"no read-only token for the {o.provider} organization {o.org}: set "
                          f"{o.token_env or ' or '.join(TOKEN_ENVS[o.provider])} (scheduled scans: register one under "
                          "Admin → Source control); organizations are never read anonymously")
    if o.output_repo and o.output_token and o.output_token == token:
        raise SourceError("the output repository's write token is the same as the organization's read-only token: "
                          "use a separate read-only token for scanning")
    prov = provider(o.provider, o.org, token, o.api_url)
    work = Path(o.work_dir).resolve()
    work.mkdir(parents=True, exist_ok=True)
    os.chmod(work, 0o700)

    _phase(o.hooks, "Listing the repositories")
    listed = list(prov.repos())
    if o.on_listed:
        o.on_listed(prov, len(listed))
    names = unique_names(listed)              # over every listed repository, so a filter change keeps the names
    inc = re.compile(o.include) if o.include else None
    exc = re.compile(o.exclude) if o.exclude else None
    repos = [r for r in listed if (not inc or inc.search(r.key)) and not (exc and exc.search(r.key))]
    if o.max_repos:
        repos = repos[:o.max_repos]
    log(f"{o.org}: {len(listed)} repositories" + (f", {len(repos)} selected by the filters" if len(repos) != len(listed) else ""))
    admin = o.state.sync(listed, names) if o.state else {}
    splits = {**(o.splits or {}), **(getattr(o.state, "splits", None) or {})}
    o.files_mounts = {**(o.files_mounts or {}), **(getattr(o.state, "files_mounts", None) or {})} or None
    o.ignore_dockerfiles = set(o.ignore_dockerfiles or ()) | set(getattr(o.state, "ignore_dockerfiles", None) or ()) or None
    o.disabled_parts = {**(o.disabled_parts or {}), **(getattr(o.state, "disabled_parts", None) or {})} or None
    if o.state:
        chosen = {r.key for r in repos}
        for r in listed:
            if r.key not in chosen:
                o.state.record(r, RepoResult(provider=r.provider, org=o.org, project=r.project, repo=r.name,
                                             status="skipped-filter", web_url=r.web_url, clone_url=r.clone_url,
                                             reason="left out by the scan's include/exclude filter or repository limit",
                                             app=names[r.key]))
    if o.only_projects is not None or o.only_repos is not None:
        # a scan of chosen projects and repositories: the others keep their state from the last full run
        want_p, want_r = o.only_projects or set(), o.only_repos or set()
        repos = [r for r in repos if r.project in want_p or r.key in want_r]
        log(f"{o.org}: scan now of {len(repos)} chosen repositories")
    cache = prepare_cache(o) if o.cache_dir and not o.dry_run else None

    out = Output(o, work) if not o.dry_run else None
    if out:     # after another run's push: the sandbox index again, from the combined tree (Output.commit)
        out.refresh = lambda: write_sandbox(out.root, out.url, o.output_branch, sandbox_switches(o))
    reg = Registry(o.registry) if (o.push_images and not o.dry_run) else None
    run = {"provider": o.provider, "org": o.org, "registry": o.registry, "tag": tag,
           "started": now.isoformat(timespec="seconds"), "stale_days": o.stale_days,
           "verify": o.verify, "gate": o.gate}
    results: list[RepoResult] = []
    # disabled by an administrator (the repository or its project): left out of the run before it starts, so they
    # are not counted in its progress, logged one by one or committed one by one. Their state says "not processed",
    # and the generated files of one that was deployed before are removed (it leaves the sandbox) in one commit.
    off = [r for r in repos if admin.get(r.key) in ("disabled", "project-disabled")]
    if off:
        repos = [r for r in repos if admin.get(r.key) not in ("disabled", "project-disabled")]
        log(f"{o.org}: {len(off)} disabled repositories left out, {len(repos)} to process")
        removed = 0
        for r in off:
            if out:
                dirs = repo_dirs(out.root, f"{segment(o.org)}/{segment(r.project)}/{segment(r.name)}")
                for d in dirs:
                    shutil.rmtree(d)
                removed += 1 if dirs else 0
            if o.state and not o.dry_run:
                why = (f"project {r.project} disabled by an administrator" if admin.get(r.key) == "project-disabled"
                       else "disabled by an administrator")
                o.state.record(r, RepoResult(provider=r.provider, org=o.org, project=r.project, repo=r.name,
                                             status="disabled", reason=why, web_url=r.web_url, clone_url=r.clone_url,
                                             app=names[r.key]))
        if removed:
            write_sandbox(out.root, out.url, o.output_branch, sandbox_switches(o))
            if not repos:                   # nothing else rewrites the index in this run
                org_index(out.root, out.root / segment(o.org), [], run)
            out.commit(f"containerizer: {o.org}: {removed} disabled repositor{'y' if removed == 1 else 'ies'} removed")
    hooks = o.hooks
    if hooks and hasattr(hooks, "start"):
        hooks.start(len(repos))
    import time as _time

    def finish(i: int, r: SourceRepo, res: RepoResult) -> None:
        """One repository's result: recorded, committed to the output repository (one at a time), counted."""
        results.append(res)
        detail = ", ".join(c["component"] for c in res.components) or res.reason
        log(f"[{i}/{len(repos)}] {r.project}/{r.name}: {res.status}" + (f" - {detail}" if detail else ""))
        if o.state and not o.dry_run:
            o.state.record(r, res)
        if out:
            _phase(hooks, f"Committing {repo_label(r)} to the output repository")
            ns = write_sandbox(out.root, out.url, o.output_branch, sandbox_switches(o))
            org_index(out.root, out.root / segment(o.org), [x.to_dict() for x in results], run)
            out.commit(f"containerizer: {o.org}/{r.project}/{r.name} {res.status}"
                       + (f" ({len(res.components)} components, {tag})" if res.components else "")
                       + f"\n\n{len(ns)} apps in {SANDBOX}/.")
        if hooks and hasattr(hooks, "repo_done"):
            hooks.repo_done(i, r, res)
        _phase(hooks, "Scanning the repositories")

    parallel = 1 if o.dry_run else max(1, min(int(o.parallel or 1), MAX_PARALLEL * MAX_OVERSUBSCRIBE))
    _phase(hooks, "Scanning the repositories")
    try:
        # a run an administrator can cancel (the worker's) scans each repository in a process of its own, even one
        # at a time: Cancel ends that process and every tool it started (git, builds) at once
        if (parallel > 1 and len(repos) > 1) or (_abortable(hooks) and not o.dry_run):
            if parallel > 1:
                log(f"{o.org}: {parallel} repositories at a time")
            stopped = _run_parallel(repos, parallel, o, prov, out, work, reg, tag, cutoff, reset_cache, admin, names,
                                    finish, log, splits)
        else:
            stopped = False
            for i, r in enumerate(repos, 1):
                if hooks and hasattr(hooks, "should_stop") and hooks.should_stop():
                    log(f"stopped before {r.project}/{r.name}: {len(results)} of {len(repos)} repositories done")
                    stopped = True
                    break
                if hooks and hasattr(hooks, "repo_start"):
                    hooks.repo_start(i, r)
                t0 = _time.monotonic()
                if hooks and hasattr(hooks, "repo_step"):
                    progress.set_reporter(lambda kind, text, r=r: hooks.repo_step(r, kind, text))
                try:
                    res = _repo_job(r, prov, o, names[r.key], _DryOut() if o.dry_run else out, work,
                                    None if o.dry_run else reg, tag, cutoff, reset_cache, admin.get(r.key),
                                    splits.get(r.key))
                finally:
                    progress.set_reporter(None)
                res.seconds = round(_time.monotonic() - t0, 1)
                finish(i, r, res)
        if not stopped and cache and o.only_projects is None and o.only_repos is None:
            _phase(hooks, "Pruning the clone cache")
            prune_cache(cache, set(names.values()), log)
    finally:
        if reg:
            reg.close()
    if o.verify_sandbox and out and not (o.dry_run or _stop_requested(hooks)):
        _phase(hooks, "Checking the sandbox")
        sandbox_step(o, out, log)
    return results


def _abortable(hooks) -> bool:
    return bool(hooks and hasattr(hooks, "should_abort"))


def _abort_requested(hooks) -> bool:
    """An administrator cancelled the run: the repositories in progress are ended now, not finished."""
    return _abortable(hooks) and bool(hooks.should_abort())


def _stop_requested(hooks) -> bool:
    return bool(hooks and hasattr(hooks, "should_stop") and hooks.should_stop())


def _phase(hooks, text: str) -> None:
    """What the run as a whole is doing (listing, committing, checking the sandbox), for its progress page."""
    if hooks and hasattr(hooks, "phase"):
        hooks.phase(text)


# --------------------------------------------------------------------------- repositories in parallel

# repositories at a time: at most one per CPU core this process may use
MAX_PARALLEL = max(1, len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else (os.cpu_count() or 1))
PARALLEL_ENV = "CONTAINERIZER_PARALLEL_REPOS"


# CONTAINERIZER_PARALLEL_REPOS may go above the cores: a repository spends much of its time waiting (the LLM, image
# pulls and builds, the image scanner's lock, pushes), not on the CPU. The ceiling only catches a typo.
MAX_OVERSUBSCRIBE = 8


def repo_slots() -> int:
    """Repositories processed at the same time on this machine, summed over every run going: 80% of the CPU cores, or
    CONTAINERIZER_PARALLEL_REPOS (up to MAX_OVERSUBSCRIBE per core; each one needs about 1 GB of memory)."""
    try:
        n = int(os.environ.get(PARALLEL_ENV) or 0)
    except ValueError:
        n = 0
    return max(1, min(n or int(MAX_PARALLEL * 0.8), MAX_PARALLEL * MAX_OVERSUBSCRIBE))


# the slots the runs of this process hold (the worker runs administrators' runs side by side)
_slots_lock = threading.Lock()
_slots_used = 0


def _take_slot(limit: int) -> bool:
    """A slot while fewer than `limit` are taken (the worker's runs: repo_slots(); a command line run: its own)."""
    global _slots_used
    with _slots_lock:
        if _slots_used < limit:
            _slots_used += 1
            return True
        return False


def _give_slot() -> None:
    global _slots_used
    with _slots_lock:
        _slots_used = max(0, _slots_used - 1)


def _repo_job(r: SourceRepo, prov, o: OrgOptions, app: str, out, work: Path, reg, tag: str, cutoff, rules_reset,
              admin: str | None, split: str | None = None) -> RepoResult:
    """process_repo; an exception is that repository's error, never the run's."""
    try:
        return process_repo(r, prov, o, app, out, work, reg, tag, cutoff, rules_reset, admin, split)
    except Exception as e:
        return RepoResult(provider=r.provider, org=o.org, project=r.project, repo=r.name, status="error",
                          reason=REDACT(f"{type(e).__name__}: {e}")[:500], web_url=r.web_url, app=app)


class _GitEvents:
    """The hooks a repository's process has: its git operations, sent back to the run for the metrics."""

    def __init__(self):
        self.events: list = []

    def git(self, op: str, seconds: float, ok: bool) -> None:
        self.events.append((op, seconds, ok))


def _child(send, stop, r: SourceRepo, prov, o: OrgOptions, app: str, out, work: Path, reg, tag: str, cutoff,
           rules_reset, admin: str | None, split: str | None = None) -> None:
    """One repository in its own process (forked from the run): the analysis is CPU-bound Python, so processes,
    not threads, use the other cores. It writes the output repository's files into its own staging folder
    (`out.root`) and sends back the result, its git operations and its LLM usage; the run commits."""
    import signal
    import time as _time
    from . import ai
    signal.signal(signal.SIGTERM, signal.SIG_DFL)      # a stopping machine ends it at once
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        os.setpgid(0, 0)                                # its own process group: a cancel ends the tools it started
    except OSError:
        pass
    usage: list = []
    ai.LISTENERS[:] = [usage.append]                    # the run's listeners (metrics) live in the parent
    git_events = _GitEvents()
    o = dataclasses.replace(o, hooks=git_events, state=None)
    # its steps go back to the run as they happen (the progress page); the result comes last
    progress.set_reporter(lambda kind, text: send.send(("progress", kind, text)))
    work.mkdir(parents=True, exist_ok=True)
    t0 = _time.monotonic()
    with ai.cancel_when(stop.is_set):                   # a cancelled run stops this one's LLM calls too
        res = _repo_job(r, prov, o, app, out, work, reg, tag, cutoff, rules_reset, admin, split)
    res.seconds = round(_time.monotonic() - t0, 1)
    try:
        send.send((res, git_events.events, usage))
    except Exception as e:                              # not picklable: the run still learns what happened
        send.send((RepoResult(provider=r.provider, org=o.org, project=r.project, repo=r.name, status="error",
                              reason=f"result not sent back: {type(e).__name__}: {e}"[:500], app=app), [], usage))
    send.close()


def _run_parallel(repos: list, n: int, o: OrgOptions, prov, out, work: Path, reg, tag: str, cutoff, rules_reset,
                  admin: dict, names: dict, finish, log, splits: dict | None = None) -> bool:
    """Up to n repositories at a time, each in its own forked process with its own work and staging folders.
    Results are handled in the order they finish: the staged files replace the repository's folder in the output
    repository, then `finish` records and commits it (one at a time, so a commit never holds another repository's
    half-written files). A stop request (the worker stopping) starts nothing more and stops the running ones' LLM
    calls; they finish the step they are on. An administrator's cancel (hooks.should_abort) ends the running ones at
    once, with the tools they started: they are not recorded, so they keep the result of their previous scan and
    the next run scans them again. Returns True when the run was stopped."""
    import multiprocessing as mp
    import time as _time
    import warnings
    from multiprocessing.connection import wait
    from types import SimpleNamespace
    from . import ai
    hooks = o.hooks
    ctx = mp.get_context("fork")
    stop = ctx.Event()
    pending = list(repos)
    running: dict = {}
    done, started, stopped = 0, 0, False
    base = work / "parallel"

    def start(r: SourceRepo) -> None:
        nonlocal started
        started += 1
        app = names[r.key]
        rel = Path(segment(o.org)) / segment(r.project) / segment(r.name)
        stage = base / app
        if stage.exists():
            shutil.rmtree(stage)
        (stage / "out").mkdir(parents=True)
        if out:                                         # the files it had: the scan reads and updates them
            for d in repo_dirs(out.root, rel.as_posix()):
                shutil.copytree(d, stage / "out" / d.relative_to(out.root), symlinks=True)
        recv, send = ctx.Pipe(duplex=False)
        p = ctx.Process(target=_child, name=f"cz-repo-{app}",
                        args=(send, stop, r, prov, o, app, SimpleNamespace(root=stage / "out", url=out.url if out else ""),
                              stage / "work", reg, tag, cutoff, rules_reset, admin.get(r.key),
                              (splits or {}).get(r.key)))
        if hooks and hasattr(hooks, "repo_start"):
            hooks.repo_start(started, r)
        with warnings.catch_warnings():                 # forking a process with threads (heartbeat, metrics)
            warnings.simplefilter("ignore", DeprecationWarning)
            p.start()
        send.close()
        running[recv] = (p, r, rel, stage)

    try:
        while pending or running:
            if _abort_requested(hooks):
                stop.set()
                log(f"cancelled: {done} of {len(repos)} repositories done, "
                    f"{len(running)} in progress ended without a result")
                for recv, (p, r, rel, stage) in list(running.items()):
                    _end_group(p)
                    recv.close()
                    shutil.rmtree(stage, ignore_errors=True)
                    del running[recv]
                    _give_slot()
                return True
            if not stopped and hooks and hasattr(hooks, "should_stop") and hooks.should_stop():
                stopped = True
                stop.set()
                log(f"stopped: {done} of {len(repos)} repositories done, waiting for the {len(running)} in progress")
                pending.clear()
            while pending and len(running) < n and _take_slot(n):     # the machine's slots, shared by the runs
                try:
                    start(pending.pop(0))
                except BaseException:
                    _give_slot()
                    raise
            if not running:
                if not pending:
                    break
                _time.sleep(1)                          # every slot is another run's: wait for one
                continue
            for recv in wait(list(running), timeout=1.0):
                p, r, rel, stage = running[recv]
                try:
                    msg = recv.recv()
                except Exception:                       # the process died without an answer
                    msg = None
                if msg and isinstance(msg[0], str):     # ("progress", kind, text): the step it is on
                    if hooks and hasattr(hooks, "repo_step"):
                        hooks.repo_step(r, msg[1], msg[2])
                    continue
                del running[recv]
                _give_slot()
                res, git_events, usage = msg if msg else (None, [], [])
                recv.close()
                p.join(timeout=60)
                for u in usage:
                    ai.record_usage(u)
                for ev in git_events:
                    if hooks and hasattr(hooks, "git"):
                        hooks.git(*ev)
                if res is None:
                    if not stopped and p.exitcode == -15:
                        # ended by SIGTERM: a stopping service signals the run and its repositories' processes at the
                        # same moment, so the process can be gone before the run has heard of the stop
                        for _ in range(20):
                            if hooks and hasattr(hooks, "should_stop") and hooks.should_stop():
                                stopped = True
                                stop.set()
                                log(f"stopped: {done} of {len(repos)} repositories done, "
                                    f"waiting for the {len(running)} in progress")
                                pending.clear()
                                break
                            _time.sleep(0.1)
                    if stopped:                         # the machine is stopping: not this repository's fault
                        shutil.rmtree(stage, ignore_errors=True)
                        continue
                    res = RepoResult(provider=r.provider, org=o.org, project=r.project, repo=r.name, status="error",
                                     reason=f"the process scanning it ended without a result (exit code {p.exitcode})",
                                     web_url=r.web_url, app=names[r.key])
                elif out:                               # its files replace the folders it had
                    for d in repo_dirs(out.root, rel.as_posix()):
                        shutil.rmtree(d)
                    for staged in repo_dirs(stage / "out", rel.as_posix()):
                        dest = out.root / staged.relative_to(stage / "out")
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        shutil.move(str(staged), str(dest))
                shutil.rmtree(stage, ignore_errors=True)
                done += 1
                finish(done, r, res)
    finally:
        stop.set()
        for p, *_ in running.values():                  # an exception in the run: no process is left behind
            p.join(timeout=5)
            if p.is_alive():
                p.kill()
            _give_slot()
        running.clear()
    return stopped


def _end_group(p) -> None:
    """End a repository's process and everything it started (its process group): git, docker, the build tools."""
    import signal
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(p.pid, sig)
        except (ProcessLookupError, PermissionError, OSError):
            pass
        p.join(timeout=3)
        if not p.is_alive():
            break
    if p.is_alive():
        p.kill()
        p.join(timeout=3)


# a clone the provider refused for want of read permission: Azure DevOps TF401027 ("You need the Git 'GenericRead'
# permission") and TF401019 ("does not exist or you do not have permissions"), GitLab "You are not allowed to download
# code", GitHub "Permission to ... denied", or HTTP 403
NO_ACCESS_RE = re.compile(r"TF4010(?:27|19)\b|not allowed to download code|Permission to \S+ denied|"
                          r"returned error: 403\b")
PROVIDER_SAYS_RE = re.compile(r"remote:\s*(.+?)(?:\s+fatal:|$)", re.S)


def no_access(error: str) -> str | None:
    """The skip reason when a clone failed because the token may not read the repository; None otherwise."""
    if not NO_ACCESS_RE.search(error or ""):
        return None
    said = PROVIDER_SAYS_RE.search(error)
    detail = " ".join((said[1] if said else error).split())[:300]
    return ("the scan's token may not read its content (permissions of its own, or of its project); every scan "
            f"tries again: {detail}")


# automatic skips that only need the provider's API (discovery records them); the others need the clone
META_SKIPS = ("skipped-archived", "skipped-empty", "skipped-fork", "skipped-stale", "skipped-filter", "skipped-output")


@dataclass
class Discovered:
    """One repository as a discovery run saw it: the latest commit on its default branch (from the
    provider's API) and the automatic skip the API alone shows (archived, empty, fork, stale, filter)."""
    repo: SourceRepo
    last_commit: datetime | None = None
    skip: tuple[str, str] | None = None
    error: str = ""
    external_app_id: str | None = None      # metadata.json's applicationId (appmeta.py): "" none; None not read


def discover_org(o: OrgOptions, log=print, workers: int = 8) -> list[Discovered]:
    """The cheap first phase of an organization scan: list the projects and repositories and ask the
    provider's API for each repository's latest commit. Nothing is cloned, analyzed, built or pushed,
    and the output repository is not touched, so an administrator can disable deprecated projects and
    repositories before the full scan. The repository list (`o.state`) gets the new and removed ones."""
    from concurrent.futures import ThreadPoolExecutor
    now = o.now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=o.stale_days) if o.stale_days else None
    token = o.token if o.token is not None else read_token(o.provider, o.token_env)
    if not token:
        raise SourceError(f"no read-only token for the {o.provider} organization {o.org}; organizations are never "
                          "read anonymously")
    prov = provider(o.provider, o.org, token, o.api_url)
    listed = list(prov.repos())
    if o.on_listed:
        o.on_listed(prov, len(listed))
    names = unique_names(listed)
    inc = re.compile(o.include) if o.include else None
    exc = re.compile(o.exclude) if o.exclude else None
    admin = o.state.sync(listed, names) if o.state else {}
    projects = {r.project for r in listed if r.project != NO_PROJECT}
    log(f"{o.org}: {len(listed)} repositories" + (f" in {len(projects)} projects" if projects else ""))
    hooks = o.hooks
    if hooks and hasattr(hooks, "start"):
        hooks.start(len(listed))

    def latest(r: SourceRepo) -> tuple[datetime | None, str]:
        # a disabled one too: whether a project disabled as deprecated is still worked on is what its latest commit says
        if r.empty:
            return r.last_activity, ""
        try:
            return prov.last_commit(r) or r.last_activity, ""
        except SourceError as e:            # keep going: the API's activity date is the next best thing
            return r.last_activity, str(e)[:300]

    def metadata(r: SourceRepo) -> str | None:
        """metadata.json's applicationId through the API (appmeta.py), so the external IDs are known before a full scan."""
        if r.empty:
            return ""
        from .appmeta import FILE, parse_metadata
        read = getattr(prov, "file_text", None)
        if read is None:
            return None
        try:
            text = read(r, FILE)
        except (NotImplementedError, SourceError):
            return None                     # not read: the full scan reads it from the clone
        return parse_metadata(text) if text else ""

    def look(r: SourceRepo):
        return latest(r), metadata(r)

    out: list[Discovered] = []
    errors = 0
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        for i, (r, ((when, err), ext)) in enumerate(zip(listed, pool.map(look, listed)), 1):
            if hooks and hasattr(hooks, "should_stop") and hooks.should_stop():
                log(f"stopped: {len(out)} of {len(listed)} repositories discovered")
                pool.shutdown(wait=False, cancel_futures=True)
                break
            d = Discovered(r, when, None, err, ext)
            if err:
                errors += 1
                if errors <= 5:             # why "Latest commit" stays empty (the token, the API): a few say it
                    log(f"{r.key}: latest commit not read: {err}")
            if (inc and not inc.search(r.key)) or (exc and exc.search(r.key)) or \
                    (o.output_repo and same_repo(r.clone_url, o.output_repo)):
                d.skip = ("skipped-filter", "left out by the scan's include/exclude filter")
                if o.output_repo and same_repo(r.clone_url, o.output_repo):
                    d.skip = ("skipped-output", "the output repository of this scan (generated files)")
            elif r.archived:
                d.skip = ("skipped-archived", "archived or disabled")
            elif r.empty:
                d.skip = ("skipped-empty", "empty repository")
            elif o.skip_forks and r.fork:
                d.skip = ("skipped-fork", "forked from another repository")
            elif cutoff and when and when < cutoff:
                d.skip = ("skipped-stale", f"last commit {when:%Y-%m-%d}")
            out.append(d)
            if o.state and hasattr(o.state, "discovered"):
                o.state.discovered(d)
            if hooks and hasattr(hooks, "discovered"):
                hooks.discovered(i, d)
    if errors:
        log(f"latest commit not read for {errors} of {len(out)} repositories" + (" (the first 5 are above)" if errors > 5 else ""))
    return out


CACHE_MARK = ".containerizer-org-cache"


def prepare_cache(o: OrgOptions) -> Path:
    """The clone cache folder of one organization. It is marked on first use, and a folder that holds
    something else (or another organization's clones) is refused, so pruning never deletes foreign files."""
    cache = Path(o.cache_dir).resolve()
    ident = f"{o.provider} {o.api_url or ''} {o.org}".strip()
    mark = cache / CACHE_MARK
    if mark.exists():
        if mark.read_text().strip() != ident:
            raise SourceError(f"{cache} is the clone cache of {mark.read_text().strip()!r}, not {ident!r}: "
                              "use one cache folder per organization")
    elif cache.exists() and any(cache.iterdir()):
        raise SourceError(f"{cache} is not empty and not a containerizer clone cache: give an empty or new folder")
    else:
        cache.mkdir(parents=True, exist_ok=True)
        mark.write_text(ident + "\n")
    os.chmod(cache, 0o700)
    return cache


def prune_cache(cache: Path, keep: set[str], log=print) -> None:
    """Remove the clones of repositories the organization no longer lists (deleted or renamed)."""
    for d in cache.iterdir():
        if d.is_dir() and d.name not in keep and (d / ".git").is_dir():
            shutil.rmtree(d, ignore_errors=True)
            log(f"removed the clone of {d.name}: no longer in the organization")


SANDBOX_OFF = "sandbox-off"
SANDBOX_OFF_REASON = "the sandbox is turned off for this application (Admin → Applications)"


def sandbox_switches(o: OrgOptions):
    """The sandbox switches (off and debug mode) for writing sandbox/: read now when the caller can
    (o.sandbox_switches), else the ones of the scan's start."""
    if callable(o.sandbox_switches):
        try:
            return o.sandbox_switches()
        except Exception:  # noqa: BLE001 - the database is away: the ones of the scan's start
            pass
    return o.sandbox_off


def sandbox_off(o: OrgOptions, source_key: str | None) -> bool:
    """An administrator turned the sandbox off for this application: it is assessed, not deployed."""
    return bool(o.sandbox_off and source_key and source_key in o.sandbox_off)


def sandbox_off_result(res: "RepoResult", dest: Path) -> "RepoResult":
    """Not built or deployed. What was deployed before keeps its folder (and its images in the registry): sandbox/
    leaves it out, so the cluster removes it, and turning the sandbox on again puts it back as it was."""
    res.status, res.reason = SANDBOX_OFF, SANDBOX_OFF_REASON
    return res


def moved_result(res: "RepoResult", m: dict) -> "RepoResult":
    """An application moved to its own output repository (appoutput.py): assessed only. Its files are its team's
    now; its stub here (the sandbox deploys it from its own repository) is left as it is."""
    from .appoutput import MOVED, moved_reason
    res.status, res.reason = MOVED, moved_reason(m)
    return res


def heavy_for(o: OrgOptions, source_key: str | None) -> bool:
    """An administrator's LLM-heavy window covers this application (any of its components counts: migrations and
    the sandbox tester work on whole applications)."""
    return bool(o.ai and o.heavy_windows and source_key and source_key in o.heavy_windows)


def sandbox_step(o: OrgOptions, out: "Output", log=print) -> dict:
    """Wait for the sandbox cluster to sync what was pushed and record the health of every component:
    sandbox/HEALTH.md + health.json in the output repository, the results database, the learning loop."""
    from .sandbox import KubeOptions, SandboxOptions, summary, verify_sandbox, write_health
    # wait_forbidden: the namespaces of apps added in this run appear only when Flux applies the commit, and the
    # verifier gets its Role in them minutes later (cz-sandbox): until then reading them is forbidden, as for any
    # namespace that does not exist
    so = SandboxOptions(kube=KubeOptions(kubeconfig=o.kubeconfig, context=o.kube_context),
                        timeout=o.sandbox_timeout, llm=o.llm_heavy, model=o.model, wait_forbidden=True,
                        llm_keys=set(o.heavy_windows or {}) if o.ai else set())
    if out.git and not out.push:
        doc = {"checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "revision": "",
               "gitops": "flux", "cluster": "", "components": [],
               "skipped": "the output repository was not pushed (--no-push or no remote): the cluster cannot sync it"}
        log(f"sandbox verification skipped: {doc['skipped']}")
    else:
        import time

        def clock(_c=time.monotonic):
            # a stop request (the worker: Stop, shutdown) ends the waiting; a check cut short records nothing
            return float("inf") if _stop_requested(o.hooks) else _c()
        doc = verify_sandbox(out.root, so, log=log, clock=clock)
        if (o.llm_heavy or so.llm_keys) and not doc.get("skipped"):
            # LLM-heavy sandbox tester: the LLM's fixes for failing migrated apps, applied and checked again
            from .replatform import apply_sandbox_fixes, heavy_rounds
            for i in range(heavy_rounds()):
                changed = apply_sandbox_fixes(out.root, doc, log=log)
                if not changed or not out.commit(f"containerizer: sandbox tester fixes for {', '.join(changed)}"):
                    break
                so.revision = ""
                log(f"sandbox tester round {i + 1}: {len(changed)} app(s) changed, checking again")
                doc = verify_sandbox(out.root, so, log=log, clock=clock)
    if _stop_requested(o.hooks):
        log("sandbox check stopped: nothing recorded")
        return doc
    write_health(out.root, doc)
    log(f"sandbox health: {summary(doc)}" + (f" (skipped: {doc['skipped']})" if doc.get("skipped") else ""))
    if doc.get("learned"):
        log(f"learned from the cluster: {', '.join(doc['learned'])}")
    if (o.sql or os.environ.get("CONTAINERIZER_SQL")) and doc.get("components") and not doc.get("skipped"):
        from .sqlstore import SqlError, store_sandbox
        try:
            n, missing = store_sandbox(o.sql, doc)
            log(f"{n} sandbox check(s) written to SQL Server" + (f"; {missing} not matched to an assessed component"
                                                                 if missing else ""))
        except SqlError as e:
            print(f"warning: sandbox health not written to SQL Server: {e}", file=sys.stderr)
    out.commit(f"containerizer: sandbox health {summary(doc)}")
    return doc


class _DryOut:
    root = Path(tempfile.gettempdir()) / "containerizer-dry-run"
    url = ""
