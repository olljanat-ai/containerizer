# Organization scans

An organization scan reads every Git repository of one Azure DevOps organization (or Azure DevOps
Server collection), GitHub organization or GitLab group, assesses them, and deploys the ones that are
ready to the sandbox cluster. Administrators and operators define scans under
**Admin → Organization scans**: the organization, filters, where images and generated files go, and the
days and time (UTC) to run, or **Run full scan**. The scan worker on the appliance runs them. Before the first
scan, an administrator registers a read-only token for the organization and a write token for the output
repository ([source control tokens](source-control.md)), and allows the hosts on **Admin → Firewall**.

![An organization scan: runs, settings and change history](images/admin-scan-edit.png#only-light)
![An organization scan: runs, settings and change history](images/admin-scan-edit-dark.png#only-dark)

## Discover first, then scan

A scan runs in two phases, so time is not spent on repositories nobody uses any more:

1. **Discover** (on the scan's page) lists the projects, every Git repository in them and each
   repository's latest commit on its default branch, through the provider's API only. Nothing is cloned,
   assessed, built or pushed, and the output repository is not touched, so even a large organization is
   listed in minutes. Discovery also marks the [automatic skips](#automatic-skips) the API alone shows
   (archived, empty, fork, not updated recently, left out by the filter). Every run also reads who committed where in the last six
   months, for [Developers and ownership](developers.md).
2. An administrator or operator reviews the result and **disables** what is deprecated:
   - **Admin → Repositories** opens on **Enabled** (the chips switch to **All**, **Disabled**, ...) and shows each repository's latest commit. **Commit in 6 months** lists the ones
     someone works on and **Latest commit first** puts them on top (unknown ones last); select them (the box in the
     header selects every repository listed) and **Enable** or **Disable**, with a note. The same two are on the
     projects page.
   - **Admin → Repositories → Projects** lists the projects (Azure DevOps projects, GitLab subgroups)
     with their number of repositories and latest commit. Disabling a project disables all its
     repositories, including ones added to it later, and moves them on **Admin → Repositories** to **Hidden**:
     no other view, not even **All**, lists them (the project's page links to them too). GitHub organizations have no project level:
     disable the repositories, or pause the scan.
   - A project that has both used and deprecated repositories: select the deprecated ones on **Admin → Repositories**
     and **Hide** them (or choose **Hidden** on a repository's page). A hidden repository is disabled as well, and it
     is listed only under **Hidden** and with its project (**Repositories** on the project's page). **Enable**,
     **Automatic**, **Disable** or **Scan now** brings it back into the other views.
   - The repositories with an automatic skip that the provider's API shows (archived, empty, forks, not updated
     recently, left out by the filter) are listed under **Hidden** too, each with its reason, so the other views
     show what may be worth scanning. **Enable** one to scan it anyway. So are the repositories the organization
     lists but whose content the scan's token may not read: a project or repository with permissions of its own
     (Azure DevOps `TF401027: You need the Git 'GenericRead' permission`, GitLab *not allowed to download code*,
     HTTP 403). They are skipped as **No access to its content**, with the provider's message. Every scan tries
     them again, so they come back by themselves once the token may read them. Every disabled repository shows its automatic
     skip as well (*disabled by an administrator (new repository: disabled by default); automatic skip: Has a
     Dockerfile: ...*).

     ![Admin → Repositories → Hidden: deprecated repositories an administrator hid, a fork and a stale one hidden automatically with their reasons, and one of a disabled project](images/admin-repositories-hidden.png#only-light)
     ![Admin → Repositories → Hidden: deprecated repositories an administrator hid, a fork and a stale one hidden automatically with their reasons, and one of a disabled project](images/admin-repositories-hidden-dark.png#only-dark)

   ![Repositories after discovery: a disabled project and a disabled repository](images/admin-repositories-discovered.png#only-light)
   ![Repositories after discovery: a disabled project and a disabled repository](images/admin-repositories-discovered-dark.png#only-dark)

   ![Projects of an Azure DevOps organization with their latest commits, one disabled](images/admin-projects.png#only-light)
   ![Projects of an Azure DevOps organization with their latest commits, one disabled](images/admin-projects-dark.png#only-dark)

   Or work the other way round, as a new scan does: its **New repositories** is **Disabled by default** (a new scan
   also starts with **Build and run** on, LLM reviews **Queued** and no schedule day, so it runs only when started).
   Every repository it finds then starts disabled (note *new repository: disabled by default*), and you
   enable only the ones to process. The setting also applies to repositories added to the organization later;
   repositories already found keep theirs.
3. **Run full scan** (or the schedule) then processes only the enabled repositories. Disabled ones are
   never cloned, and one that was deployed before leaves the sandbox at that run.

Disabled repositories and projects are also **hidden from the results pages**: the overview, the
trends and the application pages leave out the applications that come from them (they
stay on the admin pages). Enabling them again brings their results back at once. Repositories the scan
skips automatically are not hidden. Every change to a project or repository, with who made it and the
note, is in **Admin → Change history** (Projects, Repositories) and on the project's or repository's own
page.

<a id="sandbox-per-application"></a>**The sandbox of one application** can be turned off without disabling its
repository: **Admin → Applications** → the application → **Sandbox** → **Disable the sandbox** (administrators,
and the product owners of its product). It is on by default.

- **Off:** nothing of the application runs in the sandbox cluster. That includes its original components and its
  Make it A copies. The scans still assess it, so its results stay current, but they build and deploy nothing of it.
  New Make it A patches for it are made and verified, but not deployed.
- **The files stay:** its folders in the output repository and its images in the appliance's registry are kept.
  `clusters/sandbox/` leaves them out, so Flux removes them from the cluster.
- **On again:** `clusters/sandbox/` lists them again, and Flux deploys the same manifests with the same images (the
  patched ones of a Make it A copy too), without a build. The next scan of its repository then builds the original
  as usual.

The LLM queue runner applies a change within a few minutes: it regenerates `clusters/sandbox/` in every output repository
and commits it. A scan also leaves the application out when it writes `clusters/sandbox/`. The change history records who
switched it and when. A Make it A copy stays until a scan assesses newer code of its application, also while
the sandbox is off.

<a id="debug-mode"></a>
### Debug mode: a container that crashes at start

A container that crashes when it starts is hard to look into: there is nothing running to `kubectl exec` into, the
generated images have no shell (chiseled and distroless), and an ephemeral debug container (`kubectl debug`,
kubemg's debug session) only sees the processes and files of a container that is running. First read what the
application wrote before it stopped: `kubectl -n <namespace> logs <pod> --previous`, or the **Sandbox cluster**
details on the application's results page.

When that is not enough, an administrator turns on **debug mode** for the application: **Admin → Applications** →
the application → **Sandbox** → **Turn debug mode on**.

![The Sandbox section of an application with debug mode on: the commands to open a shell and start the application](images/admin-app-debug-mode.png#only-light){ .cz-shot }
![The Sandbox section of an application with debug mode on: the commands to open a shell and start the application](images/admin-app-debug-mode-dark.png#only-dark){ .cz-shot }

Within a few minutes the application's pods in the sandbox restart and **stay running without starting the
application**:

- The container runs `sleep` in place of the application, with one replica and without probes. Everything else is
  the application's own: its image, user, environment variables, mounted settings and secrets, read-only root
  filesystem and network policies. What you see is what the application starts in.
- `/cz-debug` holds a static Bash and the BusyBox tools (`ls`, `cat`, `vi`, `ps`, `env`, `wget`, `nc`, `nslookup`,
  ...). They are copied in by an init container; nothing is installed into the image and nothing is built again.

Open a shell in a pod, as root on the appliance or from [kubemg](appliance-admin.md#kubemg), and start the
application by hand to see it fail:

```sh
kubectl -n <namespace> get pods
kubectl -n <namespace> exec -it <pod> -- /cz-debug/shell
/cz-debug/start        # the application's own start command, in the foreground ($CZ_DEBUG_START)
```

`/cz-debug/shell` is Bash with the tools on `PATH`; it prints the start command (the image's `ENTRYPOINT` and `CMD`
with the arguments of the Deployment). Start it as often as you like, with other arguments or environment
variables.

- **Only the sandbox:** debug mode is a patch in `clusters/sandbox/flux/apps` of the output repository. The application's
  own folder, and with it the [other clusters](clusters.md) of the output repository, never see it.
- **Off again:** **Turn debug mode off**; within a few minutes the pods start the application again.
- **While it is on,** the sandbox check reads the application as healthy, because its pods run: the page's
  **Debug mode** mark is what says the application itself is not started. Scheduled jobs (CronJobs) are not put in
  debug mode.
- The change history records who switched it and when. The tools image is `<registry>/cz-debug-tools`, made on the
  appliance from the static `bash-static` and `busybox` of its OS image and pushed to the appliance's registry; a
  machine without those two programs has no debug mode (the scan's log says so).

<a id="own-output-repository"></a>
## An application's own output repository

What works in the sandbox can be the starting point of the application's real deployment. **Admin →
Applications** → the application → **Output repository** (administrators) gives it a repository of its own, one
with a write token under **Admin → Source control**, a branch, and a folder in it (`deploy` by default). Its files
are then **moved there once**:

1. Within a few minutes the LLM queue runner copies the application's folder from the scan's output repository
   to that folder, with its Flux files pointed at the new repository, branch and folder, and commits it there
   (*moved here from ...*). `containerizer.json` says where it came from, and `MOVED.md` says what follows. The
   folder must be empty or missing: one with other files in it is not overwritten (the page says so, and the
   runner tries again every 10 minutes). Until a scan has deployed the application, the move waits.
2. In the scan's output repository, the application's folder becomes a **stub**: `containerizer.json` (with
   `moved_to`), the Flux tenant and sync files, pointed at the application's repository, each component's
   `idp.json` and `k8s.yaml`, and a README. `clusters/sandbox/` still lists it, so **the sandbox deploys it from its own
   repository**: what its team changes there runs in the sandbox too.
3. The page shows **Moved**, with the repository, the folder, the commit and when.

From then on the files are its team's. The scans still **assess** the application, so its results stay current,
but they do not generate, build or deploy it, and they never change or remove its stub (the repository's state
says *Assessed: its files are in its own output repository*). Its Make it A copies are still deployed beside it,
in the scan's output repository, as before.

The sandbox reads the application's repository with a read token registered for the organization it is in, or
else with its write token. On the appliance the LLM queue runner hands it to `cz-sandbox`
(`/var/lib/containerizer/refactor/sandbox-git/<namespace>`, readable by the runner and root only), which puts it in
the namespace's key of the secret store. Allow the repository's host on **Admin → Firewall** if it is another one.

**Back to the scan's output repository** (on the same page) undoes it: the runner removes the stub, so the
application leaves the sandbox, and the next scan of its repository generates and deploys it in the scan's
output repository again. The copy in its own repository stays. To move it somewhere else, go back first. Every
change is in the application's change history.

**Scan now**, on a project's or repository's page or for the ones selected in the lists, runs a full
scan of only those, outside the schedule, for example after a fix was pushed. The other repositories
keep their results from the last full run. A selected one that is disabled (by an administrator, or as a new
repository disabled by default) is enabled first, with the note *enabled by Scan now*; automatic skips (a Dockerfile,
no application code) stay until you **Enable** it. Each **Scan now** is queued as a run of its own, next to the
scan's runs already queued or running (the same selection is not queued twice while it waits), and runs in a work
folder of its own. To scan every enabled repository that no run has processed yet, open **Repositories → Not
scanned**, select them all and press **Scan now**.

Runs of different organization scans that an administrator starts (**Scan now**, **Run now**, **Discover**) do not
wait for each other: the worker starts each one at once, next to the runs already going, up to 4 at a time. A
scheduled run waits until no other run is going. The runs share the machine's repositories in parallel
(below): a run that starts while the others use them all waits for a free one.

Discovery can be run again at any time, for example before a scheduled run, to see the new projects and
repositories first. The **Schedule** runs full scans; new repositories found by them are processed in that run
unless their project is disabled.

### Discovery schedule

The scan's **Discovery schedule** (days and time, UTC) queues a discovery run on its own schedule, for example every
night between weekly full scans. A new scan has one every day at 01:00; a scan made before 0.51.16 has none until
you choose days. Each discovery lists the new and removed projects and repositories, reads every repository's
latest commit and its [`metadata.json`](#external-application-ids-metadatajson) through the provider's API, and at
its end maps the applications to products, so a `metadata.json` added or changed since the last full scan maps its
application the next night, without a clone. A discovery that falls due while another run of the scan is queued or
going is skipped, and the worker's log says so: a full scan reads the same.

![The scan's schedule and its discovery schedule: full scans on Sundays, discovery every day](images/admin-scan-discovery-schedule.png#only-light){ .cz-shot }
![The scan's schedule and its discovery schedule: full scans on Sundays, discovery every day](images/admin-scan-discovery-schedule-dark.png#only-dark){ .cz-shot }

## External application IDs (`metadata.json`)

A repository can name the application it belongs to in another system (a CMDB, a portfolio or service catalogue) in a
`metadata.json` at its root:

```json
{
  "applicationId": "3f2b8c1e-5d6a-4b7c-9e0f-1a2b3c4d5e6f"
}
```

Discovery reads it through the provider's API, disabled repositories too, without a clone; the full scan reads it
again after the clone (a GUID's braces are dropped; letters, digits and `. _ : -`, at most 100 characters). It is kept
with the repository; a repository that no longer has the file loses it at its next discovery or scan. Every
discovery reads every repository's file again, so a `metadata.json` added after the first discovery is found by the
next one: give the scan a [discovery schedule](#discovery-schedule) to have that happen every night.
Each application has an **External ID** (Admin → Applications → the application, administrators).
**Admin → Applications → External IDs** lists the IDs repositories declare that no application has yet, with a proposal
for each: **Link** it to the repository's application (one per application of a split repository), or **Add
application** for a repository no scan assessed (an application for the whole repository, without results until a
scan assesses it). **Link proposals** links every repository that has one application without an ID. The change
history records every ID set.

**Products by external ID**: a product has an **External ID** too (Admin → Products → the product, administrators).
Every application with that ID belongs to the product. The application's ID is its own External ID, or, when it has
none, the `applicationId` its repository's `metadata.json` declares. One ID belongs to one product at most.

- Saving the product's ID maps every application with it to the product at once, also ones mapped to another
  product before.
- After that, every scan run maps the new applications with that ID, and so does setting or linking an
  application's ID.
- An application someone then moves to another product by hand stays there. To take one out for good, clear or
  change its own ID.

The products' external IDs come before the automatic one-product-per-project mapping.

The end of every run (discovery or full) also records how the applications are mapped then. The Grafana dashboard
**Containerizer: application mapping** shows it over time: the repositories that declare an ID in `metadata.json`
(and their share of all repositories), the applications by how they got their product (by external ID, by project,
by hand, none), the declared IDs no application has yet (**Add application** or a full scan makes one) and the IDs
no product has (set the product's External ID). It reads the view `vMappingHistory` with the same login as the
[LLM token usage](appliance-admin.md#llm-token-usage) dashboard.

![A product with the external ID PRD-1042 and its three applications](images/admin-product-external-id.png#only-light){ .cz-shot }
![A product with the external ID PRD-1042 and its three applications](images/admin-product-external-id-dark.png#only-dark){ .cz-shot }

## Forget an application

**Admin → Applications → the application → Forget application** (administrators; type the application's name to
confirm) deletes everything recorded about it: its assessments and findings, components, sandbox checks, LLM jobs and
Make it A orders, LLM usage, egress and link decisions, dev database and sandbox database edits. Its repository is
**disabled** (the note says who forgot it), and a scan of that repository is queued: as for any disabled repository,
it removes the application's files from the output repository and the sandbox prunes its namespace. When a scan of
the organization is running, the next run does it.

To start over with it, enable the repository again on **Admin → Repositories** and scan it: it is assessed as a new
application. The change history keeps the deletion. On the appliance its secret values go too: its OpenBao entries
(`apps/<namespace>/...`), policy and the values copied to the secret store, once its namespace is gone from the
sandbox ([OpenBao](openbao.md#forgotten-applications)).

## What happens to each repository

1. **Listed** through the provider's API, including private and internal repositories the token can
   read. Every run (discovery or full) lists the organization again: new projects and repositories are
   added (a full run processes the new repositories in that run), renamed ones are followed by the
   provider's id, and ones that are gone are marked **removed**. Repositories an administrator disabled,
   or whose project is disabled, stop here.
2. **Skipped automatically** when there is nothing to do, with the reason shown on **Admin →
   Repositories** ([automatic skips](#automatic-skips)).
3. **Cloned** shallow (default branch only, no tags, submodules, symlinks or LFS objects). Clones are
   kept on the appliance, and later runs only fetch the newest commit and reset the work tree to it.
4. **Assessed, built and run**: every feasible component is built and run hardened, failures are matched
   and fixed where a rule knows how, and the application is assessed again ([how it works](overview.md#how-it-works)).
   With **Ask the LLM** on, the LLM is consulted about what the rules are unsure of. Every assessment is
   stored, A or not, so the results pages and trends cover the whole organization.
5. **Selected**: a component is deployed only when it is a server component (web, worker, console, SPA)
   rated **A** on its own (including the stateless requirement), a Linux image can be generated for it,
   and it built and ran in the verification (or ran and only lacked its database or broker).
6. **Security gate**: lint, image build and a run with the pod's security context
   ([security gate](overview.md#security-gate)); the vulnerability scan only with `scan.enabled` (off by
   default), and its findings are reported, not a reason to drop the component (`scan.block_deploy`). A component that fails is dropped, and
   the rest are gated again so the namespace, network policies and GitOps files cover only what is
   deployed.
7. **Images pushed** to the appliance's own registry as `localhost:5000/sandbox/<app>/<component>:<tag>` and
   `:git-<commit>`, which the sandbox cluster pulls from without credentials. The tag is `1.<yyyymmdd>.<hhmm>` of
   the run (semver, so Flux image automation can follow it). Scans have no registry setting: an external
   registry is for the [build pipelines](build-pipelines.md) generated for your real environment, not for the sandbox.
8. **Committed** to the output repository (chosen in the scan's settings among the repositories with a write
   token under **Source control**; none: the results stay on the worker) after every repository, so a long run can be followed and
   survives interruptions.

A repository that is skipped or has no A component loses its folder in the output repository, so the
sandbox stops deploying it. A repository that fails keeps its previous folder and is reported as failed.

A scan runs at most once at a time, and a paused scan does not run at all. If the worker was down at the
scheduled time, the scan runs once when it is back. **Cancel** stops a running scan at once (the worker sees it
within a few seconds): no further repository is started, its LLM calls stop (the connection to the LLM server is
closed, so a self-hosted LLM stops generating), and the repositories in progress are ended with every tool they
started (git, builds). Those are not recorded: they keep the result of their previous scan, and the next run scans
them again. Stopping the worker (a restart, an update) still lets the repositories in progress finish the step they
are on. A scan that has run cannot be
deleted (its history is kept): pause it.

**Repositories in parallel**: the worker processes up to 80% of the machine's CPU cores worth of repositories
at the same time, summed over every run going (a full run, Scan now and Run now share them): one machine-wide
limit, not a setting of each scan. Set `CONTAINERIZER_PARALLEL_REPOS` in the worker's environment to choose
another number. It may be above the number of CPU cores (up to 8 per core): a repository spends much of its
time waiting for the LLM, image pulls and builds, the image scanner and pushes, not on the CPU. Edit
`/etc/containerizer/worker.env` on the appliance and `systemctl restart containerizer-worker`. Each repository
gets its own process.
Results are committed to the output repository one at a time, in the order the repositories finish. Each one
also needs its own memory (about 1 GB, more with **Build and run**) and disk space, and with **Ask the LLM**
each asks the LLM on its own, so a self-hosted LLM gets up to that many requests at once (give llama.cpp that
many slots, `--parallel`); lower the number if the machine runs short of memory.

## Progress of a run

Each full run has a **Progress** page (the link under its status in the scan's **Runs** table, or next to the
progress count in the scan list). It reloads itself every 10 seconds while the run is in progress, and shows:

- **In progress**: each repository being scanned, the step it is on (Cloning or Pulling, Looking for application
  code, Assessing (rules), LLM review, Verifying: build and run, Assessing again, Generating files, Development
  database, Security gate: build, scan, run, Building images, Pushing images, Writing the output files), how long it
  has been on that step and on the repository, and what it waits for inside the step (the LLM call, the components
  in the security gate; in **Verifying: build and run** the component, the attempt (up to 5: each failed build or
  run that a rule can fix is tried again), whether it is building or running, and what ended the previous attempt).
  A step that has taken more than 15 minutes is marked **slow**: a fixed threshold, not a comparison with other
  repositories. Verifying builds each component up to 5 times, and one build may take as long as the scan's
  timeout (30 minutes by default), so a large repository can pass it without being stuck.
- The pace (the average time a repository has taken so far) and an **estimated end** at that pace, and what the run
  as a whole does between repositories (listing the repositories, committing to the output repository, checking
  the sandbox).
- **Where the time goes**: each step's total time over the repositories of the run, its share, and its average per
  repository, so you can see whether a slow scan waits for the LLM, for builds and verification, for the security
  gate or for git. With more than one repository at a time, the times are summed over the processes.
- **Finished most recently** and **Slowest**: the repositories of the run with their result and how long each took.

![Progress of a running organization scan: repositories in progress and where the time goes](images/admin-scan-run-progress.png#only-light){ .cz-shot }
![Progress of a running organization scan: repositories in progress and where the time goes](images/admin-scan-run-progress-dark.png#only-dark){ .cz-shot }

Typical fixes when one step dominates: **LLM review** — queue the LLM reviews ([**LLM reviews**: Queued](#the-llm-queue)) so the
scan uses the rules only, or give a self-hosted LLM more slots; **Verifying** and **Security gate** — scan more
repositories in parallel if the machine has the cores and memory; **Cloning** — the first run clones everything,
later runs only pull. The [Grafana dashboard](#metrics-and-grafana) has the same run over time.

## Dockerfiles for development tools

Some repositories have Dockerfiles (and Compose files) only for the developers' tools: a local database, a build or
test container, a dev container, while the application itself is not containerized. Such a repository would be
skipped as *Has a Dockerfile*, or, enabled, its Dockerfiles would be built and deployed in place of the application.
**Admin → Repositories → (the repository) → Dockerfiles in the repository → Ignore them** tells the scans to
assess its source code and generate the Dockerfiles, as for a repository without them. The next scan of the
repository uses it; the change is in the audit log.

## Files from the secret store

An application may read files that are not in its repository and must not be in its image, such as a certificate
with its private key. On the repository's page (**Admin → Repositories → the repository → Settings**), **Files from
the secret store** with a folder (`/secrets` by default; not `/app`, `/tmp` or a system folder) makes every component
of the repository mount its Secret `<component>-files` there, read-only and optional: every key is a file, its value
the file in base64. On the appliance the files are an OpenBao entry, `apps/<namespace>/<component>-files`
([OpenBao](openbao.md#files-certificates)); in another cluster, the remote key `<namespace>--<component>-files` of its
secret store, which has to exist (empty or not) before Flux's first sync. The scan points every setting whose value
names a key or certificate file (`.pfx`, `.p12`, `.pem`, `.key`, `.crt`, `.cer`, `.jks`, `.keytab`; relative or a
Windows path, not a URL or a release-pipeline placeholder) at that file name in the folder
(`"CertificatePath": "certs\\app.pfx"` becomes `/secrets/app.pfx`): add the file under that name. Nothing to edit by
hand, so a scan again keeps it. The next scan of the repository uses the setting. Without it, a `.pfx` or `.p12` next to the
code is still mounted where the app reads it.

## Repositories with several applications

A scan assesses each repository as one application. A mono-repo that holds several applications, for example
one folder per application under `apps/` or `scenarios/`, would then get one rating for all of them. On the
repository's page (**Admin → Repositories → the repository**), **Applications in this repository** →
**One application per folder matching** a folder pattern relative to the repository (`scenarios/*`,
`services/*`, `teams/*/apps/*`) makes each matching folder its own application. The wildcards are those of file
names (`*`, `?`, `[abc]`), not regular expressions. Several patterns are separated by commas, and one that starts
with `!` leaves its folders out: `apps/*, tools/*, !apps/shared` takes every folder of `apps` and `tools` except
`apps/shared` (200 characters in all).

- its own assessment, rating and results page (the application's source path is the folder), owner and
  product mapping;
- its own sandbox namespace `<repository app>-<folder>` and its own folder in the output repository,
  `<Organization>/<Project>/<Repository>@<folder>`;
- the repository's row sums them up: deployed when one of them is, the best rating, and a table of the
  folders with their results on the repository's page.

![A repository split into one application per folder: the folders with their results, and the setting](images/admin-repository-split.png#only-light)
![A repository split into one application per folder: the folders with their results, and the setting](images/admin-repository-split-dark.png#only-dark)

The repository is still cloned once, and enabling or disabling it applies to all its applications. Folders
that stop matching leave the sandbox at the next scan, and switching back to **The whole repository is one
application** removes the per-folder ones. The applications assessed before the change stay in the
history: hide the old whole-repository one on its application page. Who changed the setting, and when, is in
the change history.

A repository assessed as one application that looks like several (at least three folders at the same level
that each have their own solution, `package.json`, `pom.xml`, `build.gradle`, `go.mod` or `pyproject.toml`, and
hold nearly all of the repository's) gets a note on its page with the pattern filled in. Nothing is split
automatically: it changes the applications' identities in the results, so an administrator decides.

![A repository that looks like 33 applications: the note, and the pattern filled in](images/admin-repository-split-hint.png#only-light)
![A repository that looks like 33 applications: the note, and the pattern filled in](images/admin-repository-split-hint-dark.png#only-dark)

### Not in use

A repository often still holds what nobody uses any more: an old application folder, or the Windows client of an
application that moved to the web. **Not in use** on the repository's page lists what the latest scan found:

- **a component** (also when the whole repository is one application): it counts in neither the rating nor the
  score, and is not built, deployed or given to Make it A, from the next scan. Library code that components in use
  share is still assessed with them. When the sandbox runs a Make it A patch that includes the component, the next
  scan replaces the patch with its own output: order Make it A again.
- **an application** (one per folder): it is not assessed and leaves the sandbox at the next scan; its results are
  hidden at once. The other applications keep their names, which an `!` pattern does not always do. Ticking every
  component of an application disables the application.

Untick to bring it back at the next scan. The change history records who changed it.

![Not in use: the applications of a repository and their components, the Windows client ticked](images/admin-repository-not-in-use.png#only-light){ .cz-shot }
![Not in use: the applications of a repository and their components, the Windows client ticked](images/admin-repository-not-in-use-dark.png#only-dark){ .cz-shot }

The command line splits a repository with `containerizer org ... --split '<project>/<repository>=<pattern>'`
(GitHub has no projects: `_/<repository>`).

## Automatic skips

| Automatic skip | Reason shown, for example |
| --- | --- |
| Has a Dockerfile | `found src/Api/Dockerfile`: the team already containerizes it. Enabled, it is moved from Docker Swarm, Compose, Nomad, Azure Container Apps or ECS to Kubernetes ([platform migrations](platform-migration.md)). When its Dockerfiles only run development tools, [ignore them](#dockerfiles-for-development-tools) |
| No application code | `14 files (.md 9, .yml 3, .json 2), no source code`: documentation, configuration, pipelines, SQL or scripts |
| Language not supported | `Ruby (32 files), but no project the tool can build (...)` |
| Nothing to deploy | `only library, test: 3 projects, nothing that runs on its own` |
| Not updated recently | `no update since 2026-01-07`: no commit on the default branch for the scan's *skip repositories not updated for* days (default 183) |
| Archived, Empty, Fork | as the provider reports (forks only with *skip forks*) |
| Left out by the filter | the scan's include/exclude regular expressions on `project/repository` |

Automatic skips are checked again at every run, so a repository that gets new commits or loses its
Dockerfile is processed again by itself. Archived, empty, filtered and stale repositories are decided
from the provider's API without fetching anything. An administrator can **Enable** a repository
(process it even though a skip applies), **Disable** it (never fetch it; it also leaves the sandbox at
the next run and its results are hidden from the results pages) or set it back to **Automatic**, with a
note in the change history. A disabled project overrides the settings of its repositories.

## Output repository layout

```
cluster/                     the cluster-level kit for every app, once: secret store, signed images (Kyverno), audit policy
<Organization>/
  README.md                  every repository: status, rating, deployed and excluded components with reasons
  org-run.json               the same as data (merged across runs)
  <Project>/<Repository>/    one application (namespace <app>)
    kustomization.yaml       namespace, security policies, components, image tags
    namespace.yaml security.yaml HARDENING.md SECURITY.md MIGRATION.md
    containerizer.json       source URL, commit, images, digests, verification
    gitops/flux/             tenant.yaml, git/sync.yaml, oci/, image automation
    <component>/             Dockerfile, Dockerfile.dockerignore, plan.json, and its objects: a file per kind
                             (deployment.yaml, service.yaml, settings.yaml, ...) and the kustomization.yaml listing them
    gitops/sandbox/          the sandbox's copy of gitops/flux, with its patch (clusters.md)
    pipeline/<provider>/     the image build pipeline for the application's own repository (build-pipelines.md)
    make-it-a.patch          while a Make it A copy runs here in place of the scan's output (refactoring.md)
sandbox/
  README.md namespaces.txt
  flux/bootstrap.yaml        GitRepository + root Kustomization
  idp/                       sandbox identity provider, when a component signs users in
clusters/<cluster>/          development, acceptance, production: the same apps with each cluster's own app list,
                             registry, image promotion and settings (clusters.md)
```

The project folder is the Azure DevOps project, `_` for GitHub (no projects), or the GitLab subgroup
path with `--` for `/`. The **app name** (Kubernetes namespace and image path) is
`<project>-<repository>` in DNS form, prefixed with `app-` when it would be a reserved namespace, shortened
with a hash past 63 characters, and given a hash suffix when two repositories would map to the same name.
Reserved are the cluster's, the platform's and Containerizer's own namespaces: `default`, `kube-*`,
`openshift*`, `flux-system`, `external-secrets`, `containerizer-*`, `cert-manager` and other common add-ons
(`generate.RESERVED_NAMESPACES`). So a repository called `kube-system` or `external-secrets` (a fork of
External Secrets Operator, say) is deployed as `app-kube-system` / `app-external-secrets`, never into the real one;
the same goes for a folder of a split repository (`flux` + `system`) and for `containerizer generate`. The
sandbox never deploys an app folder that names a reserved namespace, whatever made it.

## The sandbox cluster

The appliance's k3s cluster deploys what the scans commit. Fill in `/etc/containerizer/sandbox.env`
(output repository URL, branch and a **read-only** token for it, separate from the scan's write token)
and allow the Git server on **Admin → Firewall**. Every 2 minutes the appliance then:

- puts the read-only token in the secret store for Flux's root sync and for every app namespace listed
  in `clusters/sandbox/namespaces.txt`;
- creates the root `GitRepository` and `Kustomization` of `clusters/sandbox/flux/`. The root creates each tenant
  (namespace with Pod Security "restricted", ServiceAccounts, a namespace-only RoleBinding, read access to
  its own secret store keys), and each app then reconciles as its own ServiceAccount;
- keeps the Flux webhook up to date (below).

<a id="flux-webhook"></a>**Polling and the webhook.** Flux polls the output repository: the root sync and each
app's own `GitRepository` every 5 minutes. So that a deploy does not wait for the next poll, `cz-sandbox` keeps a
Flux `Receiver` (notification-controller, type `generic`) named `containerizer-sandbox` in `flux-system` that names
the root sync's `GitRepository` and every `GitRepository` containerizer generated in the app namespaces. After each
push to the output repository (a scan, a Make it A variant, a connectivity or link decision, an application moved
to its own output repository, the sandbox switches, the configuration backup) the scan worker and the LLM queue
runner call it, and Flux fetches the new commit at once. Its token is made once and kept in the secret store
(`flux-system--cz-webhook`, read by the ExternalSecret `containerizer-sandbox-webhook`); the URL, the
`webhook-receiver` Service's cluster address and the path Flux derives from the token, is in
`/run/containerizer/flux-webhook` (root:containerizer, 0640). The receiver is reached from the appliance itself
only: nothing publishes it. A call that fails (Flux restarting, the receiver not ready yet after the first boot)
is logged once and never fails the push; polling picks the commit up as before.

On another cluster (the generated `gitops/` or `clusters/sandbox/README.md`), Flux polls unless you add a receiver
yourself. To deploy on each push, create a `Receiver` of your Git server's type for the app's `GitRepository`
and point the repository's push webhook at it ([Flux webhook receivers](https://fluxcd.io/flux/guides/webhook-receivers/)):

```yaml
apiVersion: notification.toolkit.fluxcd.io/v1
kind: Receiver
metadata: {name: <namespace>, namespace: <namespace>}
spec:
  type: github                 # gitlab, bitbucket, ... ; Azure DevOps: generic (a service hook to the URL)
  events: [push]
  secretRef: {name: <namespace>-webhook}   # key `token`: an ExternalSecret from the store, never in Git
  resources:
    - {apiVersion: source.toolkit.fluxcd.io/v1, kind: GitRepository, name: <namespace>}
```

The webhook URL is `https://<receiver address>` + the Receiver's `.status.webhookPath`; expose the
notification-controller's `webhook-receiver` Service through your Ingress for the Git server only, and set the
webhook's secret to the same token.

Nothing in the output repository is a Secret: credentials are ExternalSecrets ([secrets](external-secrets.md)).
Apps that need a database, cache or object storage get one from the [lab services](lab-services.md), or a
restored copy of their [development database](dev-databases.md). Apps that sign users in with OpenID
Connect, SAML 2.0 or WS-Federation are pointed at the [sandbox identity provider](sandbox-idp.md). `kubectl` as root on the appliance shows
the result. To deploy the same output repository to another cluster, follow `clusters/sandbox/README.md` in it
(Flux).

**Health in the sandbox.** Each app's Flux Kustomization waits for its Deployments and StatefulSets and for the
ExternalSecrets of the Secrets a pod cannot start without (Data Protection keys, the image pull credential), not
for every object: the ExternalSecrets of a component's secret settings, secret files and keytabs read remote keys
that nobody fills in the sandbox, and the workloads' references to them are optional. `clusters/sandbox/flux/apps` sets
this (`wait: false` with `healthChecks`) on the sandbox's copy only; the app folder's own `gitops/flux` keeps
`wait: true`, so a real cluster waits for every secret ([secrets](external-secrets.md#missing-secrets)).

**The sandbox check.** At the end of each scan, while the sandbox is connected to the output repository, the
worker waits (up to 15 minutes) for Flux to apply the scan's commit and reads back every component's rollout,
readiness, restarts and Warning events, as the read-only verifier account `cz-sandbox` keeps up to date. The result
is the **Sandbox cluster** column and details on each application's results page, and `clusters/sandbox/HEALTH.md` in the
output repository. **Stop** on a running scan ends the wait; the check is then not recorded. An application whose
latest check found a component failing or not ready is read again every 10 minutes (for 14 days): once it is healthy,
say after someone filled its secret values in OpenBao, a new check says so, without another scan. One still failing
keeps the scan's diagnosis. `HEALTH.md` changes with the next scan.

**Container log.** For a component the check found failing or not ready in time, administrators and operators also
see the end of its container's log on the results page (of the previous start when it restarted: the crash), with
secrets masked when the check read it. The log can carry data the application printed, so the page reads it with the
admin login; people who only view results, and `HEALTH.md` in the output repository, do not get it.

![Container log of a failing component](images/results-sandbox-log.png#only-light){ .cz-shot }
![Container log of a failing component](images/results-sandbox-log-dark.png#only-dark){ .cz-shot }

## The LLM queue

With **Ask the LLM** on, **LLM reviews** chooses when the LLM is asked:

- **Inline** (the default): during the scan, as before.
- **Queued**: the scan asks the LLM nothing and the rules decide; the component reviews wait in the
  LLM queue and their answers are used by the next scan of each repository
  ([queued LLM reviews](source-control.md#queued-llm-reviews): what is queued, in what order, and how an
  answer takes effect). Use it with a slow self-hosted LLM. LLM-heavy mode needs inline reviews.

![Organization scan settings: Ask the LLM with queued LLM reviews](images/admin-scan-llm-mode.png#only-light){ .cz-shot }
![Organization scan settings: Ask the LLM with queued LLM reviews](images/admin-scan-llm-mode-dark.png#only-dark){ .cz-shot }

**Admin → LLM queue** (administrators and operators) shows:

- the jobs waiting, in the order the runner takes them: the repository and component, why it is queued
  (uncertain, or a second opinion on the rules' blocker or rewrite verdict) and the estimated tokens and
  time; for a running job, what it does now: **Asking** an LLM (named) only while one of its calls is answered,
  **Waiting for an LLM** while a call waits for a free request, else **Running** with its progress (generating,
  verifying, deploying). **Top**, **Up**, **Down** and **Bottom** move a job; new jobs still go in by their priority.
  **Skip** takes one out of the queue. **Cancel** stops a running job: the runner sees it within a
  few seconds, its LLM calls stop at once (the connection is closed, so a self-hosted LLM stops generating), a
  refactoring order does not go on to its build, the sandbox or the next order of an LLM-heavy chain, and the job
  is recorded as skipped (*cancelled by …*); **Requeue** starts it again;
- at the top, the totals: jobs waiting and running, by kind (uncertain, second opinion); their
  estimated tokens in and out; the LLM time they need at the measured speed with the parallel requests
  set, for example *~7 h 20 min of LLM time (3 in parallel)*, and when they would all be done if the
  queue ran without a pause; what the estimate is learned from; and, outside the hours, when they next
  start;
- the finished jobs: each answer (verdict and confidence, the reasoning and the question on the job's
  page), with the tokens and time it really took, failures (a job is tried three times, five minutes
  apart and more, before it fails) and skipped jobs. **Requeue** puts a failed or skipped one back;
- repositories whose reviews are all answered since their last scan, with **Re-scan now**: a full scan of
  only that repository, so the answers apply without waiting for the schedule;
- the settings: **Paused**; the days and hours (UTC) the runner may start jobs (no day selected: every
  day; From and To empty: all day; 22:00 to 06:00 runs past midnight, and the night belongs to the day it
  started); **Only when idle**: no organization scan running and the machine's 1-minute load average per
  CPU below the limit (0: the load is not looked at); **Parallel requests**, as many as the worker's own
  LLM answers at once (a registered LLM has its own, see [several LLMs at once](source-control.md#the-llm));
  **Jobs at once**, how many jobs the runner works on at the same time, asking an LLM or building and verifying
  (0, the default: every LLM request at once plus one at the LLM, and beside them as many building or verifying as
  the machine takes); and the **built-in LLM's order** and **calls up to** beside
  the registered LLMs (the appliance only). The page lists the LLMs in their order with the requests in progress on
  each (**Asking now**): each LLM call of a job goes to the first that takes its size and has a free request, and
  gives it back once answered, so a job that builds or deploys holds no LLM
  ([how jobs and LLM requests are scheduled](source-control.md#how-jobs-and-llm-requests-are-scheduled)). The
  runner looks at the settings before each job; a job it has started finishes.
- **Approval**: which kinds of job wait for an administrator's approval (component reviews, refactoring orders,
  egress reviews and link reviews; all of them by default), and the rules that approve some by themselves:
  **Approve automatically under** a number of estimated input tokens (0: none, every job of the ticked kinds
  waits), **while fewer jobs are queued or running than** a number (0: any length of the queue). A small job that
  arrives when the queue is full waits, and is approved by itself, highest priority first, as the queue gets
  shorter; a big one always waits for an administrator. Each automatic approval says so on the job
  (*automatic: estimated under 2,000 tokens and the queue had room*). **Approve all** approves every waiting job.
- **Reject automatically after** a number of hours (0: never): a job waiting for approval or queued that long
  (counted from its approval when it had one) is skipped, with the reason. **Requeue** starts its wait again.

After a button on a job (move, skip, approve, reject, requeue) the page opens at that job, or at the one that takes
its place, not at the top.

Every change to a job (queued, moved, skipped, requeued, answered, failed) and to the settings is in
**Admin → Change history**.

**Estimates.** Each queued job's input tokens are estimated from the length of its question (3.5
characters a token to begin with) and its output from the answers before it (1,500 tokens to begin
with). From every answer the runner learns, separately for each LLM (server and model): the characters
per token of its tokenizer, the answer length of each kind of job, and its speed (prompt and generation
tokens per second when the server reports its timings, as llama.cpp does, otherwise tokens per second
from the time each answer took). Each figure is a moving average that gives the newest answer a weight
of 0.2. The queue's time is the sum of the jobs' times divided by the parallel requests; the speeds are
as measured with the parallel requests of the time, so this is a rough estimate. It does not include
waiting for the hours or for the machine to be idle. Until an LLM has answered once, the page says
*time: learning*.

**The runner** is `containerizer llm-queue`, a process of its own next to the scan worker
(`containerizer-llm-queue` on the appliance). It uses the worker's database login, opens the LLM
registered under Source control & LLM with the worker's key (or uses the worker's environment
settings), writes into the worker's answer cache, and serves its metrics on port 9465: the jobs by
status, kind and reason, the oldest waiting job, the estimated tokens and LLM time waiting, jobs finished, and the
LLM usage of its answers (feature `assessment-queued`). On another machine, give it the worker's
settings and the same `CONTAINERIZER_AI_CACHE` (shared), or rely on the next scan finding the answer in
the queue; [`monitoring/systemd/containerizer-llm-queue.service`](../monitoring/systemd/containerizer-llm-queue.service)
is a unit for it. A job it is asking when it stops goes back to the queue.

## Security

- Each token is only sent where it belongs: the read-only token to its own server's API and its own
  organization's clone URLs, the write token only to push the output repository, which is never scanned
  ([how the tokens are protected](source-control.md#how-the-tokens-are-protected)). Git gets each token
  scoped to one repository URL, not in `.git/config`, the process list or clone URLs.
- Clones are made with symlinks off, no submodules, and the `file`/`ext` transports disabled. The
  scanner never executes scanned code, but building and running the images does execute the
  repositories' build steps. That is why the appliance is a dedicated machine with an outbound
  allow-list for every build.
- Registry credentials are written only to a temporary Docker config (mode 700) for the run.
- Nothing secret is written to the output repository, and build logs are not copied there.

## Metrics and Grafana

The worker exports Prometheus metrics about the scans, the worker process and the machine, and the
appliance's Grafana (`https://<appliance>/grafana/`, linked as **Grafana ↗** on the admin pages) has a
dashboard of them: scans running and waiting, time since the last successful run, progress of the
current run, repositories by state (`disabled_admin` counts repositories disabled directly or through
their project) and latest result, time per repository, clones and pulls, pushed images, LLM usage
(calls, tokens and estimated cost by repository and feature, [platform migrations](platform-migration.md#llm-usage)),
the [LLM queue](#the-llm-queue) (jobs waiting, the oldest one, the runner open or waiting, jobs answered
and failed), and the machine's CPU, memory, disk and network.

![Grafana dashboard: scans, the machine running the worker, and the worker process](images/grafana-scans-dashboard.png#only-light)
![Grafana dashboard: scans, the machine running the worker, and the worker process](images/grafana-scans-dashboard-dark.png#only-dark)

Alert rules are included ([`monitoring/prometheus/containerizer-alerts.yml`](../monitoring/prometheus/containerizer-alerts.yml)):
worker down, run failed, no successful run for 8 days, runs not starting, repositories failing, disk
over 90 %, memory low. The metric names are listed in [`containerizer/metrics.py`](../containerizer/metrics.py).
