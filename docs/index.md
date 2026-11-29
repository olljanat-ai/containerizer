---
description: Find out which of your applications can run as Linux containers on Kubernetes, why, and get hardened builds and manifests for the ones that can.
hide:
  - navigation
  - toc
---

<div class="cz-hero" markdown>

# Which of your applications can run in containers?

Containerizer scans your whole application portfolio, rates every application from **A** (container-ready: a modern
stack that moves to containers without code changes) to **E** (not feasible: stays on Windows), explains each obstacle with a fix and references,
plans the move in waves (what can run in Linux containers now, what after code changes, what stays on Windows), and generates hardened
Dockerfiles and Kubernetes manifests for everything that can move. Then it proves them by building,
running and deploying them in its own sandbox cluster.

[Get started](appliance.md){ .md-button .md-button--primary }
[How it works](overview.md#how-it-works){ .md-button }
[GitHub](https://github.com/olljanat-ai/containerizer){ .md-button }

</div>

![Containerization readiness overview: business units, products and applications with their ratings](images/results-overview.png#only-light){ .cz-shot .cz-hero-shot }
![Containerization readiness overview: business units, products and applications with their ratings](images/results-overview-dark.png#only-dark){ .cz-shot .cz-hero-shot }

<div class="cz-stats" markdown>

<div markdown>
**A–E**
<span>a rating per application, with the why behind it</span>
</div>

<div markdown>
**Wave 1**
<span>the components that can run in Linux containers now, even when the rest stays on Windows</span>
</div>

<div markdown>
**B → A**
<span>one LLM order makes the code changes, verified in the sandbox</span>
</div>

<div markdown>
**1 VM**
<span>web UI, scanner, SQL Server, k3s sandbox, registry, Grafana</span>
</div>

</div>

## Why Containerizer?

<div class="grid cards" markdown>

-   :material-scale-balance:{ .lg .middle } **Rules first, AI last**

    ---

    A data-driven rule set classifies every component, so results are repeatable, explainable and
    free. An LLM is asked only about what the rules are unsure of, and its answers are validated first.

    [:octicons-arrow-right-24: How it works](overview.md#how-it-works)

-   :material-school:{ .lg .middle } **Learns by doing**

    ---

    When unsure, it builds and runs the container, matches failures, patches the plan and retries.
    Fixes that work become rule proposals that a person approves, so the next run needs no retries.

    [:octicons-arrow-right-24: Rule review](rule-review.md)

-   :material-shield-check:{ .lg .middle } **Secure by default**

    ---

    Chiseled images, non-root, read-only root filesystem, no capabilities, seccomp, Pod Security
    `restricted`, and a gate that scans with Trivy and Grype. Every exception is recorded with its reason.

    [:octicons-arrow-right-24: Security gate](overview.md#security-gate)

-   :material-source-branch:{ .lg .middle } **Your whole organization**

    ---

    Schedule scans of Azure DevOps, GitHub and GitLab organizations. New repositories are found
    automatically, and the A-rated ones are pushed and committed for Flux.

    [:octicons-arrow-right-24: Organization scans](scheduled-scans.md)

-   :material-kubernetes:{ .lg .middle } **Proven in a sandbox**

    ---

    A built-in k3s cluster deploys what was generated and reports "deployed and healthy" or exactly why
    not, even with a restored copy of the application's development database.

    [:octicons-arrow-right-24: The sandbox cluster](scheduled-scans.md#the-sandbox-cluster)

-   :material-wrench:{ .lg .middle } **A migration plan, not just a verdict**

    ---

    Every blocker maps to a Linux replacement: System.Drawing to SkiaSharp, WCF to CoreWCF, Windows
    Service to a worker service, with packages, steps and checks.

    [:octicons-arrow-right-24: Migration assistant](overview.md#migration-assistant)

-   :material-source-pull:{ .lg .middle } **Refactoring patches, verified**

    ---

    For a B-rated application the LLM makes the targeted code changes, one file at a time. The patch is
    applied to the assessed commit, checked with the rules, built and run before you download it.

    [:octicons-arrow-right-24: Refactoring patches](refactoring.md)

-   :material-pipe:{ .lg .middle } **Build pipelines for your CI**

    ---

    GitHub Actions, GitLab CI/CD or Azure Pipelines, for where the code lives: build every component,
    SBOM and scan it on pull requests, push and sign from the default branch, as a patch to `git am`.

    [:octicons-arrow-right-24: Build pipelines](build-pipelines.md)

-   :material-server-security:{ .lg .middle } **Runs in your network**

    ---

    One immutable appliance with signed upgrades and roll back, only SSH and HTTPS in, and outgoing
    traffic blocked except for hosts an admin allows. Use Claude, your own self-hosted LLM, or the
    appliance's [built-in CPU LLM](appliance-admin.md#built-in-llm) when you have no GPU.

    [:octicons-arrow-right-24: Appliance](appliance.md) · [The LLM](source-control.md#the-llm)

-   :material-account-lock:{ .lg .middle } **Built for management and audit**

    ---

    Single sign-on, admins, product owners and operators, an audit log of every change, an access log,
    and trends over time.

    [:octicons-arrow-right-24: Sign-in and roles](sign-in.md)

</div>

## See it in action

<div class="cz-feature" markdown>

<div markdown>

### Every application, explained

Open an application to see its components, the rating, the main obstacles, and for each finding what
to change, why, and where to read more. Everything links back to the rule that decided it.

[How it works :octicons-arrow-right-24:](overview.md#how-it-works)

</div>

![Application page with components, findings, fixes and references](images/results-application.png#only-light){ .cz-shot }
![Application page with components, findings, fixes and references](images/results-application-dark.png#only-dark){ .cz-shot }

</div>

<div class="cz-feature cz-reverse" markdown>

<div markdown>

### Start with what is ready

An application rated for the parts that must stay on Windows often has components that can run in Linux
containers today. Its migration plan splits it into waves: what runs now (and is in the sandbox already),
what follows after code changes, what stays on Windows, and the calls between the parts.

[Migration plan :octicons-arrow-right-24:](overview.md#migration-plan)

</div>

![Migration plan: wave 1 in the sandbox, wave 2 after code changes, the components that stay on Windows and the calls between the parts](images/results-migration-plan.png#only-light){ .cz-shot }
![Migration plan: wave 1 in the sandbox, wave 2 after code changes, the components that stay on Windows and the calls between the parts](images/results-migration-plan-dark.png#only-dark){ .cz-shot }

</div>

<div class="cz-feature" markdown>

<div markdown>

### From blocker to a concrete plan

The migration assistant turns each blocking finding into a Linux-compatible replacement with
packages to add and remove, steps and checks. What can't move is marked "keep on
Windows" instead of being forced.

[Migration assistant :octicons-arrow-right-24:](overview.md#migration-assistant)

</div>

![Migration assistant with replacements and steps](images/results-migration-assistant.png#only-light){ .cz-shot }
![Migration assistant with replacements and steps](images/results-migration-assistant-dark.png#only-dark){ .cz-shot }

</div>

<div class="cz-feature cz-reverse" markdown>

<div markdown>

### Make it A

One order has the LLM fix everything that keeps a B application from A, verifies and repairs the patch,
assesses it again and deploys the patched copy to the sandbox in place of the application's scan output. Every order shows its
tokens and time, and needs an administrator's approval until you trust it.

[Refactoring patches :octicons-arrow-right-24:](refactoring.md#make-it-a)

</div>

![The Refactoring box with Make it A and its estimate](images/results-make-it-a.png#only-light){ .cz-shot }
![The Refactoring box with Make it A and its estimate](images/results-make-it-a-dark.png#only-dark){ .cz-shot }

</div>

<div class="cz-feature" markdown>

<div markdown>

### See what every app needs from the network

Each application's page draws what it connects to, from its configuration, its NetworkPolicy, what the
sandbox blocked and the other applications it calls. An LLM proposes the egress rules the configuration explains and flags the suspicious ones;
a person approves, and `connectivity.yaml` next to the manifests gives the firewall team the FQDNs.

[Egress and network connectivity :octicons-arrow-right-24:](egress.md)

</div>

![The network connectivity of an application: an approved API, a linked application, a suspicious paste site and blocked addresses](images/results-connectivity-diagram.png#only-light){ .cz-shot }
![The network connectivity of an application: an approved API, a linked application, a suspicious paste site and blocked addresses](images/results-connectivity-diagram-dark.png#only-dark){ .cz-shot }

</div>

<div class="cz-feature cz-reverse" markdown>

<div markdown>

### Connect the applications that call each other

Components in different repositories and products are linked when one's configuration names the other's service,
the sandbox sees the call, or the LLM matches an internal name. A person confirms the link; both NetworkPolicies
allow it, and both `connectivity.yaml` files document it.

[Links between applications :octicons-arrow-right-24:](egress.md#links-between-applications)

</div>

![How the applications connect: their components and the links between them](images/connectivity-portfolio.png#only-light){ .cz-shot }
![How the applications connect: their components and the links between them](images/connectivity-portfolio-dark.png#only-dark){ .cz-shot }

</div>

<div class="cz-feature" markdown>

<div markdown>

### Watch the portfolio move

Trends show how ratings change over time per business unit and product, so you can see the effect
of each fix and each newly learned rule, and, with the working Make it A patches counted, what the
patches would achieve before they are merged.

[Install the appliance :octicons-arrow-right-24:](appliance.md)

</div>

![Readiness trends over time](images/results-trends.png#only-light){ .cz-shot }
![Readiness trends over time](images/results-trends-dark.png#only-dark){ .cz-shot }

</div>

<div class="cz-feature cz-reverse" markdown>

<div markdown>

### Know what builds what, and what it talks to

The inventory lists, across every application, the binaries the A-rated builds produce, the databases their
connection strings name and the external services and NServiceBus transports they use, with when each was first
and last seen. Search a binary, a database server or a host to find every application behind it.

[The inventory :octicons-arrow-right-24:](inventory.md)

</div>

![The inventory: every database on one server](images/results-inventory.png#only-light){ .cz-shot }
![The inventory: every database on one server](images/results-inventory-dark.png#only-dark){ .cz-shot }

</div>

<div class="cz-feature" markdown>

<div markdown>

### Tag it, filter by it

Administrators and operators tag applications (customer-facing, PCI, migration wave 1, ...), and everyone
filters the front page by a tag: the tiles and bars then count only those applications. The **Rating** row
below the tags lists only the applications of one rating (A+, A, B, C, D or E).

[Application tags :octicons-arrow-right-24:](sign-in.md#application-tags)

</div>

![The front page filtered by a tag](images/front-tags.png#only-light){ .cz-shot }
![The front page filtered by a tag](images/front-tags-dark.png#only-dark){ .cz-shot }

</div>

<div class="cz-feature cz-reverse" markdown>

<div markdown>

### Scans that run themselves

Define organization scans on the admin pages, by day and time or on demand. **Discover** first lists
the projects, repositories and latest commits without cloning anything, so deprecated ones can be
disabled before the full scan. Every repository shows its last result, and skipped ones are listed with
the reason, such as "no source code".

[Organization scans :octicons-arrow-right-24:](scheduled-scans.md)

</div>

![Repositories of an organization scan, skipped ones disabled with the reason](images/admin-repositories-disabled.png#only-light){ .cz-shot }
![Repositories of an organization scan, skipped ones disabled with the reason](images/admin-repositories-disabled-dark.png#only-dark){ .cz-shot }

</div>

<div class="cz-feature" markdown>

<div markdown>

### Who owns which repository?

Every scan reads who committed where in the last six months. Give the developers their business units, and the
repositories and products nobody mapped get a suggested business unit, weighed by commits. To start with, each Azure
DevOps project (GitLab subgroup) becomes a product, with its applications mapped to it.

[Developers and ownership :octicons-arrow-right-24:](developers.md)

</div>

![Products and repositories nobody mapped, with the business unit their developers suggest](images/admin-developers-suggestions.png#only-light){ .cz-shot }
![Products and repositories nobody mapped, with the business unit their developers suggest](images/admin-developers-suggestions-dark.png#only-dark){ .cz-shot }

</div>

<div class="cz-feature cz-reverse" markdown>

<div markdown>

### A slow LLM never holds up a scan

With a CPU-only or busy LLM, scans can leave the LLM reviews to a queue: uncertain components first,
then a second opinion on blockers. Reorder it, limit it to quiet hours or an idle machine, and see how
many tokens and hours are left, estimated from the speed it has measured on your LLM.

[The LLM queue :octicons-arrow-right-24:](source-control.md#queued-llm-reviews)

</div>

![The LLM queue with token and time estimates learned from earlier answers](images/admin-llm-queue.png#only-light){ .cz-shot }
![The LLM queue with token and time estimates learned from earlier answers](images/admin-llm-queue-dark.png#only-dark){ .cz-shot }

</div>

<div class="cz-feature" markdown>

<div markdown>

### From finding to a verified patch

For applications that need targeted code changes, an operator presses **Make it A**. The LLM makes
the changes, then Containerizer applies them to the assessed commit, runs the rules again and builds and
runs the container. You get a coloured diff, the result per finding and a `.patch` to apply with `git am`.

[Refactoring patches :octicons-arrow-right-24:](refactoring.md)

</div>

![A verified refactoring patch as a coloured diff](images/admin-refactoring-diff.png#only-light){ .cz-shot }
![A verified refactoring patch as a coloured diff](images/admin-refactoring-diff-dark.png#only-dark){ .cz-shot }

</div>

<div class="cz-feature cz-reverse" markdown>

<div markdown>

### Read the patch like a repository

**Browse the code** opens the application's files as they were at the assessed commit and as they are with the
patch: a folder tree with the changed files marked, any file with its changed lines highlighted, and both
sides next to each other. It is kept with the order, so it still works after the repository has moved on.

[Browse the code :octicons-arrow-right-24:](refactoring.md#browse-the-code)

</div>

![The code browser of a refactoring order: the folder tree and a patched file](images/admin-refactoring-code.png#only-light){ .cz-shot }
![The code browser of a refactoring order: the folder tree and a patched file](images/admin-refactoring-code-dark.png#only-dark){ .cz-shot }

</div>

<div class="cz-feature" markdown>

<div markdown>

### When the tool is wrong, say so and test your idea

A build that failed because of Containerizer itself can be **flagged** where you see it. Write what you think
would fix it and the LLM tries it: the component is built and run with and without the change, and the report
says whether it helped; with *Keep trying* it goes on by itself until the component runs or it is stuck.
**Failure classes** groups every failed build and run by what failed and counts the applications, so the most
common failure is the first one you see. Each try shows the system prompts the LLM works under, and you can change them for that try. Export the reports as JSON for the maintainers, with the names you choose replaced
by random words.

[Bug reports :octicons-arrow-right-24:](bug-reports.md)

</div>

![Let the LLM try: a hint per bug report, the change and whether it helped](images/admin-bug-tries.png#only-light){ .cz-shot }
![Let the LLM try: a hint per bug report, the change and whether it helped](images/admin-bug-tries-dark.png#only-dark){ .cz-shot }

</div>

<div class="cz-feature cz-reverse" markdown>

<div markdown>

### A person approves what the AI learns

Fixes the learning loop discovers arrive as rule proposals with their evidence. Approve, edit or
reject them; approved rules make the next run faster and AI-free.

[Rule review :octicons-arrow-right-24:](rule-review.md)

</div>

![Rule review with a proposed rule and its evidence](images/rule-review-detail.png#only-light){ .cz-shot }
![Rule review with a proposed rule and its evidence](images/rule-review-detail-dark.png#only-dark){ .cz-shot }

</div>

<div class="cz-feature" markdown>

<div markdown>

### From B to A, running in the sandbox

The front page lists the applications a verified **Make it A** patch makes A, and whether that patched copy runs
in the sandbox right now.

[Make it A :octicons-arrow-right-24:](refactoring.md#make-it-a)

</div>

![The front page: applications a verified patch makes A, one running in the sandbox](images/front-a-patches.png#only-light){ .cz-shot }
![The front page: applications a verified patch makes A, one running in the sandbox](images/front-a-patches-dark.png#only-dark){ .cz-shot }

</div>

<div class="cz-feature" markdown>

<div markdown>

### From A to A+: OpenTelemetry without a code change

**Make it A+** instruments an application rated A with OpenTelemetry in the sandbox: the agent of its runtime is
injected, no code changes, no LLM, no build. It is A+ once its traces, metrics and logs arrive, and Grafana shows
them: every application's page links to its own traces, metrics and logs (filtered by HTTP status when you look
for the failing requests) and to its pods, readable without sign-in when the results pages are. The trends show
how many of the A are A+.

[A+: OpenTelemetry :octicons-arrow-right-24:](telemetry.md)

</div>

![The results page of an A+ application with its OpenTelemetry box](images/results-make-it-a-plus.png#only-light){ .cz-shot }
![The results page of an A+ application with its OpenTelemetry box](images/results-make-it-a-plus-dark.png#only-dark){ .cz-shot }

</div>

<div class="cz-feature cz-reverse" markdown>

<div markdown>

### Try what already runs

The parts of an application that are ready run in the sandbox before the rest is changed. The front page lists
every application that runs there, whole or in part ("12 of 16 components"), with a link to open it, and the
application's page says the same at the top.

[Migration plan :octicons-arrow-right-24:](overview.md#migration-plan)

</div>

![The front page: applications running in the sandbox, whole or in part, with a link to open each](images/front-running.png#only-light){ .cz-shot }
![The front page: applications running in the sandbox, whole or in part, with a link to open each](images/front-running-dark.png#only-dark){ .cz-shot }

</div>

<div class="cz-feature" markdown>

<div markdown>

### Operations you can see

The scan worker exports Prometheus metrics about scans, the process and the VM, with a Grafana
dashboard included in the appliance.

[Metrics and Grafana :octicons-arrow-right-24:](scheduled-scans.md#metrics-and-grafana)

</div>

![Grafana dashboard of the scans](images/grafana-scans-dashboard.png#only-light){ .cz-shot }
![Grafana dashboard of the scans](images/grafana-scans-dashboard-dark.png#only-dark){ .cz-shot }

</div>

## Try it

<div class="cz-cta" markdown>

Download the appliance from the latest release, boot it, and point it at your source control.

[Install the appliance](appliance.md){ .md-button .md-button--primary }
[How it works](overview.md#how-it-works){ .md-button }
[Releases](https://github.com/olljanat-ai/containerizer/releases){ .md-button }

</div>
