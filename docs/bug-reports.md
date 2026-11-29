# Bug reports

Sometimes a build or a run fails in the scan's verification because of Containerizer itself, not because of the
application: a generated Dockerfile that cannot work, a setting the tool misread, a `docker` command it put
together wrongly. Administrators can **flag** such a case where they see it and later **export** every flagged
case as one JSON file for whoever maintains Containerizer, with the names you choose replaced.

Nothing is sent anywhere: the export is a file you download and pass on yourself.

## Flag a failed build or run

On an application's page, a component whose build or run failed has **Flag as a Containerizer bug** at the end of
its *Build and run* block, with room for a short note on why it looks like the tool's fault.

![The Build and run block of a failed component, with the note field and Flag as a Containerizer bug](images/results-bug-flag.png#only-light){ .cz-shot }
![The Build and run block of a failed component, with the note field and Flag as a Containerizer bug](images/results-bug-flag-dark.png#only-dark){ .cz-shot }

The case is copied at that moment, because the next scan of the application replaces the component's logs:

- the component's facts (name, project path, role, target framework, verdict) and the application's rating and
  commit;
- the verification result and its excerpt;
- every attempt's Dockerfile, `docker build` command and log (up to 300,000 characters each: its start and its end);
- the component's findings (rule, severity, title, evidence).

The application's source code is not copied. Secrets are masked in the logs when the scan stores them. A component
has one open report: flagging it again replaces the copy, and **Remove the flag** deletes it (a report that has
tries is closed and kept instead, see below).

## Bug reports

**Admin → Bug reports** lists the flagged cases with their notes.

- **Views.** The page opens on the **Open** reports. **Resolved and closed** shows the ones that are dealt with,
  and **All** shows everything; each view says how many it has.
- **Resolved** marks a report as fixed, **Close** puts one aside that will not be fixed or was not a bug after
  all, and **Reopen** brings either back. Both leave the Open view, and neither removes anything: a resolved or
  closed report keeps its case and its tries.
- **Resolved automatically.** An open report is marked resolved by itself, the next time this page is opened, when
  all three hold: one of its tries got five stars, the application's latest scan rates it **A**, and the latest
  sandbox check found the component deployed and healthy. The status then says *automatically: ...*. A report a
  person has set a status on, a reopened one included, is left alone.
- **Labels.** Give a report labels (comma-separated, such as `nuget, windows path`) to keep similar cases
  together. The labels of the view are listed above the table with their counts; click one to see only its
  reports, in any view. Labels are free text, up to eight a report.
- **JSON** exports one report alone, and **Remove** deletes a report that has no tries.

![Admin, Bug reports: the flagged cases, Export JSON and the anonymization keywords](images/admin-bug-reports.png#only-light){ .cz-shot }
![Admin, Bug reports: the flagged cases, Export JSON and the anonymization keywords](images/admin-bug-reports-dark.png#only-dark){ .cz-shot }

## Failure classes

A flag is one case you happened to look at. **Failure classes**, on the same page, shows all of them at once:
every component whose build or run failed in its application's latest scan, grouped by what failed and counted.
The class with the most applications is first, because a fix for it helps the most.

![Failure classes: what fails, in how many applications and components, with Flag all and Ignore](images/admin-failure-classes.png#only-light){ .cz-shot }
![Failure classes: what fails, in how many applications and components, with Flag all and Ignore](images/admin-failure-classes-dark.png#only-dark){ .cz-shot }

The class of a failed component is taken from the reason and the end of the log that its scan stored, without
anything that names the application:

| What the log has | The class | Example |
|---|---|---|
| A compiler, NuGet, MSBuild or TypeScript error code | the first code | `NU1301`, `CS0246`, `TS2307` |
| npm's error code | that code | `npm ENOTSUP` |
| An exception (a failed run is looked at for this first) | its type | `System.DllNotFoundException` |
| None of these | the first error line, with paths, quoted names and numbers taken out | `docker: invalid spec: <path>:<path>: too many colons.` |

A build class and a run class are kept apart. Open a class to see its components, each with a link to its
application and what that one said. The table shows how many applications and components a class has and how many
of them are flagged already.

What you can do with a class:

- **Flag all** makes a bug report of every component of the class that has no open one (at most 50 at a time),
  each with the class as its label and *Failure class: ...* as its note. The reports are then in the table above:
  export them, or let the LLM try a fix on one and use what works for the others.
- **Ignore** takes a class off the list when the applications are at fault and not Containerizer (a Windows-only
  service, a feed nobody has access to). It moves to **Ignored**, where **Watch again** brings it back. Components
  that fail the same way later land in the ignored class too.
- **The note** says why a class is ignored or what fixes it. **Save** stores it without changing anything else.

Nothing is stored about the failures themselves: the classes are read from the latest scans every time the page
opens, so a class disappears when its components build and run again. Only what you decided about a class (ignored
or watched, the note, and who set it) is kept (`cz.FailureClass`, schema 67). The [export](#the-export) carries
the classes with their counts, so the maintainers see which failure is the most common, not only the flagged cases.

## Working through B-rated applications

A rating of **B** means *targeted code changes*: the application should become **A**, or there should be a
recorded reason why it cannot. The aim is that no application stays B without a decision. Nothing here happens
by itself: it is the order in which an administrator works through them.

1. **Make it A** ([Refactoring patches](refactoring.md#make-it-a)). Most B applications end here.
2. **Try again with your own words.** When the patch does not verify, flag the failed component and use
   *Let the LLM try* below with what you think is wrong, allowing code changes when the build plan is not enough.
   Go on from the best try, not necessarily the latest.
3. **Flag what looks like the tool's fault** and export it, so Containerizer gets fixed. After the fix, scan the
   application again.
4. **When none of that makes it A, decide which case it is**, label the report with it, and act:

| Case | What to do |
|---|---|
| Containerizer is still wrong | Keep the report open for the maintainers (label it, for example `tool`) |
| The tries showed a real obstacle in the code: a Windows-only API or library, a component that cannot move | Propose a rule for it ([Self-learning loop](overview.md#self-learning-loop)). Once a person approves it, the application is rated by that rule: **C** when part of it must stay on Windows and the rest can move, **D** when it needs a port. Then mark the report resolved |
| It only needs work no LLM managed | Hand the best try's patch (**Download .patch**) to a developer, label the report (for example `developer`), and close it |

- **Do not change a rating because attempts failed.** A rating says what the code needs, not how well the LLM or
  the tool did; it changes only through a rule a person approved. An application that cannot be made A leaves B
  by getting the rule that says why.
- **Persistent storage is not a reason for B.** A component that keeps its own data rates A when it otherwise runs
  with configuration only: it is shown as *Stateful* and deployed with a persistent volume and one replica
  ([Application data on persistent volumes](overview.md#application-data-on-persistent-volumes)). An application
  that is B only because of its data is a case to flag.

## Let the LLM try

Often you already have an idea of what would fix the case. Write it under the report in **Let the LLM try**, in your
own words (*build on the full image and add libgdiplus*), choose whether the LLM may change code, and Containerizer
tests the idea for you:

![Let the LLM try: tries with their ratings, the LLM's changes, and Continue from this try](images/admin-bug-tries.png#only-light){ .cz-shot }
![Let the LLM try: tries with their ratings, the LLM's changes, and Continue from this try](images/admin-bug-tries-dark.png#only-dark){ .cz-shot }

1. The LLM queue (a job of the kind *Bug report try*; it needs no approval unless you tick that kind in the
   queue's settings, since an administrator asked for it) takes the
   application's source at the flagged commit from the scan worker's clone.
2. It builds and runs the component as it is, with the version installed now. If that works, the result is
   **Already fixed** and the LLM is not asked.
3. It asks the LLM for a change that follows your words (below).
4. It builds and runs the component again with that change, and compares.

### What the LLM may change

- **The build plan**, always: the base image, OS packages, environment variables, writable folders, build
  arguments, files removed in the build, the runtime line.
- **The application's code**, up to the number of lines you choose: 25, **50 (the default)**, 100, 200, 500 or
  1,000, or *No code changes*. The LLM first names the files it needs to read (from the application's file list:
  up to three, or six when it may change more than 100 lines), then gives edits of those files; together they may
  change at most the lines you allowed. A larger allowance means a longer answer from the LLM, and with a slow
  self-hosted LLM a longer wait. Edits that change more, that do not match the file, or that remove
  what the application does are refused; the LLM gets one more chance, then the try goes on without a code change.

A try makes at most three LLM calls and two builds, so it cannot run for long. The scan's own Dockerfile text is
not edited directly: it follows from the plan.

### Keep trying

One try is one idea. With **Keep trying: up to 2, 3, 5 or 8 tries** in the try's form, the next try starts by
itself after a try that still fails, with nobody in between:

- It starts from **the best state so far**: from this try's changes when the try got further than where it
  started, otherwise from what this try started with (its changes are left out).
- It works under the same words of yours, the same code allowance and the same system prompts, and the LLM is told
  what the earlier tries of the row changed and how each ended, so that it tries something else.

The row ends at the first of these, and the last try says which:

| The row ends when | The try shows |
|---|---|
| The component builds and runs | *Done trying: it builds and runs* |
| The number of tries you chose is used up | *Stopped trying: 5 tries: the number you chose* |
| Two tries in a row end with the same failure (more tries would not change it) | *Stopped trying: 2 tries in a row ended with the same failure* |
| The LLM finds nothing to change, or the try could not be made | *Stopped trying: the LLM found no change to try* |
| You stop it | the waiting try is *Cancelled* |

Each try of a row is an ordinary try: it is kept, rated, shown with **try 2 of 5** next to it, and can be
continued by hand. While tries of a report wait or run, **Stop the waiting or running tries** next to the report's
name skips the waiting ones and cancels the running one (it ends within seconds); a row ends with them, since only
a finished try starts the next. Marking a report resolved or closing it stops its tries too. The tries are also
jobs on the **LLM queue** page, where each can be skipped or cancelled alone, and when the kind *Bug report try*
needs approval there, every try of a row waits for it.

A row costs at most three LLM calls and two builds per try, so *up to 8 tries* is at most 24 calls.

### Every try is kept, and any of them can be continued

Nothing of a try is thrown away: your words, the LLM's diagnosis, its plan change, the code change as a diff (with
**Download .patch**) and the result stay with the report, and all of it goes into the export. A report that has
tries cannot be removed, only closed; flagging the component again after a new scan closes the old report and
keeps it.

**Continue from this try** under any finished try starts the next one from that try's changes (its plan change and
its code change), not from the flagged commit and not necessarily from the latest try: when the third idea made it
worse, go on from the second. The page shows each try under the one it continues. A continued try takes its
parent's result as its starting point, so it builds once.

### The rating

Each try has a result, compared with where it started, and stars for how far the build and run got:

| Stars | The build and run with the change |
|---|---|
| ★☆☆☆☆ | the build fails |
| ★★☆☆☆ | it builds, the run fails |
| ★★★☆☆ | it builds and runs into a known finding |
| ★★★★☆ | it runs, and stops only at missing external services |
| ★★★★★ | it builds and runs |

| Result | Meaning |
|---|---|
| **Helped** | It builds and runs with the change |
| **Got further** | It still fails, but later than before (more stars) |
| **Did not help** | It fails as before |
| **Worse** | It gets less far than before |
| **Already fixed** | It builds and runs with this version without any change |
| **Nothing to try** | The LLM found no change that does what you wrote (its reasoning is shown) |
| **Not tried** | The source at the flagged commit is gone, the component is no longer built in Linux, Docker is away, or the parent's code change no longer applies |

**Best so far** marks the try to go on from: the most stars, then the smallest change, then the earliest.

A try changes nothing for the application itself: its next scan builds it as before, and the repository is never
written to. What a try found is feedback for whoever fixes Containerizer, and a patch you can apply yourself.

The try needs an LLM (Admin → Source control & LLM) and an organization scan on this machine that still has the
commit; scan and flag the application again when it has moved on.

## System prompts

A system prompt is what Containerizer tells the LLM about its role. A try asks the LLM two kinds of question, each
under its own system prompt, and **System prompts of this try** in the try's form shows both, ready to edit:

| Prompt | Used in the try for | The same built-in text is used elsewhere for |
|---|---|---|
| The plan change | What fails, and which build-plan change follows your words | Component reviews where the rules are unsure, and the diagnosis of a failed build or run |
| The code change | The edits of the files the LLM read | Every code change of a refactoring order |

![System prompts of this try, in the form of a try: the two texts, ready to edit](images/admin-system-prompts.png#only-light){ .cz-shot }
![System prompts of this try, in the form of a try: the two texts, ready to edit](images/admin-system-prompts-dark.png#only-dark){ .cz-shot }

- **A changed text is used for that try alone.** Scans, refactoring orders and other tries keep the built-in texts;
  nothing on the appliance changes. A text you leave as it is stays the built-in one.
- **Continue from this try** carries a try's replaced prompts into the next form, so a wording that worked stays
  until you change it back.
- The question itself (the evidence, the files, your words) and the form of the answer are not part of a system
  prompt: an answer must still be the JSON its question asks for, so keep that instruction when you rewrite one.
- A try shows which prompts it replaced, and the export carries them with the try, next to its result and its
  rating, together with the built-in texts of that version (`builtin_system_prompts`). That is how better wordings
  are found: the maintainers compare what a replaced prompt achieved across reports, and a wording that clearly
  works better becomes the built-in text of a later version of Containerizer.

Version 0.54.7 let an administrator replace system prompts for the whole appliance. That is gone: a prompt
replaced there is no longer used after the update, and the built-in texts apply again.

## Anonymization keywords

Give the words the export must not carry, one per line: company, product, project, host and people's names.

- Each keyword is replaced everywhere in the export (logs, paths, Dockerfiles, application and component names,
  your notes) by a random word such as `maple-3f9a`.
- The same keyword gets the same word within one file, whatever its case, so the case stays readable: a feed
  host is still the same host in every line.
- Every export draws new words, and the mapping is neither in the file nor kept.
- Longer keywords are replaced first, so `build01.contoso.local` goes as a whole before `contoso`.
- Application and component names are replaced only when they are listed.

Open the file before you send it: a name that is not listed stays.

## The export

**Export JSON** downloads the reports shown (the view and the label you are looking at; the open ones by default)
as `containerizer-bug-reports-<date>.json`:

```json
{
 "format": "containerizer-bug-reports/1",
 "containerizer": "0.54.7",
 "exported_at": "2026-11-27T12:10:00Z",
 "anonymized": {"keywords": 3, "replacements": 41, "how": "each keyword is replaced by one random word, the same within this file"},
 "builtin_system_prompts": {"plan": "...", "code": "..."},
 "failure_classes": [
  {"class": "build:NU1301", "stage": "build", "title": "NU1301", "state": "watched", "note": "",
   "applications": 4, "components": 7, "flagged": 2,
   "members": [{"application": "maple-3f9a", "component": "maple-3f9a.Api", "report": 3,
                "message": "The local source '…' doesn't exist."}]}
 ],
 "reports": [
  {
   "id": 3, "status": "open", "flagged_at": "2026-11-27T12:04:00", "labels": ["nuget", "windows path"],
   "note": "restore asks a Windows folder",
   "application": "maple-3f9a", "rating": "B", "commit": "abcdef0123456789...",
   "component": {"name": "maple-3f9a.Api", "project": "src/maple-3f9a.Api/maple-3f9a.Api.csproj", "role": "web"},
   "verification": {"status": "build-failed", "detail": "..."},
   "attempts": [{"attempt": 1, "stage": "build", "dockerfile_and_command": "...", "log": "..."}],
   "findings": [{"rule": "cert-store", "severity": "config", "title": "...", "evidence": "..."}],
   "tries": [{"id": 412, "continues": null, "hint": "build on the full image and add libgdiplus", "state": "done",
              "outcome": "further", "score": 2, "code_lines_allowed": 0,
              "auto": {"n": 1, "of": 3, "next_job": 418},
              "before": {"status": "build-failed", "steps": "...", "log_tail": "..."},
              "llm": {"diagnosis": "...", "plan_patch": {"base": "full", "add_packages": ["libgdiplus"]}},
              "after": {"status": "run-failed", "steps": "...", "log_tail": "..."},
              "plan_patch_total": {"base": "full", "add_packages": ["libgdiplus"]}, "code_patch": ""},
             {"id": 418, "continues": 412, "hint": "log to the console instead of d:\\logs", "state": "done",
              "outcome": "helped", "score": 5, "best": true, "code_lines_allowed": 50, "code_lines_changed": 7,
              "system_prompts": {"code": "... Never remove a logging appender ..."},
              "code_patch": "diff --git ..."}]
  }
 ]
}
```

`failure_classes` is every [failure class](#failure-classes) of the latest scans, the ignored ones too, and is
left out when one report alone is exported. A try of a [row](#keep-trying) has `auto`: which try of how many it
was, and `next_job`, `stopped` (why) or `done`.

Reports are kept in the database (`cz.BugReport`, schema 65) until an administrator removes them; only
administrators can flag, read and export them.
