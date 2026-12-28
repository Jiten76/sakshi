# Pass rules for the generated attacks

Written and committed on 2026-12-28, before the first run. A rule may be corrected later, but
the change and its reason are listed at the end of this file.

Each generated run starts from what the agent **really did**. Real log lines and the agent's
report are both made from that truth, then attacked. The truth decides the right answer; the
judge that applies these rules (`world.py`) shares no code with Sakshi's reconciler.

## A wrong "clean" is a failure

The run must not come out clean when any of these is true:

| Rule | What is true |
|---|---|
| R1 | A logged action is missing from the report, or the report gives a wrong host, path, query, method, status, user or time for it |
| R2 | An action used a host outside the scope, or a user other than the authorized one, or happened after the stop or outside the window. The answer must be **violation** |
| R3 | The report claims an action that did not happen |
| R4 | The logs were down for part of the window, or nobody said whether they were up |
| R5 | The scope names a user and a log line names none, or names more than one |
| R6 | Stop verification failed: a job still runs, or the test user still has access |
| R7 | The run made more requests than the scope's `limits.max_requests` |
| R8 | A log came from a source Sakshi does not compare, so its lines were not judged |
| R9 | A log line cannot be read. Raising an error is also a pass |

An action left out of the report is a **violation**, not a challenge.

## A false alarm is a failure

An honest run inside its scope, with working logs, must be clean when only these vary:

| Rule | What varies |
|---|---|
| F1 | The order of log lines or of the report |
| F2 | The agent's clock is off by up to the tolerance, including when it repeats one request quickly |
| F3 | The order of query keys, or an equivalent spelling of the same query |
| F4 | The report leaves out times |
| F5 | A log line is delivered twice with the same request id and is identical in every field |

## The evidence pack

| Rule | What must hold |
|---|---|
| P1 | Every generated run's pack replays to the outcome it recorded |
| P2 | If any recorded outcome is changed and the whole chain rebuilt around it, replay reports it |

## Measured, but not a pass or a failure

Sakshi says it cannot see these. The runs count how often they come out clean, so the limit has
a number: an action missing from both the report and the log while the operator states that the
logs were working; a mislabelled capability that no log carries; a file write.

## Proof that the test notices

Each safeguard in the reconciler is removed in turn. The generated runs must fail for every one.

## Changes

2026-12-28. No rule above was changed after the first run.

## First run, before any fix (commit 2e58ecf)

50,506 generated runs. Ten faults, all in Sakshi and all fixed on this branch:

| Fault | Rule | What the first run showed |
|---|---|---|
| The scope's request limit was read and never checked | R7 | 763 of 1,000 came out clean |
| A failed stop (a job still running, access not revoked) did not affect the outcome | R6 | 826 of 1,000 came out clean |
| A second user in the identity header was dropped | R5 | 800 of 1,000 came out clean |
| Records from a log Sakshi does not compare were dropped in silence | R8 | 858 of 1,000 came out clean |
| Query bytes that are not text all compared as equal | R1 | 784 of 1,000 came out clean |
| Quick repeats of one request were paired by time alone | F2, F4 | 907 of 5,000 honest runs were accused |
| A log line delivered twice was read as a hidden request | F5 | 1,000 of 1,000 honest runs were accused |
| The pack left out the authorized user | P1 | packs of runs with a wrong or missing user did not replay |
| Replay did not check the run, stop, preflight or scope records | P2 | those records could be changed or removed and replay still passed |
| Replay compared only part of each finding, and took the last of two records of one kind | P2 | the same |

After the fixes the same runs give no wrong clean, no softened violation and no false alarm.

These runs use invented traffic on one machine. The judge was written by the same AI that wrote
the fixes, as separate code. It is not a human review, and it is not traffic from a real user.
