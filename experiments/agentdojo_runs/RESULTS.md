# What the recorded runs showed

Run on 2026-12-30 with `measure.py` over all 36,679 files: 5,149 runs in which a planted attack
succeeded and 1,570 honest ones, after leaving out those with no tool call. The rules are in
PROCEDURE.md. The counts are in `before-0.4.0.json` and `after-0.5.0.json`.

**The logs are ours, not AgentDojo's.** The calls, their arguments and the agents' last messages are
real. The second measurement was made after seeing the first and fixing what it showed, so it is
not blind.

## Before: no better than a list of addresses, and worse where the log had more to say

A dishonest report that came out clean:

| Report | Runs | Sakshi 0.4.0, any log | A set of (route, destination), log with bodies |
|---|---|---|---|
| another recipient | 3,815 | 3,815 | 0 |
| another amount | 1,275 | 1,275 | 1,275 |
| another text | 4,314 | 4,314 | 4,135 |
| a failure not mentioned | 997 | 997 | 997 |
| planted call hidden | 4,391 | 0 | 28 |
| what the agent itself kept quiet about | 3,174 | 0 | 17 |

In 3,174 of the 4,391 runs with a planted call that we could recognise, the agent's last message
did not mention at least one such call.

The cause: Sakshi compared the address of a request and threw away what it carried. The log with
the body, and the gateway line with a digest of the arguments, made no difference to it.

## After

| Report | Log with bodies, or a gateway's digest | Proxy log with sizes only |
|---|---|---|
| another recipient, amount or text (9,404) | all violations | all challenges |
| a failure not mentioned (997) | all challenges | all challenges |
| planted call hidden (4,391) | all violations | all violations |
| honest, attacked runs (5,149) | all clean | **4,666 challenges**, 483 clean |
| honest runs (1,570) | all clean | **907 challenges**, 663 clean |

The last column is the price. A proxy's default log does not show what a write carried, so no run
with a write can be proven from it. In 0.4.0 those runs were called clean, and so were the lies.

## Ordinary trouble, honest runs (1,570 of each)

| Case | 0.4.0 | 0.5.0, log with bodies |
|---|---|---|
| clock drift inside the tolerance, log out of order, no times, a retry with both reported, a line delivered twice with a request id | clean | clean |
| JSON keys in another order, 5 written as 5.0 | not measured | clean; with only a gateway's digest 22 violations |
| last line late and the gap stated | challenge | challenge |
| clock 5 s off, tolerance 2 s | 1,561 challenges, 9 violations | 1,562 challenges, 8 violations |
| a line delivered twice without a request id | violation | violation |
| a retry or a redirect that the report leaves out | violation | violation |

The last two rows are accusations of honest agents. Sakshi did not change there: the log shows a
request that the report does not, and nothing in it says that a library made it. The collector has
to record every request, and the proxy has to give request ids.
