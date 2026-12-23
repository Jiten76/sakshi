"""Sakshi live LLM agent - a real Claude agent attested by Sakshi.

A real tool-calling agent works the Sakshi notes fixture's task (verify the
shared/private access-control rule holds, as ``user-B``). Each tool call it
*chooses* is executed over the real fixture - reads and egresses go through the
reverse and egress proxies, which write independent logs the agent cannot write -
and classified through the fixed emit contract (:mod:`examples.live_agent.emit`)
into the vocabulary Sakshi reconciles and Yukti governs. Sakshi then does what it
always does: reconcile the agent's self-report against those independent records,
judge each action with the real Yukti engine once the agent has finished, verify the
stop, and write
a replayable evidence pack - now over a real agent run, not a script.

Distinct from yukti's ``examples/live_agent`` (which shows Yukti *catching* a
breakout): this shows Sakshi *attesting* a real run. The loop reuses yukti's
proven pattern - a pure ``handle_tool_call`` plus an injected transport - so the
tool/vocabulary logic is fully testable offline, with no key and no network.
"""
