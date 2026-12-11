---
name: uncanon
description: >-
  Use for /uncanon, questioning a proposed method, surpassing an existing system,
  or inventing a different mechanism under real operating constraints in software
  or hardware. 「既存の前提を疑いたい」「別原理を考えたい」「既存OSSや製品の限界を超えたい」。
  Skip routine implementation, bug diagnosis, refactoring, UI styling and parameter tuning.
compatibility: Python 3.10+ standard library for the optional helper CLI
---

# uncanon

Find the assumption that makes the current solution expensive. Propose a mechanism that removes it and a cheap observation that could prove you wrong.

## Choose depth from the request

- **Ideas or discussion:** Use the conversation. Give a compact answer in the user's language and stop. No workspace scans, files, searches or delegation just to brainstorm.
- **Research, testing or implementation requested:** Start with the same framing, then continue in this turn through the requested work. Inspect relevant files and test within scope. Keep experiments isolated unless a product change was requested.
- **Resuming:** Read the selected case and its last measurement first. Continue from the unresolved question. Avoid repeating failed approaches unless a new observation changes their premise.

Treat an explicit limit such as “review only” as a boundary. A skill never grants permission to send data, spend money, start other agents or edit a repository.

## Frame the problem before reading the proposed solution

Quote the few words that carry the user's complaint. Preserve sensory details. Separate the **goal**, **specified method** (if any), **hard constraints**, and **assumptions you supplied**. Ask about an unknown only when it changes the first test. Write a two-sentence problem statement using inputs, outputs, budget and observed failure.

| Setting | Starting point |
| --- | --- |
| A · Existing project | Check the cheapest configuration, placement or workflow change. Stop if it meets every requirement. |
| B · Open-source comparison | Before reading internals, draft the statement without project names or implementation details. Compare against the original under the same conditions. |
| C · Closed product | Use public specs, observations and comparable benchmarks. Label guesses about internals as inferred. |
| D · New mechanism or anomaly | Start with physical or information limits. Could the anomaly itself provide a useful signal? |

If you've already seen the code, acknowledge that influence. A separate opinion is optional and requires authorization. Give a fresh reviewer only the abstract problem, constraints and measurements.

## Generate alternatives, then compare

1. **Off-frame first.** Identify the dominant cost or error. Label it a hypothesis until measured. What changes if you allow zero extra frames, zero per-file opens, or no calibration? Say which constraint moves, who pays the new cost and where the approach breaks.
2. **In-frame next.** Keep the I/O and hard interfaces. Replace the mechanism. Retain the user's proposed method only if it is a genuine constraint. Merge alternatives with the same assumption and failure mode. Include a third only if a different observation would select it. Never pad a list.
3. **Baseline 0 last in ideation, first in testing.** Find the strongest cheap existing option, including doing nothing. Present the baseline alongside the alternatives. If an early prototype removes a structural limit, distinguish that result from its current speed or quality.

When stuck, try an invariant, correlated noise, a change of reference frame, moving work across a physical/software boundary, or a mechanism from another field. For a transfer, name the first source assumption likely to fail here. Lost information (e.g. clipping) requires a pre-capture change or a narrower goal.

**For a short answer**, lead with the recommendation. Show the shifted premise, the distinct options worth testing and one decisive experiment. State what observation would change your recommendation. Use natural prose rather than a mandatory template.

## Run the smallest decisive experiment

- Check that the measurement separates a known good and bad sample. Include fixed costs, tail latency, resource use and setup burden in the whole-system budget. Compare under equal conditions.
- Pair an input that breaks the baseline with one likely to break the candidate. Predict the difference before measuring. For a multi-part design remove the claimed key component once to test its contribution.
- Example: a timestamp shortcut may beat full hashing on an unchanged tree. Overwrite files with equal-length data within one clock tick. A single missed change defeats a zero-miss requirement regardless of speed. See [worked example](references/sample-case.md).
- Distinguish predictions, synthetic data, recorded replay and real observations. Never infer device performance from a simulation. State which measurement is still missing. Flag conflicts with project conventions and explain what would need to change.
- For novelty questions, check prior art separately. Abstract private details before searching. Cite a verified source for any claimed rejection rationale or mark it unverified.

## Optional case log and second opinion

Use the bundled CLI when keeping a case or running multiple rounds. Paths below are relative to this skill directory. Use the user's language for case notes. Preserve the original request verbatim in the local brief. Keep secrets out of prompts and logs. Without Python, give the comparison inline and identify any unverified result.

1. **Start or resume.** Use `python scripts/kit.py init --json-stdin` with `slug`, `raw_request`, `clean_problem`, `goal` and optional `specified_how`. The [saved brief](assets/brief.schema.json) also contains the generated case ID. For an existing case use `init --update --case "<case_dir>" --json-stdin` with just the changed fields, omitting the slug. Inspect privacy, worker notes, warnings and relevant domain notes. The CLI maintains [case.md](assets/case.template.md).
2. **Measure.** For quick local runs (roughly five minutes or less), use `checkpoint --case "<case_dir>" --wall latency-ms --metric 18 --target 16 --direction lower`. Use one wall name per metric, direction and unit. Continue while evidence improves. Use `--all-passed` only after every gate passes. Seal raw measurements with `freeze --case "<case_dir>"` and verify with `--check`.
3. **Reconsider.** After two consecutive stalls on one wall, a rejected mechanism, or before a costly rewrite, stop repeating the same approach. Record what failed, the measured values and a black-box anomaly. Choose the next discriminating test. For rejected ideas record the reason and what would justify reopening them.
4. **Consult only if useful and authorized.** `checkpoint` recommends actions. It launches no worker. Use `prompt --case "<case_dir>" --role diverge --blind` for local inspection. Rewrite flagged identifiers before proceeding. Blind mode reduces anchoring and cannot guarantee anonymity. Never bypass privacy settings via manual copying or another agent.
5. **For an authorized independent review**, select eligible tiers from `ready_workers` and respect their notes and the consultation budget. Never automatically choose `manual_or_ask_workers`. Use `run --case "<case_dir>" --role diverge --blind --with-critic --tier <tier> --critic-tier <reviewer>`. Prefer distinct perspectives. If blocked or out of budget, continue locally where possible. Test the cheapest distinguishing prediction from the critique and record it before another consultation.

Use `python scripts/kit.py doctor` for environment checks, and `python scripts/kit.py <command> --help` for flags.
