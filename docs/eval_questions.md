# Evaluation questions

The questions that run automatically are in [`data/eval_questions.json`](../data/eval_questions.json), with the facts that a right answer must contain.

```bash
threatgraph eval --no-llm    # does retrieval find the facts? takes seconds
threatgraph eval             # are the written answers right, too?
```

There are 15: seven on ATT&CK facts, two that need counting, four on our reports, and two that must be refused because the evidence has no answer.

A fact `"APT29|G0016"` means that either form counts. `at_least` allows an answer to leave some out.

**First result (2027-01-02, `qwen3.5:4b`, one report extracted).** 15 of 15 for retrieval and 15 of 15 for answers. The check only looks for the expected facts. Reading the answers showed mistakes that it cannot see: a hedged count, a wrong technique match stated as fact, and a list mixed up with another one. Those three causes are fixed. So always read a sample of the answers too.

**Limits.** The expected facts were taken from ATT&CK 20.2 and from the reports by the same person who built the retrieval, so a perfect score only shows that nothing is broken. To measure quality, we need questions written by team members who have not seen the code.

ATT&CK itself cites most of our reports. To test extraction fairly, compare it with ATT&CK's list (`data/candidate_reports.csv` has the technique IDs for each report) and do not count facts that the graph got from ATT&CK.

## Ideas that are not automated yet

- How does the report about [X] relate to known APT techniques?
- What is the attack chain described in the latest report?
- What new TTPs appear in reports from the last 30 days that our detections do not cover?
- Cluster recent campaigns by shared techniques.
