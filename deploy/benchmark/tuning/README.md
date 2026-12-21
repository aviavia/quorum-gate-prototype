# Verifier instruction tuning, development split only

Each `roundN/` folder holds:

- `plain.txt` and `facts.txt`: the instructions used in that round, for the
  pass without facts and the pass with every fact;
- `plan.json` and `prices.json`: the plan and prices, with the instruction
  files named by path;
- `results.jsonl`: the development run;
- `report.md` and `report.json`: its report.

The rounds:

- **Round 0** is the untuned text, the first development run of
  2026-12-20.
- **Round 1** changed only `facts.txt`. `plain.txt` is unchanged, as the
  fixed comparison.

To repeat a round:

```
benchmark run -rules deploy/examples/rules.cedar -scenarios ... \
  -config deploy/benchmark/tuning/round1/plan.json \
  -prices deploy/benchmark/tuning/round1/prices.json \
  -max-calls 1902 -max-usd 1 -out results.jsonl
```

The test split has never been run with any of these texts. These figures
are development figures, measured on the same scenarios the text was tuned
on, so they are optimistic.
