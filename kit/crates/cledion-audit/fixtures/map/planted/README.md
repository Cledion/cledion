# The map's planted cases

Nothing here is real: `facts.json` and `planted.json` were written by the repository's own
generator, under its option for the kit's map, from a seed:

    uv run --locked python -m example.traces --seed 7 --anchor 2026-11-30 --map-planted --out runs/traces/map-planted

- `facts.json`: the per-process aggregates the map reads (`cledion.map_facts` 1.0.0), seventeen
  made-up processes, each built to raise exactly the flags it names and to rank as it says.
- `planted.json`: what the map must find for each: its flags (with their effects), measurable or
  mapped only with its reasons, its task shape, its estimated verdict and the cases people settle;
  the ranking's order and the processes it proposes.
- `map.json`: the map's judgement of these facts (`cledion.map` 1.0.0) with the bundled
  thresholds, estimates and money defaults; a golden file. It holds the map's own output (flags,
  ranks, verdicts, reason codes, the proposal), and of the money only, per candidate, the
  expected saving, the outcome, the reason code and a SHA-256 of its figures (its numbers, no
  text), so that a change of wording in `money/` leaves it alone and a changed figure does not.

`src/map/planted.rs` holds the map to them, and its output, cut that way, to `map.json` byte for
byte; `example/traces/tests/test_map_planted.py` holds the first two equal to the generator's
output.
