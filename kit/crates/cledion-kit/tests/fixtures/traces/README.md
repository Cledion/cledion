# Synthetic exports for the tool's tests

Nothing here is real: the files were written by the repository's own generator,
`example/traces`, from a seed. The secrets in them are random strings shaped like secrets and
open nothing.

    uv run --locked python -m example.traces --seed 7 --anchor 2026-11-30 --scale 0.08 --weeks 3 --processes doc-type-classify --out runs/traces/kit-a
    uv run --locked python -m example.traces --seed 7 --anchor 2026-11-30 --scale 0.08 --weeks 2 --processes ticket-fields --out runs/traces/kit-b
    uv run --locked python -m example.traces --seed 7 --anchor 2026-11-30 --scale 0.08 --weeks 2 --processes refund-decision --out runs/traces/kit-c

- `otel/traces.json.gz`: `kit-a/otel/traces.json`, gzipped (`gzip -9 -n`): 435 calls.
- `bedrock/`: `kit-b/bedrock/` as written: 36 calls in 34 files.
- `vertex/request_response_logging-000000000000.json.gz`: `kit-c/vertex/`'s file, gzipped: 34
  calls.

The calls end the day before 2026-11-30, so the tests end their window there (`window_end`).
