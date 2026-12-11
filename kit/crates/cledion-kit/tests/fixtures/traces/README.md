# Synthetic exports for the tool's tests

Nothing here is real: the files were written from a seed by a synthetic trace generator, which
this repository does not hold. The secrets in them are random strings shaped like secrets and
open nothing.

- `otel/traces.json.gz`: the process `doc-type-classify` over 3 weeks, gzipped: 435 calls.
- `bedrock/`: the process `ticket-fields` over 2 weeks, as written: 36 calls in 34 files.
- `vertex/request_response_logging-000000000000.json.gz`: the process `refund-decision` over 2
  weeks, gzipped: 34 calls.

The calls end the day before 2026-11-30, so the tests end their window there (`window_end`).
