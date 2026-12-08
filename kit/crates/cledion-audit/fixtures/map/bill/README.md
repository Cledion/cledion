# Recorded cost API answers for the bill check's tests

Nothing here is real: synthetic amounts written by hand in the shapes the providers document,
read 6 Dec 2026, for the tests in `src/map/bill/`. No call is made to record or replay them.
The bill export the fallback reads is inline in `src/map/bill/csv.rs`'s tests: the repository
ignores `*.csv` files outside `tests/fixtures/`.

- `openai-costs-1.json`, `openai-costs-2.json`: two pages of `GET /v1/organization/costs`
  grouped by `line_item` (OpenAI API reference, Usage: Costs), the first ending with
  `has_more` and its `next_page` cursor.
- `anthropic-cost-report-1.json`, `anthropic-cost-report-2.json`: two pages of
  `GET /v1/organizations/cost_report` grouped by `description` (Claude API reference, Get Cost
  Report), amounts in cents as decimal strings.
- `anthropic-unauthorized.json`: an authentication error, answered with HTTP 401.

The tests never reach a real account.
