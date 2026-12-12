# evals

Measurements of how well the gateway works. They are run by hand, and their
results are written into [`docs/`](../docs).

| File | Measures | Result |
| --- | --- | --- |
| `search_eval.py`, `tool_search.yaml`, `catalog.py` | how often tool search finds the right tool | [search-eval.md](../docs/search-eval.md) |
| `search_experiments.py` | what was tried to keep search accurate at 1,000 tools | [search-at-scale.md](../docs/search-at-scale.md) |
| `benchmark.py` | start-up time, search speed, the delay added to each call | [benchmarks.md](../docs/benchmarks.md) |
| `real_agent_trial.py`, `agent_requests.yaml`, `agent_flow_report.py` | a real AI agent doing 20 everyday requests | [agent-trial.md](../docs/agent-trial.md) |
| `injection_false_positives.py` | how often clean text is wrongly flagged as an attack | printed |

`make eval-search` and `make bench` run the two generated reports.
