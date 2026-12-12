# scripts

Helpers for people working on the project. Nothing here is needed to use the
gateway.

| File | Does |
| --- | --- |
| `download_models.py` | downloads the search models after cloning (`make models`) |
| `venv_run.py` | runs a tool from the project's `.venv`, for the git hooks |
| `demo.py` | the gateway and tiny agent shown in the recorded demo ([docs/demo](../docs/demo)) |
| `search_smoke.py` | checks a running gateway answers a search (used by the Kubernetes CI job) |
| `mutation_score.py` | reports how many deliberately planted bugs the tests catch |
| `update_confusables.py` | refreshes the Unicode look-alike character data |
