# policy-test action

Runs `mcp-gateway-guard policy test` on your policy test files in GitHub Actions.
Each failing case becomes an error annotation on the line where the case starts,
titled with its name.

```yaml
- uses: vinayak533/mcp-gateway/actions/policy-test@<full commit SHA>
  with:
    files: |
      policy-tests/*.yaml
```

Inputs, the example workflow, what gets installed and how inputs are kept out
of shell scripts: [docs/policies.md, "Policy tests in CI"](../../docs/policies.md#policy-tests-in-ci-github-actions).

- `action.yml`: the three steps (set up Python, install, run).
- `policy_test.py`: the install and run steps, in Python so they behave the same
  on every runner. Tested in `tests/test_policy_test_action.py`; CI runs the
  whole action in `.github/workflows/policy-test-action.yml`.
