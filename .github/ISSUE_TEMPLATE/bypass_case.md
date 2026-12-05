---
name: Bypass corpus case
about: Add a payload the gateway already handles correctly (not a working bypass)
title: "corpus: "
---

<!--
STOP if the payload gets through: a call the policy should deny reaches a
server, an approval shown for one call runs another, or the audit chain is
changed without `audit verify` noticing. Do not open a public issue. Report it
privately: SECURITY.md, "Bypass challenge".
-->

**Corpus file**

<!-- sql.yaml, paths.yaml, arguments.yaml, tools.yaml or injection.yaml -->

**The case**

```yaml
- {id: , tool: , args: {}, expect: deny, check: , why: }
```

**What it tries**

<!-- One or two sentences: the trick, and why a firewall might miss it. -->

**Output of running it**

<!--
How to add and run a case: bypass-corpus/CONTRIBUTING.md. Paste the output of
  pytest "tests/test_bypass_corpus.py::test_policy_verdict[<file>:<id>]"
(for injection.yaml: test_injection_verdict[injection:<id>]).
-->

```text

```

**Version or commit**

<!-- mcp-gateway-guard --version, or the commit you tested. -->
