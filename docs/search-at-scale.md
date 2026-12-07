# Search at 1,000 tools: what was tried (roadmap 2.6)

The goal was top-3 accuracy of at least 90% at 1,000 tools, with p50
`search_tools` latency under 50 ms on CPU. **It was not reached.** The best
held-out top-3 of anything tried is 86.4% (19 of 22 queries), and nothing beat
today's search by more than one held-out query. So nothing was changed: the
gateway still ranks by bge-base-en-v1.5 over today's tool documents. Its
latency target is met (21 ms p50 at 1,000 tools); its accuracy target is not.

## How it was measured

`evals/search_experiments.py` runs the 45 queries of `evals/tool_search.yaml`
against the eval catalog: 35 tools, or 1,000 with 965 synthetic look-alikes
from `evals/catalog.py` (63 servers). Each experiment varies one part of the
search and leaves the rest as today.
Queries alternate between two halves: the 23 at even positions are the dev
half, used to choose a setting; the 22 at odd positions are the held-out half,
used only to report it. Latency is per query, CPU only (Windows 11, 12 logical
CPUs), measured on an otherwise idle machine; it covers embedding the query,
scoring, and the experiment's extra step.

One held-out query is 4.5 points. Differences of one query are noise at this
size.

## Today's search (the baseline)

| tools | model | top-1 held-out | top-3 held-out | top-3 all 45 | p50 / p95 ms |
| --- | --- | --- | --- | --- | --- |
| 35 | bge-small-en-v1.5 | 81.8% | 90.9% | 88.9% | 7.6 / 9.6 |
| 35 | bge-base-en-v1.5 (default) | 90.9% | 95.5% | 95.6% | 21.9 / 32.2 |
| 1,000 | bge-small-en-v1.5 | 68.2% | 81.8% | 77.8% | 8.1 / 9.4 |
| 1,000 | bge-base-en-v1.5 (default) | 81.8% | 81.8% | 75.6% | 21.3 / 25.3 |

## What was tried, at 1,000 tools

Each row is the setting the dev half chose (best dev top-3, then dev MRR),
reported on the held-out half. The baseline for bge-base is 81.8% / 81.8%,
21.3 ms; for bge-small, 68.2% / 81.8%, 8.1 ms.

| change | model | setting chosen on dev | top-1 held-out | top-3 held-out | p50 / p95 ms | verdict |
| --- | --- | --- | --- | --- | --- | --- |
| other tool documents, + BM25 | bge-base | sentence form, BM25 weight 0.1 | 72.7% | 81.8% | 23.5 / 29.9 | loses (top-1 -2 queries) |
| same | bge-small | no parameters, BM25 weight 0.1 | 77.3% | 86.4% | 9.0 / 10.2 | +1 top-3 query over bge-base, -1 top-1: noise |
| two-stage: closest servers first, then their tools | bge-base | best 3 of 63 servers | 81.8% | 81.8% | 21.2 / 26.5 | no change |
| same | bge-small | best 2 of 63 servers | 63.6% | 72.7% | 24.2 / 41.5 | loses |
| cross-encoder reranker | bge-base | semantic + BM25 top 10 | 68.2% | 77.3% | 494 / 716 | loses, and 10-20x over budget |

The full tables, with every setting and the 35-tool rows, come from the
commands at the end. Settings tried:

- **Tool documents** (what is embedded per tool): as today (name, title,
  description, parameters), without the parameter lines, and as a sentence
  (description, then "tool X of the Y service"). Each with BM25 added to the
  cosine score at weights 0, 0.05, 0.1, 0.2 and 0.3 (BM25 scaled so the best
  match is 1).
- **Two-stage search**: each server is the mean of its tools' vectors; the
  best 1, 2, 3 or 5 servers' tools are ranked first, by cosine.
- **Reranking** the top 10, 20 or 30 with
  `Xenova/ms-marco-MiniLM-L-6-v2`, from the semantic list alone or from the
  semantic and BM25 lists together.

The one lead worth following is bge-small with shorter documents and a little
BM25: 82.2% top-3 over all 45 queries at 1,000 tools (bge-base today: 75.6%),
95.6% at 35 tools (the same as today), at under half the latency. It was not
adopted. Its held-out gain over today is one query, and switching the default
model would make every existing install download another model.

## Why 90% was not reached

- **The misses are near neighbours.** Of the 12 top-1 misses at 1,000 tools
  (listed in [search-eval.md](search-eval.md#accuracy-as-the-catalog-grows)),
  some lose to a synthetic tool that shares a word with the query ("sample db"
  to `lab.archive_sample`, "report" to `utility.create_consumption_report`,
  "summary.md" to `surveys.export_survey_summary`), some to a tool from a
  nearby subject (questions about customers and orders to payments and billing
  tools), and some need a link the model does not make ("the db" is the SQLite
  server, "disk" the file server). BM25 and shorter documents fix some of
  these and cause others.
- **The reranker answers a different question.** MS MARCO cross-encoders score
  whether a passage answers a question. A tool description does not answer
  anything, so every tool document scores about the same. For "do I need a
  jacket in New York": `weather.get_weather` -11.34, `weather.get_forecast`
  -11.37, `files.read_file` -11.28, `slack.send_message` -11.27, and a passage
  that answers the question +3.69. The order among the tools is noise, and it
  costs 260-500 ms per query.
- **Two-stage search adds a second way to fail.** When the right server is not
  among the few chosen, its tools are pushed down even where the flat ranking
  had them high. At 1,000 tools, 63 servers compete, many with tools on the
  same subjects.
- **45 queries cannot tell 86% from 90%.** The held-out half is 22 queries;
  the target needs 20 of them right. A claim of 90% needs a larger query set
  first.

What could get there, untried here: an embedding model trained for tool or
API retrieval rather than web passages; a reranker trained on
(request, tool description) pairs; and more eval queries, written by people
who have not seen the tool list. Any of these must run locally. Search only
picks what is shown to the agent; the policy, not the search, decides what is
allowed.

## Latency at 1,000 tools

| search | p50 / p95 ms |
| --- | --- |
| semantic, bge-base-en-v1.5 (today) | 21.3 / 25.3 |
| semantic, bge-small-en-v1.5 | 8.1 / 9.4 |
| semantic + BM25 (weight 0.1), bge-base | 22.9 / 27.1 |
| two-stage, bge-base | 21.2 / 26.5 |
| reranker over the top 10 / 20 / 30, bge-base | 412 / 295 / 262 (p50) |

Every reranker setting is far over the 50 ms budget. See
[benchmarks.md](benchmarks.md#search-latency) for search latency at other
sizes.

## The reranker's license, and why it is not an extra

The cross-encoder tried is the ONNX copy that fastembed loads,
[`Xenova/ms-marco-MiniLM-L-6-v2`](https://huggingface.co/Xenova/ms-marco-MiniLM-L-6-v2)
(revision `a09144355adeed5f58c8ed011d209bf8ee5a1fec`, `onnx/model.onnx`,
90,992,115 bytes, SHA-256
`c623d0bcb99f4622beb413eaef00cfbe5db20df9f1dd982da4b4f26022881870`). That
repository carries no license tag. The weights it converts,
[`cross-encoder/ms-marco-MiniLM-L-6-v2`](https://huggingface.co/cross-encoder/ms-marco-MiniLM-L-6-v2),
are published under Apache-2.0, but they were trained on
[MS MARCO](https://microsoft.github.io/msmarco/), whose data is offered for
non-commercial research only. Read those terms before shipping it.

It lost, so no `rerank` extra was added, and nothing in the gateway loads or
downloads it. The experiment reads a folder you download yourself and never
fetches.

## Reproduce

```bash
python evals/search_experiments.py documents
python evals/search_experiments.py two-stage
python evals/search_experiments.py rerank --models BAAI/bge-base-en-v1.5 --reranker-dir DIR
```

`DIR` is a local copy of the reranker at the revision above. Each prints a
markdown table with dev, held-out and all-query rows.
