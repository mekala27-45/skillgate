# Routing evaluation method

## Question

Does skill routing text send a prompt to the right skill, and does it abstain
when no skill fits? Routing quality is part of pack quality. A safe skill
that fires on the wrong task still costs trust.

## Setup

- Corpus: name plus description for each skill. Body text stays out, since
  routing decisions happen before a body loads.
- Baseline: keyword Jaccard overlap over the shared tokenizer.
- Candidate: TF-IDF cosine with sublinear term frequency and smoothed
  inverse document frequency.
- Thresholds: keyword 0.08, TF-IDF 0.12. Both routers abstain below the
  threshold and return no skill.
- Data: 18 labeled prompts in `eval/prompts.jsonl`, grouped by family:
  direct, paraphrase, hard, negative, and negation.
- Metrics: accuracy, abstention rate, false trigger rate on negatives,
  per skill precision, recall, and F1, plus a seeded bootstrap interval
  with 1000 resamples.

## Results

Keyword accuracy is 0.8333 with a 95 percent interval from 0.6667 to 1.0000.
TF-IDF accuracy is 0.9444 with an interval from 0.8333 to 1.0000.
The intervals overlap heavily. Eighteen prompts cannot separate the routers
with confidence, and the report keeps that visible.

The single TF-IDF error is the negation case. The prompt names CSV profiling
while asking for a rename, and bag of words scoring follows the nouns.
Negation handling needs syntax or a model, and this tool stays deterministic
and dependency free. The case remains as a known failure.

## Leakage and tuning discipline

Prompts were written against the example descriptions, so overlap inflates
both routers. Treat the bundled set as a regression gate, not a benchmark.
For a real pack, split prompts by family, tune thresholds on a validation
split only, freeze a test split before final scoring, and add hard negatives
that share keywords with each skill.

## Reproduce

```sh
PYTHONPATH=src python -m skillgate eval examples/skills eval/prompts.jsonl
PYTHONPATH=src python -m skillgate eval examples/skills eval/prompts.jsonl --format json
```
