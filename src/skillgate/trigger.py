from __future__ import annotations

import json
import math
import random
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

from .models import Skill

STOPWORDS = {
    "a",
    "an",
    "and",
    "are",
    "as",
    "at",
    "be",
    "by",
    "for",
    "from",
    "in",
    "into",
    "is",
    "it",
    "me",
    "my",
    "of",
    "on",
    "or",
    "please",
    "the",
    "this",
    "to",
    "use",
    "when",
    "with",
    "you",
    "your",
}
TOKEN = re.compile(r"[a-z0-9]+")


def tokenize(text: str) -> list[str]:
    tokens = []
    for token in TOKEN.findall(text.lower()):
        if token in STOPWORDS or len(token) < 3:
            continue
        if token.endswith("ing") and len(token) > 5:
            token = token[:-3]
        elif token.endswith("s") and len(token) > 4:
            token = token[:-1]
        tokens.append(token)
    return tokens


@dataclass(frozen=True)
class PromptCase:
    prompt: str
    expected: str | None
    family: str = "default"


def load_prompts(path: Path) -> list[PromptCase]:
    cases: list[PromptCase] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSON on prompt line {number}") from exc
        if not isinstance(row.get("prompt"), str) or not row["prompt"].strip():
            raise ValueError(f"prompt line {number} has no prompt text")
        expected = row.get("expected")
        if expected is not None and not isinstance(expected, str):
            raise ValueError(f"prompt line {number} expected must be a string or null")
        cases.append(PromptCase(row["prompt"], expected, str(row.get("family", "default"))))
    if not cases:
        raise ValueError("prompt file has no cases")
    return cases


class Router:
    """Two deterministic routers over skill name plus description text."""

    def __init__(self, skills: list[Skill]) -> None:
        if not skills:
            raise ValueError("at least one skill is required")
        self.names = [skill.name for skill in skills]
        if len(set(self.names)) != len(self.names):
            raise ValueError("skill names must be unique for routing evaluation")
        self.documents = [Counter(tokenize(f"{s.name} {s.description}")) for s in skills]
        document_frequency: Counter[str] = Counter()
        for document in self.documents:
            document_frequency.update(document.keys())
        total = len(self.documents)
        self.idf = {
            token: math.log((1 + total) / (1 + count)) + 1.0
            for token, count in document_frequency.items()
        }
        self.vectors = [self._vector(document) for document in self.documents]

    def _vector(self, counts: Counter[str]) -> dict[str, float]:
        vector = {
            token: (1.0 + math.log(count)) * self.idf.get(token, 1.0)
            for token, count in counts.items()
        }
        norm = math.sqrt(sum(value * value for value in vector.values())) or 1.0
        return {token: value / norm for token, value in vector.items()}

    def scores(self, prompt: str, method: str) -> list[tuple[str, float]]:
        query = Counter(tokenize(prompt))
        if method == "keyword":
            query_set = set(query)
            scored = []
            for name, document in zip(self.names, self.documents, strict=True):
                doc_set = set(document)
                union = query_set | doc_set
                scored.append((name, len(query_set & doc_set) / len(union) if union else 0.0))
            return sorted(scored, key=lambda item: (-item[1], item[0]))
        if method == "tfidf":
            query_vector = self._vector(query)
            scored = [
                (
                    name,
                    sum(weight * vector.get(token, 0.0) for token, weight in query_vector.items()),
                )
                for name, vector in zip(self.names, self.vectors, strict=True)
            ]
            return sorted(scored, key=lambda item: (-item[1], item[0]))
        raise ValueError(f"unknown routing method: {method}")

    def predict(self, prompt: str, method: str, threshold: float) -> str | None:
        ranked = self.scores(prompt, method)
        if not ranked or ranked[0][1] < threshold:
            return None
        return ranked[0][0]


def _metrics(cases: list[PromptCase], predictions: list[str | None], names: list[str]) -> dict:
    correct = sum(1 for case, pred in zip(cases, predictions, strict=True) if case.expected == pred)
    abstained = sum(1 for pred in predictions if pred is None)
    false_triggers = sum(
        1
        for case, pred in zip(cases, predictions, strict=True)
        if case.expected is None and pred is not None
    )
    negatives = sum(1 for case in cases if case.expected is None)
    per_skill: dict[str, dict] = {}
    for name in names:
        true_positive = sum(
            1 for c, p in zip(cases, predictions, strict=True) if c.expected == name and p == name
        )
        false_positive = sum(
            1 for c, p in zip(cases, predictions, strict=True) if c.expected != name and p == name
        )
        false_negative = sum(
            1 for c, p in zip(cases, predictions, strict=True) if c.expected == name and p != name
        )
        precision = (
            true_positive / (true_positive + false_positive)
            if true_positive + false_positive
            else 0.0
        )
        recall = (
            true_positive / (true_positive + false_negative)
            if true_positive + false_negative
            else 0.0
        )
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        per_skill[name] = {
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "support": true_positive + false_negative,
        }
    per_family: dict[str, dict] = {}
    for family in sorted({case.family for case in cases}):
        subset = [
            (case, pred)
            for case, pred in zip(cases, predictions, strict=True)
            if case.family == family
        ]
        hits = sum(1 for case, pred in subset if case.expected == pred)
        per_family[family] = {
            "cases": len(subset),
            "correct": hits,
            "accuracy": round(hits / len(subset), 4) if subset else 0.0,
        }
    return {
        "cases": len(cases),
        "accuracy": round(correct / len(cases), 4) if cases else 0.0,
        "abstention_rate": round(abstained / len(cases), 4) if cases else 0.0,
        "false_trigger_rate": round(false_triggers / negatives, 4) if negatives else 0.0,
        "per_skill": per_skill,
        "per_family": per_family,
    }


def _bootstrap_accuracy(
    cases, predictions, seed: int = 20261204, rounds: int = 1000
) -> list[float]:
    rng = random.Random(seed)
    hits = [
        1 if case.expected == pred else 0 for case, pred in zip(cases, predictions, strict=True)
    ]
    values = []
    for _ in range(rounds):
        sample = [hits[rng.randrange(len(hits))] for _ in hits]
        values.append(sum(sample) / len(sample))
    values.sort()
    return [round(values[int(0.025 * rounds)], 4), round(values[int(0.975 * rounds) - 1], 4)]


def evaluate(
    skills: list[Skill],
    cases: list[PromptCase],
    keyword_threshold: float = 0.08,
    tfidf_threshold: float = 0.12,
) -> dict:
    router = Router(skills)
    known = set(router.names)
    unknown = sorted(
        {case.expected for case in cases if case.expected and case.expected not in known}
    )
    if unknown:
        raise ValueError(f"prompts expect unknown skills: {', '.join(unknown)}")
    result: dict[str, object] = {
        "skills": router.names,
        "families": dict(sorted(Counter(case.family for case in cases).items())),
        "methods": {},
    }
    errors: dict[str, list[dict]] = defaultdict(list)
    for method, threshold in (("keyword", keyword_threshold), ("tfidf", tfidf_threshold)):
        predictions = [router.predict(case.prompt, method, threshold) for case in cases]
        metrics = _metrics(cases, predictions, router.names)
        metrics["threshold"] = threshold
        metrics["accuracy_ci95"] = _bootstrap_accuracy(cases, predictions)
        result["methods"][method] = metrics  # type: ignore[index]
        for case, prediction in zip(cases, predictions, strict=True):
            if case.expected != prediction:
                errors[method].append(
                    {
                        "prompt": case.prompt,
                        "expected": case.expected,
                        "predicted": prediction,
                        "family": case.family,
                        "top_scores": [
                            {"skill": name, "score": round(score, 4)}
                            for name, score in router.scores(case.prompt, method)[:3]
                        ],
                    }
                )
    result["errors"] = dict(errors)
    return result
