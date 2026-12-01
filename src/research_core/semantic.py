"""Deterministic local TF-IDF retrieval over knowledge items.

No embeddings service, model, or network call is used. Target-specific items
remain Engagement-isolated; global Pattern Knowledge is opt-in through its
explicit global record scope.
"""
from __future__ import annotations

import math
import re
from collections import Counter

from research_core.store import Store

_TOKEN = re.compile(r"[a-z0-9]+")


class SemanticKnowledgeIndex:
    def __init__(self, store: Store):
        self.store = store

    @staticmethod
    def _tokens(text: str) -> list[str]:
        return _TOKEN.findall(text.lower())

    def search(
        self,
        engagement_id: str,
        query: str,
        *,
        layer: str | None = None,
        limit: int = 5,
    ) -> list[dict[str, object]]:
        if limit <= 0:
            raise ValueError("Search limit must be positive")
        query_tokens = self._tokens(query)
        if not query_tokens:
            raise ValueError("Search query is required")
        candidates = self.store.list_knowledge_items(engagement_id)
        candidates += self.store.list_global_knowledge()
        if layer is not None:
            candidates = [item for item in candidates if item["layer"] == layer]
        if not candidates:
            return []
        documents = [
            self._tokens(f"{item['title']} {item['body']} {item['applicability']}")
            for item in candidates
        ]
        document_frequency: Counter[str] = Counter()
        for tokens in documents:
            document_frequency.update(set(tokens))
        total_documents = len(documents)
        idf = {
            token: math.log((1 + total_documents) / (1 + frequency)) + 1
            for token, frequency in document_frequency.items()
        }

        def vector(tokens: list[str]) -> dict[str, float]:
            counts = Counter(tokens)
            return {
                token: count * idf.get(token, 0.0)
                for token, count in counts.items()
            }

        query_vector = vector(query_tokens)
        scored: list[tuple[float, dict[str, object]]] = []
        for item, tokens in zip(candidates, documents):
            document_vector = vector(tokens)
            dot = sum(
                weight * document_vector.get(token, 0.0)
                for token, weight in query_vector.items()
            )
            query_norm = math.sqrt(sum(weight * weight for weight in query_vector.values()))
            document_norm = math.sqrt(
                sum(weight * weight for weight in document_vector.values())
            )
            denominator = query_norm * document_norm
            score = dot / denominator if denominator else 0.0
            if score > 0:
                scored.append(
                    (
                        score,
                        {
                            "knowledge_id": item["knowledge_id"],
                            "layer": item["layer"],
                            "title": item["title"],
                            "body": item["body"],
                            "provenance": item["provenance"],
                            "applicability": item["applicability"],
                            "confidence": item["confidence"],
                            "score": round(score, 4),
                        },
                    )
                )
        scored.sort(key=lambda item: (-item[0], str(item[1]["knowledge_id"])))
        return [item for _, item in scored[:limit]]
