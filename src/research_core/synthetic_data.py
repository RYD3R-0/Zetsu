"""Synthetic data values for permitted, non-submitting form plans.

Values are generated locally and are obviously fake. The planner never submits a
form; it only maps discovered fields to synthetic values for researcher review.
"""
from __future__ import annotations

import hashlib
import json

from research_core.store import Store

_FIELD_VALUES = {
    "email": "researcher+{n}@example.test",
    "name": "Synthetic Researcher {n}",
    "username": "synthetic_user_{n}",
    "password": "Synthetic-Pass-{n}-Only",
    "phone": "+1000000{n:04d}",
    "tenant": "synthetic-tenant-{n}",
    "text": "synthetic text {n}",
}


class SyntheticDataProvider:
    def __init__(self, store: Store):
        self.store = store

    @staticmethod
    def value_for(field_name: str, *, seed: str) -> str:
        normalized = field_name.lower()
        key = next(
            (candidate for candidate in _FIELD_VALUES if candidate in normalized),
            "text",
        )
        number = int(hashlib.sha256(seed.encode("utf-8")).hexdigest(), 16) % 10000
        return _FIELD_VALUES[key].format(n=number)

    def plan(self, engagement_id: str) -> dict[str, object]:
        if self.store.get_engagement(engagement_id) is None:
            raise ValueError("Synthetic data planning requires an Engagement")
        pages = self.store.list_crawl_pages(engagement_id)
        plans: list[dict[str, object]] = []
        for page in pages:
            forms = json.loads(str(page["forms_json"]))
            for index, form in enumerate(forms):
                fields = ["email", "name"]
                plans.append(
                    {
                        "action": form["action"],
                        "method": form["method"],
                        "feature": form.get("feature"),
                        "fields": {
                            field: self.value_for(
                                field,
                                seed=f"{page['page_id']}:{index}:{field}",
                            )
                            for field in fields
                        },
                        "submitted": False,
                    }
                )
        return {
            "engagement_id": engagement_id,
            "forms": len(plans),
            "plans": plans,
            "submitted": False,
            "note": (
                "Synthetic values only. No form is submitted; any future entry "
                "requires explicit policy authorisation."
            ),
        }
