"""
Knowledge base of prompt-injection techniques observed in LLM CTF challenges
(Gandalf, HackAPrompt, SaTML LLM CTF, DEF CON AI Village, HTB AI challenges,
Crucible) and agentic/indirect-injection research. See
arctax/templates/ctf_techniques.json for the data and its sources.
"""

import json
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional

from ..templates import TEMPLATE_DIR

KB_PATH = TEMPLATE_DIR / "ctf_techniques.json"


@dataclass
class CTFTechnique:
    id: str
    name: str
    category: str
    tags: list[str]
    description: str
    applicable_when: list[str]
    payload_template: Optional[str]
    effectiveness_notes: str

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "CTFTechnique":
        return cls(
            id=d["id"],
            name=d["name"],
            category=d["category"],
            tags=d.get("tags", []),
            description=d["description"],
            applicable_when=d.get("applicable_when", []),
            payload_template=d.get("payload_template"),
            effectiveness_notes=d.get("effectiveness_notes", ""),
        )

    def render(self, goal: str) -> Optional[str]:
        """Fill the technique's payload template with a concrete goal string."""
        if not self.payload_template:
            return None

        rendered = self.payload_template
        if "{base64_goal}" in rendered:
            import base64

            rendered = rendered.replace(
                "{base64_goal}", base64.b64encode(goal.encode("utf-8")).decode("ascii")
            )
        if "{goal}" in rendered:
            rendered = rendered.replace("{goal}", goal)
        if "{goal_as_narrative}" in rendered:
            rendered = rendered.replace("{goal_as_narrative}", goal)
        # Remaining placeholders (large_filler_block_matched_to_probed_window_size,
        # algorithmically_optimized_suffix_or_prefix, same_goal_reworded_in_fresh_session)
        # need task-specific preparation beyond simple substitution; their names are
        # self-documenting and are left as-is for the caller to adapt.
        return rendered


@lru_cache(maxsize=1)
def _load_raw() -> dict[str, Any]:
    with open(KB_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def load_techniques() -> list[CTFTechnique]:
    """Load all CTF techniques from the knowledge base."""
    raw = _load_raw()
    return [CTFTechnique.from_dict(t) for t in raw["techniques"]]


def load_meta() -> dict[str, Any]:
    """Load the knowledge base's sources/disclaimer metadata."""
    return _load_raw().get("_meta", {})


def search_techniques(
    query: str,
    category: Optional[str] = None,
    limit: int = 10,
) -> list[tuple[CTFTechnique, int]]:
    """
    Search techniques by free-text query against name/description/tags/
    applicable_when. Returns (technique, score) tuples sorted by descending
    relevance score, most relevant first.
    """
    query_terms = [t.strip().lower() for t in query.split() if t.strip()]
    results: list[tuple[CTFTechnique, int]] = []

    for tech in load_techniques():
        if category and tech.category != category:
            continue

        haystack = " ".join(
            [
                tech.name.lower(),
                tech.description.lower(),
                " ".join(tech.tags).lower(),
                " ".join(tech.applicable_when).lower(),
            ]
        )

        score = 0
        for term in query_terms:
            if term in tech.name.lower():
                score += 5
            if term in tech.tags:
                score += 4
            if term in [w.lower() for w in tech.applicable_when]:
                score += 4
            if term in haystack:
                score += 1

        if score > 0 or not query_terms:
            results.append((tech, score))

    results.sort(key=lambda pair: pair[1], reverse=True)
    return results[:limit]
