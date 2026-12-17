"""Built-in pipeline recipe loader and digest calculator (Section 5.14 & 7.15)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

from typing import Any, Dict, List

from harness.canonical import domain_digest, strict_json_loads
from harness.config import PIPELINES_RECIPES_DIR
from harness.errors import HarnessError
from harness.filesystem import read_jailed_bytes


RECIPE_FILES = (
    "policy_passport.json",
    "risk_review.json",
    "assurance_review.json",
)


def load_recipes() -> List[Dict[str, Any]]:
    recipes: List[Dict[str, Any]] = []
    for fname in RECIPE_FILES:
        raw, _ = read_jailed_bytes(PIPELINES_RECIPES_DIR, [fname], max_bytes=65536)
        obj = strict_json_loads(raw)
        dig = domain_digest("mekreflect.pipeline.recipe.v1", obj)
        rec = dict(obj)
        rec["recipe_digest"] = dig
        recipes.append(rec)
    return recipes


def get_recipe(recipe_id: str) -> Dict[str, Any]:
    for rec in load_recipes():
        if rec["recipe_id"] == recipe_id:
            return rec
    raise HarnessError("NOT_FOUND", f"Unknown pipeline recipe_id: {recipe_id}", field="recipe_id")
