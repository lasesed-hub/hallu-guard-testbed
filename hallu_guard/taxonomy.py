"""Loader and validator for the Hallu-Guard hallucination taxonomy.

The taxonomy lives at ``schemas/hallucination-taxonomy.json`` in the
repository root and is plain JSON so evaluation harnesses and guardrails can
import it without any dependency.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

DEFAULT_TAXONOMY_PATH = (
    Path(__file__).resolve().parent.parent / "schemas" / "hallucination-taxonomy.json"
)

ID_PATTERN = re.compile(r"^[a-z][a-z0-9_]*$")

REQUIRED_TOP_LEVEL = (
    "schema_version",
    "taxonomy_version",
    "title",
    "description",
    "severity_scale",
    "case_status",
    "recommended_verifiers",
    "case_schema",
    "categories",
)


class TaxonomyError(ValueError):
    """Raised when the taxonomy file cannot be loaded or parsed."""


def load_taxonomy(path: Optional[Path] = None) -> Dict[str, Any]:
    """Load the taxonomy JSON from ``path`` (or the bundled default)."""
    target = Path(path) if path is not None else DEFAULT_TAXONOMY_PATH
    if not target.is_file():
        raise TaxonomyError(f"taxonomy file not found: {target}")
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise TaxonomyError(f"invalid JSON in taxonomy file: {exc}") from exc
    if not isinstance(data, dict):
        raise TaxonomyError("taxonomy root must be a JSON object")
    return data


def category_index(taxonomy: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Return ``{category_id: category}`` for quick lookups."""
    return {c["id"]: c for c in taxonomy.get("categories", []) if isinstance(c, dict) and "id" in c}


def subcategory_index(category: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Return ``{subcategory_id: subcategory}`` for one category."""
    return {
        s["id"]: s
        for s in category.get("subcategories", [])
        if isinstance(s, dict) and "id" in s
    }


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def validate_taxonomy(taxonomy: Dict[str, Any]) -> List[str]:
    """Validate the taxonomy structure. Returns a list of error messages."""
    errors: List[str] = []
    if not isinstance(taxonomy, dict):
        return ["taxonomy root must be a JSON object"]

    for key in REQUIRED_TOP_LEVEL:
        if key not in taxonomy:
            errors.append(f"missing top-level field: {key}")
    if errors:
        return errors

    for key in ("schema_version", "taxonomy_version", "title", "description"):
        if not _non_empty_str(taxonomy.get(key)):
            errors.append(f"{key} must be a non-empty string")

    # severity scale
    severity_levels = set()
    scale = taxonomy.get("severity_scale")
    if not isinstance(scale, list) or not scale:
        errors.append("severity_scale must be a non-empty list")
    else:
        for i, item in enumerate(scale):
            if not isinstance(item, dict):
                errors.append(f"severity_scale[{i}] must be an object")
                continue
            level = item.get("level")
            if not _is_int(level) or not (1 <= level <= 5):
                errors.append(f"severity_scale[{i}].level must be an integer 1..5")
            else:
                if level in severity_levels:
                    errors.append(f"duplicate severity level: {level}")
                severity_levels.add(level)
            for field in ("id", "name_ko", "name_en", "description"):
                if not _non_empty_str(item.get(field)):
                    errors.append(f"severity_scale[{i}].{field} must be a non-empty string")
            if _non_empty_str(item.get("id")) and not ID_PATTERN.match(item["id"]):
                errors.append(f"severity_scale[{i}].id has invalid format: {item['id']}")
        if severity_levels and severity_levels != {1, 2, 3, 4, 5}:
            errors.append("severity_scale must define levels 1..5")

    # case status
    statuses = taxonomy.get("case_status")
    if not isinstance(statuses, list) or not statuses or not all(_non_empty_str(s) for s in statuses):
        errors.append("case_status must be a non-empty list of strings")

    # recommended verifiers
    verifier_ids = set()
    verifiers = taxonomy.get("recommended_verifiers")
    if not isinstance(verifiers, list) or not verifiers:
        errors.append("recommended_verifiers must be a non-empty list")
    else:
        for i, item in enumerate(verifiers):
            if not isinstance(item, dict):
                errors.append(f"recommended_verifiers[{i}] must be an object")
                continue
            vid = item.get("id")
            if not _non_empty_str(vid) or not ID_PATTERN.match(vid):
                errors.append(f"recommended_verifiers[{i}].id is invalid")
            elif vid in verifier_ids:
                errors.append(f"duplicate verifier id: {vid}")
            else:
                verifier_ids.add(vid)
            for field in ("name", "description"):
                if not _non_empty_str(item.get(field)):
                    errors.append(f"recommended_verifiers[{i}].{field} must be a non-empty string")

    # case schema
    case_schema = taxonomy.get("case_schema")
    if not isinstance(case_schema, dict):
        errors.append("case_schema must be an object")
    else:
        for field in ("required", "optional", "fields"):
            if field not in case_schema:
                errors.append(f"case_schema missing field: {field}")
        required = case_schema.get("required")
        if not isinstance(required, list) or not required:
            errors.append("case_schema.required must be a non-empty list")
        elif not all(_non_empty_str(f) for f in required):
            errors.append("case_schema.required entries must be strings")
        optional = case_schema.get("optional")
        if not isinstance(optional, list):
            errors.append("case_schema.optional must be a list")
        if isinstance(required, list) and isinstance(optional, list):
            overlap = set(required) & set(optional)
            if overlap:
                errors.append(f"case_schema fields both required and optional: {sorted(overlap)}")
        if not isinstance(case_schema.get("fields"), dict) or not case_schema.get("fields"):
            errors.append("case_schema.fields must be a non-empty object")

    # categories
    categories = taxonomy.get("categories")
    if not isinstance(categories, list) or not categories:
        errors.append("categories must be a non-empty list")
        return errors

    seen_categories = set()
    valid_severity = severity_levels or {1, 2, 3, 4, 5}
    for ci, cat in enumerate(categories):
        prefix = f"categories[{ci}]"
        if not isinstance(cat, dict):
            errors.append(f"{prefix} must be an object")
            continue
        cid = cat.get("id")
        if not _non_empty_str(cid) or not ID_PATTERN.match(cid):
            errors.append(f"{prefix}.id is invalid or missing")
        elif cid in seen_categories:
            errors.append(f"duplicate category id: {cid}")
        else:
            seen_categories.add(cid)

        for field in ("name_en", "name_ko", "description"):
            if not _non_empty_str(cat.get(field)):
                errors.append(f"{prefix}.{field} must be a non-empty string")

        default_severity = cat.get("default_severity")
        if not _is_int(default_severity) or default_severity not in valid_severity:
            errors.append(f"{prefix}.default_severity must be one of the severity_scale levels")

        hints = cat.get("detection_hints")
        if not isinstance(hints, list) or not hints or not all(_non_empty_str(h) for h in hints):
            errors.append(f"{prefix}.detection_hints must be a non-empty list of strings")

        rec_verifiers = cat.get("recommended_verifiers")
        if not isinstance(rec_verifiers, list) or not rec_verifiers:
            errors.append(f"{prefix}.recommended_verifiers must be a non-empty list")
        elif verifier_ids and not set(rec_verifiers).issubset(verifier_ids):
            unknown = sorted(set(rec_verifiers) - verifier_ids)
            errors.append(f"{prefix}.recommended_verifiers references unknown ids: {unknown}")

        subs = cat.get("subcategories")
        sub_ids = set()
        if not isinstance(subs, list) or not subs:
            errors.append(f"{prefix}.subcategories must be a non-empty list")
        else:
            for si, sub in enumerate(subs):
                sprefix = f"{prefix}.subcategories[{si}]"
                if not isinstance(sub, dict):
                    errors.append(f"{sprefix} must be an object")
                    continue
                sid = sub.get("id")
                if not _non_empty_str(sid) or not ID_PATTERN.match(sid):
                    errors.append(f"{sprefix}.id is invalid or missing")
                elif sid in sub_ids:
                    errors.append(f"{prefix} duplicate subcategory id: {sid}")
                else:
                    sub_ids.add(sid)
                for field in ("name_en", "name_ko", "description"):
                    if not _non_empty_str(sub.get(field)):
                        errors.append(f"{sprefix}.{field} must be a non-empty string")

        examples = cat.get("examples")
        if not isinstance(examples, list) or not examples:
            errors.append(f"{prefix}.examples must be a non-empty list")
        else:
            for ei, ex in enumerate(examples):
                eprefix = f"{prefix}.examples[{ei}]"
                if not isinstance(ex, dict):
                    errors.append(f"{eprefix} must be an object")
                    continue
                if not _non_empty_str(ex.get("claim")):
                    errors.append(f"{eprefix}.claim must be a non-empty string")
                if not _non_empty_str(ex.get("why_wrong")):
                    errors.append(f"{eprefix}.why_wrong must be a non-empty string")
                sub = ex.get("subcategory")
                if sub is not None and sub not in sub_ids:
                    errors.append(f"{eprefix}.subcategory references unknown id: {sub}")

    # example_case, if present, must satisfy the case schema
    example_case = taxonomy.get("example_case")
    if example_case is not None:
        for err in validate_case(example_case, taxonomy):
            errors.append(f"example_case: {err}")

    return errors


def validate_case(case: Dict[str, Any], taxonomy: Dict[str, Any]) -> List[str]:
    """Validate a single hallucination case JSON against the taxonomy.

    Used for issue-template submissions and dataset rows so that guardrail
    pipelines receive stable category ids.
    """
    errors: List[str] = []
    if not isinstance(case, dict):
        return ["case must be a JSON object"]

    schema = taxonomy.get("case_schema", {})
    required = schema.get("required", [])
    optional = schema.get("optional", [])
    allowed = set(required) | set(optional)

    for field in required:
        if field not in case or case[field] in (None, ""):
            errors.append(f"missing required field: {field}")

    for field in case:
        if field not in allowed:
            errors.append(f"unknown field: {field}")

    title = case.get("title")
    if isinstance(title, str):
        stripped = title.strip()
        if not (5 <= len(stripped) <= 120):
            errors.append("title must be 5..120 characters")
    elif "title" in case:
        errors.append("title must be a string")

    category_id = case.get("category")
    categories = category_index(taxonomy)
    category = None
    if isinstance(category_id, str) and category_id:
        category = categories.get(category_id)
        if category is None:
            errors.append(f"unknown category: {category_id}")
    elif "category" in case:
        errors.append("category must be a string")

    subcategory_id = case.get("subcategory")
    if subcategory_id is not None:
        if not isinstance(subcategory_id, str):
            errors.append("subcategory must be a string")
        elif category is not None and subcategory_id not in subcategory_index(category):
            errors.append(
                f"unknown subcategory '{subcategory_id}' for category '{category_id}'"
            )

    severity = case.get("severity")
    if "severity" in case:
        if not _is_int(severity) or not (1 <= severity <= 5):
            errors.append("severity must be an integer 1..5")

    for field in ("claim", "expected_fact"):
        if field in case and not _non_empty_str(case.get(field)):
            errors.append(f"{field} must be a non-empty string")

    for field in optional:
        if field in case and case[field] is not None and not isinstance(case[field], str):
            errors.append(f"{field} must be a string")

    language = case.get("language")
    if isinstance(language, str) and language:
        if not re.match(r"^[a-z]{2}(-[A-Za-z]{2,4})?$", language):
            errors.append("language must be an ISO 639-1 code such as 'ko' or 'en'")

    return errors


def taxonomy_stats(taxonomy: Dict[str, Any]) -> Dict[str, int]:
    """Small summary used by the CLI and README badges."""
    categories = taxonomy.get("categories", [])
    subcategories = sum(len(c.get("subcategories", [])) for c in categories)
    examples = sum(len(c.get("examples", [])) for c in categories)
    return {
        "categories": len(categories),
        "subcategories": subcategories,
        "examples": examples,
        "severity_levels": len(taxonomy.get("severity_scale", [])),
    }
