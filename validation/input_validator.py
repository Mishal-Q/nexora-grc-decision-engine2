"""
validation/input_validator.py — Validates that an incoming cloud config
has the minimum required shape before any rule is run against it.

Fails loudly and specifically rather than letting a malformed config
silently produce an empty findings list (which would look like a
"perfect" score for the wrong reason).
"""

REQUIRED_TOP_LEVEL_KEYS = [
    "storage", "iam", "network", "logging", "encryption", "org_context",
]

REQUIRED_ORG_CONTEXT_KEYS = ["type", "data_classification"]


class ConfigValidationError(Exception):
    pass


def validate_config(config: dict) -> list:
    """
    Returns a list of warning strings for missing-but-non-fatal fields.
    Raises ConfigValidationError for missing top-level sections.
    """
    if not isinstance(config, dict):
        raise ConfigValidationError("Config must be a JSON object at the top level.")

    missing_sections = [k for k in REQUIRED_TOP_LEVEL_KEYS if k not in config]
    if missing_sections:
        raise ConfigValidationError(
            f"Config is missing required section(s): {', '.join(missing_sections)}"
        )

    org_context = config.get("org_context", {})
    missing_org_fields = [k for k in REQUIRED_ORG_CONTEXT_KEYS if k not in org_context]
    if missing_org_fields:
        raise ConfigValidationError(
            f"org_context is missing required field(s): {', '.join(missing_org_fields)}"
        )

    warnings = []
    if org_context.get("type") not in {
        "startup", "scaleup", "enterprise", "regulated_enterprise"
    }:
        warnings.append(
            f"org_context.type '{org_context.get('type')}' is not a recognised value; "
            "defaulting decision logic to 'enterprise' behaviour."
        )
    if org_context.get("data_classification") not in {
        "public", "internal", "sensitive", "pii", "regulated"
    }:
        warnings.append(
            f"org_context.data_classification '{org_context.get('data_classification')}' "
            "is not recognised; defaulting to 'sensitive' for impact calculations."
        )
    return warnings
