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
VALID_ORG_TYPES = {"startup", "scaleup", "enterprise", "regulated_enterprise"}
VALID_DATA_CLASSIFICATIONS = {"public", "internal", "sensitive", "pii", "regulated"}
DEFAULT_ORG_TYPE = "enterprise"
DEFAULT_DATA_CLASSIFICATION = "sensitive"

SECTION_SCHEMAS = {
    "storage": {
        "public": bool,
        "encrypted": bool,
        "versioning_enabled": bool,
        "lifecycle_policy_configured": bool,
    },
    "iam": {
        "admin_roles": ("list", str),
        "mfa_enabled": bool,
        "cross_account_access": bool,
        "wildcard_permissions": bool,
        "password_policy_enforced": bool,
    },
    "network": {
        "open_ports": ("list", int),
        "public_ip": bool,
        "firewall_rules": ("list", str),
        "vpc_configured": bool,
        "resource_type": str,
    },
    "logging": {
        "enabled": bool,
        "log_retention_days": int,
        "cloudtrail_active": bool,
        "failed_login_alerting": bool,
    },
    "encryption": {
        "in_transit": bool,
        "key_rotation": bool,
        "at_rest": bool,
        "self_signed_certificates": bool,
    },
}


class ConfigValidationError(Exception):
    pass


def _default_value(expected):
    if expected is bool:
        return False
    if expected is int:
        return 0
    if expected is str:
        return ""
    if isinstance(expected, tuple) and expected[0] == "list":
        return []
    return None


def _is_list_of_type(value, item_type):
    return isinstance(value, list) and all(isinstance(item, item_type) for item in value)


def _validate_section(config, section, schema, warnings):
    section_value = config.get(section)
    if not isinstance(section_value, dict):
        warnings.append(f"'{section}' must be an object; defaulting to an empty section.")
        config[section] = {}
        section_value = config[section]

    for key, expected in schema.items():
        if key not in section_value:
            warnings.append(f"'{section}.{key}' is missing; defaulting to a safe value.")
            section_value[key] = _default_value(expected)
            continue

        value = section_value[key]
        if expected is bool and not isinstance(value, bool):
            warnings.append(
                f"'{section}.{key}' should be a boolean; defaulting to False."
            )
            section_value[key] = False
        elif expected is int and not isinstance(value, int):
            warnings.append(
                f"'{section}.{key}' should be an integer; defaulting to 0."
            )
            section_value[key] = 0
        elif expected is str and not isinstance(value, str):
            warnings.append(
                f"'{section}.{key}' should be a string; defaulting to ''."
            )
            section_value[key] = ""
        elif isinstance(expected, tuple) and expected[0] == "list":
            item_type = expected[1]
            if not _is_list_of_type(value, item_type):
                warnings.append(
                    f"'{section}.{key}' should be a list of {item_type.__name__}; defaulting to an empty list."
                )
                section_value[key] = []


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

    for section in REQUIRED_TOP_LEVEL_KEYS:
        if section in config and not isinstance(config[section], dict):
            raise ConfigValidationError(f"'{section}' must be a JSON object.")

    org_context = config.get("org_context", {})
    missing_org_fields = [k for k in REQUIRED_ORG_CONTEXT_KEYS if k not in org_context]
    if missing_org_fields:
        raise ConfigValidationError(
            f"org_context is missing required field(s): {', '.join(missing_org_fields)}"
        )

    warnings = []
    for section, schema in SECTION_SCHEMAS.items():
        _validate_section(config, section, schema, warnings)

    if org_context.get("type") not in VALID_ORG_TYPES:
        warnings.append(
            f"org_context.type '{org_context.get('type')}' is not a recognised value; "
            f"defaulting decision logic to '{DEFAULT_ORG_TYPE}' behaviour."
        )
        org_context["type"] = DEFAULT_ORG_TYPE
    if org_context.get("data_classification") not in VALID_DATA_CLASSIFICATIONS:
        warnings.append(
            f"org_context.data_classification '{org_context.get('data_classification')}' "
            f"is not recognised; defaulting to '{DEFAULT_DATA_CLASSIFICATION}' for impact calculations."
        )
        org_context["data_classification"] = DEFAULT_DATA_CLASSIFICATION
    return warnings
