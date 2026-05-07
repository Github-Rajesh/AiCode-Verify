from __future__ import annotations


RULE_ALIASES = {
    "missing-import": "AV001",
    "missing-symbol": "AV002",
    "unknown-keyword": "AV101",
    "missing-required-argument": "AV102",
    "no-eval": "AV201",
    "no-shell-true": "AV202",
    "no-os-shell": "AV202",
    "no-hardcoded-secret": "AV203",
    "sql-injection": "AV204",
    "sql-f-string": "AV204",
    "no-pickle-untrusted": "AV205",
    "weak-hash": "AV206",
}


RULE_EXPLANATIONS = {
    "AV001": "Imported module cannot be resolved in the current environment.",
    "AV002": "Imported symbol does not exist in the imported module.",
    "AV101": "Function call uses an unsupported keyword argument.",
    "AV102": "Function call is missing a required argument.",
    "AV201": "Use of eval, exec, or compile can execute untrusted code.",
    "AV202": "Shell command execution can enable command injection.",
    "AV203": "Hardcoded secrets are easy to leak through source control or logs.",
    "AV204": "SQL built with f-strings can allow SQL injection.",
    "AV205": "Pickle deserialization can execute arbitrary code.",
    "AV206": "MD5 and SHA1 are weak for security-sensitive hashing.",
}


def normalize_rule(rule: str) -> str:
    value = rule.strip()
    if not value:
        return value
    upper = value.upper()
    if upper.startswith("AV"):
        return upper
    return RULE_ALIASES.get(value.lower(), value)
