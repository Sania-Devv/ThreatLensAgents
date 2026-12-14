
DETECTION_RULES = {
    "AUTHENTICATION": {
        "status": "PARTIAL_RULES",
        "rules": [
            "Authentication followed by process activity",
            "Authentication followed by network activity"
        ],
        "gap": "No standalone authentication detection rule."
    },
    "PROCESS": {
        "status": "RULES_CONFIGURED",
        "rules": [
            "Suspicious process investigation",
            "Authentication followed by process activity"
        ],
        "gap": None
    },
    "NETWORK": {
        "status": "RULES_CONFIGURED",
        "rules": [
            "SMB network activity",
            "RDP network activity",
            "Authentication followed by network activity"
        ],
        "gap": None
    },
    "DNS_CANDIDATE": {
        "status": "NO_DEDICATED_RULES",
        "rules": [],
        "gap": "Dedicated DNS detection rules are not implemented."
    },
    "REDTEAM_CANDIDATE": {
        "status": "NO_DEDICATED_RULES",
        "rules": [],
        "gap": "Dedicated red-team event detection rules are not implemented."
    },
    "WEB_ACCESS": {
    "status": "PARTIAL_RULES",
    "rules": [
        "Repeated failed POST login attempts",
        "Web login brute-force detection (MITRE T1110)"
    ],
    "gap": "Web brute-force detection is implemented, but other web attack detection rules are not yet configured."
},
}


def assess_detection_coverage(schemas):
    coverage = []
    gaps = []

    for schema in schemas:
        log_type = schema.get("log_type", "UNKNOWN")
        configured = DETECTION_RULES.get(log_type, {
            "status": "NO_DEDICATED_RULES",
            "rules": [],
            "gap": "No detection rules configured for this log type."
        })

        item = {
            "log_type": log_type,
            "records": schema.get("total_records", 0),
            "schema_confidence": schema.get("confidence", "LOW"),
            "status": configured["status"],
            "rules": configured["rules"],
            "gap": configured["gap"]
        }

        coverage.append(item)

        if configured["gap"]:
            gaps.append({
                "log_type": log_type,
                "description": configured["gap"]
            })

    return {
        "log_types": coverage,
        "total_log_types": len(coverage),
        "configured_rule_types": sum(
            1 for item in coverage
            if item["status"] == "RULES_CONFIGURED"
        ),
        "partial_rule_types": sum(
            1 for item in coverage
            if item["status"] == "PARTIAL_RULES"
        ),
        "uncovered_log_types": sum(
            1 for item in coverage
            if item["status"] == "NO_DEDICATED_RULES"
        ),
        "gaps": gaps
    }


def assess_evidence(schemas, findings, total_records):
    issues = []
    score = 100

    # 1. Check schema confidence and host direction
    for schema in schemas:
        log_type = schema.get("log_type", "UNKNOWN")
        confidence = schema.get("confidence", "LOW")
        direction = schema.get("host_direction", {})

        if confidence == "LOW":
            score -= 10
            issues.append(
                f"{log_type}: Schema confidence is LOW."
            )

        elif direction.get("status") == "ANALYST_CONFIRMATION_REQUIRED":
            if not direction.get("confirmed", False):
                score -= 10
                issues.append(
                    f"{log_type}: Source/destination host direction "
                    "requires analyst confirmation."
                )

    # 2. Check available evidence
    if total_records == 0:
        score = 0
        issues.append(
            "No log records were available for analysis."
        )

    if total_records > 0 and not findings:
        score -= 10
        issues.append(
            "No suspicious findings were detected. "
            "This does not prove the environment is safe."
        )

    score = max(0, min(100, score))

    if score >= 80:
        rating = "HIGH"
    elif score >= 50:
        rating = "MEDIUM"
    else:
        rating = "LOW"

    # 3. Assess detection coverage separately
    coverage = assess_detection_coverage(schemas)

    return {
        "trust_score": score,
        "trust_rating": rating,
        "issues": issues,
        "total_records": total_records,
        "total_findings": len(findings),
        "detection_coverage": coverage
    }
