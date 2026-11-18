"""Перевірка структури відповіді NVD та аналіз оцінки CVSS v3.1 за варіантом."""

import math
from typing import Any, NoReturn

ALLOWED_CVSS_VALUES: dict[str, set[str]] = {
    "attackVector": {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"},
    "attackComplexity": {"LOW", "HIGH"},
    "privilegesRequired": {"NONE", "LOW", "HIGH"},
    "userInteraction": {"NONE", "REQUIRED"},
    "scope": {"UNCHANGED", "CHANGED"},
    "confidentialityImpact": {"NONE", "LOW", "HIGH"},
    "integrityImpact": {"NONE", "LOW", "HIGH"},
    "availabilityImpact": {"NONE", "LOW", "HIGH"},
}

VARIANT_RULES: dict[int, dict[str, Any]] = {
    1: {"threshold": 7.0, "field": "attackVector", "expected": "NETWORK"},
    2: {"threshold": 8.0, "field": "attackComplexity", "expected": "LOW"},
    3: {"threshold": 7.0, "field": "privilegesRequired", "expected": "NONE"},
    4: {"threshold": 8.0, "field": "userInteraction", "expected": "NONE"},
    5: {"threshold": 7.0, "field": "confidentialityImpact", "expected": "HIGH"},
    6: {"threshold": 7.0, "field": "integrityImpact", "expected": "HIGH"},
    7: {"threshold": 7.0, "field": "availabilityImpact", "expected": "HIGH"},
    8: {"threshold": 9.0, "field": "scope", "expected": "CHANGED"},
    9: {"threshold": 5.0, "field": "attackVector", "expected": "LOCAL"},
    10: {"threshold": 6.0, "field": "privilegesRequired", "expected": "LOW"},
    11: {"threshold": 6.0, "field": "userInteraction", "expected": "REQUIRED"},
    12: {"threshold": 6.0, "field": "confidentialityImpact", "expected": "LOW"},
    13: {"threshold": 6.0, "field": "integrityImpact", "expected": "LOW"},
    14: {"threshold": 6.0, "field": "availabilityImpact", "expected": "LOW"},
    15: {"threshold": 8.0, "field": "attackComplexity", "expected": "HIGH"},
}


def _fail(message: str) -> NoReturn:
    """Підняти ValueError із заданим повідомленням про порушення контракту даних."""
    raise ValueError(message)


def _require_non_empty_str(value: Any, field_name: str) -> str:
    """Перевірити, що значення є непорожнім рядком."""
    if not isinstance(value, str) or not value.strip():
        _fail(f"Field '{field_name}' must be a non-empty string.")
    return value


def _extract_english_description(cve_obj: dict[str, Any]) -> str | None:
    """Вибрати перший непорожній опис англійською мовою з масиву descriptions."""
    if "descriptions" not in cve_obj:
        return None
    descriptions = cve_obj["descriptions"]
    if not isinstance(descriptions, list):
        _fail("Field 'descriptions' must be a list.")

    english_text: str | None = None
    for item in descriptions:
        if not isinstance(item, dict):
            _fail("Each item in 'descriptions' must be an object.")
        lang = item.get("lang")
        val = item.get("value")
        if not isinstance(lang, str) or not isinstance(val, str):
            _fail("Description items must have string 'lang' and 'value'.")
        if english_text is None and lang == "en" and val.strip():
            english_text = val
    return english_text


def _select_cvss_v31_metric(cve_obj: dict[str, Any]) -> dict[str, Any] | None:
    """Вибрати метрику CVSS v3.1 (першу Primary або першу у списку)."""
    if "metrics" not in cve_obj:
        return None
    metrics = cve_obj["metrics"]
    if not isinstance(metrics, dict):
        _fail("Field 'metrics' must be an object.")

    if "cvssMetricV31" not in metrics:
        return None
    metric_list = metrics["cvssMetricV31"]
    if not isinstance(metric_list, list):
        _fail("Field 'cvssMetricV31' must be a list.")
    if not metric_list:
        return None

    for item in metric_list:
        if not isinstance(item, dict):
            _fail("Each item in 'cvssMetricV31' must be an object.")
        if "type" in item and (
            not isinstance(item["type"], str) or not item["type"].strip()
        ):
            _fail("Metric 'type' must be a non-empty string when present.")

    for item in metric_list:
        if item.get("type") == "Primary":
            return item
    return metric_list[0]


def extract_record(payload: dict[str, Any], cve_id: str) -> dict[str, Any] | None:
    """Перевірити відповідь NVD і повернути внутрішній словник запису або None.

    Формат внутрішнього запису:
        {
            "cve_id": str,
            "vuln_status": str | None,
            "description": str | None,
            "has_metric": bool,
            "cvss_version": str | None,
            "score": float | int | None,
            "score_source": str | None,
            "vector": str | None,
            "cvss_data": dict[str, Any] | None,
        }
    """
    _require_non_empty_str(cve_id, "cve_id")
    if not isinstance(payload, dict) or "vulnerabilities" not in payload:
        _fail("Payload must be a dict containing 'vulnerabilities'.")

    vulnerabilities = payload["vulnerabilities"]
    if not isinstance(vulnerabilities, list) or len(vulnerabilities) > 1:
        _fail("'vulnerabilities' must be a list of 0 or 1 item.")

    if not vulnerabilities:
        return None

    entry = vulnerabilities[0]
    if not isinstance(entry, dict) or not isinstance(entry.get("cve"), dict):
        _fail("Vulnerability entry must contain a 'cve' object.")

    cve_obj = entry["cve"]
    record_id = cve_obj.get("id")
    if not isinstance(record_id, str) or record_id != cve_id:
        _fail("CVE id in payload does not match requested cve_id.")

    vuln_status: str | None = None
    if "vulnStatus" in cve_obj:
        vuln_status = _require_non_empty_str(cve_obj["vulnStatus"], "vulnStatus")

    description = _extract_english_description(cve_obj)

    if vuln_status is None or vuln_status == "Rejected":
        return {
            "cve_id": cve_id,
            "vuln_status": vuln_status,
            "description": description,
            "has_metric": False,
            "cvss_version": None,
            "score": None,
            "score_source": None,
            "vector": None,
            "cvss_data": None,
        }

    metric = _select_cvss_v31_metric(cve_obj)
    if metric is None:
        return {
            "cve_id": cve_id,
            "vuln_status": vuln_status,
            "description": description,
            "has_metric": False,
            "cvss_version": None,
            "score": None,
            "score_source": None,
            "vector": None,
            "cvss_data": None,
        }

    score_source: str | None = None
    if "source" in metric:
        score_source = _require_non_empty_str(metric["source"], "source")

    cvss_data = metric.get("cvssData")
    if not isinstance(cvss_data, dict):
        _fail("Selected metric must contain a 'cvssData' object.")

    if "baseScore" not in cvss_data:
        _fail("'cvssData' must contain 'baseScore'.")
    base_score = cvss_data["baseScore"]
    if (
        isinstance(base_score, bool)
        or not isinstance(base_score, (int, float))
        or not math.isfinite(base_score)
        or not (0.0 <= float(base_score) <= 10.0)
    ):
        _fail("'baseScore' must be a finite number between 0 and 10.")

    cvss_version: str | None = None
    if "version" in cvss_data:
        ver = _require_non_empty_str(cvss_data["version"], "version")
        if ver != "3.1":
            _fail("CVSS version must be '3.1'.")
        cvss_version = ver

    vector: str | None = None
    if "vectorString" in cvss_data:
        vector = _require_non_empty_str(cvss_data["vectorString"], "vectorString")

    return {
        "cve_id": cve_id,
        "vuln_status": vuln_status,
        "description": description,
        "has_metric": True,
        "cvss_version": cvss_version,
        "score": base_score,
        "score_source": score_source,
        "vector": vector,
        "cvss_data": dict(cvss_data),
    }


def build_report(
    record: dict[str, Any] | None, cve_id: str, variant: int
) -> dict[str, Any]:
    """Застосувати правило варіанта до внутрішнього запису та сформувати звіт."""
    _require_non_empty_str(cve_id, "cve_id")
    if (
        isinstance(variant, bool)
        or not isinstance(variant, int)
        or variant not in VARIANT_RULES
    ):
        _fail("Variant must be an integer between 1 and 15.")

    rule = dict(VARIANT_RULES[variant])
    field_name = rule["field"]
    threshold = rule["threshold"]
    expected_value = rule["expected"]

    base_report: dict[str, Any] = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": rule,
        "observed": None,
        "decision": "not_found",
    }

    if record is None:
        return base_report

    if not isinstance(record, dict):
        _fail("Record must be a dictionary or None.")

    vuln_status = record.get("vuln_status")
    description = record.get("description")
    base_report["vuln_status"] = vuln_status
    base_report["description"] = description

    if vuln_status == "Rejected":
        base_report["decision"] = "rejected"
        return base_report

    if vuln_status is None or not record.get("has_metric"):
        base_report["decision"] = "insufficient_data"
        return base_report

    cvss_data = record.get("cvss_data")
    if not isinstance(cvss_data, dict):
        _fail("Record 'cvss_data' must be a dictionary.")

    score = record.get("score")
    if (
        isinstance(score, bool)
        or not isinstance(score, (int, float))
        or not math.isfinite(score)
        or not (0.0 <= float(score) <= 10.0)
    ):
        _fail("Record 'score' must be a finite number between 0 and 10.")

    base_report["cvss_version"] = record.get("cvss_version")
    base_report["score"] = score
    base_report["score_source"] = record.get("score_source")
    base_report["vector"] = record.get("vector")

    if field_name not in cvss_data:
        base_report["decision"] = "insufficient_data"
        return base_report

    observed = cvss_data[field_name]
    allowed_values = ALLOWED_CVSS_VALUES[field_name]
    if not isinstance(observed, str) or observed not in allowed_values:
        _fail(f"Invalid value for CVSS field '{field_name}': {observed!r}.")

    base_report["observed"] = observed
    if score >= threshold and observed == expected_value:
        base_report["decision"] = "review"
    else:
        base_report["decision"] = "other"

    return base_report
