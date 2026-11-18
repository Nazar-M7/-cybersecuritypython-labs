"""Автоматизовані тести клієнта NVD API, модуля аналізу CVSS v3.1 та CLI (Варіант 11)."""

import copy
import json
import math
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import analysis, api_client, main

SAMPLE_CVE_ID = "CVE-2099-10001"
SAMPLE_PATH = Path(__file__).resolve().parent.parent / "data" / "nvd_sample.json"


@pytest.fixture
def sample_payload() -> dict[str, Any]:
    """Повернути нову глибоку копію синтетичної відповіді NVD для кожного тесту."""
    raw = json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))
    return copy.deepcopy(raw)


# --- 1. Тести HTTP-клієнта (api_client.py) ---


def test_build_headers_without_key() -> None:
    """Перевірити заголовки за відсутності NVD_API_KEY."""
    assert api_client.build_headers() == {"Accept": "application/json"}


@pytest.mark.parametrize("blank_key", ["", "   ", "\t\n"])
def test_build_headers_ignores_blank_key(
    monkeypatch: pytest.MonkeyPatch, blank_key: str
) -> None:
    """Перевірити, що порожній або пробільний ключ ігнорується."""
    monkeypatch.setenv("NVD_API_KEY", blank_key)
    assert api_client.build_headers() == {"Accept": "application/json"}


def test_build_headers_strips_valid_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """Перевірити передавання та очищення непорожнього NVD_API_KEY."""
    monkeypatch.setenv("NVD_API_KEY", "  synthetic-api-key-42 \n")
    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": "synthetic-api-key-42",
    }


def test_fetch_uses_expected_request(monkeypatch: pytest.MonkeyPatch) -> None:
    """Перевірити параметри GET-запиту, заголовки, таймаут і raise_for_status."""
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.headers = {"Content-Type": "application/json; charset=utf-8"}
    response.json.return_value = payload
    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    assert api_client.fetch_response("CVE-2099-10001") == payload
    fake_get.assert_called_once_with(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params={"cveId": "CVE-2099-10001"},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


def test_fetch_raises_http_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """Перевірити підняття HTTPError під час помилкового HTTP-статусу."""
    response = Mock(spec=requests.Response)
    response.status_code = 503
    response.raise_for_status.side_effect = requests.HTTPError(
        "503 Server Error", response=response
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))

    with pytest.raises(requests.HTTPError):
        api_client.fetch_response(SAMPLE_CVE_ID)


def test_fetch_raises_on_invalid_json(monkeypatch: pytest.MonkeyPatch) -> None:
    """Перевірити помилку декодування некоректного JSON у відповіді."""
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))

    with pytest.raises(requests.exceptions.JSONDecodeError):
        api_client.fetch_response(SAMPLE_CVE_ID)


# --- 2. Тести аналізу та правила варіанта 11 (analysis.py) ---


@pytest.mark.parametrize(
    ("score", "user_interaction", "expected_decision"),
    [
        (5.9, "REQUIRED", "other"),
        (6.0, "REQUIRED", "review"),
        (7.5, "REQUIRED", "review"),
        (9.8, "NONE", "other"),
    ],
)
def test_variant_11_rule_threshold_and_field(
    sample_payload: dict[str, Any],
    score: float,
    user_interaction: str,
    expected_decision: str,
) -> None:
    """Перевірити правило варіанта 11: нижче порога, на порозі 6.0, вище порога та інша ознака."""
    cvss_data = sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][
        0
    ]["cvssData"]
    cvss_data["baseScore"] = score
    cvss_data["userInteraction"] = user_interaction

    record = analysis.extract_record(sample_payload, SAMPLE_CVE_ID)
    report = analysis.build_report(record, SAMPLE_CVE_ID, 11)

    assert report["score"] == score
    assert report["observed"] == user_interaction
    assert report["rule"] == {
        "threshold": 6.0,
        "field": "userInteraction",
        "expected": "REQUIRED",
    }
    assert report["decision"] == expected_decision


def test_not_found_when_vulnerabilities_empty() -> None:
    """Перевірити стан not_found, коли масив vulnerabilities порожній."""
    payload = {"vulnerabilities": []}
    record = analysis.extract_record(payload, SAMPLE_CVE_ID)
    assert record is None

    report = analysis.build_report(record, SAMPLE_CVE_ID, 11)
    assert report == {
        "cve_id": SAMPLE_CVE_ID,
        "variant": 11,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {
            "threshold": 6.0,
            "field": "userInteraction",
            "expected": "REQUIRED",
        },
        "observed": None,
        "decision": "not_found",
    }


def test_rejected_status_skips_metrics(sample_payload: dict[str, Any]) -> None:
    """Перевірити, що статус Rejected повертає rejected без аналізу оцінок."""
    cve = sample_payload["vulnerabilities"][0]["cve"]
    cve["vulnStatus"] = "Rejected"
    cve["metrics"] = "invalid_metrics_ignored_for_rejected"

    record = analysis.extract_record(sample_payload, SAMPLE_CVE_ID)
    report = analysis.build_report(record, SAMPLE_CVE_ID, 11)

    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] == "Synthetic vulnerability for offline API testing."
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_status_returns_insufficient_data(
    sample_payload: dict[str, Any],
) -> None:
    """Перевірити, що відсутній vulnStatus дає insufficient_data без аналізу оцінок."""
    cve = sample_payload["vulnerabilities"][0]["cve"]
    del cve["vulnStatus"]

    record = analysis.extract_record(sample_payload, SAMPLE_CVE_ID)
    report = analysis.build_report(record, SAMPLE_CVE_ID, 11)

    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_cvss_v31_returns_insufficient_data(
    sample_payload: dict[str, Any],
) -> None:
    """Перевірити, що порожній або відсутній cvssMetricV31 дає insufficient_data."""
    cve = sample_payload["vulnerabilities"][0]["cve"]
    cve["metrics"]["cvssMetricV31"] = []

    record = analysis.extract_record(sample_payload, SAMPLE_CVE_ID)
    report = analysis.build_report(record, SAMPLE_CVE_ID, 11)

    assert report["decision"] == "insufficient_data"
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_variant_field_returns_insufficient_data(
    sample_payload: dict[str, Any],
) -> None:
    """Перевірити, що відсутність поля userInteraction дає insufficient_data."""
    cvss_data = sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][
        0
    ]["cvssData"]
    del cvss_data["userInteraction"]

    record = analysis.extract_record(sample_payload, SAMPLE_CVE_ID)
    report = analysis.build_report(record, SAMPLE_CVE_ID, 11)

    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["observed"] is None


def test_primary_metric_preferred_over_preceding_secondary(
    sample_payload: dict[str, Any],
) -> None:
    """Перевірити, що перша оцінка Primary має пріоритет над попередньою Secondary."""
    secondary_metric = {
        "source": "secondary@example.com",
        "type": "Secondary",
        "cvssData": {
            "version": "3.1",
            "vectorString": "CVSS:3.1/AV:L/AC:H/PR:H/UI:N/S:U/C:L/I:N/A:N",
            "userInteraction": "NONE",
            "baseScore": 2.5,
        },
    }
    primary_metric = {
        "source": "nvd@nist.gov",
        "type": "Primary",
        "cvssData": {
            "version": "3.1",
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
            "userInteraction": "REQUIRED",
            "baseScore": 8.8,
        },
    }
    sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"] = [
        secondary_metric,
        primary_metric,
    ]

    record = analysis.extract_record(sample_payload, SAMPLE_CVE_ID)
    report = analysis.build_report(record, SAMPLE_CVE_ID, 11)

    assert report["score"] == 8.8
    assert report["score_source"] == "nvd@nist.gov"
    assert report["observed"] == "REQUIRED"
    assert report["decision"] == "review"


def test_first_metric_selected_when_no_primary(
    sample_payload: dict[str, Any],
) -> None:
    """Перевірити, що за відсутності Primary вибирається перша оцінка списку."""
    first_secondary = {
        "source": "first@example.com",
        "type": "Secondary",
        "cvssData": {
            "version": "3.1",
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
            "userInteraction": "REQUIRED",
            "baseScore": 6.5,
        },
    }
    second_secondary = {
        "source": "second@example.com",
        "type": "Secondary",
        "cvssData": {
            "version": "3.1",
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "userInteraction": "NONE",
            "baseScore": 5.3,
        },
    }
    sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"] = [
        first_secondary,
        second_secondary,
    ]

    record = analysis.extract_record(sample_payload, SAMPLE_CVE_ID)
    report = analysis.build_report(record, SAMPLE_CVE_ID, 11)

    assert report["score"] == 6.5
    assert report["score_source"] == "first@example.com"
    assert report["decision"] == "review"


@pytest.mark.parametrize("bad_field_value", [None, "INVALID", 123, True, ""])
def test_invalid_variant_field_value_raises_value_error(
    sample_payload: dict[str, Any], bad_field_value: Any
) -> None:
    """Перевірити, що null або недопустиме значення поля варіанта піднімає ValueError."""
    cvss_data = sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][
        0
    ]["cvssData"]
    cvss_data["userInteraction"] = bad_field_value

    record = analysis.extract_record(sample_payload, SAMPLE_CVE_ID)
    with pytest.raises(ValueError, match="userInteraction"):
        analysis.build_report(record, SAMPLE_CVE_ID, 11)


@pytest.mark.parametrize(
    "bad_score", [True, False, "9.8", -0.1, 10.1, math.nan, math.inf, None]
)
def test_invalid_base_score_raises_value_error(
    sample_payload: dict[str, Any], bad_score: Any
) -> None:
    """Перевірити відхилення bool, рядків, NaN, нескінченності та оцінок поза 0..10."""
    cvss_data = sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][
        0
    ]["cvssData"]
    cvss_data["baseScore"] = bad_score

    with pytest.raises(ValueError, match="baseScore"):
        analysis.extract_record(sample_payload, SAMPLE_CVE_ID)


# --- 3. Тести командного інтерфейсу CLI (main.py) ---


def test_cli_offline_with_sample_file(capsys: pytest.CaptureFixture[str]) -> None:
    """Перевірити локальний запуск із синтетичним файлом для варіанта 11."""
    exit_code = main.main(["--cve", SAMPLE_CVE_ID, "--input", str(SAMPLE_PATH)])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert captured.err == ""
    report = json.loads(captured.out)
    assert report["cve_id"] == SAMPLE_CVE_ID
    assert report["variant"] == 11
    assert report["observed"] == "NONE"
    assert report["decision"] == "other"


def test_cli_with_monkeypatched_variant_1(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Перевірити локальний запуск при підміні номера варіанта на 1 (decision='review')."""
    monkeypatch.setattr(main, "VARIANT_NUMBER", 1)
    exit_code = main.main(["--cve", SAMPLE_CVE_ID, "--input", str(SAMPLE_PATH)])
    captured = capsys.readouterr()

    assert exit_code == 0
    report = json.loads(captured.out)
    assert report["variant"] == 1
    assert report["decision"] == "review"


def test_cli_missing_file_returns_code_1(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Перевірити завершення з кодом 1 для відсутнього вхідного файла."""
    missing_file = tmp_path / "missing.json"
    exit_code = main.main(["--cve", SAMPLE_CVE_ID, "--input", str(missing_file)])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert captured.out == ""
    assert "Помилка читання вхідного файла" in captured.err


def test_cli_invalid_json_file_returns_code_1(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Перевірити завершення з кодом 1 для пошкодженого JSON-файла."""
    broken_file = tmp_path / "broken.json"
    broken_file.write_text("{not valid json", encoding="utf-8")

    exit_code = main.main(["--cve", SAMPLE_CVE_ID, "--input", str(broken_file)])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert captured.out == ""
    assert "не містить коректного JSON" in captured.err


@pytest.mark.parametrize("bad_cve", ["cve-2099-10001", "CVE-2099-123", "INVALID"])
def test_cli_invalid_cve_format_returns_code_2(
    bad_cve: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Перевірити завершення з кодом 2 для неправильного формату --cve."""
    exit_code = main.main(["--cve", bad_cve, "--input", str(SAMPLE_PATH)])
    captured = capsys.readouterr()

    assert exit_code == 2
    assert captured.out == ""
    assert "неправильний формат ідентифікатора --cve" in captured.err


@pytest.mark.parametrize("bad_variant", [0, 16, True, "11"])
def test_cli_invalid_variant_returns_code_2(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    bad_variant: Any,
) -> None:
    """Перевірити завершення з кодом 2 для некоректного VARIANT_NUMBER."""
    monkeypatch.setattr(main, "VARIANT_NUMBER", bad_variant)
    exit_code = main.main(["--cve", SAMPLE_CVE_ID, "--input", str(SAMPLE_PATH)])
    captured = capsys.readouterr()

    assert exit_code == 2
    assert captured.out == ""
    assert "номер варіанта" in captured.err
