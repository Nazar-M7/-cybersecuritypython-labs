"""HTTP-клієнт для отримання записів про вразливості з NVD CVE API 2.0."""

import os
from typing import Any

import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_TIMEOUT = (3.05, 10)


def build_headers() -> dict[str, str]:
    """Сформувати HTTP-заголовки запиту з опціональним ключем NVD_API_KEY."""
    headers = {"Accept": "application/json"}
    raw_key = os.getenv("NVD_API_KEY")
    if raw_key is not None:
        cleaned_key = raw_key.strip()
        if cleaned_key:
            headers["apiKey"] = cleaned_key
    return headers


def fetch_response(cve_id: str) -> dict[str, Any]:
    """Виконати один GET-запит до NVD API та повернути декодований JSON-об'єкт."""
    response = requests.get(
        NVD_API_URL,
        params={"cveId": cve_id},
        headers=build_headers(),
        timeout=DEFAULT_TIMEOUT,
        allow_redirects=False,
    )
    response.raise_for_status()
    if response.status_code != 200:
        raise requests.HTTPError(
            f"Unexpected HTTP status code: {response.status_code}",
            response=response,
        )
    data = response.json()
    if type(data) is not dict:
        raise ValueError("NVD API response body must be a JSON object.")
    return data
