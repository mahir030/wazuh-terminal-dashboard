from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import requests
from requests.auth import HTTPBasicAuth

from .config import AppConfig, ServiceConfig
from .errors import (
    APIError,
    AuthenticationError,
    NetworkError,
    PermissionDeniedError,
    TLSVerificationError,
    ValidationError,
)


JsonObject = dict[str, Any]


def _error_detail(response: requests.Response) -> str:
    try:
        body = response.json()
    except ValueError:
        return response.text.strip() or f"HTTP {response.status_code}"
    if isinstance(body, dict):
        error = body.get("error")
        if isinstance(error, dict):
            return str(error.get("reason") or error.get("detail") or error)
        return str(body.get("detail") or body.get("message") or error or body)
    return str(body)


def _decode(response: requests.Response, service: str) -> JsonObject | list[JsonObject]:
    if response.status_code == 401:
        raise AuthenticationError(f"{service} authentication failed. Check its credentials.")
    if response.status_code == 403:
        raise PermissionDeniedError(
            f"{service} denied this read request. Check the user's read-only role mapping."
        )
    if response.status_code >= 400:
        raise APIError(
            f"{service} returned HTTP {response.status_code}: {_error_detail(response)}"
        )
    try:
        payload = response.json()
    except ValueError as error:
        raise APIError(f"{service} returned non-JSON data.") from error
    if not isinstance(payload, (dict, list)):
        raise APIError(f"{service} returned an unexpected JSON value.")
    return payload


def _request(
    session: requests.Session,
    method: str,
    url: str,
    service: str,
    timeout: int,
    **kwargs: Any,
) -> requests.Response:
    try:
        return session.request(method, url, timeout=timeout, **kwargs)
    except requests.exceptions.SSLError as error:
        raise TLSVerificationError(
            f"{service} TLS verification failed. Check the URL hostname and configured CA file."
        ) from error
    except requests.exceptions.Timeout as error:
        raise NetworkError(f"{service} timed out after {timeout} seconds.") from error
    except requests.exceptions.ConnectionError as error:
        raise NetworkError(
            f"Could not connect to {service}. Check routing, DNS, firewall rules, and the configured port."
        ) from error
    except requests.exceptions.RequestException as error:
        raise NetworkError(f"{service} request failed: {error}") from error


class ManagerClient:
    SAFE_GET_PATHS = {"/", "/cluster/status", "/agents", "/agents/summary/status"}

    def __init__(self, config: ServiceConfig, timeout: int) -> None:
        self.config = config
        self.timeout = timeout
        self.session = requests.Session()
        self.session.verify = str(config.ca_file)
        self.session.headers.update({"Accept": "application/json"})
        self._token: str | None = None

    def authenticate(self) -> None:
        response = _request(
            self.session,
            "POST",
            f"{self.config.url}/security/user/authenticate",
            "Wazuh Manager API",
            self.timeout,
            auth=HTTPBasicAuth(self.config.username, self.config.password),
        )
        payload = _decode(response, "Wazuh Manager API")
        token = payload.get("data", {}).get("token") if isinstance(payload, dict) else None
        if not token:
            raise AuthenticationError("Wazuh Manager API did not return a JWT.")
        self._token = str(token)

    def get(self, path: str, params: dict[str, Any] | None = None) -> JsonObject:
        if path not in self.SAFE_GET_PATHS:
            raise ValidationError(f"Manager route is not on the read-only allowlist: {path}")
        if self._token is None:
            self.authenticate()
        headers = {"Authorization": f"Bearer {self._token}"}
        response = _request(
            self.session,
            "GET",
            f"{self.config.url}{path}",
            "Wazuh Manager API",
            self.timeout,
            headers=headers,
            params=params,
        )
        if response.status_code == 401:
            self.authenticate()
            headers["Authorization"] = f"Bearer {self._token}"
            response = _request(
                self.session,
                "GET",
                f"{self.config.url}{path}",
                "Wazuh Manager API",
                self.timeout,
                headers=headers,
                params=params,
            )
        payload = _decode(response, "Wazuh Manager API")
        if not isinstance(payload, dict):
            raise APIError("Wazuh Manager API returned an unexpected list.")
        return payload

    def info(self) -> JsonObject:
        return self.get("/")

    def cluster_status(self) -> JsonObject:
        return self.get("/cluster/status")

    def agents(self, page: int, limit: int) -> JsonObject:
        if page < 1 or limit < 1 or limit > 1000:
            raise ValidationError("Agent page must be positive and limit must be between 1 and 1000.")
        offset = (page - 1) * limit
        return self.get(
            "/agents",
            params={"offset": offset, "limit": limit, "sort": "id"},
        )

    def agent_summary(self) -> JsonObject:
        return self.get("/agents/summary/status")

@dataclass(frozen=True)
class DiscoveredIndex:
    name: str
    documents: int


class IndexerClient:
    SAFE_GET_PATHS = {"/", "/_cluster/health", "/_cat/indices"}

    def __init__(self, config: ServiceConfig, timeout: int) -> None:
        self.config = config
        self.timeout = timeout
        self.session = requests.Session()
        self.session.verify = str(config.ca_file)
        self.session.auth = HTTPBasicAuth(config.username, config.password)
        self.session.headers.update({"Accept": "application/json"})

    def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        if path not in self.SAFE_GET_PATHS:
            raise ValidationError(f"Indexer route is not on the read-only allowlist: {path}")
        response = _request(
            self.session,
            "GET",
            f"{self.config.url}{path}",
            "Wazuh Indexer API",
            self.timeout,
            params=params,
        )
        return _decode(response, "Wazuh Indexer API")

    def info(self) -> JsonObject:
        payload = self.get("/")
        if not isinstance(payload, dict):
            raise APIError("Wazuh Indexer API returned an unexpected list.")
        return payload

    def health(self) -> JsonObject:
        payload = self.get("/_cluster/health")
        if not isinstance(payload, dict):
            raise APIError("Wazuh Indexer health returned an unexpected list.")
        return payload

    def indices(self) -> list[JsonObject]:
        payload = self.get("/_cat/indices", params={"format": "json"})
        if not isinstance(payload, list):
            raise APIError("Wazuh Indexer CAT indices response was not a list.")
        return [item for item in payload if isinstance(item, dict)]

    def discover(self) -> dict[str, list[DiscoveredIndex]]:
        found: dict[str, list[DiscoveredIndex]] = {
            "findings": [],
            "events": [],
            "raw_events": [],
            "inventory": [],
        }
        for item in self.indices():
            name = str(item.get("index", ""))
            logical = name.removeprefix(".ds-")
            try:
                documents = int(item.get("docs.count", 0) or 0)
            except (TypeError, ValueError):
                documents = 0
            discovered = DiscoveredIndex(name=name, documents=documents)
            if logical.startswith("wazuh-findings-v5-"):
                found["findings"].append(discovered)
            elif logical.startswith("wazuh-events-raw-v5"):
                found["raw_events"].append(discovered)
            elif logical.startswith("wazuh-events-v5-"):
                found["events"].append(discovered)
            elif logical.startswith("wazuh-states-inventory-"):
                found["inventory"].append(discovered)
        for values in found.values():
            values.sort(key=lambda item: item.name)
        return found

    def search(self, index_pattern: str, query: dict[str, Any]) -> JsonObject:
        resolved = index_pattern
        if index_pattern == "findings":
            resolved = "wazuh-findings-v5-*"
        elif index_pattern == "events":
            resolved = "wazuh-events-v5-*"

        response = _request(
            self.session,
            "POST",
            f"{self.config.url}/{resolved}/_search",
            "Wazuh Indexer API",
            self.timeout,
            json=query,
        )
        payload = _decode(response, "Wazuh Indexer API")
        if not isinstance(payload, dict):
            raise APIError("Wazuh Indexer search response was not a dictionary.")
        return payload

def create_clients(config: AppConfig) -> tuple[ManagerClient, IndexerClient]:
    return (
        ManagerClient(config.manager, config.timeout_seconds),
        IndexerClient(config.indexer, config.timeout_seconds),
    )
