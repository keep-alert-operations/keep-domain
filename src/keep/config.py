import base64
from dataclasses import dataclass
import ipaddress
from pathlib import Path
from typing import Literal
from uuid import UUID
from urllib.parse import urlsplit

from pydantic import SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from keep.shared.crypto import EnvelopeCipher


ASSISTANT_REVIEW_ROLE = "assistant-review"


class Settings(BaseSettings):
    # REV-89: a startup error would otherwise print every supplied value, passwords too.
    model_config = SettingsConfigDict(env_prefix="KEEP_", extra="forbid", hide_input_in_errors=True)
    environment: Literal["development", "staging", "production"] = "development"
    database_url: SecretStr | None = None
    wrapping_key: SecretStr | None = None
    wrapping_keyring: Path | None = None
    wrapping_key_id: str = "local-1"
    deployment_epoch: str
    public_origin: str = "https://localhost:3443"
    pool_size: int = 4
    role: str = "product-api"
    capacity_profile: Path | None = None
    # REV-73: the samAccountName of the AD group whose eligible members are global
    # super-admins. The Product API and the directory refresh command read this one
    # setting; it is stored lowercased, like every ADAPI principal key.
    superadmin_group: str | None = None
    # REV-73: password sign-in is one LDAP simple bind as ldap_bind_format with the
    # typed username (for example "{username}@corp.example"); encryption is a setting,
    # off for now on the private network. Keep runs no LDAP searches.
    ldap_host: str | None = None
    ldap_port: int = 389
    ldap_use_tls: bool = False
    ldap_ca_file: Path | None = None
    ldap_bind_format: str | None = None
    # REV-73: ADAPI, the company AD REST API, supplies people and groups. The ClientId
    # header value is a deployment secret, never logged or returned.
    adapi_url: str | None = None
    adapi_client_id: SecretStr | None = None
    adapi_lookup_batch: int = 50
    adapi_search_cache_ttl_seconds: int = 7200
    # REV-89: an unusable file makes ADAPI unconfigured, never a failed startup.
    adapi_ca_file: Path | None = None
    elasticsearch_url: str | None = None
    elasticsearch_index: str = "keep-development-alerts"
    elasticsearch_api_key: SecretStr | None = None
    elasticsearch_username: str | None = None
    elasticsearch_password: SecretStr | None = None
    elasticsearch_ca_file: Path | None = None
    # REV-89: False accepts any server certificate, so whoever is on the network path
    # can read the credentials and alert data. Prefer elasticsearch_ca_file.
    elasticsearch_verify_certs: bool = True
    elasticsearch_client_cert: Path | None = None
    elasticsearch_client_key: Path | None = None
    redis_url: SecretStr | None = None
    kafka_bootstrap: str | None = None
    global_tenant_id: UUID | None = None
    kafka_admission_enabled: bool = False
    # Timed alert dismissal (REV-49) stays off until every writer runs this release.
    alert_dismissal_enabled: bool = False
    # Real user monitoring (REV-74): the Product API accepts browser events only when on.
    rum_enabled: bool = False
    clock_health_file: Path | None = None
    database_clock_health_file: Path | None = None
    # REV-89: SASL_PLAINTEXT signs in without encryption, for a trusted network only.
    kafka_security_protocol: Literal["PLAINTEXT", "SSL", "SASL_SSL", "SASL_PLAINTEXT"] = (
        "PLAINTEXT"
    )
    kafka_ca_file: Path | None = None
    kafka_client_cert: Path | None = None
    kafka_client_key: Path | None = None
    kafka_key_password: SecretStr | None = None
    kafka_sasl_mechanism: Literal["PLAIN", "SCRAM-SHA-256", "SCRAM-SHA-512"] | None = None
    kafka_sasl_username: str | None = None
    kafka_sasl_password: SecretStr | None = None
    operator_binding: Path | None = None
    operator_database_url: SecretStr | None = None
    operator_grafana_token: SecretStr | None = None
    operator_kong_token: SecretStr | None = None
    operator_probe_token: SecretStr | None = None
    recovery_binding: Path | None = None
    recovery_credential: SecretStr | None = None
    # REV-65: the ticket counting service address, a deployment secret mounted only
    # into the product API. It may carry an access key in its query string, so it is
    # never logged or returned. An absent, empty or invalid address means ServiceNow
    # ticket panels are not connected; the API checks it at startup.
    ticket_count_url: SecretStr | None = None
    # Optional CA bundle that alone verifies the counting service's TLS certificate.
    ticket_count_ca_file: str | None = None
    # REV-68: the Grafana instances Grafana panels may frame, comma-separated https
    # addresses with an optional base path. Not a secret. Empty turns Grafana panels off;
    # unusable entries are ignored (see keep.configuration.grafana).
    grafana_panel_origins: str | None = None
    # REV-70: the deployment's ServiceNow, e.g. https://acme.service-now.com. Not a
    # secret: incidents may only store ticket links into it, and browsers open its new
    # incident form. Keep never calls it. Absent or unusable means ServiceNow tickets
    # are off; keep.incidents.tickets.parse_servicenow checks it.
    servicenow_url: str | None = None
    # REV-79: the Keep assistant's model endpoint, read by the Product API and the
    # assistant's review service (REV-82), and by no other workload. The address and key
    # are secrets, never logged or shown. These settings never stop a process: absent,
    # the assistant is off; unusable, it is off and assistant_settings_problem() names
    # the setting (never its value) for the one start-up warning. The provider is
    # checked there too, so it is a plain string.
    assistant_provider: str | None = None
    assistant_url: SecretStr | None = None
    assistant_model: str | None = None
    assistant_api_key: SecretStr | None = None
    assistant_ca_file: Path | None = None
    worker_health_path: Path | None = None

    @field_validator(
        "assistant_provider",
        "assistant_url",
        "assistant_model",
        "assistant_api_key",
        "assistant_ca_file",
        mode="before",
    )
    @classmethod
    def blank_assistant_setting_is_unset(cls, value):
        # An empty variable means not set; never raises (assistant 11).
        if isinstance(value, SecretStr):
            value = value.get_secret_value()
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @model_validator(mode="after")
    def validate_settings(self):
        ingress = self.role in ("ingestion-api", "private-ingestion")
        if ingress and (not self.kafka_bootstrap or not self.global_tenant_id):
            raise ValueError("Ingress requires Kafka and the immutable Global tenant ID")
        if not ingress and not self.database_url:
            raise ValueError("This workload requires PostgreSQL")
        if self.superadmin_group is not None:
            group = self.superadmin_group.strip()
            if not group:
                raise ValueError("The super-admin group must name a samAccountName")
            self.superadmin_group = group.lower()
        if self.ldap_bind_format is not None and (
            self.ldap_bind_format.count("{username}") != 1
            or self.ldap_bind_format.replace("{username}", "").count("{")
            or self.ldap_bind_format.replace("{username}", "").count("}")
        ):
            raise ValueError("The LDAP bind format must contain {username} exactly once")
        if not 1 <= self.ldap_port <= 65535:
            raise ValueError("The LDAP port must be a TCP port")
        if self.adapi_url is not None:
            parsed = urlsplit(self.adapi_url)
            if (
                parsed.scheme not in ("http", "https")
                or not parsed.hostname
                or parsed.username
                or parsed.password
                or parsed.query
                or parsed.fragment
            ):
                raise ValueError("ADAPI requires an explicit origin without embedded secrets")
        if not 1 <= self.adapi_lookup_batch <= 200:
            raise ValueError("The ADAPI lookup batch must be between 1 and 200 names")
        if not 1 <= self.adapi_search_cache_ttl_seconds <= 86400:
            raise ValueError("The ADAPI search cache TTL must be between 1 s and 1 day")
        if not self.public_origin.startswith("https://"):
            raise ValueError("The browser origin must use HTTPS")
        if not 1 <= self.pool_size <= 32:
            raise ValueError("A bounded pool allocation is required")
        # The assistant's review service (REV-82) reads nothing encrypted, so it gets no
        # wrapping key (worker scope 7).
        keyless = ingress or self.role == ASSISTANT_REVIEW_ROLE
        if not keyless and bool(self.wrapping_key) == bool(self.wrapping_keyring):
            raise ValueError("Supply exactly one wrapping key or mounted wrapping keyring")
        if (
            self.wrapping_key
            and len(base64.b64decode(self.wrapping_key.get_secret_value(), validate=True)) != 32
        ):
            raise ValueError("Wrapping key must be base64 of 32 bytes")
        if self.wrapping_key or self.wrapping_keyring:
            self.cipher()
        for certificate, key in (
            (self.elasticsearch_client_cert, self.elasticsearch_client_key),
            (self.kafka_client_cert, self.kafka_client_key),
        ):
            if bool(certificate) != bool(key):
                raise ValueError("Client certificate and key must be supplied together")
        if bool(self.elasticsearch_username) != bool(self.elasticsearch_password):
            raise ValueError("Elasticsearch username and password must be supplied together")
        if self.elasticsearch_username and self.elasticsearch_api_key:
            raise ValueError("Elasticsearch takes an API key or a username, not both")
        if not self.elasticsearch_verify_certs and (
            self.elasticsearch_ca_file or self.elasticsearch_client_cert
        ):
            # The client would ignore the CA file and silently leave out the certificate.
            raise ValueError(
                "Elasticsearch without certificate checks takes no CA file or client certificate"
            )
        if self.elasticsearch_url:
            parsed = urlsplit(self.elasticsearch_url)
            if (
                parsed.scheme not in ("http", "https")
                or not parsed.hostname
                or parsed.username
                or parsed.password
                or parsed.query
                or parsed.fragment
            ):
                raise ValueError(
                    "Elasticsearch requires an explicit origin without embedded secrets"
                )
            if parsed.scheme != "https" and (
                self.environment != "development"
                or self.elasticsearch_api_key
                or self.elasticsearch_username
                or self.elasticsearch_client_cert
                or self.elasticsearch_ca_file
            ):
                raise ValueError(
                    "Elasticsearch credentials and nondevelopment bindings require HTTPS"
                )
        sasl = (self.kafka_sasl_mechanism, self.kafka_sasl_username, self.kafka_sasl_password)
        if self.kafka_security_protocol in ("SASL_SSL", "SASL_PLAINTEXT"):
            if not all(sasl):
                raise ValueError("Kafka SASL requires mechanism, username and password")
        elif any(sasl):
            raise ValueError("Kafka SASL credentials require SASL_SSL or SASL_PLAINTEXT")
        if self.kafka_security_protocol == "SASL_PLAINTEXT" and (
            self.kafka_client_cert or self.kafka_ca_file or self.kafka_key_password
        ):
            raise ValueError("SASL_PLAINTEXT is not encrypted and takes no certificates")
        if self.kafka_security_protocol == "PLAINTEXT" and (
            (self.kafka_bootstrap and self.environment != "development")
            or self.kafka_client_cert
            or self.kafka_ca_file
            or self.kafka_key_password
        ):
            raise ValueError(
                "Kafka plaintext is limited to isolated development without credentials"
            )
        return self

    def cipher(self):
        if self.wrapping_keyring:
            try:
                with self.wrapping_keyring.open("rb") as source:
                    document = source.read(65537)
                if len(document) > 65536:
                    raise ValueError()
                return EnvelopeCipher.from_keyring(document)
            except (OSError, ValueError, TypeError):
                raise ValueError("Invalid mounted wrapping keyring") from None
        return EnvelopeCipher(
            {self.wrapping_key_id: base64.b64decode(self.wrapping_key.get_secret_value())},
            self.wrapping_key_id,
        )


ASSISTANT_PROVIDERS = ("openai", "anthropic")
_LOOPBACK_NAMES = {"localhost"}


@dataclass(frozen=True)
class AssistantEndpoint:
    """The assistant's usable model endpoint (REV-79, assistant 11).

    ``url`` and ``api_key`` are secrets: never log, return or show them. The
    representation leaves them out.
    """

    provider: str
    url: str
    model: str
    api_key: str | None
    ca_file: Path | None

    def __repr__(self):
        return f"AssistantEndpoint(provider={self.provider!r}, model={self.model!r})"


def _loopback(host):
    if host.lower() in _LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _usable_url(value, development):
    """https with a host and no user name, password or fragment; plain http only to a
    loopback host in development. The same rule as the ticket counting address."""
    if not value.isascii() or any(c.isspace() or not c.isprintable() for c in value):
        return False
    try:
        parts = urlsplit(value)
        parts.port
    except ValueError:
        return False
    host = parts.hostname
    if not host or parts.username is not None or parts.password is not None or parts.fragment:
        return False
    if parts.scheme == "https":
        return True
    return development and parts.scheme == "http" and _loopback(host)


def _assistant_values(settings):
    def secret(value):
        return value.get_secret_value() if value is not None else None

    return (
        settings.assistant_provider,
        secret(settings.assistant_url),
        settings.assistant_model,
        secret(settings.assistant_api_key),
        settings.assistant_ca_file,
    )


def assistant_settings_problem(settings):
    """Why configured assistant settings leave the assistant off, or None.

    None when the settings are usable, and when no ``KEEP_ASSISTANT_*`` setting is
    given at all (the assistant is simply off). Otherwise one sentence for the
    start-up warning that names the first unusable setting and never its value.
    """
    provider, url, model, key, ca_file = _assistant_values(settings)
    if all(value is None for value in (provider, url, model, key, ca_file)):
        return None
    if provider is None:
        return "KEEP_ASSISTANT_PROVIDER is not set; the assistant is off"
    if provider.strip() not in ASSISTANT_PROVIDERS:
        return "KEEP_ASSISTANT_PROVIDER must be openai or anthropic; the assistant is off"
    if url is None:
        return "KEEP_ASSISTANT_URL is not set; the assistant is off"
    if not _usable_url(url.strip(), getattr(settings, "environment", None) == "development"):
        return (
            "KEEP_ASSISTANT_URL is not an https address with a host (http only to a loopback "
            "host in development); the assistant is off"
        )
    if model is None:
        return "KEEP_ASSISTANT_MODEL is not set; the assistant is off"
    name = model.strip()
    if len(name) > 256 or not name.isprintable():
        return "KEEP_ASSISTANT_MODEL is not a usable model name; the assistant is off"
    if key is not None and (
        not key.isascii() or any(c.isspace() or not c.isprintable() for c in key)
    ):
        return "KEEP_ASSISTANT_API_KEY is not a usable key; the assistant is off"
    if ca_file is not None and not ca_file.is_file():
        return "KEEP_ASSISTANT_CA_FILE is not a readable file; the assistant is off"
    return None


def assistant_endpoint(settings):
    """The usable endpoint, or None when the assistant is off (unset or unusable)."""
    provider, url, model, key, ca_file = _assistant_values(settings)
    if provider is None or assistant_settings_problem(settings) is not None:
        return None
    return AssistantEndpoint(provider.strip(), url.strip(), model.strip(), key, ca_file)
