import base64

import pytest
from pydantic import ValidationError

from keep.config import Settings
from keep.service_clients import elasticsearch_options, kafka_options


def settings(**values):
    return Settings(
        database_url="postgresql://unused",
        wrapping_key=base64.b64encode(b"x" * 32).decode(),
        deployment_epoch="fixture",
        **values,
    )


@pytest.mark.parametrize(
    "values",
    [
        {"elasticsearch_url": "http://localhost:9200", "elasticsearch_api_key": "secret"},
        {"environment": "staging", "elasticsearch_url": "http://localhost:9200"},
        {"elasticsearch_url": "https://user:secret@localhost:9200"},
        {"elasticsearch_client_cert": "certificate.pem"},
        {"kafka_bootstrap": "localhost:9092", "environment": "staging"},
        {"kafka_security_protocol": "SASL_SSL", "kafka_sasl_username": "user"},
        {"kafka_sasl_password": "secret"},
        {"kafka_client_cert": "certificate.pem", "kafka_client_key": "key.pem"},
        {"elasticsearch_username": "keep"},
        {"elasticsearch_password": "secret"},
        {
            "elasticsearch_username": "keep",
            "elasticsearch_password": "secret",
            "elasticsearch_api_key": "secret",
        },
        {
            "elasticsearch_url": "http://localhost:9200",
            "elasticsearch_username": "keep",
            "elasticsearch_password": "secret",
        },
        {"elasticsearch_verify_certs": False, "elasticsearch_ca_file": "ca.pem"},
        {
            "elasticsearch_verify_certs": False,
            "elasticsearch_client_cert": "certificate.pem",
            "elasticsearch_client_key": "key.pem",
        },
        {"kafka_security_protocol": "SASL_PLAINTEXT", "kafka_sasl_username": "user"},
        {
            "kafka_security_protocol": "SASL_PLAINTEXT",
            "kafka_sasl_mechanism": "PLAIN",
            "kafka_sasl_username": "user",
            "kafka_sasl_password": "secret",
            "kafka_ca_file": "ca.pem",
        },
    ],
)
def test_unsafe_or_incomplete_service_authentication_is_rejected(values):
    """Requirements: REV-89. The startup error never shows a supplied value."""
    with pytest.raises(ValidationError) as error:
        settings(**values)
    assert "input_value" not in str(error.value)


def test_tls_settings_preserve_verification_and_mask_secrets():
    config = settings(
        elasticsearch_url="https://search.invalid",
        elasticsearch_api_key="es-secret",
        elasticsearch_ca_file="ca.pem",
        kafka_bootstrap="kafka.invalid:9093",
        kafka_security_protocol="SASL_SSL",
        kafka_sasl_mechanism="SCRAM-SHA-512",
        kafka_sasl_username="application",
        kafka_sasl_password="kafka-secret",
    )
    assert "es-secret" not in repr(config) and "kafka-secret" not in repr(config)
    assert elasticsearch_options(config)["api_key"] == "es-secret"
    assert "verify_certs" not in elasticsearch_options(config)
    assert kafka_options(config)["security.protocol"] == "SASL_SSL"
    assert kafka_options(config)["sasl.password"] == "kafka-secret"
    assert "enable.ssl.certificate.verification" not in kafka_options(config)


def test_company_network_authentication_outside_development():
    """Requirements: REV-89; system completion 21; Kafka alert pipeline 5."""
    config = settings(
        environment="production",
        elasticsearch_url="https://search.invalid",
        elasticsearch_username="keep",
        elasticsearch_password="es-secret",
        elasticsearch_verify_certs=False,
        kafka_bootstrap="kafka.invalid:9092",
        kafka_security_protocol="SASL_PLAINTEXT",
        kafka_sasl_mechanism="PLAIN",
        kafka_sasl_username="application",
        kafka_sasl_password="kafka-secret",
    )
    assert "es-secret" not in repr(config) and "kafka-secret" not in repr(config)
    search = elasticsearch_options(config)
    assert search["basic_auth"] == ("keep", "es-secret")
    assert search["verify_certs"] is False
    kafka = kafka_options(config)
    assert kafka["security.protocol"] == "SASL_PLAINTEXT"
    assert (kafka["sasl.mechanism"], kafka["sasl.username"]) == ("PLAIN", "application")
    assert kafka["sasl.password"] == "kafka-secret"


def test_ticket_count_address_is_an_optional_masked_secret(monkeypatch):
    """Requirements: REV-65; operators 14 (deployment configuration)."""
    assert settings().ticket_count_url is None
    address = "https://tickets.invalid/count?key=ticket-secret"
    monkeypatch.setenv("KEEP_TICKET_COUNT_URL", address)
    config = settings()
    assert config.ticket_count_url.get_secret_value() == address
    assert "ticket-secret" not in repr(config) and "ticket-secret" not in str(config)
    # An unusable address doesn't stop startup; the API treats it as not configured.
    monkeypatch.setenv("KEEP_TICKET_COUNT_URL", "not an address")
    assert settings().ticket_count_url.get_secret_value() == "not an address"
    assert settings().ticket_count_ca_file is None
    monkeypatch.setenv("KEEP_TICKET_COUNT_CA_FILE", "/etc/keep/ticket-ca.pem")
    assert settings().ticket_count_ca_file == "/etc/keep/ticket-ca.pem"
