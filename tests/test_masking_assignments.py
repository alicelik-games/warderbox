"""Secrets written as `name=value`, `name: value` or JSON inside a string are
masked whatever the surrounding identifier, quoting or connection-string
format; ordinary words that merely contain those names are left alone."""

from __future__ import annotations

import json

import pytest

from warderbox.masking import DataMasker

M = DataMasker()


@pytest.mark.parametrize("text, secret", [
    ('{"password": "hunter2xyz"}', "hunter2xyz"),
    ('{"password": "correct horse battery"}', "correct horse battery"),
    ("{'password': 'hunter2xyz'}", "hunter2xyz"),
    ('{\\"password\\": \\"hunter2xyz\\"}', "hunter2xyz"),
    ('{"db_password":"hunter2xyz","user":"app"}', "hunter2xyz"),
    ("aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
     "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
    ("AWS_SECRET_ACCESS_KEY: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
     "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
    (("DefaultEndpointsProtocol=https;AccountName=x;AccountKey=AbCdEf0123456789==;"
     "EndpointSuffix=core.windows.net"), "AbCdEf0123456789=="),
    (("Endpoint=sb://x.servicebus.windows.net/;SharedAccessKeyName=root;"
     "SharedAccessKey=Zx9Yw8Vu7Ts6=="), "Zx9Yw8Vu7Ts6=="),
    ("db login failed for admin pass=hunter2xyz", "hunter2xyz"),
    ("PGPASSWORD=hunter2xyz psql", "hunter2xyz"),
    ("x-api-key: abcdef0123", "abcdef0123"),
    ("csrf_token=abc123def", "abc123def"),
    ("client-secret = s3cr3t!", "s3cr3t!"),
    ("passphrase: open sesame", "open"),
    ("private_key=MIIEowIBAAK", "MIIEowIBAAK"),
    ("credentials=user1:pw1", "user1:pw1"),
])
def test_assignment_secrets_are_masked(text, secret):
    out = M.mask_string(text)
    assert secret not in out, out
    assert "REDACTED" in out


def test_quotes_and_structure_are_kept():
    assert M.mask_string('{"password": "hunter2xyz", "user": "app"}') == (
        '{"password": "[REDACTED]", "user": "app"}'
    )
    assert M.mask_string("password=hunter2;user=app") == "password=[REDACTED];user=app"


def test_masked_json_stays_parseable():
    out = M.mask_string(json.dumps({"password": 'a"b\\c', "n": 1}))
    assert json.loads(out) == {"password": "[REDACTED]", "n": 1}


@pytest.mark.parametrize("text", [
    "max_tokens=1000",
    "tokens: 512",
    "bypass=true",
    "passed=3 failed=0",
    "compass: north",
    "the secretary will call",
    "password reset email sent",
    "keyboard=us",
])
def test_ordinary_words_are_not_masked(text):
    assert M.mask_string(text) == text


def test_already_masked_text_is_unchanged():
    once = M.mask_string('{"password": "hunter2xyz"} aws_secret_access_key=abc/def')
    assert M.mask_string(once) == once


def test_long_identifiers_stay_fast():
    import time

    text = "a_" * 50_000 + "=1"
    start = time.perf_counter()
    M.mask_string(text)
    assert time.perf_counter() - start < 1.0
