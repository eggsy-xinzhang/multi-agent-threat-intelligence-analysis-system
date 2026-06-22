"""Tests for app/input_layer.py — detect_and_validate."""

import pytest

from app.input_layer import detect_and_validate
from app.models import IndicatorType


# --- IP ---

def test_ipv4_valid():
    ind = detect_and_validate("185.220.101.47")
    assert ind.is_valid
    assert ind.type == IndicatorType.ip
    assert ind.normalized_value == "185.220.101.47"


def test_ipv4_with_whitespace():
    ind = detect_and_validate("  1.2.3.4  ")
    assert ind.is_valid
    assert ind.type == IndicatorType.ip


def test_ipv6_valid():
    ind = detect_and_validate("2001:db8::1")
    assert ind.is_valid
    assert ind.type == IndicatorType.ip


# --- Domain ---

def test_domain_simple():
    ind = detect_and_validate("example.com")
    assert ind.is_valid
    assert ind.type == IndicatorType.domain
    assert ind.normalized_value == "example.com"


def test_domain_subdomain():
    ind = detect_and_validate("mail.evil.ru")
    assert ind.is_valid
    assert ind.type == IndicatorType.domain


def test_domain_uppercase_normalised():
    ind = detect_and_validate("EXAMPLE.COM")
    assert ind.is_valid
    assert ind.normalized_value == "example.com"


def test_domain_trailing_dot_stripped():
    ind = detect_and_validate("example.com.")
    assert ind.is_valid
    assert ind.normalized_value == "example.com"


# --- URL ---

def test_url_http():
    ind = detect_and_validate("http://malware.example/payload.exe")
    assert ind.is_valid
    assert ind.type == IndicatorType.url


def test_url_https():
    ind = detect_and_validate("https://phish.example/login")
    assert ind.is_valid
    assert ind.type == IndicatorType.url


# --- Hash ---

def test_hash_md5():
    ind = detect_and_validate("d41d8cd98f00b204e9800998ecf8427e")
    assert ind.is_valid
    assert ind.type == IndicatorType.hash
    assert ind.normalized_value == "d41d8cd98f00b204e9800998ecf8427e"


def test_hash_sha1():
    ind = detect_and_validate("da39a3ee5e6b4b0d3255bfef95601890afd80709")
    assert ind.is_valid
    assert ind.type == IndicatorType.hash


def test_hash_sha256():
    h = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    ind = detect_and_validate(h)
    assert ind.is_valid
    assert ind.type == IndicatorType.hash


def test_hash_uppercase_normalised():
    ind = detect_and_validate("D41D8CD98F00B204E9800998ECF8427E")
    assert ind.is_valid
    assert ind.normalized_value == "d41d8cd98f00b204e9800998ecf8427e"


# --- Invalid inputs ---

def test_empty_string():
    ind = detect_and_validate("")
    assert not ind.is_valid
    assert ind.validation_error is not None


def test_whitespace_only():
    ind = detect_and_validate("   ")
    assert not ind.is_valid


def test_random_string():
    ind = detect_and_validate("not-an-indicator!!!")
    assert not ind.is_valid


def test_single_label_no_tld():
    # "localhost" has no dot — not a valid domain per the regex
    ind = detect_and_validate("localhost")
    assert not ind.is_valid


def test_wrong_length_hex():
    # 31 hex chars — not a known hash length
    ind = detect_and_validate("d41d8cd98f00b204e9800998ecf842")
    assert not ind.is_valid
