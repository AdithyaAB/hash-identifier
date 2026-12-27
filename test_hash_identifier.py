"""Tests for hash_identifier."""

import dataclasses

import pytest

from hash_identifier import PREFIX_RULES, identify, main

MD5 = "5f4dcc3b5aa765d61d8327deb882cf99"


@pytest.mark.parametrize(("prefix", "algorithm", "_note"), PREFIX_RULES)
def test_every_prefix_rule_is_high_confidence(prefix, algorithm, _note):
    top = identify(prefix + "sample")[0]
    assert (top.algorithm, top.confidence) == (algorithm, "high")


@pytest.mark.parametrize(
    ("text", "algorithm"),
    [
        ("$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub", "Argon2id"),
        ("$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQNQy.uK4Of2T7G", "bcrypt"),
        ("*" + "A1" * 20, "MySQL5"),
        ("u::DOMAIN:1122334455667788:" + "a" * 32 + ":0101", "NetNTLMv2"),
        ("u::DOMAIN:" + "a" * 48 + ":" + "b" * 48 + ":11223344", "NetNTLMv1"),
        ("rqXexS6ZhobKA", "DES crypt"),
        (MD5, "MD5"),
        ("a" * 16, "MySQL323"),
        ("a" * 40, "SHA-1"),
        ("a" * 64, "SHA-256"),
        ("a" * 128, "SHA-512"),
        ("$newalgo$abc", "PHC string (newalgo)"),
        ("eyJhbGciOiJIUzI1NiJ9.e30.sig", "JWT (not a hash)"),
        ("aGVsbG8gd29ybGQ=", "Base64 blob (not a hash)"),
        (f"  {MD5}\n", "MD5"),
    ],
)
def test_top_candidate(text, algorithm):
    assert identify(text)[0].algorithm == algorithm


@pytest.mark.parametrize("text", ["", "   ", "helloworld", "a" * 24])
def test_unidentifiable_input(text):
    assert identify(text) == []


def test_mysql5_rejects_lowercase_body():
    assert identify("*" + "a1" * 20) == []


def test_hash_candidate_is_frozen():
    with pytest.raises(dataclasses.FrozenInstanceError):
        identify(MD5)[0].algorithm = "other"


def test_cli_success_and_top(capsys):
    assert main(["--top", "1", MD5]) == 0
    out = capsys.readouterr().out
    assert "MD5" in out
    assert "NTLM" not in out


def test_cli_failure():
    assert main(["helloworld"]) == 1


@pytest.mark.parametrize("top", ["0", "-1"])
def test_cli_rejects_bad_top(top):
    with pytest.raises(SystemExit):
        main(["--top", top, MD5])


def test_cli_does_not_interpret_markup(capsys):
    assert main(["$x$[/red]"]) == 0
    assert "[/red]" in capsys.readouterr().out
