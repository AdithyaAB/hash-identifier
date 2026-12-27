"""
hash_identifier.py

Identify what kind of hash a string is, by inspecting its shape:
prefix, length and character set. Nothing is hashed or cracked, and
no network or file access happens.

Based on the Hash Identifier project by ©AngelaMos (see NOTICE).
SPDX-License-Identifier: AGPL-3.0-or-later
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from typing import Literal

from rich.console import Console
from rich.table import Table
from rich.text import Text

Confidence = Literal["high", "medium", "low"]


@dataclass(frozen=True, slots=True)
class HashCandidate:
    """One possible identification of a hash string."""

    algorithm: str
    confidence: Confidence
    reason: str


# (prefix, algorithm, note). More specific prefixes go first.
PREFIX_RULES: list[tuple[str, str, str]] = [
    # Argon2 family
    ("$argon2id$", "Argon2id", "modern PHC string, the current standard"),
    ("$argon2i$", "Argon2i", "PHC string, side-channel-resistant variant"),
    ("$argon2d$", "Argon2d", "PHC string, GPU-resistant variant"),
    # bcrypt and its variants
    ("$2a$", "bcrypt", "bcrypt, 2a variant"),
    ("$2b$", "bcrypt", "bcrypt, 2b variant (current)"),
    ("$2x$", "bcrypt", "bcrypt, 2x variant (legacy bug-compatible)"),
    ("$2y$", "bcrypt", "bcrypt, 2y variant (PHP)"),
    # scrypt and yescrypt
    ("$scrypt$", "scrypt", "scrypt PHC string"),
    ("$7$", "scrypt", "scrypt in crypt(3) format"),
    ("$y$", "yescrypt", "default on several newer Linux distros"),
    # Unix crypt
    ("$1$", "MD5 crypt", "legacy Unix crypt"),
    ("$5$", "SHA-256 crypt", "Unix crypt"),
    ("$6$", "SHA-512 crypt", "/etc/shadow on many Linux distros"),
    # Web applications
    ("$apr1$", "Apache MD5-crypt", ".htpasswd files"),
    ("$P$", "phpass", "WordPress and phpBB portable hash"),
    ("$H$", "phpass", "phpBB portable hash"),
    ("$S$", "Drupal 7 SHA-512", "Drupal 7 password hash"),
    # PBKDF2
    ("$pbkdf2-sha256$", "PBKDF2-SHA256", "passlib format"),
    ("$pbkdf2-sha512$", "PBKDF2-SHA512", "passlib format"),
    # Django
    ("pbkdf2_sha256$", "Django PBKDF2-SHA256", "Django default"),
    ("pbkdf2_sha1$", "Django PBKDF2-SHA1", "older Django"),
    ("argon2$", "Django Argon2", "Django Argon2 hasher"),
    ("bcrypt_sha256$", "Django bcrypt-SHA256", "Django bcrypt hasher"),
    # LDAP
    ("{SSHA}", "LDAP SSHA", "salted SHA-1 in an LDAP directory"),
    ("{SHA}", "LDAP SHA", "unsalted SHA-1 in an LDAP directory"),
    ("{SMD5}", "LDAP SMD5", "salted MD5 in an LDAP directory"),
    ("{MD5}", "LDAP MD5", "unsalted MD5 in an LDAP directory"),
]

HEX_CHARSET: frozenset[str] = frozenset("0123456789abcdefABCDEF")
_HEX_UPPER_CHARSET: frozenset[str] = frozenset("0123456789ABCDEF")

# Length in hex characters -> algorithms, most common first.
HEX_LENGTH_RULES: dict[int, list[str]] = {
    8: ["CRC-32", "Adler-32"],
    16: ["MySQL323", "CRC-64"],
    32: ["MD5", "NTLM", "MD4", "RIPEMD-128"],
    40: ["SHA-1", "RIPEMD-160"],
    56: ["SHA-224", "SHA3-224"],
    64: ["SHA-256", "SHA3-256", "BLAKE2s-256", "RIPEMD-256"],
    96: ["SHA-384", "SHA3-384"],
    128: ["SHA-512", "SHA3-512", "BLAKE2b-512", "Whirlpool"],
}

_MYSQL5_HEX_BODY_LENGTH = 40
_MYSQL5_TOTAL_LENGTH = _MYSQL5_HEX_BODY_LENGTH + 1

_DESCRYPT_CHARSET: frozenset[str] = frozenset(
    "./0123456789"
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "abcdefghijklmnopqrstuvwxyz"
)
_DESCRYPT_TOTAL_LENGTH = 13

_NETNTLM_MIN_FIELDS = 6
_NETNTLMV2_HMAC_LENGTH = 32
_NETNTLMV1_RESPONSE_LENGTH = 48
_BASE64_MIN_LENGTH = 9


def _is_hex(text: str) -> bool:
    """Return True iff text is non-empty and every character is a hex digit."""
    return bool(text) and all(c in HEX_CHARSET for c in text)


def _is_mysql5(text: str) -> bool:
    """Return True for `*` followed by 40 uppercase hex characters."""
    if len(text) != _MYSQL5_TOTAL_LENGTH or not text.startswith("*"):
        return False
    return all(c in _HEX_UPPER_CHARSET for c in text[1:])


def _is_descrypt(text: str) -> bool:
    """Return True for the 13-character traditional DES crypt shape."""
    return len(text) == _DESCRYPT_TOTAL_LENGTH and all(
        c in _DESCRYPT_CHARSET for c in text
    )


# The branching is the structure here: one block per pipeline step.
# pylint: disable=too-many-return-statements,too-many-branches
def identify(raw_input: str) -> list[HashCandidate]:
    """Return ranked candidates for the algorithm that produced `raw_input`.

    Parameters
    ----------
    raw_input
        The string to inspect. Surrounding whitespace is ignored.

    Returns
    -------
    list[HashCandidate]
        Best guess first. Empty if nothing matches.
    """
    text = raw_input.strip()
    if not text:
        return []

    # Step 1: known prefix
    for prefix, algorithm, note in PREFIX_RULES:
        if text.startswith(prefix):
            return [HashCandidate(algorithm, "high", f"prefix `{prefix}`: {note}")]

    # Step 2: special shapes
    if "::" in text:
        parts = text.split(":")
        if len(parts) >= _NETNTLM_MIN_FIELDS:
            if len(parts[4]) == _NETNTLMV2_HMAC_LENGTH and _is_hex(parts[4]):
                reason = "user::domain record with 32-hex HMAC"
                return [HashCandidate("NetNTLMv2", "high", reason)]
            if len(parts[3]) == _NETNTLMV1_RESPONSE_LENGTH and _is_hex(parts[3]):
                reason = "user::domain record with 48-hex response"
                return [HashCandidate("NetNTLMv1", "high", reason)]
    if _is_mysql5(text):
        return [HashCandidate("MySQL5", "high", "`*` + 40 uppercase hex characters")]
    if _is_descrypt(text):
        return [HashCandidate("DES crypt", "medium", "13 characters from the crypt(3) alphabet")]

    # Step 3: hex digest, matched by length
    if _is_hex(text):
        candidates: list[HashCandidate] = []
        for index, algorithm in enumerate(HEX_LENGTH_RULES.get(len(text), [])):
            confidence: Confidence = "medium" if index == 0 else "low"
            label = "most likely" if index == 0 else "also possible"
            reason = f"{len(text)} hex characters: {label} at this length"
            candidates.append(HashCandidate(algorithm, confidence, reason))
        return candidates

    # Step 4: unknown but PHC-shaped
    if text.startswith("$"):
        name, separator, _ = text[1:].partition("$")
        if separator and name and all(c.isalnum() or c in "-_" for c in name):
            return [HashCandidate(f"PHC string ({name})", "low", "PHC-shaped, no specific rule")]

    # Step 5: things that are not hashes
    if text.startswith("eyJ"):
        reason = "starts with `eyJ`, a base64 JSON header"
        return [HashCandidate("JWT (not a hash)", "low", reason)]
    if len(text) >= _BASE64_MIN_LENGTH and any(c in text for c in "+/="):
        reason = "contains base64 characters `+/=`"
        return [HashCandidate("Base64 blob (not a hash)", "low", reason)]

    # Step 6: give up
    return []


def _positive_int(value: str) -> int:
    """argparse type: an integer of at least 1."""
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be 1 or greater")
    return number


def _build_argument_parser() -> argparse.ArgumentParser:
    """Build the command-line parser without running it."""
    parser = argparse.ArgumentParser(
        prog="hashid",
        description="Identify a hash by its prefix, length and character set.",
        epilog="Wrap hashes in single quotes so your shell leaves `$` alone.",
    )
    parser.add_argument("hash", help="the hash string to identify")
    parser.add_argument(
        "--top", "-n", type=_positive_int, default=5,
        help="maximum number of candidates to show (default: 5)",
    )
    return parser


def _render_table(
    raw_input: str, candidates: list[HashCandidate], console: Console
) -> None:
    """Print the candidates as a colored table."""
    # Text() stops user input such as "[red]" being read as rich markup.
    table = Table(title=Text(f"Candidates for: {raw_input.strip()}"))
    table.add_column("algorithm", style="bold", no_wrap=True)
    table.add_column("confidence", no_wrap=True)
    table.add_column("reason", style="dim")

    colors: dict[Confidence, str] = {"high": "green", "medium": "yellow", "low": "cyan"}
    for candidate in candidates:
        table.add_row(
            Text(candidate.algorithm),
            Text(candidate.confidence, style=colors[candidate.confidence]),
            Text(candidate.reason),
        )
    console.print(table)


def main(argv: list[str] | None = None) -> int:
    """Run the CLI. Return 0 if something was identified, otherwise 1."""
    args = _build_argument_parser().parse_args(argv)
    console = Console()

    candidates = identify(args.hash)
    if not candidates:
        console.print("[red]No identification possible.[/red]")
        return 1

    shown = candidates[: args.top]
    _render_table(args.hash, shown, console)
    if shown[0].confidence == "high":
        console.print("\n[dim]Next step: pick the matching hashcat or john mode.[/dim]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
