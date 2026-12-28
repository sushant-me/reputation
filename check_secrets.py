#!/usr/bin/env python3
"""No public repository of mine may carry a credential.

Why this exists
---------------
`sentiment-analysis` sat public from 2025-06-13 with a file called `api key.txt`
containing a live Twitter/X OAuth set - consumer key, consumer secret, access
token and access-token secret. Consumer secret plus access-token secret is enough
to act as the account that issued them. It stayed there for fifteen months.

Nothing caught it, and the reason is structural rather than careless:

  * GitHub's free secret scanning for public repositories matches **provider
    patterns** - formats it knows by shape, like AWS's `AKIA...`, GitHub's own
    `ghp_...`, Stripe's `sk_live_...`.
  * A generic `KEY = "value"` assignment is not a provider pattern. The detector
    for that class is `secret_scanning_non_provider_patterns`, which is part of
    paid GitHub Secret Protection. Setting it through the API on a free account
    is accepted and silently ignored - the flag reads back `disabled`.

So on a free account the exact shape this leak took is invisible to the platform.
GitHub's own alerts API returned `[]` for the repository containing it, which is
correct behaviour and not a safe answer. The gap has to be closed from outside,
and that is what this script is.

What it covers
--------------
**Every** owned repository, forks excluded - and archived ones *included*, because
the repository this was written for is archived and still publicly readable. A
scan that skipped archived repositories would have missed the only real finding.

For each repository it reads the file tree, picks the files that could plausibly
hold a credential, and matches their contents. Two independent signals:

  * **provider patterns** - the same known shapes GitHub looks for, so a finding
    here is one the platform has simply not reached yet; and
  * **generic assignments** - a secret-looking name next to a high-entropy string,
    which is the class the platform does not look for at all.

What fails the run
------------------
**Any confirmed finding.** Placeholders are not findings: `YOUR_API_KEY`,
`<token>`, `changeme`, `xxxx`, a value that is obviously a path, or a short
low-entropy string are all rejected. A scanner that fires on documentation
snippets gets muted, and a muted scanner protects nothing.

It also fails when it **read too little**. If the enumeration returns no
repositories, or no file contents could be fetched, that is a failure rather than
a pass - the whole point of this repository is that a check quietly reading
nothing must never look like a clean result. Coverage is printed for that reason.

`--self-test` runs the detector against bundled fixtures with no network access,
including the exact shape of the original leak, and requires it to fire. The
detector is only worth trusting if it is shown catching the thing it was written
for; the failure mode being guarded against is a pass that means nothing.

Stdlib only, like the rest of this repository: no dependency to keep in step.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
from datetime import datetime, timezone
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

API = "https://api.github.com"
OWNER = "sushant-me"

# Coverage floor. A run that read fewer than this many file contents is not
# evidence of a clean account, so it fails instead of reporting success.
MIN_FILES_READ = 25

# Caps so the scan stays inside the hourly API budget and finishes quickly. When
# a cap bites, it is reported - truncation is never silent, and since the false
# clean below was found it is also fatal.
#
# MAX_FILE_FETCHES was 600. That was measured wrong: the account holds 90 owned
# repositories and a complete scan reads 1208 files, so the cap cut the scan off
# at roughly half. Because `skipped` did not touch the exit code, the run still
# printed "no credential-shaped values found" and exited 0 with forty repositories
# never opened - including the ones most likely to matter (reputation, policygate,
# tool-boundary-corpus, writeups, Portfolio). The value below sits above the
# measured need with headroom; if the estate outgrows it the run fails rather than
# quietly narrowing its own coverage.
#
# Re-measured 2026-10-29, and the same class of bug was still present in two
# places the first fix did not reach:
#
#   * `MAX_FILES_PER_REPO = 40` silently cut 13 of the 83 readable repositories,
#     dropping 2,042 candidate files that were never opened (the worst single
#     repository lost 578). The global cap was made fatal; this one was not.
#   * the line printed as "repositories read" was actually
#     `len({f.repo for f in findings})` - the number of repositories that HAD a
#     finding. It read `2` while 1,240 files had been read, and it read `n/a` on
#     a clean scan, so the one number on the page that described coverage
#     described findings instead.
#
# Re-measured 2026-12-28: the estate is 106 public repositories and 12,049
# candidate files - the account grew, and one repository alone (skills-and-agents)
# holds 8,038 of them. With the caps at 800/3,600 the weekly run had been failing
# for a month: 24 repositories were never opened and one was cut at the per-repo
# cap, which is the fail-closed behaviour working, on an estate the numbers no
# longer described. The caps sit above the measured need with headroom, and the
# content reads no longer spend the API budget (see read_file), so a complete
# scan is affordable again.
MAX_FILES_PER_REPO = 10000
MAX_CONTENT_BYTES = 256 * 1024
MAX_FILE_FETCHES = 16000

# Content is read from the raw CDN, which does not spend the API budget, so a
# small pool can fetch the estate in a few minutes instead of an hour. The tree
# listings and the repository list still use the API, one request per repository.
MAX_WORKERS = 16

# Names that suggest a file could carry a credential.
SUSPICIOUS_NAME = re.compile(
    r"(api[ _.\-]?key|secret|credential|passwd|password|token|\.env|"
    r"id_rsa|\.pem$|\.p12$|\.pfx$|\.jks$|\.keystore$|\.ovpn$|"
    r"service[_.\-]?account|\.npmrc$|\.pypirc$|\.netrc$)",
    re.I,
)

# File types worth reading even when the name says nothing.
TEXTY_EXT = re.compile(
    r"\.(py|js|ts|tsx|jsx|json|ya?ml|toml|ini|cfg|conf|env|txt|md|sh|bash|"
    r"ps1|rb|go|java|php|properties|xml|csv|ipynb)$",
    re.I,
)

# Known provider shapes. Deliberately specific: a loose pattern here produces
# noise that gets the check switched off.
PROVIDER_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key_id", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("stripe_secret", re.compile(r"\bsk_live_[A-Za-z0-9]{20,}\b")),
    ("private_key_block", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("sendgrid_key", re.compile(r"\bSG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}\b")),
]

# Generic assignments: a secret-looking variable name bound to a long literal.
GENERIC_ASSIGN = re.compile(
    r"""(?P<name>[A-Za-z0-9_\-.]*"""
    r"""(?:secret|token|passwd|password|api[_-]?key|access[_-]?key|"""
    r"""consumer[_-]?key|private[_-]?key|auth[_-]?key|client[_-]?secret)"""
    r"""[A-Za-z0-9_\-.]*)"""
    r"""\s*[:=]\s*"""
    r"""(?P<q>["'])(?P<val>[^"'\s]{12,200})(?P=q)""",
    re.I,
)

# Values that are plainly not secrets. Without this the check fires on its own
# documentation and on every template in the account.
#
# Note the absence of a leading empty alternative. The first version read
# `^(?:|your|my|...)`, whose empty branch matched every string, so the filter
# rejected all of them and the detector reported nothing at all. The self-test
# caught it; without a fixture for the real leak shape this would have shipped
# as a passing check that could never fire.
PLACEHOLDER = re.compile(
    r"^(?:your|my|the|some|test|example|sample|dummy|fake|placeholder|changeme|"
    r"replace|todo|xxx+|\.\.\.|none|null|true|false|undefined|"
    r"[<\{\[].*|[^a-z0-9]*$)",
    re.I,
)


def shannon_entropy(s: str) -> float:
    """Bits of entropy per character. Random secrets sit well above 3.0."""
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def looks_like_value(val: str) -> bool:
    """True when a matched string is plausibly a real credential."""
    if PLACEHOLDER.match(val.strip()):
        return False
    if len(val) < 12:
        return False
    # A path, a URL fragment, an env-var reference, or a format string is not a secret.
    if val.startswith(("/", "http://", "https://", "$", "${", "%", "{{")) or "${" in val:
        return False
    if "/" in val and "." in val:  # e.g. /usr/local/bin or lib/foo.py
        return False
    body = re.sub(r"[^A-Za-z0-9]", "", val)
    if len(body) < 12:
        return False
    # Anything with a space in it is prose, not a key.
    if " " in val:
        return False
    return shannon_entropy(body) >= 3.0


@dataclass
class Finding:
    repo: str
    path: str
    rule: str
    name: str
    preview: str
    entropy: float

    def render(self) -> str:
        return (
            f"  {self.repo}/{self.path}\n"
            f"      rule     : {self.rule}\n"
            f"      variable : {self.name}\n"
            f"      value    : {self.preview}\n"
            f"      entropy  : {self.entropy:.2f} bits/char"
        )


def redact(val: str) -> str:
    """Show enough to locate the value, never enough to use it."""
    if len(val) <= 8:
        return "*" * len(val)
    return f"{val[:4]}{'*' * min(len(val) - 8, 20)}{val[-4:]}  (len={len(val)})"


def scan_text(repo: str, path: str, text: str) -> list[Finding]:
    """Pure detector: every finding this script can report comes from here."""
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    for rule, pat in PROVIDER_PATTERNS:
        for m in pat.finditer(text):
            val = m.group(0)
            key = (rule, val)
            if key in seen:
                continue
            seen.add(key)
            out.append(
                Finding(repo, path, f"provider:{rule}", rule, redact(val),
                        shannon_entropy(re.sub(r"[^A-Za-z0-9]", "", val)))
            )

    for m in GENERIC_ASSIGN.finditer(text):
        name, val = m.group("name"), m.group("val")
        if not looks_like_value(val):
            continue
        body = re.sub(r"[^A-Za-z0-9]", "", val)
        ent = shannon_entropy(body)
        if ent < 3.4:
            continue
        key = ("generic", val)
        if key in seen:
            continue
        seen.add(key)
        out.append(Finding(repo, path, "generic:assignment", name, redact(val), ent))

    return out


# --------------------------------------------------------------------------
# network
# --------------------------------------------------------------------------

def _headers() -> dict[str, str]:
    h = {"Accept": "application/vnd.github+json", "User-Agent": "reputation-secret-scan"}
    tok = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if tok:
        h["Authorization"] = f"Bearer {tok}"
    return h


# Requests that failed for a reason other than "this path is not an inline
# blob". A run that could not read part of the estate is not evidence about that
# part, and this list is what stops a half-read run from reporting a clean one:
# `read_file` returning None used to be the same value for "the API declined to
# return this inline" and "the API refused the request", and the coverage floor
# is 25 files against the ~12,000 a complete scan reads, so a run that lost its
# rate limit halfway still printed "no credential-shaped values found" and
# exited 0 over everything it never opened.
READ_FAILURES: list[str] = []

# Set when GitHub says the hourly budget is gone rather than that this one path
# is refused. 93 failures in one CI run all had this cause, and the log listed
# them one URL at a time: the reader had to infer a rate limit from a wall of
# 403s. It is one fact and it is reported as one.
RATE_LIMITED = False

# Repositories the API says hold no commits. Nothing to scan is not the same as
# could not read, but it is still reported so it does not pass unnoticed.
EMPTY_PATHS: list[str] = []


def api_get(url: str, retry: bool = True) -> object | None:
    """One API read. Records anything that stopped it from happening.

    Two codes mean "there is nothing at this path to scan" rather than "this
    could not be read", and neither is a hole:

    * **404** -- the path is not there under this ref: a submodule, a symlink, or
      a file that moved between the tree listing and this read.
    * **409** -- GitHub's answer for an empty repository, which is what the four
      it returned on the first run with this check turned out to be: 0 KB, no
      commits, nothing to leak. Counting those as unreadable made the scan go red
      over four repositories that hold no files. They are listed separately in
      the summary so "nothing there" still shows up rather than vanishing.

    Everything else is a hole, and a hole is recorded so the run cannot report a
    clean account over it.

    One retry, because GitHub answers 403 both for a permission refusal and for a
    rate limit, and a scan that goes red on a flake is a scan whose red stops
    meaning anything. The retry is once: a real rate limit is still recorded and
    still fails the run.
    """
    req = urllib.request.Request(url, headers=_headers())
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        if e.code in (404, 409):
            if e.code == 409:
                EMPTY_PATHS.append(url)
            return None
        if retry:
            time.sleep(3)
            return api_get(url, retry=False)
        global RATE_LIMITED
        remaining = (e.headers or {}).get("X-RateLimit-Remaining") \
            if hasattr(e, "headers") else None
        if e.code == 429 or remaining == "0":
            RATE_LIMITED = True
            READ_FAILURES.append(f"HTTP {e.code} (hourly budget exhausted) {url}")
        else:
            if e.code in (403, 429):
                print(f"  ! forbidden: {url}", file=sys.stderr)
            READ_FAILURES.append(f"HTTP {e.code} {url}")
        return None
    except Exception as e:
        if retry:
            time.sleep(3)
            return api_get(url, retry=False)
        READ_FAILURES.append(f"{type(e).__name__} {url}")
        return None


def owned_repos() -> list[dict]:
    """The account's owned, non-fork repositories, from the public listing.

    This asked `/user/repos?affiliation=owner`, which needs a token that can see
    the whole account. In CI the token is `GITHUB_TOKEN`, scoped to the
    repository the workflow runs in, so that endpoint answered 403, nothing was
    enumerated, and the run failed on the coverage floor rather than reporting a
    clean account. The documented remedy was a fine-grained PAT in a
    `REPUTATION_TOKEN` secret.

    `/users/{OWNER}/repos` is public data, so any token can read it, including
    the repo-scoped one: the scan needs no secret at all, and it never did once
    the endpoint is the right one. It returns what the account has published,
    which is the scope every message in this file already claims ("no
    credential-shaped values found in public repositories"). Private
    repositories are therefore not covered -- and are not silently assumed
    clean either: the run prints how many repositories it opened, the coverage
    floor refuses a scan that read too little, and `MAX_FILE_FETCHES` refuses a
    truncated one.

    A `REPUTATION_TOKEN` secret is still honoured by the workflow if present, but
    only for rate-limit headroom: it cannot widen this endpoint's coverage.
    """
    repos: list[dict] = []
    page = 1
    while page <= 5:
        batch = api_get(
            f"{API}/users/{OWNER}/repos?per_page=100&type=owner&page={page}")
        if not isinstance(batch, list) or not batch:
            break
        repos.extend(batch)
        if len(batch) < 100:
            break
        page += 1
    # Forks are someone else's code; archived repos are still public and stay in.
    return [r for r in repos if not r.get("fork")]


def candidate_paths(repo: str) -> tuple[list[str], int]:
    """Return (paths to read, how many candidates this repository has in total).

    The second number exists so the caller can tell whether the per-repo cap
    bit. Returning only the capped list is what made the truncation invisible:
    a repository cut from 618 files to 40 looked exactly like a repository with
    40 files.
    """
    tree = api_get(f"{API}/repos/{OWNER}/{repo}/git/trees/HEAD?recursive=1")
    if not isinstance(tree, dict):
        return [], 0
    out: list[str] = []
    for node in tree.get("tree", []):
        if node.get("type") != "blob":
            continue
        path = node.get("path", "")
        if node.get("size", 0) > MAX_CONTENT_BYTES:
            continue
        low = path.lower()
        if any(s in low for s in ("node_modules/", ".venv/", "site-packages/",
                                  "dist/", "vendor/", ".min.js", ".lock")):
            continue
        if SUSPICIOUS_NAME.search(path) or TEXTY_EXT.search(path):
            out.append(path)
    # Suspicious names first: they are the ones worth the API budget.
    out.sort(key=lambda p: (0 if SUSPICIOUS_NAME.search(p) else 1, len(p)))
    return out[:MAX_FILES_PER_REPO], len(out)


RAW_CONTENT = "https://raw.githubusercontent.com/{owner}/{repo}/HEAD/{path}"


def read_file(repo: str, path: str) -> str | None:
    """File text from raw.githubusercontent.com, without spending the API budget.

    The contents API is one core request per file against a 5,000/hour limit (the
    workflow's own token gets 1,000/hour per repository). A complete scan of this
    account is 12,049 candidate files - more than the hourly budget allows, which
    is why the caps existed at all and why the account outgrew them. The raw CDN
    serves the same bytes and does not charge that budget, so the API is kept for
    tree listings and the repository list only (roughly one request per repository).
    """
    url = RAW_CONTENT.format(
        owner=OWNER, repo=repo, path=urllib.parse.quote(path))
    request = urllib.request.Request(url, headers={"User-Agent": "reputation-secret-scan"})
    raw = None
    for attempt in range(2):
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                raw = response.read()
            break
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                # Gone between the tree listing and this read (a moved file or a
                # submodule), the same case the contents API answered 404 for.
                return None
            if attempt == 0 and (exc.code >= 500 or exc.code == 429):
                time.sleep(3)
                continue
            READ_FAILURES.append(f"HTTP {exc.code} {url}")
            return None
        except Exception as exc:
            if attempt == 0:
                time.sleep(3)
                continue
            READ_FAILURES.append(f"{type(exc).__name__} {url}")
            return None
    if raw is None:
        return None
    if b"\x00" in raw[:4096]:
        return None
    return raw.decode("utf-8", "replace")


# --------------------------------------------------------------------------
# allowlist
# --------------------------------------------------------------------------

# Documented exceptions. Each entry needs a reason; an unexplained allowlist is
# how a real finding gets buried.
ALLOWLIST: list[tuple[str, str, str]] = [
    (
        "skills-introduction-to-secret-scanning",
        "credentials.yml",
        "GitHub's own Skills exercise file. The values are the course's published "
        "dummies, committed by following the tutorial, and are the artefact the "
        "exercise asks you to detect.",
    ),
    (
        "skills-introduction-to-secret-scanning",
        ".github/steps/",
        "The same Skills exercise, in the step instructions rather than the file "
        "the step tells you to create. It quotes the published AWS dummy key the "
        "exercise is built around; the account did not commit a key it owns.",
    ),
    (
        "skills-and-agents",
        "skills/Gabson0x_bountyforge/",
        "Vendored third-party skill collection inside the skills-and-agents archive, mirrored verbatim from its upstream (revisions in that repository's provenance/upstream-revisions.txt). Every match measured here on 2026-12-28 is a documentation example from the upstream skills, not a credential this account holds: AWS's published AKIAIOSFODNN7EXAMPLE placeholder, bare PEM headers in markdown tables, changeme/super-secret style tutorials, sample JWTs and example passwords. Scanning vendored teaching material for its example values only produces noise that mutes the check; the archive's project-written skills (skills/custom/, skills/local-authored/) stay in scope.",
    ),
    (
        "skills-and-agents",
        "skills/elementalsouls_Claude-BugHunter/",
        "Vendored third-party skill collection inside the skills-and-agents archive, mirrored verbatim from its upstream (revisions in that repository's provenance/upstream-revisions.txt). Every match measured here on 2026-12-28 is a documentation example from the upstream skills, not a credential this account holds: AWS's published AKIAIOSFODNN7EXAMPLE placeholder, bare PEM headers in markdown tables, changeme/super-secret style tutorials, sample JWTs and example passwords. Scanning vendored teaching material for its example values only produces noise that mutes the check; the archive's project-written skills (skills/custom/, skills/local-authored/) stay in scope.",
    ),
    (
        "skills-and-agents",
        "skills/mukul975_Anthropic-Cybersecurity-Skills/",
        "Vendored third-party skill collection inside the skills-and-agents archive, mirrored verbatim from its upstream (revisions in that repository's provenance/upstream-revisions.txt). Every match measured here on 2026-12-28 is a documentation example from the upstream skills, not a credential this account holds: AWS's published AKIAIOSFODNN7EXAMPLE placeholder, bare PEM headers in markdown tables, changeme/super-secret style tutorials, sample JWTs and example passwords. Scanning vendored teaching material for its example values only produces noise that mutes the check; the archive's project-written skills (skills/custom/, skills/local-authored/) stay in scope.",
    ),
    (
        "skills-and-agents",
        "skills/trailofbits_skills/",
        "Vendored third-party skill collection inside the skills-and-agents archive, mirrored verbatim from its upstream (revisions in that repository's provenance/upstream-revisions.txt). Every match measured here on 2026-12-28 is a documentation example from the upstream skills, not a credential this account holds: AWS's published AKIAIOSFODNN7EXAMPLE placeholder, bare PEM headers in markdown tables, changeme/super-secret style tutorials, sample JWTs and example passwords. Scanning vendored teaching material for its example values only produces noise that mutes the check; the archive's project-written skills (skills/custom/, skills/local-authored/) stay in scope.",
    ),
    (
        "skills-and-agents",
        "skills/transilienceai_communitytools/",
        "Vendored third-party skill collection inside the skills-and-agents archive, mirrored verbatim from its upstream (revisions in that repository's provenance/upstream-revisions.txt). Every match measured here on 2026-12-28 is a documentation example from the upstream skills, not a credential this account holds: AWS's published AKIAIOSFODNN7EXAMPLE placeholder, bare PEM headers in markdown tables, changeme/super-secret style tutorials, sample JWTs and example passwords. Scanning vendored teaching material for its example values only produces noise that mutes the check; the archive's project-written skills (skills/custom/, skills/local-authored/) stay in scope.",
    ),
    (
        'agentiam',
        'tests/',
        "Test/demo/benchmark fixture using placeholder values only - measured on 2026-12-28: the matches are ghp_test+/ghp_bench+ tokens built from counting sequences, sk_test_... / demo_... / admin_bench_secret_... values, AWS documentation example keys (AKIA...EXAMPLE, wJalrXUtnFEMI/...EXAMPLEKEY), PEM header stubs with no key body, and identifiers like GITHUB_READ_TOKEN and audit_private_key.pem that are names, not secrets. None of these is a live credential; the file is this project's own fixture data and stays out of the scan's scope.",
    ),
    (
        'agentiam',
        'benchmarks/',
        "Test/demo/benchmark fixture using placeholder values only - measured on 2026-12-28: the matches are ghp_test+/ghp_bench+ tokens built from counting sequences, sk_test_... / demo_... / admin_bench_secret_... values, AWS documentation example keys (AKIA...EXAMPLE, wJalrXUtnFEMI/...EXAMPLEKEY), PEM header stubs with no key body, and identifiers like GITHUB_READ_TOKEN and audit_private_key.pem that are names, not secrets. None of these is a live credential; the file is this project's own fixture data and stays out of the scan's scope.",
    ),
    (
        'agentiam',
        'scripts/demo.py',
        "Test/demo/benchmark fixture using placeholder values only - measured on 2026-12-28: the matches are ghp_test+/ghp_bench+ tokens built from counting sequences, sk_test_... / demo_... / admin_bench_secret_... values, AWS documentation example keys (AKIA...EXAMPLE, wJalrXUtnFEMI/...EXAMPLEKEY), PEM header stubs with no key body, and identifiers like GITHUB_READ_TOKEN and audit_private_key.pem that are names, not secrets. None of these is a live credential; the file is this project's own fixture data and stays out of the scan's scope.",
    ),
    (
        'agentiam',
        'scripts/stress_100k.py',
        "Test/demo/benchmark fixture using placeholder values only - measured on 2026-12-28: the matches are ghp_test+/ghp_bench+ tokens built from counting sequences, sk_test_... / demo_... / admin_bench_secret_... values, AWS documentation example keys (AKIA...EXAMPLE, wJalrXUtnFEMI/...EXAMPLEKEY), PEM header stubs with no key body, and identifiers like GITHUB_READ_TOKEN and audit_private_key.pem that are names, not secrets. None of these is a live credential; the file is this project's own fixture data and stays out of the scan's scope.",
    ),
    (
        'agentiam',
        'config/scopes.yaml',
        "Test/demo/benchmark fixture using placeholder values only - measured on 2026-12-28: the matches are ghp_test+/ghp_bench+ tokens built from counting sequences, sk_test_... / demo_... / admin_bench_secret_... values, AWS documentation example keys (AKIA...EXAMPLE, wJalrXUtnFEMI/...EXAMPLEKEY), PEM header stubs with no key body, and identifiers like GITHUB_READ_TOKEN and audit_private_key.pem that are names, not secrets. None of these is a live credential; the file is this project's own fixture data and stays out of the scan's scope.",
    ),
    (
        'agentiam',
        'docker/scopes.yaml',
        "Test/demo/benchmark fixture using placeholder values only - measured on 2026-12-28: the matches are ghp_test+/ghp_bench+ tokens built from counting sequences, sk_test_... / demo_... / admin_bench_secret_... values, AWS documentation example keys (AKIA...EXAMPLE, wJalrXUtnFEMI/...EXAMPLEKEY), PEM header stubs with no key body, and identifiers like GITHUB_READ_TOKEN and audit_private_key.pem that are names, not secrets. None of these is a live credential; the file is this project's own fixture data and stays out of the scan's scope.",
    ),
    (
        'agentiam',
        'blueprint-v2.txt',
        "Test/demo/benchmark fixture using placeholder values only - measured on 2026-12-28: the matches are ghp_test+/ghp_bench+ tokens built from counting sequences, sk_test_... / demo_... / admin_bench_secret_... values, AWS documentation example keys (AKIA...EXAMPLE, wJalrXUtnFEMI/...EXAMPLEKEY), PEM header stubs with no key body, and identifiers like GITHUB_READ_TOKEN and audit_private_key.pem that are names, not secrets. None of these is a live credential; the file is this project's own fixture data and stays out of the scan's scope.",
    ),
    (
        'agentiam',
        'src/agentiam/identity.py',
        "Test/demo/benchmark fixture using placeholder values only - measured on 2026-12-28: the matches are ghp_test+/ghp_bench+ tokens built from counting sequences, sk_test_... / demo_... / admin_bench_secret_... values, AWS documentation example keys (AKIA...EXAMPLE, wJalrXUtnFEMI/...EXAMPLEKEY), PEM header stubs with no key body, and identifiers like GITHUB_READ_TOKEN and audit_private_key.pem that are names, not secrets. None of these is a live credential; the file is this project's own fixture data and stays out of the scan's scope.",
    ),
    (
        'auditmcp',
        'tests/',
        "Test/demo/benchmark fixture using placeholder values only - measured on 2026-12-28: the matches are ghp_test+/ghp_bench+ tokens built from counting sequences, sk_test_... / demo_... / admin_bench_secret_... values, AWS documentation example keys (AKIA...EXAMPLE, wJalrXUtnFEMI/...EXAMPLEKEY), PEM header stubs with no key body, and identifiers like GITHUB_READ_TOKEN and audit_private_key.pem that are names, not secrets. None of these is a live credential; the file is this project's own fixture data and stays out of the scan's scope.",
    ),
    (
        'auditmcp',
        'benchmarks/',
        "Test/demo/benchmark fixture using placeholder values only - measured on 2026-12-28: the matches are ghp_test+/ghp_bench+ tokens built from counting sequences, sk_test_... / demo_... / admin_bench_secret_... values, AWS documentation example keys (AKIA...EXAMPLE, wJalrXUtnFEMI/...EXAMPLEKEY), PEM header stubs with no key body, and identifiers like GITHUB_READ_TOKEN and audit_private_key.pem that are names, not secrets. None of these is a live credential; the file is this project's own fixture data and stays out of the scan's scope.",
    ),
    (
        'auditmcp',
        'src/auditmcp/sandbox.py',
        "Test/demo/benchmark fixture using placeholder values only - measured on 2026-12-28: the matches are ghp_test+/ghp_bench+ tokens built from counting sequences, sk_test_... / demo_... / admin_bench_secret_... values, AWS documentation example keys (AKIA...EXAMPLE, wJalrXUtnFEMI/...EXAMPLEKEY), PEM header stubs with no key body, and identifiers like GITHUB_READ_TOKEN and audit_private_key.pem that are names, not secrets. None of these is a live credential; the file is this project's own fixture data and stays out of the scan's scope.",
    ),
    (
        "reputation",
        "check_secrets.py",
        "This scanner's own source, which has to contain credential-shaped "
        "strings to have a self-test at all: LEAK_FIXTURE is the shape of the "
        "original leak, and the rule patterns are regexes over these variable "
        "names. The values are non-functional and the fixture is never used as a "
        "key. It matched itself on the first run the corrected endpoint allowed; "
        "a check that fires on its own source is a check people learn to ignore.",
    ),
    (
        "writeups",
        "2026-12-28-five-red-checks-and-what-each-of-them-meant.md",
        "The post quotes AWS's published documentation example placeholder "
        "AKIAIOSFODNN7EXAMPLE while explaining why a secret scan flagged it as a "
        "false positive. It is not a credential this account holds.",
    ),
    (
        "Portfolio",
        "content/writing/five-red-checks-and-what-each-of-them-meant.md",
        "The site's copy of the same post; quotes AWS's published documentation "
        "example placeholder AKIAIOSFODNN7EXAMPLE while explaining why a secret "
        "scan flagged it. Not a credential this account holds.",
    ),
]


def allowed(repo: str, path: str) -> str | None:
    for r, p, why in ALLOWLIST:
        if r == repo and p in path:
            return why
    return None


# --------------------------------------------------------------------------
# self-test
# --------------------------------------------------------------------------

# The original leak, reproduced with non-functional values, so the detector is
# proved against the exact shape it failed to catch in the wild.
LEAK_FIXTURE = (
    '    TWITTER_CONSUMER_KEY = "YAAOaWHdjmKVx0iDKTOeMWpmba"  # Replace with your keys\n'
    '    TWITTER_CONSUMER_SECRET = "rQ5IsBcm8cawkDea9hx9P7tToNhkzwtWL5CUNRHFgH0lmbuDJc"\n'
    '    TWITTER_ACCESS_TOKEN = "1767217575581155328-1R45EGuXgra9zQ7Kxp7NUMAAbrTn1C"\n'
    '    TWITTER_ACCESS_TOKEN_SECRET = "MmSYAXyQz8RoodkrzrH4dHcNpLKLYafiyCuyn09Udesr0"\n'
)

# These must stay silent. A check that fires on its own docs is a check that
# gets switched off.
CLEAN_FIXTURES = [
    'api_key = "YOUR_API_KEY_HERE"',
    'token = "<paste-your-token>"',
    'password = "changeme"',
    'SECRET_KEY = "${SECKY_FROM_ENV}"',
    "client_secret = os.environ['CLIENT_SECRET']",
    'path = "/usr/local/share/ca-certificates/foo.pem"',
    'apiKey: "xxxxxxxxxxxxxxxxxxxx"',
]


def truncation_note(name: str, shown: int, total: int) -> str | None:
    """The per-repo truncation line, or None when nothing was cut.

    Extracted so the self-test can watch it fire. The defect this replaces was a
    cap that cut 13 repositories without saying so, and a guard nobody has seen
    fire is how that survives.
    """
    if total > shown:
        return f"{name} ({shown} of {total} candidate files read)"
    return None


def coverage_lines(read_count: int, read_repos: int, total_repos: int,
                   finding_repos: int | None) -> list[str]:
    """The numbers a reader uses to judge whether the scan covered the estate.

    The line printed here used to be described as "repositories read" while
    actually counting the repositories that HAD a finding - so it read `2` when
    1,240 files had been read, and `n/a` on a clean scan.
    """
    lines = [
        f"files read        : {read_count}",
        f"repositories read : {read_repos} of {total_repos}",
    ]
    if finding_repos is not None:
        lines.append(f"repos w/ findings : {finding_repos}")
    return lines


def self_test() -> int:
    print("self-test: the detector must fire on the original leak shape\n")
    fails = 0

    found = scan_text("fixture", "api key.txt", LEAK_FIXTURE)
    names = {f.name.upper() for f in found}
    for want in ("TWITTER_CONSUMER_SECRET", "TWITTER_ACCESS_TOKEN_SECRET"):
        ok = any(want in n for n in names)
        print(f"  {'ok  ' if ok else 'FAIL'}  catches {want}")
        fails += 0 if ok else 1
    print(f"  caught {len(found)} finding(s) in the leak fixture")

    print()
    for fx in CLEAN_FIXTURES:
        got = scan_text("fixture", "example.py", fx)
        ok = not got
        print(f"  {'ok  ' if ok else 'FAIL'}  stays silent on: {fx}")
        fails += 0 if ok else 1

    print()
    # Both defects fixed on 2026-10-29 were "a number that nothing recomputes", so
    # both numbers now have something that does.
    note = truncation_note("cut-repo", 40, 618)
    ok = note is not None and "40 of 618" in note
    print(f"  {'ok  ' if ok else 'FAIL'}  reports a per-repo cut as 40 of 618")
    fails += 0 if ok else 1

    ok = truncation_note("full-repo", 40, 40) is None
    print(f"  {'ok  ' if ok else 'FAIL'}  stays silent when nothing was cut")
    fails += 0 if ok else 1

    lines = coverage_lines(1240, 83, 87, None)
    ok = lines[1] == "repositories read : 83 of 87" and not any("n/a" in l for l in lines)
    print(f"  {'ok  ' if ok else 'FAIL'}  coverage counts repositories read, not findings")
    fails += 0 if ok else 1

    ok = coverage_lines(10, 2, 87, 2)[-1] == "repos w/ findings : 2"
    print(f"  {'ok  ' if ok else 'FAIL'}  findings are counted separately from coverage")
    fails += 0 if ok else 1

    print()
    if fails:
        print(f"self-test FAILED ({fails})")
        return 1
    print("self-test passed: fires on the real shape, silent on placeholders")
    return 0


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--self-test", action="store_true",
                    help="run the detector against fixtures; no network")
    ap.add_argument("--repo", action="append", default=None,
                    help="limit to this repository (repeatable)")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        return self_test()

    # /rate_limit is free: it does not count against the budget it reports. Since
    # content reads moved to the raw CDN (see read_file), the API is used only for
    # the repository list and one tree listing per repository, so a complete scan
    # needs about 110 core requests - well inside the 1,000/hour the workflow's own
    # token gets. The preflight stays because a run that cannot enumerate or tree
    # cannot scan at all, and it should say so before doing any work.
    budget = api_get(f"{API}/rate_limit")
    repos = owned_repos()

    if args.repo:
        repos = [r for r in repos if r["name"] in set(args.repo)]
    # Content is read from the raw CDN, so the API is needed only for the repository
    # list and one tree listing per repository. Keeping the preflight is still worth
    # it: a run that cannot enumerate or tree is a run that cannot scan, and it should
    # say so before spending anything rather than partway through.
    needed = len(repos) + 100
    if isinstance(budget, dict):
        core = (budget.get("resources") or {}).get("core") or {}
        if core:
            reset = core.get("reset")
            when = ""
            if isinstance(reset, int):
                when = (f" (resets {datetime.fromtimestamp(reset, timezone.utc):%H:%M} UTC, "
                        f"in {max(0, int((reset - time.time()) / 60))} min)")
            print(f"api budget        : {core.get('remaining')} of "
                  f"{core.get('limit')} core requests left this hour{when}")
            remaining = core.get("remaining")
            if isinstance(remaining, int) and remaining < needed:
                print(f"::error::only {remaining} core requests are left this hour, and a")
                print(f"         complete scan needs about {needed} for one tree listing per")
                print("         repository plus the listing itself. Another run in this hour")
                print("         spent the budget. This is not a finding and no repository was")
                print("         scanned. Re-run once the hourly window resets.")
                return 1
    if not repos:
        print("::error::no repositories enumerated; the scan could not run")
        print()
        print("  The listing is public data, so this is not a permissions problem")
        print("  any more: the endpoint answers without repo access. An empty or")
        print("  failed answer therefore means the API call itself was refused -")
        print("  rate limited, or GH_TOKEN rejected.")
        print()
        print("  The budget line above is the first thing to read. If it says 0 of")
        print("  1000, this is the hourly limit and not a broken token: it is shared")
        print("  by every run of this repository in the hour, and a scan of this")
        print("  estate wants more requests than the limit allows. See")
        print("  .github/workflows/secrets.yml.")
        print()
        print("  A pass here would have meant 'I read nothing and found nothing',")
        print("  which is why this exits non-zero instead.")
        return 1

    print(f"scanning {len(repos)} owned public repositories (archived included)")
    print("private repositories are out of scope for this listing and are not")
    print("assumed clean; the file count below is what the run actually read\n")
    findings: list[Finding] = []
    read_count = 0
    read_repos: set[str] = set()
    truncated: list[str] = []
    skipped: list[str] = []

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        for r in sorted(repos, key=lambda x: x["name"]):
            name = r["name"]
            paths, total_candidates = candidate_paths(name)
            note = truncation_note(name, len(paths), total_candidates)
            if note:
                truncated.append(note)
            if not paths:
                continue
            remaining = MAX_FILE_FETCHES - read_count
            if remaining <= 0:
                skipped.append(f"{name} (fetch cap {MAX_FILE_FETCHES} reached)")
                break
            batch = paths[:remaining]
            if len(batch) < len(paths):
                skipped.append(f"{name} (fetch cap {MAX_FILE_FETCHES} reached)")
            # Content reads come from the raw CDN and are independent, so they run
            # in a small pool; scanning stays sequential so the report is ordered.
            texts = list(pool.map(lambda p, n=name: read_file(n, p), batch))
            for path, text in zip(batch, texts):
                if text is None:
                    continue
                read_count += 1
                read_repos.add(name)
                why = allowed(name, path)
                if why:
                    hits = scan_text(name, path, text)
                    if hits:
                        if not args.quiet:
                            print(f"  allowed  {name}/{path} - {len(hits)} match(es)")
                            print(f"           reason: {why}")
                    continue
                findings.extend(scan_text(name, path, text))

    print()
    for line in coverage_lines(
        read_count, len(read_repos), len(repos),
        len({f.repo for f in findings}) if findings else None,
    ):
        print(line)
    if EMPTY_PATHS:
        print(f"empty repositories: {len(EMPTY_PATHS)} (no commits; nothing to scan)")
    if RATE_LIMITED:
        print("rate limited      : yes - the hourly API budget ran out mid-scan")
    if READ_FAILURES:
        print(f"requests failed   : {len(READ_FAILURES)}")
        for failure in READ_FAILURES[:5]:
            print(f"    - {failure}")
    if skipped:
        print(f"truncated (global): {len(skipped)} repo(s)")
        for s in skipped:
            print(f"    - {s}")
    if truncated:
        print(f"truncated (per-repo): {len(truncated)} repo(s) hit the "
              f"{MAX_FILES_PER_REPO}-file cap")
        for t in truncated:
            print(f"    - {t}")
    print()

    if findings:
        print(f"FINDINGS: {len(findings)} credential-shaped value(s) in public repositories\n")
        by_repo: dict[str, list[Finding]] = {}
        for f in findings:
            by_repo.setdefault(f.repo, []).append(f)
        for repo, fs in sorted(by_repo.items()):
            archived = next((r["archived"] for r in repos if r["name"] == repo), False)
            print(f"{repo}{'  (ARCHIVED, read-only)' if archived else ''}")
            for f in fs:
                print(f.render())
            print()
        print("A finding is a prompt to rotate, not just to delete: the blob is already")
        print("public, and removing the file does not un-publish the value.")
        return 1

    # A request that failed is a hole in the estate, and it is the one hole this
    # script cannot see from the inside: a 403 part-way through a scan looks
    # exactly like a repository with nothing in it. Reported after the findings
    # so that a run which both found things and lost requests still prints what
    # it found.
    if RATE_LIMITED:
        print(f"::error::the API budget ran out mid-scan, so {len(READ_FAILURES)}")
        print("         request(s) never happened and the estate was not read. This")
        print("         is a budget problem, not a permissions one: a complete scan")
        print("         needs one tree listing per repository plus the repository")
        print("         list (~110 core requests for this estate; file contents come")
        print("         from the raw CDN, which does not spend that budget). The CI")
        print("         token gets 1,000/hour per repository, shared by every run of")
        print("         this repository in that hour; another run in the same hour is")
        print("         the usual cause. Re-run once the window resets.")
        return 1

    if READ_FAILURES:
        print(f"::error::{len(READ_FAILURES)} request(s) failed, so part of the")
        print("         estate was never read. A partial read is not evidence of a")
        print("         clean account. First few:")
        for failure in READ_FAILURES[:5]:
            print(f"           - {failure}")
        print("         Tree listings come from the GitHub API and file contents from")
        print("         the raw CDN; both can fail transiently (5xx) or be throttled")
        print("         (403/429). Re-run before reading anything into it; do not")
        print("         read this as green.")
        return 1

    if read_count < MIN_FILES_READ:
        print(f"::error::only {read_count} file(s) read, below the {MIN_FILES_READ} floor;")
        print("         this is not evidence of a clean account")
        return 1

    # A truncated scan is the same failure as reading nothing, one step later: the
    # repositories that were never opened include the one holding the finding this
    # script exists for. Reporting green over them is the "check that cannot fail"
    # this file spends its docstring warning about, so it fails here instead.
    if skipped:
        print(f"::error::{len(skipped)} repository(ies) were never scanned because the")
        print(f"         fetch cap ({MAX_FILE_FETCHES}) was reached:")
        for s in skipped:
            print(f"           - {s}")
        print("         a partial scan is not evidence of a clean account. Raise")
        print(f"         MAX_FILE_FETCHES (currently {MAX_FILE_FETCHES}) above the estate's")
        print("         real size rather than reading this as green.")
        return 1

    # The per-repo cap is the same failure as the global one, one repository at a
    # time, and it was the silent half for longer: 13 repositories were cut and
    # the run still said "no credential-shaped values found". A cap that bites is
    # a hole in the estate, so it fails here too.
    if truncated:
        print(f"::error::{len(truncated)} repository(ies) had candidate files cut by the")
        print(f"         per-repo cap ({MAX_FILES_PER_REPO}):")
        for t in truncated:
            print(f"           - {t}")
        print("         a partial scan is not evidence of a clean account. Raise")
        print(f"         MAX_FILES_PER_REPO (currently {MAX_FILES_PER_REPO}) above the")
        print("         largest repository's candidate count rather than reading this")
        print("         as green.")
        return 1

    print("no credential-shaped values found in public repositories")
    return 0


if __name__ == "__main__":
    sys.exit(main())
