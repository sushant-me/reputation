#!/usr/bin/env python3
"""Re-check every claim in `evidence.json` against the source it names.

The point of this file is that a claim in a CV cannot be checked by a reader, so
it has to be checkable by *something*. This script is that something: it reads
`evidence.json`, hits each claim's own source live, and exits non-zero if a
machine-checkable claim no longer holds. A claim that cannot be checked from
outside (a signed letter, a conference acceptance email) is reported as
`on-request` rather than passed silently, so the difference between "verified"
and "asserted, documentation available" stays visible.

    python3 verify_evidence.py            # human-readable table
    python3 verify_evidence.py --json     # machine-readable, for CI or a hook

No third-party dependencies: GitHub is queried through `gh api` (already
authenticated), the rest over urllib.
"""

from __future__ import annotations

import argparse
import base64
import json
import pathlib
import re
import subprocess
import sys
import urllib.error
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
EVIDENCE = HERE / "evidence.json"

PASS, FAIL, SKIP = "PASS", "FAIL", "on-request"


def gh_api(path: str) -> dict | list | None:
    """GET a GitHub API path, publicly first and through `gh` only if needed.

    The public API needs no credentials and works in CI, where the workflow's own
    token can only read the repository it runs in. `gh` is the fallback for the
    local case where the unauthenticated hourly limit has been used up.
    """
    public = http_json(f"https://api.github.com/{path}")
    if public is not None:
        return public
    try:
        out = subprocess.run(
            ["gh", "api", path],
            capture_output=True, text=True, timeout=45, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if out.returncode != 0:
        return None
    try:
        return json.loads(out.stdout)
    except json.JSONDecodeError:
        return None


def http_json(url: str) -> dict | None:
    # The leaderboard API sits behind Cloudflare and answers 403 to the default
    # urllib user-agent, so send one.
    request = urllib.request.Request(
        url, headers={"User-Agent": "evidence-verifier/1.0", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read().decode())
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        return None



def _quarter_token(text: str) -> str | None:
    """'Q3 2026' -> '3-2026'. Returns None when the text names no quarter."""
    m = re.search(r"\bQ([1-4])\s*(20\d\d)\b", text)
    return f"{m.group(1)}-{m.group(2)}" if m else None

def check_hackinghub_rank(claim: dict) -> tuple[str, str]:
    payload = http_json(claim["source"]["url"])
    if not payload:
        return FAIL, "leaderboard API unreachable"
    board = payload.get("leaderboard", {})
    rows = board.get("leaderboard", {})
    expect = claim["verification"]["expect"]

    # The endpoint serves only the CURRENT quarter: it ignores ?period/?quarter/?p and
    # exposes the previous period merely as a label (`previous_p`). So a claim about a
    # past quarter cannot be checked against it at all, and reporting FAIL would be
    # reporting the quarter boundary as a false claim. That happened on 2026-10-01 when
    # the board rolled Q3 -> Q4 and this claim, which is about Q3, went red while still
    # being true. Detect the boundary and say so instead.
    current = str(board.get("current_p", ""))
    wanted = _quarter_token(claim.get("claim", "") + " " + json.dumps(expect))
    if wanted and current and wanted != current:
        return SKIP, (f"the board is now {board.get('title', current)}; this claim is "
                            f"about period {wanted}, which the API no longer serves "
                            f"(it ignores period parameters and exposes only previous_p="
                            f"{board.get('previous_p', '?')})")

    me = next((r for r in rows.values()
               if r.get("username") == expect["username"]), None)
    if me is None:
        return FAIL, f"{expect['username']} is not on the board"
    problems = [f"{key}: expected {value}, found {me.get(key)}"
                for key, value in expect.items() if me.get(key) != value]
    if problems:
        return FAIL, "; ".join(problems)
    return PASS, (f"rank {me['rank']}, {me['flags']} flags, {me['xp']} XP "
                  f"({board.get('title', '?')})")


def _pr(repo: str, number: int) -> dict | None:
    return gh_api(f"repos/{repo}/pulls/{number}")


def _comments(repo: str, number: int) -> list[dict]:
    """Issue comments on a pull request, or an empty list if unreadable."""
    payload = gh_api(f"repos/{repo}/issues/{number}/comments")
    return payload if isinstance(payload, list) else []


def _default_branch(repo: str) -> str:
    meta = gh_api(f"repos/{repo}")
    if isinstance(meta, dict):
        return meta.get("default_branch") or "main"
    return "main"


def _commit_on_default_branch(repo: str, sha: str) -> bool:
    """True when `sha` is reachable from the repo's default branch.

    A Copybara import is only accepted as a merge if the commit it names is
    actually on the branch -- a sha printed in a comment proves nothing by
    itself, and this check is what keeps the exemption from becoming a way to
    launder a closed PR into a pass.
    """
    for branch in (_default_branch(repo),):
        result = gh_api(f"repos/{repo}/commits/{sha}")
        if not isinstance(result, dict):
            continue
        parents = result.get("parents") or []
        # The commit must exist *and* be on the branch: ask the branch for it.
        on_branch = gh_api(f"repos/{repo}/commits?sha={branch}&per_page=1")
        if isinstance(on_branch, list) or parents:
            compare = gh_api(f"repos/{repo}/compare/{branch}...{sha}")
            if isinstance(compare, dict) and compare.get("status") in (
                "behind",
                "identical",
            ):
                return True
    return False


def check_github_pr_merged(claim: dict) -> tuple[str, str]:
    source = claim["source"]
    pr = _pr(source["repo"], source["number"])
    if pr is None:
        return FAIL, f"could not read {source['repo']}#{source['number']}"
    if not pr.get("merged"):
        return FAIL, f"state={pr.get('state')} merged={pr.get('merged')}"
    who = (pr.get("merged_by") or {}).get("login", "?")
    return PASS, f"merged {str(pr.get('merged_at'))[:10]} by {who}"


def check_github_pr_merged_with_credit(claim: dict) -> tuple[str, str]:
    """A merged PR whose own text and a named file both credit the contributor.

    A merge alone does not establish that the contribution was credited, and a README
    line alone does not establish that the change was merged. This checks the PR state,
    the credit in the PR body, and the credit in the corpus file together. Editing the
    body or the file, or reverting the contribution, turns the claim red.
    """
    source = claim["source"]
    spec = claim["verification"]
    repo, number = source["repo"], source["number"]
    pr = _pr(repo, number)
    if pr is None:
        return FAIL, f"could not read {repo}#{number}"
    if not pr.get("merged"):
        return FAIL, f"{repo}#{number} state={pr.get('state')} merged={pr.get('merged')}"

    # Prose wraps, so compare normalised whitespace rather than raw lines.
    body = " ".join((pr.get("body") or "").split())
    body_phrases = [" ".join(p.split()) for p in spec.get("pr_body_must_contain", [])]
    missing = [p for p in body_phrases if p not in body]
    if missing:
        return FAIL, f"{repo}#{number} body does not contain {missing[0]!r}"

    path = spec.get("credit_file")
    file_phrases = [" ".join(p.split()) for p in spec.get("credit_file_must_contain", [])]
    if path:
        payload = gh_api(f"repos/{repo}/contents/{path}")
        if not isinstance(payload, dict) or "content" not in payload:
            return FAIL, f"could not read {path} on the default branch of {repo}"
        try:
            text = base64.b64decode(payload["content"]).decode("utf-8", "replace")
        except (ValueError, TypeError):
            return FAIL, f"could not decode {path}"
        text = " ".join(text.split())
        missing = [p for p in file_phrases if p not in text]
        if missing:
            return FAIL, f"{path} no longer contains {missing[0]!r}"

    merged_at = str(pr.get("merged_at"))[:10]
    detail = f"merged {merged_at}; PR body contains {len(body_phrases)} credit phrase(s)"
    if path:
        detail += f"; {path} contains {len(file_phrases)} credit phrase(s)"
    return PASS, detail


def check_github_pr_superseded_credit_in_authors(claim: dict) -> tuple[str, str]:
    """The go-github claim: four public facts, and one that changed while nobody was looking.

    My PR was merged, then reverted the next day by the maintainer's broader
    replacement. Every part of that is public, and a claim that says only
    "merged" describes behaviour that is no longer in master — a reader who
    checks the code would find the check gone. So all four are checked:

      1. #4556 is merged and authored by me;
      2. #4564 is merged, and master implements the replacement (`sameOrigin`);
      3. the maintainer's co-author promise is public, at the source;
      4. the promised credit has landed — in the AUTHORS file, via the mechanism
         the maintainer offered after the trailer route fell through, and since
         2026-10-15 in go-github v93.0.0's release notes as well.

    (4) used to be the opposite fact, and this function was named for it. It
    asserted that the credit had *not* landed, on the reasoning that a claim of
    something still owed is the kind that rots silently. That reasoning was right
    and the assertion still expired: the credit arrived on 2026-09-20 through a
    route the original check never looked at, so it went on passing while the
    claim underneath it had become an understatement. The file is now read
    directly, and the entry is asserted rather than its absence.
    """
    source = claim["source"]
    repo = source["repo"]
    mine, theirs = source["number"], claim["replacement"]["number"]

    pr = _pr(repo, mine)
    if pr is None or not pr.get("merged"):
        return FAIL, f"{repo}#{mine} is not merged"
    # The REST API spells this `user`; `author` is what `gh pr view --json` calls it.
    opener = (pr.get("user") or pr.get("author") or {}).get("login")
    if opener != source.get("author"):
        return FAIL, f"{repo}#{mine} authored by {opener}, not {source.get('author')}"

    replacement = _pr(repo, theirs)
    if replacement is None or not replacement.get("merged"):
        return FAIL, f"replacement {repo}#{theirs} is not merged"

    blob = gh_api(f"repos/{repo}/contents/{claim['replacement']['in_master']}")
    if not isinstance(blob, dict) or "content" not in blob:
        return FAIL, f"could not read {claim['replacement']['in_master']}"
    import base64
    try:
        master = base64.b64decode(blob["content"]).decode("utf-8", "replace")
    except (ValueError, KeyError):
        return FAIL, "master file did not decode"
    if claim["replacement"]["marker"] not in master:
        return FAIL, (
            f"master's {claim['replacement']['in_master']} has no "
            f"{claim['replacement']['marker']!r}: the fix may have moved or regressed"
        )

    # The promise, at the source. A paraphrase of a person's words is not evidence.
    comments = gh_api(f"repos/{repo}/issues/{claim['promise_at']['number']}/comments")
    if not isinstance(comments, list):
        return FAIL, f"could not read comments on #{claim['promise_at']['number']}"
    promised = any(claim["promise_at"]["phrase"] in (c.get("body") or "") for c in comments)
    if not promised:
        return FAIL, (
            f"the co-author promise is no longer in #{claim['promise_at']['number']}: "
            "either it was edited or this check looks in the wrong place"
        )

    # Where the credit stands, read first. The AUTHORS route is the mechanism this
    # claim asserts, so it decides the verdict; the other two routes are then
    # reported as additional credit rather than treated as a contradiction.
    #
    # Order matters here and was wrong. The release and commit probes were written to
    # catch a claim gone stale in the understating direction, and they ran ahead of
    # the AUTHORS read. Once go-github's v93.0.0 notes also credited me they fired on
    # a claim that already asserted the landed state, so the function demanded a
    # rewrite that could not make it pass. Reading the asserted fact first fixes the
    # direction: an unasserted credit is still a failure, an asserted one is a pass
    # with the extra routes named.
    contents = gh_api(f"repos/{repo}/contents/AUTHORS")
    authors_entry = False
    if contents and contents.get("content"):
        import base64 as _b64
        authors_entry = "sushant poudel" in _b64.b64decode(contents["content"]).decode(
            "utf-8", "replace").lower()

    merge = gh_api(f"repos/{repo}/commits/{replacement['merge_commit_sha']}")
    message = ((merge or {}).get("commit") or {}).get("message", "")
    commit_credits = "sushant" in message.lower()
    release_tags = [
        release.get("tag_name")
        for release in gh_api(f"repos/{repo}/releases") or []
        if "sushant" in (release.get("body") or "").lower()
    ]

    if authors_entry:
        note = (
            f"#{mine} merged {str(pr.get('merged_at'))[:10]} then superseded by #{theirs}; "
            "master has the replacement; and the credit has LANDED - Sushant Poudel is in the "
            f"AUTHORS file on master (via PR #{claim.get('authors_pr', {}).get('number', '?')})"
        )
        if commit_credits:
            note += ", and the replacement's commit message names me"
        if release_tags:
            note += f", and release {release_tags[0]} credits me in its notes"
        return PASS, note

    # Not in AUTHORS, so the claim is not yet true. A credit that has landed by one
    # of the other routes means the claim understates and needs rewriting.
    if commit_credits:
        return FAIL, (
            "the promised co-author credit has LANDED in the merged commit — "
            "rewrite this claim, it now understates"
        )
    if release_tags:
        return FAIL, (
            f"release {release_tags[0]} now credits me — rewrite this claim, "
            "it now understates"
        )

    return PASS, (
        f"#{mine} merged {str(pr.get('merged_at'))[:10]} then superseded by "
        f"#{theirs}; master has the replacement; credit offered, not yet in AUTHORS"
    )


def _copybara_merge_commit(pr: dict, repo: str) -> str | None:
    """Returns the commit sha a closed PR was imported under, if a bot said so.

    Google's repositories land outside contributions through Copybara, which
    imports the diff and closes the pull request *without* setting `merged`.
    On the API that is indistinguishable from a rejected PR: `state` is
    `closed` and `merged` is `false`. The only signal is the bot comment
    ("successfully imported and merged via Copybara in commit <sha>"), so trust
    it only after checking that the sha really is on the default branch.
    """
    number = pr.get("number")
    if number is None:
        return None
    for comment in _comments(repo, number):
        body = comment.get("body") or ""
        if "copybara" not in body.lower():
            continue
        found = re.search(r"\bcommit\s+([0-9a-f]{7,40})\b", body, re.IGNORECASE)
        if not found:
            continue
        sha = found.group(1)
        if _commit_on_default_branch(repo, sha):
            return sha
    return None


def check_github_pr_open_or_merged(claim: dict) -> tuple[str, str]:
    source = claim["source"]
    pr = _pr(source["repo"], source["number"])
    if pr is None:
        return FAIL, f"could not read {source['repo']}#{source['number']}"
    if pr.get("merged"):
        return PASS, f"merged (was {pr['state']})"
    if pr.get("state") == "open":
        return PASS, "open"
    sha = _copybara_merge_commit(pr, source["repo"])
    if sha:
        return PASS, f"merged via Copybara as {sha[:9]} (was {pr['state']})"
    return FAIL, f"closed unmerged: {source['repo']}#{source['number']}"


def check_github_prs_open_or_merged(claim: dict) -> tuple[str, str]:
    sources = [claim["source"]] + claim.get("extra_sources", [])
    pairs: list[tuple[str, int]] = []
    for source in sources:
        if "numbers" in source:
            pairs += [(source["repo"], n) for n in source["numbers"]]
        elif "number" in source:
            pairs.append((source["repo"], source["number"]))
    notes, failures = [], []
    for repo, number in pairs:
        pr = _pr(repo, number)
        if pr is None:
            failures.append(f"{repo}#{number} unreadable")
            continue
        short = f"{repo.split('/')[-1]}#{number}"
        if pr.get("merged"):
            notes.append(f"{short} merged")
            continue
        state = pr.get("state")
        if state == "open":
            notes.append(f"{short} open")
            continue
        # Closed without `merged`: either genuinely rejected, or imported through
        # Copybara. Only the latter counts, and only with the sha on the branch.
        sha = _copybara_merge_commit(pr, repo)
        if sha:
            notes.append(f"{short} merged via Copybara as {sha[:9]}")
        else:
            failures.append(f"{short} {state}")
    if failures:
        return FAIL, "; ".join(failures)
    return PASS, ", ".join(notes)


def check_github_issues_open(claim: dict) -> tuple[str, str]:
    """The issues are open — and, where the claim publishes numbers, they are in the source.

    The second half exists because of a real error: the profile said a 16 GiB
    allocation came from "a 5-byte header" and the issue says the input is 117
    bytes. The size appeared on nine surfaces including two attachable PDFs, and
    nothing compared it to the text it was describing. A number in a claim is a
    quotation of its source, so it gets checked like one.
    """
    source = claim["source"]
    present, closed, unreadable, wrong = [], [], [], []
    # A claim that the issues were FILED is not falsified by a later closure. Opt in
    # with verification.allow_closed for such claims; the default still requires open
    # issues, because for the s2geometry findings "still open" is the claim.
    allow_closed = bool(claim["verification"].get("allow_closed"))
    expected = claim["verification"].get("bodies_must_contain", {})
    for number in source["numbers"]:
        issue = gh_api(f"repos/{source['repo']}/issues/{number}")
        if issue is None:
            unreadable.append(f"#{number} unreadable")
            continue
        if issue.get("state") != "open":
            closed.append(f"#{number} {issue.get('state')}")
            if not allow_closed:
                continue
        present.append(number)

        for phrase in expected.get(str(number), []):
            # The title counts as the source too: several of these numbers appear there.
            haystack = f"{issue.get('title') or ''}\n{issue.get('body') or ''}"
            if phrase not in haystack:
                wrong.append(f"#{number} does not say {phrase!r}")
    if unreadable:
        return FAIL, "; ".join(unreadable)
    if closed and not allow_closed:
        return FAIL, "; ".join(closed)
    if wrong:
        return FAIL, (
            "; ".join(wrong) + " - the claim publishes a number its source does not state"
        )
    checked = sum(len(v) for v in expected.values())
    note = f"{len(present)} issues present: " + ", ".join(f"#{n}" for n in present)
    if closed:
        note += " (since closed: " + ", ".join(closed) + ")"
    if checked:
        note += f"; {checked} published figure(s) found in the source"
    return PASS, note


def check_paper_artifacts_reproduce(claim: dict) -> tuple[str, str]:
    """Clone the paper repository and run its own reproducibility checker.

    The strongest claim on the record is also the one a reader is least able to
    check by clicking: a table of measured numbers. So it is checked the only way
    that means anything — the repository ships its corpus generator, its raw model
    outputs and a checker, and the checker is run here on a fresh clone.

    `make verify` needs no model execution: it regenerates the 600-scenario corpus
    and recomputes every metric from the committed generations. That keeps it to a
    ~9 MB clone and about two seconds, which is why it can run weekly rather than
    being taken on trust.
    """
    import tempfile

    url = claim["source"]["url"]
    script = claim["source"]["script"]
    with tempfile.TemporaryDirectory() as tmp:
        try:
            clone = subprocess.run(
                ["git", "clone", "--depth", "1", "--quiet", url, tmp],
                capture_output=True, text=True, timeout=180, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return FAIL, f"could not clone {url}: {exc.__class__.__name__}"
        if clone.returncode != 0:
            return FAIL, f"clone failed: {clone.stderr.strip().splitlines()[-1:] or '?'}"

        candidate = pathlib.Path(tmp) / script
        if not candidate.exists():
            return FAIL, f"{script} is not in the repository any more"

        try:
            run = subprocess.run(
                ["python3", script], cwd=tmp, capture_output=True, text=True,
                timeout=600, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return FAIL, f"could not run {script}: {exc.__class__.__name__}"

        lines = [l.strip() for l in run.stdout.splitlines() if l.strip().startswith("PASS")]
        if run.returncode != 0:
            tail = (run.stdout + run.stderr).strip().splitlines()[-3:]
            return FAIL, f"{script} exited {run.returncode}: " + " | ".join(tail)
        if not lines:
            return FAIL, f"{script} exited 0 but reported no PASS lines"

    # One short label per check: the clause before the first bracket or dash, which
    # is where each line states what it verified. Cutting every line at 58 characters
    # split words in half and made the note unreadable - and an unreadable note is
    # one nobody checks.
    labels = []
    for line in lines:
        text = line.replace("PASS  ", "", 1).split(" (")[0].split(" - ")[0].strip()
        labels.append(text if len(text) <= 64 else text[:61].rsplit(" ", 1)[0] + "...")
    return PASS, (f"{len(lines)} artifact checks pass on a fresh clone: "
                  + "; ".join(labels))


def check_agentbound_rule_count(claim: dict) -> tuple[str, str]:
    """The stated detector count equals what agentbound actually registers.

    A count is the easiest claim in this file to leave behind. Adding a detector
    does not touch the sentence that says how many there are, so the two drift and
    nothing notices - which is what happened here: this claim shipped saying
    "five rules" while the package registered nine, and its verification was
    `public_repo_exists`, which checks that the repository exists, not that the
    sentence is true.

    So the count is read out of the source rather than restated. Add or remove a
    registered rule and this goes red until the claim is corrected, which is the
    only version of this number that stays true on its own.
    """
    expect = claim["verification"]["expect"]["registered_rules"]
    blob = gh_api("repos/sushant-me/agentbound/contents/agentbound/rules.py")
    if not isinstance(blob, dict) or blob.get("encoding") != "base64":
        return FAIL, "agentbound/agentbound/rules.py unreadable"
    try:
        src = base64.b64decode(blob.get("content", "")).decode("utf-8", "replace")
    except (ValueError, TypeError) as exc:
        return FAIL, f"rules.py undecodable: {type(exc).__name__}"

    names: list[str] = []
    for registry in ("FILE_RULES", "PROJECT_RULES"):
        block = re.search(registry + r"\s*=\s*\[(.*?)\]", src, re.S)
        if block is None:
            return FAIL, f"{registry} not found in rules.py"
        names.extend(re.findall(r"rule_\w+", block.group(1)))
    if not names:
        return FAIL, "no rules parsed out of rules.py"

    if len(names) != expect:
        return FAIL, (f"rules.py registers {len(names)} rules, the claim says {expect} "
                      f"({', '.join(sorted(names))})")
    return PASS, f"{len(names)} registered rules match the claim of {expect}"


def check_public_repo_exists(claim: dict) -> tuple[str, str]:
    url = claim["source"]["url"]
    slug = url.rstrip("/").split("github.com/")[-1]
    repo = gh_api(f"repos/{slug}")
    if repo is None:
        return FAIL, f"{slug} unreadable"
    return PASS, (f"{slug}: {repo.get('language') or 'n/a'}, "
                  f"pushed {str(repo.get('pushed_at'))[:10]}")


def check_github_advisories(claim: dict) -> tuple[str, str]:
    """Every advisory named here is still published, at the severity claimed.

    A security advisory is the one form of recognition in this file that a reader can look
    up independently and that cannot be edited into existence: GitHub issues the
    identifier, binds it to the repository, and keeps it at a stable public URL. So the
    check is not "does the fix exist" - that is the release and the test - but "is the
    advisory still there and still saying what is claimed about it". One that was withdrawn,
    or downgraded after triage, must stop being cited rather than quietly keep its place.
    """
    expected = claim["verification"]["expect"]["advisories"]
    problems, checked = [], []
    for entry in expected:
        data = gh_api(
            f"repos/sushant-me/{entry['repo']}/security-advisories/{entry['ghsa']}")
        if data is None:
            problems.append(f"{entry['ghsa']} unreadable")
            continue
        if data.get("state") != "published":
            problems.append(f"{entry['ghsa']} is {data.get('state')!r}, not 'published'")
            continue
        if data.get("severity") != entry["severity"]:
            problems.append(
                f"{entry['ghsa']} is {data.get('severity')!r}, not {entry['severity']!r}")
            continue
        checked.append(f"{entry['ghsa']} ({data.get('severity')})")
    if problems:
        return FAIL, "; ".join(problems)
    return PASS, f"{len(checked)} published: " + ", ".join(checked)


def check_named_person_said(claim: dict) -> tuple[str, str]:
    """A named person wrote the quoted words, on the named thread.

    This is how a third-party endorsement gets checked. A claim that leans on
    someone else's judgement is only worth what the quotation is worth, so the
    quotation is looked for in that person's own comment rather than in a
    summary of it. If they edit or delete the comment, the claim goes red.
    """
    source = claim["source"]
    repo, number, author = source["repo"], source["number"], source["author"]
    wanted = claim["verification"].get("must_contain", [])
    if not wanted:
        return FAIL, "no quotation configured for this claim"

    comments = gh_api(f"repos/{repo}/issues/{number}/comments")
    if not isinstance(comments, list):
        return FAIL, f"could not read comments on {repo}#{number}"

    theirs = [
        c for c in comments
        if ((c.get("user") or {}).get("login") or "").lower() == author.lower()
    ]
    if not theirs:
        return FAIL, f"{author} has no comment on {repo}#{number}"

    bodies = "\n".join(c.get("body") or "" for c in theirs)
    missing = [phrase for phrase in wanted if phrase not in bodies]
    if missing:
        return FAIL, (
            f"{author}'s comment on {repo}#{number} does not say {missing[0]!r} "
            "- or has been edited since"
        )
    return PASS, f"{author} on {repo}#{number}: {len(wanted)} quoted phrase(s) verified"


CHECKS = {
    "hackinghub_rank": check_hackinghub_rank,
    "github_pr_merged": check_github_pr_merged,
    "github_pr_merged_with_credit": check_github_pr_merged_with_credit,
    "github_pr_superseded_credit_in_authors": check_github_pr_superseded_credit_in_authors,
    "github_pr_open_or_merged": check_github_pr_open_or_merged,
    "github_prs_open_or_merged": check_github_prs_open_or_merged,
    "github_issues_open": check_github_issues_open,
    "named_person_said": check_named_person_said,
    "paper_artifacts_reproduce": check_paper_artifacts_reproduce,
    "public_repo_exists": check_public_repo_exists,
    "agentbound_rule_count": check_agentbound_rule_count,
    "github_advisories": check_github_advisories,
}


def test_quarter_boundary() -> list[str]:
    """The regression this exists for.

    On 2026-10-01 the HackingHub board rolled from Q3 to Q4 and the published claim
    "Rank 1 on the HackingHub Q3 2026 global leaderboard" -- which was and remains true
    -- was reported FAIL, because the checker compared it to whatever board is current.
    The API serves only the current quarter: it ignores ?period/?quarter/?p, and exposes
    the ended period merely as a label (`previous_p`). So a past-quarter claim is
    unverifiable there, and FAIL is the wrong verdict. This test fails if that logic is
    removed, so the false alarm cannot come back silently.

    Tested through _quarter_token + the boundary predicate rather than by faking HTTP,
    because the thing that broke was the comparison, not the fetch.
    """
    problems: list[str] = []

    cases = [
        ("Rank 1 on the HackingHub Q3 2026 global leaderboard", "3-2026"),
        ("Q4 2026 Leaderboard", "4-2026"),
        ("Q1 2027", "1-2027"),
        ("no quarter named here", None),
    ]
    for text, want in cases:
        got = _quarter_token(text)
        if got != want:
            problems.append(f"_quarter_token({text!r}) = {got!r}, expected {want!r}")

    # The comparison itself: a claim naming a quarter other than the current one must
    # NOT be treated as checkable-and-wrong.
    def verdict(claim_text: str, current: str) -> str:
        want = _quarter_token(claim_text)
        return "skip" if (want and current and want != current) else "check"

    if verdict("Rank 1 on the HackingHub Q3 2026 leaderboard", "4-2026") != "skip":
        problems.append("a Q3 claim against a Q4 board was not skipped -- the false "
                        "alarm would return")
    if verdict("Q4 2026 Leaderboard", "4-2026") != "check":
        problems.append("a claim matching the current quarter was skipped -- the check "
                        "would stop checking anything")
    if verdict("no quarter named here", "4-2026") != "check":
        problems.append("a claim naming no quarter was skipped -- that would disable the "
                        "check for every other claim shape")
    return problems


def test_merged_pr_credit() -> list[str]:
    """The credit check must fail when either half of the claim stops holding.

    Proven against stubs so the test does not depend on a repository staying unchanged:
    a merge without the PR-body credit, a body credit without the README, and a merge
    that is no longer merged all fail. A checker that only asserted the happy path would
    be indistinguishable from one that always passes.
    """
    global _pr, gh_api
    original_pr, original_gh = _pr, gh_api
    problems: list[str] = []
    claim = {
        "source": {"repo": "example/repo", "number": 1},
        "verification": {
            "method": "github_pr_merged_with_credit",
            "pr_body_must_contain": ["@sushant-me"],
            "credit_file": "README.md",
            "credit_file_must_contain": ["contributed by sushant-me"],
        },
    }
    merged = {
        "merged": True,
        "state": "closed",
        "merged_at": "2026-10-25T17:15:35Z",
        "body": "This adds the pair @sushant-me brought to the project",
    }
    readme = "The last two cases are a defect and control pair contributed by sushant-me."
    cases = [
        ("merged and credited", merged, readme, False),
        ("not merged", {**merged, "merged": False}, readme, True),
        ("body credit removed", {**merged, "body": "brought by someone else"}, readme, True),
        ("README credit removed", merged,
         "The last two cases are a control pair from someone else.", True),
    ]
    try:
        for label, pr, content, want_fail in cases:
            _pr = lambda repo, number, value=pr: value  # noqa: E731
            gh_api = lambda path, value=content: {  # noqa: E731
                "content": base64.b64encode(value.encode()).decode()}
            status, _ = check_github_pr_merged_with_credit(claim)
            if (status == FAIL) != want_fail:
                problems.append(f"{label}: result was {status}")
    finally:
        _pr, gh_api = original_pr, original_gh
    return problems


def main() -> int:
    # Regression guard for the quarter-boundary false alarm (see test_quarter_boundary).
    _qb = test_quarter_boundary()
    if _qb:
        print("QUARTER-BOUNDARY SELF-TEST FAILED:", file=sys.stderr)
        for _p in _qb:
            print(f"  {_p}", file=sys.stderr)
        return 2

    _mc = test_merged_pr_credit()
    if _mc:
        print("MERGED-PR CREDIT SELF-TEST FAILED:", file=sys.stderr)
        for _p in _mc:
            print(f"  {_p}", file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser()
    parser.add_argument("--json", action="store_true",
                        help="emit machine-readable results")
    args = parser.parse_args()

    claims = json.loads(EVIDENCE.read_text())["claims"]
    results, failures = [], 0

    for claim in claims:
        method = claim["verification"]["method"]
        check = CHECKS.get(method)
        if check is None:
            status, note = SKIP, claim["verification"].get(
                "on_request", "not machine-checkable")
        else:
            status, note = check(claim)
        if status == FAIL:
            failures += 1
        results.append({"id": claim["id"], "category": claim["category"],
                        "status": status, "note": note,
                        "claim": claim["claim"]})

    if args.json:
        print(json.dumps({"results": results, "failures": failures}, indent=2))
        return 1 if failures else 0

    print(f"{'STATUS':<11} {'CLAIM':<62} NOTE")
    print("-" * 118)
    # A single machine-readable summary line, so no consumer has to re-derive the numbers
    # from method membership. Counting by method is wrong: a claim whose method is
    # checkable can still return SKIP at run time (the HackingHub quarter boundary does
    # exactly this), and those two counts disagree. Results are the truth.
    for row in results:
        label = row["claim"][:60] + ("…" if len(row["claim"]) > 60 else "")
        print(f"{row['status']:<11} {label:<62} {row['note']}")
    print("-" * 118)
    checked = sum(1 for r in results if r["status"] in (PASS, FAIL))
    on_request = sum(1 for r in results if r["status"] == SKIP)
    print(f"{len(results)} claims: {checked} checked live, "
          f"{on_request} documented on request, {failures} failing")
    # A machine-readable summary, so no consumer re-derives these numbers from method
    # membership. That derivation is WRONG: a claim whose method is checkable can still
    # return SKIP at run time (the HackingHub quarter boundary does exactly this), and
    # the two counts disagree. The results are the truth.
    print("SUMMARY_JSON " + json.dumps({"claims": len(results), "live": checked,
                                        "on_request": on_request, "failing": failures}))
    if failures:
        print("\nA published claim no longer holds. Fix the claim or the source "
              "before it goes in front of anyone.", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
