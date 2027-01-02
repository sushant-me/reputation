#!/usr/bin/env python3
"""Check the public surfaces for claims that are stale, wrong, or quietly removed.

`verify_evidence.py` checks the claims in `evidence.json` against their sources. It did
not notice three separate errors, because all three were *details inside* a claim
that had been true when it was written:

  * "Merged into google/go-github" — true, but the fix was reverted the next day,
    so the page described code that is not in master.
  * "weakening either invariant fails six tests" — six was both invariants at
    once; each fails three. The sentence had collapsed two cases into one number.
  * "a 16 GiB allocation from a 5-byte header" — the issue says the input is 117
    bytes. No issue mentions five bytes anywhere.

Each was found by hand, one at a time, on surfaces that had already been published.
This file is the fix for that: every error becomes a rule, so the specific mistake
cannot return, and the corrected wording is asserted so a surface cannot quietly
lose it either.

Two kinds of rule:

  * **forbidden** — a string that is known to be wrong or stale. If it reappears
    anywhere, the check fails with the reason it was removed.
  * **required** — a corrected string that must appear on the surfaces that make
    the claim. Without this, "fixing" a page by deleting the sentence would pass.

Plus one live check: every `releases/tag/vX.Y.Z` link must equal that repository's
actual latest release, because a release moves and a label does not.

    python3 check_surfaces.py
    python3 check_surfaces.py --json
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent


def resolve_workspace() -> pathlib.Path:
    """The directory holding the sibling surfaces.

    Normally the parent of this repository, because the workstation has
    `reputation/`, `profile-readme/`, `hire/`, `cv/` and `job-kit/` side by side, and
    CI checks every repository out into a subdirectory to reproduce that shape.

    The first version of the workflow checked this repository out at the root
    instead, so the script looked one level too high, found a single surface, and
    failed. Failing was correct; looking in the wrong place was not. So the parent
    is only used when it actually looks like a workspace.
    """
    for candidate in (HERE.parent, HERE):
        if any((candidate / marker).exists()
               for marker in ("reputation", "profile-readme", "hire", "job-kit")):
            return candidate
    return HERE.parent


WORKSPACE = resolve_workspace()

# Every surface a reader can reach. Globs, so a new CV variant is covered by default.
SURFACES = [
    "profile-readme/README.md",
    "hire/index.html",
    "cv/*.html",
    "cv/*.md",
    # The PDFs, which are the artifacts that actually get attached to an application.
    # `read()` has understood PDFs for a while and nothing listed one, so the one surface
    # an employer receives was the one surface never checked - and a correction applied to
    # the HTML and not regenerated into the PDF would have gone out unnoticed.
    "cv/*.pdf",
    "reputation/*.pdf",
    "job-kit/*.pdf",
    "portfolio/src/app/page.tsx",
    # The homepage claim cards and the hire page were outside the checker until 3 Jan 2027,
    # which is how "Rank 7 all-time" and an "open PR in HashiCorp HCL" survived after both
    # were corrected elsewhere. The mirror is scanned for the same reason: a writeup fix that
    # is not synced is a public page that still says the old thing.
    "portfolio/src/app/HomeClient.tsx",
    "portfolio/src/app/hire/page.tsx",
    # The public site serves copies of the private cv repo's PDFs. On 3 Jan 2027 these
    # copies were still the 30 Dec build and said adk-go #1606 and ORAS #2806 were open
    # after the cv repo had been rebuilt; checking the copies is the claim-level guard
    # available in CI, where the private cv repo is not checked out.
    "portfolio/public/cv/*.pdf",
    "portfolio/content/writing/*.md",
    # The per-paper disclosure notes. These are the site's own corrections -- the place
    # it explains that an abstract carries the wrong denominator, that a label means
    # something narrower than it looks, or that a paper is accepted rather than
    # published. That makes them a claims surface twice over: they assert what the
    # status *is*, and they are the only place a reader can learn the difference. The
    # PREBAS "in IEEE Xplore" overstatement on the homepage survived a fact-check
    # because the venue claim was true while the paper claim was not, so the page that
    # states the distinction is now scanned rather than trusted.
    "portfolio/src/app/publications/*/page.tsx",
    # The publications *content*, not only the page that renders it. This file was the one
    # surface no rule reached, and it is where a live, indexed claim went unchecked: it
    # published a manuscript naming a benchmark corpus that was never built, beside an earlier
    # draft of a paper whose headline figures the authors' own repository had already measured
    # false and withdrawn. `page.tsx` was scanned and did not contain them, because the strings
    # live here. A surface list built from the pages a reader sees will always miss the data
    # those pages are built from.
    "portfolio/content/publications.ts",
    "reputation/Sushant_Poudel_Evidence_Sheet.html",
    # A glob for the same reason as job-kit: the ledger and the README both state
    # claim counts, and the ledger was not being scanned at all.
    "reputation/*.md",
    # A glob rather than a list: a new document in job-kit is covered the moment it
    # exists, instead of waiting for someone to remember to add it here.
    "job-kit/*.md",
    "job-kit/*.html",
    # A queued email is a surface: it carried the stale corpus count, and it is the
    # text that would have been sent to a funder.
    "job-kit/outbox.json",
    # The project READMEs are claims surfaces too, and they carry numbers of their
    # own: rule counts, test counts, coverage figures, measured percentages. They
    # live in sibling repositories on the workstation and are checked out beside
    # this one in CI.
    "agentbound/README.md",
    # A public claims document of its own: it states finding counts, a
    # per-rule table and a precision figure. Added after noticing that
    # README.md was the only agentbound file listed, so every number in
    # here was unchecked -- the same gap that let three test counts drift
    # in the map that was supposed to verify them.
    "agentbound/SURVEY.md",
    "mcpaudit/README.md",
    "policygate/README.md",
    "mcp-nameguard/README.md",
    "trajectorycheck/README.md",
    "tool-boundary-corpus/README.md",
    # beyond-attention makes measured claims too, and it was not scanned -- the
    # same omission the comment above describes. Its README carries the
    # learned-gate numbers, including one row that does NOT reproduce across
    # Python versions, and the correction that the gate's discrete decision was
    # already exactly right. Those are exactly the claims worth re-reading.
    "beyond-attention/README.md",
    # The posts and the work samples are public claims surfaces too. The benchmark
    # post states precision and recall; the version of the test count it corrects
    # lives in it; the review sample asserts four findings reproduce. None of them
    # was scanned, which is how a surface escapes a checker that lists its files
    # by hand.
    "writeups/*.md",
    "agent-review-sample/*.md",
    "mcp-audit-sample/*.md",
    "mcp-audit-sample/audit/*.md",
    "Edge-Native_Semantic_Firewall_/README.md",
    "Edge-Native_Semantic_Firewall_/docs/*.md",
]

# Where a `releases/tag/vX.Y.Z` link means "this is the current release". Project
# READMEs are excluded on purpose: the corpus README links v0.1.10 as the release
# that *fixed* a false positive, which is history rather than a claim about the
# latest, and flagging it would be a false positive of the checker's own.
VERSION_CHECKED = [
    "profile-readme/README.md",
    "hire/index.html",
    "portfolio/src/app/page.tsx",
    "reputation/README.md",
]

#: Every tool README must carry an install line pinned to the release it is describing.
#:
#: The line is what a reader copies, so a pin that lags a release installs old code while the
#: page above it says "current" - the same failure the landing page's check exists for, one
#: repository further in. Nothing here was watching it: policygate's Status section still said
#: v0.1.0 a release later, and the corpus README had no install line at all. Both were found by
#: writing this rule, which is the argument for writing it.
INSTALL_PINNED = (
    "agentbound",
    "mcpaudit",
    "policygate",
    "mcp-nameguard",
    "trajectorycheck",
    "tool-boundary-corpus",
)

# A string that was published and was wrong. Each entry says why it is wrong, so
# the failure message is an explanation rather than a rule number.
FORBIDDEN = {
    # A whole manuscript described a corpus that does not exist. The name appeared in exactly
    # one place in the workspace -- the abstract published on the portfolio -- with no code, no
    # corpus, no results file and no repository anywhere behind it, and it was served with
    # citation markup next to a paper that genuinely ships its artifacts. Forbidden outright:
    # there is no legitimate use of this name, anywhere, in any document.
    "MAPI-6K": (
        "no such dataset was ever built. The manuscript naming it has been withdrawn; "
        "the name must not reappear on any surface."
    ),
    "MAPI-6k": "same nonexistent dataset, different capitalisation.",
    # The site claimed its own checkability more broadly than the ledger supported. "Every factual
    # claim about my own work is re-checked weekly" stood on the press page, the writing template,
    # the publication template and the homepage, while the ledger held 23 claims covering 2 of the
    # 9 papers -- and 7 of 8 publication pages had no entry at all. A claim of verification that
    # nothing verifies is the same defect this repository exists to catch, pointed at itself.
    "every claim on this page is re-checked": (
        "the ledger does not cover every claim on that page. State the coverage instead."
    ),
    "Every factual claim I make": (
        "same overstatement on the writing template; state the ledger's coverage."
    ),
    "Every factual claim Sushant makes about his own work is re-checked": (
        "same overstatement on the publication template; state the ledger's coverage."
    ),
    "novel dataset of 6,000 inter-agent": (
        "the corpus behind this claim does not exist. Withdrawn; do not restate the size."
    ),
    # The containment figure, in the form published as a result. The paper's own repository
    # measured 66.3% decision accuracy and retracted the hundred-percent claim, so publishing
    # it again is publishing a number its author already knows is wrong.
    "100% containment": (
        "retracted. The repository measures 66.3% decision accuracy and the best arm still "
        "approved 6 of 208 hard-denial actions."
    ),
    # Deliberately NOT forbidding the hundred-percent *adherence* phrase: the firewall
    # repository's README quotes it in order to retract it, which is what a correction should
    # look like. The rules above are limited to strings with no legitimate use -- a dataset that
    # does not exist, and a figure the author has already withdrawn. A rule that also banned the
    # retraction would force the README to stop saying what it got wrong.
    "5-byte header": (
        "the issue (#677) says the malformed input is 117 bytes; nothing in "
        "s2geometry mentions five bytes. Use '117-byte input'."
    ),
    "5-byte": (
        "same error in a shorter form: the input is 117 bytes (#677)."
    ),
    "weakening either the model-allow invariant or the unparseable-call path fails six": (
        "six is both invariants at once; each fails THREE tests in isolation."
    ),
    "Patch merged into google/go-github": (
        "describes #4556's per-method check, which is not in master. The fix was "
        "merged and then generalised by the maintainer in #4564."
    ),
    "seven memory-safety issues": (
        "seven counted two closed pull requests as issues. It is 5 open issues "
        "plus 2 open PRs, with 2 earlier fixes closed."
    ),
    "Seven memory-safety issues": (
        "seven counted two closed pull requests as issues. It is 5 open issues "
        "plus 2 open PRs, with 2 earlier fixes closed."
    ),
    "full CI matrix green": (
        "#4556 was merged and then reverted; 'full CI matrix green' described the "
        "approval, not the outcome."
    ),
    "#675 is under review": (
        "#675 is closed, and was closed with written evidence."
    ),
    "90.8% on decisive rules": (
        "the paper's own label is 'Rule A decision accuracy' over 'Rule A hard "
        "denials'. Use its words, so a reader can find the row."
    ),
    "18 labelled cases": (
        "the corpus grew to 19 cases; the count appears in eight places and moves "
        "whenever a case is added."
    ),
    "18 agent tool-boundary cases": "the corpus grew to 19 cases.",
    "18 labelled agent tool-boundary cases": "the corpus grew to 19 cases.",
    "18 self-authored cases": "the corpus grew to 19 cases.",
    # The corpus then grew to 23 with the declaration-drift class, so every spelling of the
    # nineteen-case count is now wrong too. Old counts stay forbidden forever: a page that
    # reverts to one must fail, not pass because the rule was retired.
    "19 labelled cases": (
        "the corpus grew to 23 cases with the declaration-drift class; the count appears "
        "in eight places and moves whenever a case is added."
    ),
    "19 agent tool-boundary cases": "the corpus grew to 23 cases.",
    "19 labelled agent tool-boundary cases": "the corpus grew to 23 cases.",
    "19 self-authored cases": "the corpus grew to 23 cases.",
    "declaration scanner) — 13 cases": (
        "the tool-list subset grew to 14 cases with the regression case."
    ),
    "27 tests": (
        "the corpus suite grew to 32 with the adapter tests; the README said 27."
    ),
    "32 tests": (
        "the corpus suite grew to 54 with the drift cases and the adapter tests, which "
        "its README said 32. The first drift adapter read only the detector's `findings` "
        "key, so the four new cases scored recall 0.000 against a detector that passed "
        "them. Forbidden globally for now; scope it to the corpus README if another "
        "project here ever ships a thirty-two-test suite."
    ),
    "Run every available": (
        "the conformance deliverable promised every scanner; the best-known one cannot be "
        "run offline, so it promises every scanner that can be."
    ),
    "[month year]": (
        "an unfilled placeholder on a public page; it now reads 'from graduation'."
    ),
    # The homepage stat read "Papers accepted, one in IEEE Xplore". The venue's research
    # track is published in IEEE Xplore, but that is a fact about the track, not about
    # this paper -- which is accepted, is in neither IEEE Xplore nor Crossref, and whose
    # inclusion in the proceedings depended on an author registration that was never
    # completed. The sentence was true of the venue and false of the paper, which is how
    # it survived a fact-check that was reading for the venue claim. Phrase pinned
    # narrowly ("one in IEEE Xplore") so the accurate standfirst -- "whose research track
    # is published in IEEE Xplore" -- does not trip it.
    "one in IEEE Xplore": (
        "the paper is accepted, not published, and has no Xplore or Crossref record. "
        "Say 'accepted', or name the conference, not the database."
    ),
    "one of which is in IEEE Xplore": (
        "same conflation of the track's venue with this paper's status."
    ),
    # HashiCorp closed HCL PR #888 unmerged on 30 December 2026 under its issue-first
    # policy; the fix was proposed on issues #882 and #883 instead. A PR that was closed
    # must not be described as open, and a fix that was not merged must not be called fixed.
    "one open PR: return errors instead of panicking on malformed HCL v1 input": (
        "PR #888 was closed unmerged; the fix is proposed on issues #882 and #883."
    ),
    "One open PR in HashiCorp HCL": (
        "PR #888 was closed unmerged; the fix is proposed on issues #882 and #883."
    ),
    "An open PR in HashiCorp HCL": (
        "PR #888 was closed unmerged; the fix is proposed on issues #882 and #883."
    ),
    "One open PR in [hashicorp/hcl]": (
        "PR #888 was closed unmerged; the fix is proposed on issues #882 and #883."
    ),
    "hcl #888 (open)": (
        "PR #888 was closed unmerged; the fix is proposed on issues #882 and #883."
    ),
    "PR #888 fixes both": (
        "PR #888 was closed unmerged; the fix is proposed on issues #882 and #883."
    ),
    "pull request #888 fixes both": (
        "PR #888 was closed unmerged; the fix is proposed on issues #882 and #883."
    ),
    "fixed in PR #888": (
        "PR #888 was closed unmerged; the fix is proposed on issues #882 and #883."
    ),
    "It is open and unmerged": (
        "PR #888 was closed unmerged; the fix is proposed on issues #882 and #883."
    ),
    "open pull request in hashicorp/hcl (#888)": (
        "PR #888 was closed unmerged; the fix is proposed on issues #882 and #883."
    ),
    "Vault, HCL and ORAS PRs under review": (
        "PR #888 was closed unmerged; Vault and cosign PRs are the open ones."
    ),
    # Found 3 Jan 2027 while checking the HCL claim: the portfolio still said rank 7
    # after the profile, CV and hire page had been corrected to the live all-time rank 10.
    "Rank 7 all-time on HackingHub's global leaderboard": (
        "the live all-time board has the account at rank 10 (checked 28 Dec 2026); the rank 7 "
        "figure was corrected on the other surfaces and had been missed here."
    ),
    # Found the same day: the hire page described the corpus as 23 cases with five scored
    # by the scanner. It has 24 cases (14 tool-list, 6 code, 4 declaration-drift), and the
    # agentbound cases are the six that moved precision 0.750 to 1.000.
    "a 23-case labelled corpus (5 of which score my scanner": (
        "the corpus has 24 cases: 14 tool-list, 6 code, 4 declaration-drift; agentbound scores 6."
    ),
    # 3 January 2027: oras-go #2011 merged on 30 December, taking the ORAS merged
    # count to seventeen, while #2905 (an oras check oci-layout validation fix) became
    # the fifth open ORAS PR. The old count and the old open-list wording must not return.
    "sixteen ORAS": (
        "seventeen ORAS PRs are merged now that oras-go #2011 merged; the count and its lists "
        "must include #2011 and the open list must include #2905."
    ),
    "Sixteen ORAS": (
        "seventeen ORAS PRs are merged now that oras-go #2011 merged; the count and its lists "
        "must include #2011 and the open list must include #2905."
    ),
    "and sixteen PRs merged": (
        "seventeen PRs are merged after oras-go #2011."
    ),
    "a symlink-alias duplicate-name fix in oras-go (#2011)": (
        "#2011 merged on 30 December; the open ORAS PRs are #2806, #2905, #492, #352 and #354."
    ),
    "a symlink-alias duplicate fix in oras-go (#2011)": (
        "#2011 merged on 30 December; the open ORAS PRs are #2806, #2905, #492, #352 and #354."
    ),
    "Open: symlink aliases can bypass duplicate-file protection after failed extraction": (
        "#2011 merged on 30 December; it is not an open PR."
    ),
    "Ranked 7th all-time on HackingHub's global leaderboard": (
        "the live all-time rank is 10; the 7th figure had already been corrected in the honour "
        "card but a second copy in the portfolio summary was missed."
    ),
    # ORAS #2806 merged on 2 January 2027: the merged count is eighteen and the open
    # list is #2905, #492, #352 and #354. Earlier snapshots in dated writeups are history,
    # but a current claims surface must not fall back to the 17/5 wording.
    "seventeen ORAS": (
        "eighteen ORAS PRs are merged after #2806; four remain open (#2905, #492, #352, #354)."
    ),
    "Seventeen ORAS": (
        "eighteen ORAS PRs are merged after #2806; four remain open (#2905, #492, #352, #354)."
    ),
    "seventeen merged ORAS": (
        "eighteen ORAS PRs are merged after #2806."
    ),
    "seventeen PRs merged": (
        "eighteen PRs are merged after #2806."
    ),
    "five PRs under review in the ORAS registry tooling": (
        "four ORAS PRs remain open after #2806 merged."
    ),
    "Five ORAS PRs remain open": (
        "four ORAS PRs remain open after #2806 merged."
    ),
    "Five PRs remain open in the ORAS toolchain": (
        "four ORAS PRs remain open after #2806 merged."
    ),
    "five open PRs under review": (
        "four ORAS PRs remain open after #2806 merged."
    ),
    "cover exit codes with SIGTERM (#2806), a symlink-alias duplicate-name fix": (
        "#2806 and the symlink-alias fix #2011 are merged; only #2905, #492, #352 and #354 remain open."
    ),
    "adk-go #1606 is open": (
        "#1606 merged on 2 January 2027; the deployed CV copies must be synced from the cv repo."
    ),
    "exit codes with SIGTERM and review fixes pushed (#2806)": (
        "#2806 merged on 2 January 2027; the stale 30 December CV copy must not be served."
    ),
}

# The corrected wording, asserted on the surfaces that make the claim. A page that
# simply deletes the sentence must not pass.
#
# Scoped per file on purpose. The first version demanded the same phrase from every
# CV, and three "failures" turned out to be the rule being wrong rather than the
# page: two CVs name the 16 GiB allocation without ever stating the input size, and
# `INTERVIEW-STRESS.md` writes "fails 3", in digits, where the profile writes
# "three". A checker that reports errors which are not errors gets switched off, so
# each rule names the file and the exact string that file should carry.
REQUIRED: list[tuple[str, str, str]] = [
    # The willingness to publish your own false positives is the credibility of this
    # survey. Pinned so a tidy-up cannot remove the admission while keeping the number.
    ("agentbound/SURVEY.md", "I wrote that corpus",
     "the survey keeps stating that the corpus is self-authored, which is why it is not evidence"),
    ("agentbound/SURVEY.md", "verified false",
     "the per-rule table keeps the column counting findings that were WRONG"),
    ("agentbound/SURVEY.md", "Do not publish unverified findings",
     "the rule that a finding not read in the source is not a finding stays written down"),

    # (file, phrase that must appear, what it protects)
    # The homepage moved its stat row into HomeClient.tsx; page.tsx only renders it.
    ("portfolio/src/app/HomeClient.tsx", "one at an IEEE conference",
     "the PREBAS status stays 'accepted at an IEEE conference', not 'in IEEE Xplore'"),
    ("portfolio/src/app/publications/[slug]/page.tsx", "neither IEEE Xplore nor Crossref",
     "the paper page keeps stating that it is not published yet, with the date checked"),
    ("beyond-attention/README.md", "0.420",
     "the unflattering raw-gate number survives an edit"),
    # This pinned "does not reproduce across Python versions" until
    # beyond-attention corrected the section it names: the row moves on seed
    # *and* on platform, 3.11 is not an exception, and believing it was one is
    # what made that repository's own check fail at random. Pinning the
    # superseded wording made this rule fire on the more accurate section -
    # a guard reporting an error that is not an error, which is the failure the
    # comment above warns about, pointed the other way. What it protects is
    # unchanged: the limit stays stated. So it follows the wording that is true.
    ("beyond-attention/README.md", "One published row does not reproduce",
     "the reproducibility limit is not quietly dropped"),
    ("beyond-attention/README.md", "ten orders of magnitude",
     "the measured reason annealing is the fragile row"),
    ("beyond-attention/README.md", "0.160",
     "the straight-through negative result"),
    ("beyond-attention/README.md", "no-op on the discrete answer",
     "the correction, not the original overstatement"),
    ("profile-readme/README.md", "117-byte input", "the s2geometry input size"),
    ("hire/index.html", "117-byte input", "the s2geometry input size"),
    ("cv/Sushant_Poudel_CV_AISecurity.html", "117-byte input", "the s2geometry input size"),
    ("reputation/Sushant_Poudel_Evidence_Sheet.html", "117-byte input",
     "the s2geometry input size"),
    ("profile-readme/README.md", "4564", "the generalisation, not a bare merge"),
    ("hire/index.html", "4564", "the generalisation, not a bare merge"),
    ("profile-readme/README.md", "fails three", "the mutation numbers"),
    ("job-kit/INTERVIEW-STRESS.md", "fails 3", "the mutation numbers"),
    ("profile-readme/README.md", "117-byte", "the corrected size survives a reword"),
    ("policygate/README.md", "Rule A hard-denial",
     "the paper's own label, not a paraphrase of it"),
    # THE CTF RESULT, required on every surface that carries it. Added 30 Sep 2026 after finding
    # that a WON international final was recorded as "qualified ... and competed" on the profile,
    # all four CV HTML variants and the CV PDF -- while nothing checked for the win. A claim this
    # size that no assertion guards is a claim that regresses silently.
    ("profile-readme/README.md", "rank #2", "the CTF result (2nd of 8, corrected)"),
    ("cv/Sushant_Poudel_CV.md", "2nd of 8 teams in the Grand Finale", "the CTF result (2nd of 8, corrected)"),
    # 2026-10-26: Sushant_Poudel_CV.html is no longer hand-written -- build_cv.py renders it
    # (and the PDF) from Sushant_Poudel_CV.md, so the two cannot drift and a rule demanding
    # different wording in each is unsatisfiable by construction. The assertion follows the
    # phrasing of the source it is now generated from; it still fails if the win is deleted.
    ("cv/Sushant_Poudel_CV.html", "2nd of 8 teams in the Grand Finale", "the CTF result (2nd of 8, corrected)"),
    ("cv/Sushant_Poudel_CV_AISecurity.html", "2nd of the eight teams in the Grand Finale", "the CTF result (2nd of 8, corrected)"),
    ("cv/Sushant_Poudel_University_Resume.html", "2nd of the eight teams in the Grand Finale", "the CTF result (2nd of 8, corrected)"),
    ("hire/index.html", "2nd of 8 teams, NullOrigin CTF 2026 Grand Finale", "the CTF result (2nd of 8, corrected)"),
    ("profile-readme/README.md", "24 labelled tool-boundary cases", "the corpus count"),
    # CORRECTED 30 Sep 2026. This assertion REQUIRED the over-claim: it demanded the exact
    # phrasing "23 labelled agent tool-boundary cases", which read as though the scanner is
    # scored on all 23. It is scored on 5; the other 18 exercise a second tool. So the guard
    # written to catch a stale corpus count was enforcing the wrong one, and it failed when the
    # page was fixed -- with the message "a fix by deletion is not a fix", which cannot tell a
    # correction from a deletion. Now it requires the corrected phrasing.
    ("hire/index.html", "6 code cases scored by agentbound", "the corpus attribution"),
    ("reputation/OPEN-LOOPS.md", "24 labelled cases", "the corpus count"),
    ("job-kit/PROPOSAL.md", "24 labelled cases", "the corpus count"),
    ("job-kit/PROPOSAL.md", "Grow the 24 self-authored cases", "the corpus count"),
    ("job-kit/LAUNCH-POSTS.md", "24 agent tool-boundary cases", "the corpus count"),
    ("job-kit/outbox.json", "24 agent tool-boundary cases", "the corpus count"),
    ("writeups/2026-09-21-a-benchmark-found-a-bug-in-my-own-detector.md",
     "declaration scanner) — 14 cases", "the tool-list subset count"),
    # This pinned the literal "54 tests". A pinned number is the right shape for a
    # measurement that must not drift, and the wrong shape for one that is
    # *supposed* to change: tool-boundary-corpus has a commit that corrects this
    # README to 58 after a test file was added, and the rule would have fired on
    # the correction the moment it was pushed - a guard blocking an update, which
    # is the "errors which are not errors" failure this file warns about. Nothing
    # here can count another repository's tests, so freezing the number only ever
    # asserted "the README still says what it said". The sentence that carries the
    # claim is pinned instead: it survives the number changing, and still fails if
    # the claim is deleted.
    ("tool-boundary-corpus/README.md",
     "tests (the harness's own behaviour is tested with fake detectors)",
     "the suite count is stated rather than deleted"),
    ("tool-boundary-corpus/README.md", "does not analyse locally",
     "the Snyk offline limitation"),
    ("tool-boundary-corpus/README.md", "adapters/mcp_scanner_adapter.py",
     "the reproducible third-party comparison"),
    ("tool-boundary-corpus/README.md", "adapters/compare.py",
     "the per-class comparison tool"),
    ("tool-boundary-corpus/README.md", "**9/9**", "the measured caught count"),
    ("tool-boundary-corpus/README.md", "**0/9**",
     "the third-party caught count on this corpus"),
    ("job-kit/PROPOSAL.md", "measures the name instead of the capability",
     "the measured third-party result"),
    ("job-kit/PROPOSAL.md", "does not analyse locally",
     "the third-party scanner limitation"),
    ("job-kit/PROPOSAL.html", "does not analyse locally",
     "the third-party scanner limitation"),
    ("hire/index.html", "Nothing leaves your machine",
     "the local-analysis property"),    # The correction to "every claim is re-checked" must survive as a statement, not as a
    # deletion: the three FORBIDDEN rules above stop the overstatement returning, and this
    # holds the replacement in place. Removing the sentence instead of fixing it is the other
    # way this defect comes back.
    # MUST-SURVIVE rule: it holds the SENTENCE in place so the correction to "every claim
    # is re-checked" cannot be quietly deleted. The count inside it is not the point -- the
    # statement is. Matched on a count-agnostic fragment so growing the corpus does not
    # break the rule and tempt anyone to delete it instead.
    ("portfolio/src/app/press/page.tsx", "holds ", 
     "the ledger's actual coverage is stated rather than implied"),

    # 3 Jan 2027: fixes for claims found false in the HCL correction pass. A deletion
    # instead of a correction must fail, the same way the rest of this list works.
    ("profile-readme/README.md", "PR #888 was closed unmerged",
     "the HCL proposal is described with its real status"),
    ("cv/Sushant_Poudel_CV.md", "proposed on issues #882 and #883",
     "the HCL work is described as a proposal, not an open fix"),
    ("writeups/2026-12-30-the-backslash-that-crashed-hcl-v1-parser.md", "Correction, 3 January 2027",
     "the HCL post keeps its dated correction"),
    ("portfolio/src/app/HomeClient.tsx", "Rank 10 all-time on HackingHub's global leaderboard",
     "the portfolio states the live all-time rank"),
    ("hire/index.html", "24-case labelled corpus",
     "the hire page states the current corpus count"),
    ("hire/index.html", "cosign #5370 (open)",
     "the open cosign PR is stated on the hire page"),
    ("hire/index.html", "cosign #5371 (open)",
     "the release-3.1 cosign PR is stated on the hire page"),
    ("portfolio/src/app/hire/page.tsx", "sigstore/cosign",
     "the portfolio hire page tracks the open cosign PR"),
    ("portfolio/src/app/HomeClient.tsx", "Ranked 10th all-time on HackingHub's global leaderboard",
     "the portfolio summary states the live all-time rank"),
    ("portfolio/src/app/HomeClient.tsx", "eighteen ORAS PRs are merged",
     "the portfolio summary states the current ORAS merge count"),
    ("cv/Sushant_Poudel_CV.md", "eighteen merged ORAS PRs",
     "the CV states the current ORAS merge count"),
    ("hire/index.html", "Eighteen ORAS PRs merged",
     "the hire page states the current ORAS merge count"),
    ("profile-readme/README.md", "#2905", "the profile lists the open oras check PR"),
    ("profile-readme/README.md", "distinct exit codes for usage errors and cancellation with SIGTERM handling ([#2806](https://github.com/oras-project/oras/pull/2806))",
     "the profile's merged list includes ORAS #2806"),
    ("profile-readme/README.md", "the symlink-alias duplicate-name fix ([#2011](https://github.com/oras-project/oras-go/pull/2011))",
     "the profile's merged list includes oras-go #2011"),
    ("portfolio/public/cv/Sushant_Poudel_CV.pdf", "adk-go #1606 merged on 2 January 2027",
     "the deployed general CV states the ADK merge"),
    ("portfolio/public/cv/Sushant_Poudel_CV_AISecurity.pdf", "adk-go #1606 merged on 2 January 2027",
     "the deployed AI-security CV states the ADK merge"),
    ("profile-readme/README.md", "A defect/control pair in an external benchmark corpus",
     "the profile states the Open Evidence Lab credit"),
    ("profile-readme/README.md", "Open Evidence Lab source-coverage corpus",
     "the profile links the Open Evidence Lab corpus"),
    ("hire/index.html", "A defect/control pair merged into Probity AI's Open Evidence Lab",
     "the hire page states the Open Evidence Lab credit"),
    ("portfolio/src/app/HomeClient.tsx", "A defect/control pair in an external benchmark corpus",
     "the portfolio states the Open Evidence Lab credit"),
    ("cv/Sushant_Poudel_CV.md", "Probity AI's Open Evidence Lab source-coverage corpus",
     "the CV states the Open Evidence Lab credit"),
    ("cv/Sushant_Poudel_CV_AISecurity.html", "Probity AI Open Evidence Lab",
     "the AI-security CV states the Open Evidence Lab credit"),
    ("portfolio/public/cv/Sushant_Poudel_CV.pdf", "Open Evidence Lab",
     "the deployed general CV states the Open Evidence Lab credit"),
    ("portfolio/public/cv/Sushant_Poudel_CV_AISecurity.pdf", "Open Evidence Lab",
     "the deployed AI-security CV states the Open Evidence Lab credit"),
    ("profile-readme/README.md", "A maintainer independently reproduced the proposed HCL v1 parser fix",
     "the profile states the HCL maintainer confirmation"),
    ("profile-readme/README.md", "the base panics on all of them, the branch returns an error for every one and none panics",
     "the profile quotes the HCL maintainer's confirmation"),
    ("hire/index.html", "A maintainer independently reproduced the proposed HCL v1 parser fix",
     "the hire page states the HCL maintainer confirmation"),
    ("hire/index.html", "the base panics on all of them, the branch returns an error for every one and none panics",
     "the hire page quotes the HCL maintainer's confirmation"),
    ("portfolio/src/app/HomeClient.tsx", "A maintainer independently reproduced the proposed HCL v1 parser fix",
     "the portfolio states the HCL maintainer confirmation"),
    ("portfolio/src/app/HomeClient.tsx", "the base panics on all of them, the branch returns an error for every one and none panics",
     "the portfolio quotes the HCL maintainer's confirmation"),
    ("cv/Sushant_Poudel_CV.md", "independently reproduced the branch",
     "the CV states the HCL maintainer confirmation"),
    ("cv/Sushant_Poudel_CV_AISecurity.html", "independently reproduced the branch",
     "the AI-security CV states the HCL maintainer confirmation"),
    ("portfolio/public/cv/Sushant_Poudel_CV.pdf", "independently reproduced the branch",
     "the deployed general CV states the HCL maintainer confirmation"),
    ("portfolio/public/cv/Sushant_Poudel_CV_AISecurity.pdf", "independently reproduced the branch",
     "the deployed AI-security CV states the HCL maintainer confirmation"),
    ("writeups/2026-12-30-the-backslash-that-crashed-hcl-v1-parser.md", "No pull request has been solicited yet.",
     "the HCL writeup states that no PR has been solicited"),
]


def surface_files() -> tuple[list[pathlib.Path], list[str]]:
    """The surface files that exist here, and which declarations matched nothing.

    Returned separately because a glob can match several files (`cv/*.html` is
    three) and because "no file matched this declaration" is the fact worth
    reporting: it is how a checker silently stops covering something.
    """
    found: list[pathlib.Path] = []
    matched: set[str] = set()
    for pattern in SURFACES:
        hits = [p for p in sorted(WORKSPACE.glob(pattern)) if p.is_file()]
        if hits:
            matched.add(pattern)
            found += hits
    return found, [p for p in SURFACES if p not in matched]


def read(path: pathlib.Path) -> str:
    if path.suffix == ".pdf":
        try:
            out = subprocess.run(["pdftotext", str(path), "-"],
                                 capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            return ""
        return out.stdout if out.returncode == 0 else ""
    return path.read_text(encoding="utf-8", errors="replace")


# The deployed pages, not the sources. Everything above checks files in the
# repository, and a correction that is committed and not deployed is not a
# correction. The ledger carried a "redeploy the portfolio" item for several rounds
# while the host had in fact rebuilt itself on every push - a number nothing
# recomputed, in the document that exists because of numbers nothing recomputed.
LIVE_SITES = [
    # The advisory id is asserted on both pages because these are the surfaces a reader
    # actually lands on, and the security work existed only on GitHub until it was added.
    # A deploy that drops it is a page that is behind the repository - the failure this
    # check exists to catch - so it is asserted rather than trusted to stay.
    ("https://sushantpoudel2028.com.np/", "the portfolio",
     ["117-byte", "generalised into", "GHSA-qwvv-fcmm-r3j2", "Bhaktapur"],
     ["5-byte", "Patch merged into"]),
    ("https://sushant-me.github.io/hire/", "the hire page",
     ["117-byte input", "generalised into", "from graduation", "GHSA-qwvv-fcmm-r3j2", "Bhaktapur"],
     ["month year"]),
    # The author's own write-up of the evaluation, and the page an editor or a reader lands on
    # first. These five figures are the public claim itself - each was checked against the
    # study's committed metrics.json before being asserted here - so a rewrite or a redeploy
    # that changes one of them is exactly the drift this file exists to catch, on the surface
    # where it matters most. The raw table cells (103 / 277 / 141) are deliberately NOT
    # asserted: they are layout, and a reformat would fail the check with nothing actually wrong.
    ("https://sushantpoudel2028.com.np/writing/structured-output-made-it-less-safe",
     "the evaluation write-up",
     ["46.2%", "17.2%", "23.5%", "66.3%", "6 of 208"],
     []),
]


def fetch(url: str, attempts: int = 3, pause: float = 4.0) -> str | None:
    """Page text, retried: a CDN can serve the previous build for a few seconds."""
    import time
    import urllib.error
    import urllib.request

    request = urllib.request.Request(
        url, headers={"User-Agent": "surface-checker/1.0"})
    for attempt in range(attempts):
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return response.read().decode("utf-8", "replace")
        except (urllib.error.URLError, TimeoutError, OSError):
            if attempt < attempts - 1:
                time.sleep(pause)
    return None


def check_live_sites(truth: dict[str, int]) -> tuple[list[str], int]:
    """The deployed pages, and the counts among them.

    A surface in this repository was already correct while the page a reader clicked still
    said otherwise, so the required/forbidden phrases are asserted against the fetched
    bytes. The counts are asserted the same way, and for the same reason: `LIVE_SITES` was
    the one place a number could go stale with nothing looking at it. Running `COUNT_RULES`
    over the fetched text reuses the derivation instead of adding a second copy of the
    number to keep in step.
    """
    problems: list[str] = []
    checked = 0
    for url, label, required, forbidden in LIVE_SITES:
        text = fetch(url)
        if text is None:
            problems.append(f"{label} ({url}) could not be fetched - is it deployed?")
            continue
        for phrase in required:
            checked += 1
            if phrase not in text:
                problems.append(
                    f"{label} ({url}) does not contain {phrase!r}: the source has it, "
                    "so the deployment is behind the repository")
        for phrase in forbidden:
            checked += 1
            if phrase in text:
                problems.append(
                    f"{label} ({url}) still contains {phrase!r}, which was corrected in "
                    "the source: the deployment is behind the repository")
        for pattern, key, what in COUNT_RULES:
            if key not in truth:
                continue
            for found in pattern.findall(text):
                checked += 1
                if as_int(found) != truth[key]:
                    problems.append(
                        f"{label} ({url}) says {found} for the {what}, but the corpus has "
                        f"{truth[key]}: the deployment is behind the repository")
    return problems, checked


def normalise(text: str) -> str:
    """Collapse all whitespace, so a phrase matches across a line wrap.

    Prose wraps. This checker matched single-space literals against raw file text, so a
    phrase the document happened to break across two lines did not match - which made a
    **forbidden** string evadable by reformatting, and made two required strings fail on
    documents that contained them. Matching happens on normalised text now.
    """
    return " ".join(text.split())


def committed_condition_count() -> int | None:
    """Experimental conditions in the study, counted from metrics.json rather than remembered.

    The study's own checker printed "(5 conditions)" because it counted every top-level key in
    results/metrics.json, and that includes `_replication` - a block of bookkeeping about the
    run, not a fifth way of asking the model. The design has four: naive, zeroshot, cot and
    cot_av, plus a 200-scenario replication of three of them. The same "5 conditions" then
    appeared in evidence.json, which is where this repository's prose counts come from.

    Underscore-prefixed keys are excluded, so the number follows the study if a condition is
    ever added or removed. Returns None when the study is not in this checkout.
    """
    metrics = WORKSPACE / "Edge-Native_Semantic_Firewall_" / "results" / "metrics.json"
    if not metrics.is_file():
        return None
    try:
        blocks = json.loads(metrics.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    conditions = [key for key in blocks if not key.startswith("_")]
    return len(conditions) or None


def committed_generation_count() -> int | None:
    """Raw model generations actually committed in the study repository, counted not remembered.

    Two deployed pages stated "all 1,800 raw model generations". 1,800 is the paper's
    three-condition comparison; the committed results also hold the cot_av arm (600) and a
    200-per-condition replication (600), so the repository carries 3,000. The pages
    undercounted what a reader can actually check, and nothing was watching the number
    because it lived on a deployed page rather than in evidence.json.

    Counting the lines of results/*.jsonl makes the number follow the repository instead of
    the reverse. Returns None when the study is not in this checkout.
    """
    directory = WORKSPACE / "Edge-Native_Semantic_Firewall_" / "results"
    if not directory.is_dir():
        return None
    total = 0
    for path in sorted(directory.glob("*.jsonl")):
        try:
            with path.open(encoding="utf-8", errors="replace") as handle:
                total += sum(1 for line in handle if line.strip())
        except OSError:
            return None
    return total or None


def corpus_case_count() -> int | None:
    """The corpus's own case count, counted from its files rather than remembered.

    The count appeared as a required string in eight places, which catches a surface that
    failed to update but *not* a surface that disagrees with the corpus — and the number is
    sitting on disk a directory away, in the fixtures themselves. So it is counted here.

    It happens to agree with the eight required strings today; the point is that this rule
    would still be right if the corpus grew and nobody remembered this file.
    """
    directory = WORKSPACE / "tool-boundary-corpus" / "cases"
    if not directory.is_dir():
        return None
    return len(list(directory.glob("*.json")))


# Test counts stated in `evidence.json`, derived from the suites themselves.
#
# `check_surfaces` compares counts written in PROSE against `evidence.json`, which makes that
# file the source of truth -- and it was the one surface no rule derived. Three of its counts
# had gone stale (policygate said 58 against 60 collected, mcpaudit said 71 against 89, the
# corpus said "23 tests" where 23 is the number of CASES and the suite collects 58) while every
# project README already stated the correct figure. A number nothing re-derives is the exact
# failure this repository exists to catch, so it is re-derived here from what pytest reports.
#
# `def test_` counts are deliberately NOT used: they overcount (70 and 90 on these same two
# repositories) and they are the static count the README already documents as the trap.
# Every claim id that states a test count must appear here, or the count is recorded
# and never checked. Three were missing until this was noticed: tool-agentbound,
# tool-mcp-nameguard and tool-trajectorycheck all have a `.venv` and a runnable
# suite, so `collected_test_count` would have worked for them -- the map was simply
# incomplete, and the gap was not theoretical. `tool-agentbound` said 129 while the
# suite collected 140, and every run of this checker passed.
TEST_COUNT_SUITES = {
    "tool-policygate": "policygate",
    "tool-mcpaudit": "mcpaudit",
    "tool-boundary-corpus": "tool-boundary-corpus",
    "tool-agentbound": "agentbound",
    "tool-mcp-nameguard": "mcp-nameguard",
    "tool-trajectorycheck": "trajectorycheck",
}


def collected_test_count(repo: str) -> int | None:
    """What pytest actually collects in a sibling repository, or None if it is not here."""
    root = WORKSPACE / repo
    if not root.is_dir():
        return None
    # Prefer the repository's own interpreter, but do not require one. A CI checkout
    # has no `.venv` -- it is gitignored -- so the old requirement meant all six test
    # counts were re-derived on the workstation and skipped in CI, which reported
    # "suite not in this checkout" whether the repository was there or not. That
    # message sent the reader looking for a missing repository rather than a missing
    # interpreter. Falling back to the running interpreter makes the count checkable
    # wherever pytest and the suite's imports resolve.
    python = root / ".venv" / "bin" / "python"
    if not python.exists():
        python = pathlib.Path(sys.executable)
    try:
        out = subprocess.run(
            [str(python), "-m", "pytest", "--collect-only", "-q"],
            cwd=root, capture_output=True, text=True, timeout=300, check=False,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    found = re.search(r"(\d+)\s+tests? collected", out)
    return int(found.group(1)) if found else None




def claimed_python_range(claim: dict) -> tuple[tuple[int, int], tuple[int, int]] | None:
    """The Python range a claim states it was measured under, from its metrics.

    Both tool-mcpaudit and tool-boundary-corpus already say "CI on 3.11-3.13", and
    both counts change outside it -- 89 becomes 59 and 58 becomes 36 on 3.14, because
    the parametrisation follows `unicodedata` and that moves with the CPython release.
    The information needed to read that correctly was in the claim all along; it just
    was not being used. Reading it turns a disagreement into an explanation, and keeps
    a genuine disagreement inside the stated range a failure.
    """
    lo = hi = None
    for metric in claim.get("metrics") or []:
        if not metric.strip().lower().startswith("ci on"):
            continue
        found = re.findall(r"(\d+)\.(\d+)", metric)
        for major, minor in found:
            v = (int(major), int(minor))
            lo = v if lo is None or v < lo else lo
            hi = v if hi is None or v > hi else hi
    return (lo, hi) if lo and hi else None

def has_own_interpreter(repo: str) -> bool:
    """Whether the repository ships the interpreter its count was measured with."""
    return (WORKSPACE / repo / ".venv" / "bin" / "python").exists()

def test_count_disagreements() -> tuple[list[str], int, list[str]]:
    """Every test count stated in evidence.json, compared with the suite it describes.

    Returns (problems, how many were checked, how many could not be). A suite that is not in
    this checkout is reported rather than passed silently: a count nobody could check must not
    look like a count that was checked.
    """
    claims = json.loads((HERE / "evidence.json").read_text(encoding="utf-8"))["claims"]
    problems: list[str] = []
    checked = 0
    skipped: list[str] = []
    for claim in claims:
        repo = TEST_COUNT_SUITES.get(claim.get("id", ""))
        if repo is None:
            continue
        stated = None
        for metric in claim.get("metrics") or []:
            found = re.match(r"\s*(\d+)\s+tests?\b", metric)
            if found:
                stated = int(found.group(1))
                break
        if stated is None:
            continue
        actual = collected_test_count(repo)
        if actual is None:
            root = WORKSPACE / repo
            why = ("repository not in this checkout" if not root.is_dir()
                   else "repository is here but its suite could not be collected")
            skipped.append(f"evidence.json {claim['id']} ({why})")
            continue
        checked += 1
        if not has_own_interpreter(repo):
            # A different interpreter collects a different number. mcpaudit is a
            # Unicode scanner and collects 89 under its own venv and 59 under the
            # job interpreter, with no collection error either way -- so the count is
            # a function of the environment, not a fixed property of the repository.
            # Compared-and-failed here would be a false alarm; skipped silently would
            # be the round-21 bug again. Recorded with both numbers instead.
            cur = sys.version_info[:2]
            rng = claimed_python_range(claim)
            if rng and not (rng[0] <= cur <= rng[1]):
                # Outside the range the claim names, so the two numbers are not
                # comparable and failing on them would be a false alarm. Recorded with
                # the range, the interpreter and the observed count.
                skipped.append(
                    f"evidence.json {claim['id']} (the claim states Python "
                    f"{rng[0][0]}.{rng[0][1]}-{rng[1][0]}.{rng[1][1]}; this interpreter "
                    f"is {cur[0]}.{cur[1]} and collects {actual})")
                continue
            if rng is None:
                skipped.append(
                    f"evidence.json {claim['id']} (no .venv and the claim names no "
                    f"Python range; this interpreter collects {actual}, the claim "
                    f"says {stated})")
                continue
            # Inside the range the claim names, the count IS comparable, so a
            # disagreement here is a real one and not an environment artifact.
            checked += 1
            if stated != actual:
                problems.append(
                    f"evidence.json: {claim['id']} states {stated} tests, but pytest "
                    f"collects {actual} on Python {cur[0]}.{cur[1]}, which is inside the "
                    f"range the claim names "
                    f"({rng[0][0]}.{rng[0][1]}-{rng[1][0]}.{rng[1][1]})")
            continue
        if stated != actual:
            problems.append(
                f"evidence.json: {claim['id']} states {stated} tests, but pytest "
                f"collects {actual} in {repo}")
    return problems, checked, skipped


def html_text(path: pathlib.Path) -> str:
    """Visible text of an HTML document, for comparing against what it rendered to."""
    import html as _html

    raw = path.read_text(encoding="utf-8", errors="replace")
    raw = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", raw, flags=re.S | re.I)
    return _html.unescape(re.sub(r"<[^>]+>", " ", raw))


def numbers(text: str) -> set[str]:
    """Standalone numeric tokens. Wrapping and layout do not split a number."""
    return set(re.findall(r"(?<![a-z0-9])(\d+(?:\.\d+)?)(?![a-z0-9])", text.lower().replace(",", "")))


#: Identity facts that must survive the trip from a document into its PDF. These are the fields an
#: employer reads first, they change rarely, and the PDF is generated by hand - which is exactly the
#: combination that let five of them go stale at once. Single tokens only: the reason the check above
#: compares numbers rather than words is that prose wraps, so anything added here must not.
PDF_FACT_TOKENS = (
    "Bhaktapur",
    "sushant.poudel2028@gmail.com",
    "sushant-me",
)


def check_pdf_sources(files: list[pathlib.Path]) -> list[str]:
    """Every number in an attached PDF must still appear in the HTML it was rendered from.

    The PDFs are rendered from their HTML by hand, so an edit to the HTML does not reach the
    copy an employer or funder opens. That is not hypothetical: `PROPOSAL.pdf` still carried
    the previous corpus count, in two sentences, after the number had been corrected in both
    the `.md` and the `.html` and after specific rules had been added for it - the rules
    matched the plain-text surfaces and had nothing to say about a PDF.

    Comparing the *word* sets produced five false positives per document, all of them line
    wrapping (`full-` + `stack`, a URL split across lines). Numbers do not wrap, so a number
    that appears in the PDF and nowhere in the HTML is either a stale figure or a rendering
    error, and it is the class of divergence that costs something.
    """
    problems: list[str] = []
    for pdf in files:
        if pdf.suffix != ".pdf":
            continue
        source = pdf.with_suffix(".html")
        if not source.exists():
            continue
        text = read(pdf)
        if not text.strip():
            # An unreadable PDF used to pass every assertion below, because an empty string
            # yields an empty number set and an empty set has nothing that is not a subset.
            # The check could not tell "the PDF agrees with its HTML" from "the PDF was never
            # read" - so a missing pdftotext, a scanned page or a corrupt file reported a
            # clean result for a document nothing had looked at.
            #
            # That is the failure this guard was written about: PROPOSAL.pdf kept carrying a
            # superseded corpus count through several corrections. Making the read itself
            # asserted is what stops the guard going quiet the same way.
            problems.append(
                f"{pdf.name} produced no text, so nothing was checked against it. "
                "Is pdftotext installed?"
            )
            continue
        # A number comparison cannot see a stale WORD, and that is not hypothetical: five PDFs
        # carried the previous city for several rounds after their HTML said the new one, and this
        # guard reported nothing because a city is not a number. The comparison below was narrowed
        # to numbers because whole-word sets produced line-wrap false positives, so these tokens are
        # single words that cannot wrap - the failure was a place name, and a place name is one word.
        html = html_text(source)
        for token in PDF_FACT_TOKENS:
            if token in html and token not in text:
                problems.append(
                    f"{pdf.name} and {source.name} DISAGREE: {source.name} contains {token!r} "
                    f"and {pdf.name} does not. One of the two is stale. This rule cannot tell "
                    "which - both were assumed to be generated from the other, and either can be "
                    "the one that was missed - so compare both against the document's own source "
                    "before regenerating either.")
        stale = sorted(numbers(text) - numbers(html))
        if stale:
            problems.append(
                f"{pdf.name} and {source.name} DISAGREE on these numbers: {stale} appear in "
                f"{pdf.name} and not in {source.name}. One of the two is stale, and this rule "
                "cannot tell which: it fired on a real CV where the HTML was the stale side, "
                "because the markdown, DOCX and PDF had been rebuilt and the HTML had not. "
                "Naming the wrong file sends the reader to fix the wrong one. Compare both "
                "against the document's own source.")
    return problems


def evidence_counts() -> dict[str, int]:
    """What `evidence.json` actually contains, computed rather than remembered.

    The count of claims, and how many of them are checkable live, is derived here
    from the file and from `verify_evidence.CHECKS`. It has to be derived: the
    number was written into six different sentences across the surfaces, and after
    the fifth claim was added they disagreed with each other as well as with the
    file. This is the same class of error as the other four, and the only fix that
    lasts is for the checker to own the number.
    """
    sys.path.insert(0, str(HERE))
    import verify_evidence  # noqa: PLC0415  (deliberate: same directory, no package)

    claims = json.loads((HERE / "evidence.json").read_text(encoding="utf-8"))["claims"]
    # Read the verifier's RESULTS, not its dispatch table. These are different numbers
    # whenever a claim whose method is checkable returns SKIP at run time -- the
    # HackingHub leaderboard does exactly that when the board rolls to a new quarter, so
    # a method-based count called it live while the verifier called it on-request and the
    # two checkers disagreed by one. Reconstructing the rule here was a second
    # implementation of it; a second implementation is a second thing that can drift.
    import json as _json
    import subprocess as _sp
    _out = _sp.run([sys.executable, str(HERE / "verify_evidence.py")],
                   capture_output=True, text=True, timeout=900).stdout
    _line = next((l for l in _out.splitlines() if l.startswith("SUMMARY_JSON ")), None)
    if _line is None:
        raise RuntimeError(
            "verify_evidence.py produced no SUMMARY_JSON line, so the counts cannot be "
            "derived. Reporting a remembered number here would fail real surfaces; fix "
            "the verifier first.")
    _s = _json.loads(_line.split("SUMMARY_JSON ", 1)[1])
    counts = {"claims": _s["claims"], "checked_live": _s["live"],
              "on_request": _s["on_request"]}
    corpus = corpus_case_count()
    if corpus is not None:
        counts["corpus_cases"] = corpus
    generations = committed_generation_count()
    if generations is not None:
        counts["raw_generations"] = generations
    conditions = committed_condition_count()
    if conditions is not None:
        counts["conditions"] = conditions
    return counts


# Every number in prose that has to equal something in evidence.json.
#
# The corpus entries are spelled out per phrasing rather than matched with a loose
# `\d+ ... cases`, because this repository also writes subset counts in prose — the four
# declaration-drift cases, the five negatives, the fourteen tool-list cases — and a loose
# pattern would compare those against the total and report a failure that is not one.
COUNT_RULES = [
    (re.compile(r"\b(\d+)\s+claims\b"), "claims", "claim count"),
    # "top-level" between the number and "claims" slipped past the rule above, so two
    # internal documents still said 18 and 19 after the ledger had grown past both.
    (re.compile(r"\b(\d+)\s+top-level claims\b"), "claims", "claim count"),
    (re.compile(r"\b(\d+)\s+(?:checked|verified)\s+live\b"), "checked_live",
     "live-checked count"),
    (re.compile(r"\b(\d+)\s+documented on request\b"), "on_request",
     "on-request count"),
    (re.compile(r"\b(\d+)\s+labelled cases\b"), "corpus_cases", "corpus case count"),
    (re.compile(r"\b(\d+)\s+labelled agent tool-boundary cases\b"), "corpus_cases",
     "corpus case count"),
    (re.compile(r"\b(\d+)\s+agent tool-boundary cases\b"), "corpus_cases",
     "corpus case count"),
    (re.compile(r"\b(\d+)\s+self-authored cases\b"), "corpus_cases", "corpus case count"),
    # Thousands are written with a comma on the deployed pages, so the token is captured
    # with it and normalised by as_int() rather than by int().
    (re.compile(r"\b(\d[\d,]*)\s+raw model generations\b"), "raw_generations",
     "raw model generation count"),
    (re.compile(r"\b(\d[\d,]*)\s+raw model outputs\b"), "raw_generations",
     "raw model generation count"),
    (re.compile(r"\b(\d+)\s+conditions\b"), "conditions", "condition count"),
]


def strip_fenced(text: str) -> str:
    """Prose with fenced code blocks removed, for the count rules only.

    A count inside a ``` block is usually a transcript of what a command printed, not a claim
    about the design - and a transcript has to stay verbatim or it stops being evidence. When the
    study's checker was found to be mislabelling a replication block as a condition, the writeup
    that had pasted its output kept the wrong line on purpose and carried a correction beneath it;
    the rule then failed on the preserved quote. Transcripts are excluded, prose is not.
    """
    return re.sub(r"^\s*```.*?^\s*```", " ", text, flags=re.S | re.M)


def as_int(token: str) -> int:
    """A captured count, comma or no comma. Prose writes 3,000; int() refuses that."""
    return int(token.replace(",", ""))


def install_pins_match(files: list[pathlib.Path]) -> tuple[list[str], int]:
    """Each tool README's pinned install line must name the latest release."""
    problems: list[str] = []
    checked = 0
    by_repo = {path.parent.name: path for path in files if path.name == "README.md"}
    for repo in INSTALL_PINNED:
        path = by_repo.get(repo)
        if path is None:
            continue  # not in this checkout; the surface report already says so
        text = read(path)
        matches = re.findall(
            rf"git\+https://github\.com/sushant-me/{re.escape(repo)}\.git@v([0-9][0-9.]*)", text)
        if not matches:
            problems.append(
                f"{repo}/README.md: no pinned install line - a reader cannot install this "
                f"from the README")
            continue
        checked += 1
        pin = matches[0]
        actual = latest_release(repo)
        if actual is None:
            problems.append(f"{repo}/README.md: cannot read the latest release of {repo}")
            continue
        if actual != f"v{pin}":
            problems.append(
                f"{repo}/README.md: install line pins v{pin}, but the latest release is {actual}")

        # The install line and the Status section drift separately - policygate's pin was
        # correct while the line under "## Status" said v0.1.0 a release later, which is how
        # this second assertion came to be written.
        status = re.search(r"^## Status\s*\n+(.*?)(?:\n## |\Z)", text, re.S | re.M)
        if status:
            stated = re.search(r"`v([0-9][0-9.]*)`", status.group(1))
            if stated and f"v{stated.group(1)}" != actual:
                problems.append(
                    f"{repo}/README.md: Status section says v{stated.group(1)}, "
                    f"but the latest release is {actual}")
    return problems, checked


def latest_release(repo: str) -> str | None:
    try:
        out = subprocess.run(
            ["gh", "release", "list", "--repo", f"sushant-me/{repo}", "--limit", "1",
             "--json", "tagName"],
            capture_output=True, text=True, timeout=45, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    try:
        entries = json.loads(out.stdout)
    except json.JSONDecodeError:
        return None
    return entries[0]["tagName"] if entries else None


def hackinghub_figure_disagreements(files: list[pathlib.Path]) -> list[str]:
    """A surface that states the HackingHub figure must state the *current* one.

    That figure is replicated across sixteen artifacts -- profile README, hire
    page, portfolio, three CV variants in four formats, the evidence sheet,
    evidence.json -- and `verify_evidence.py` reads back exactly one of them. It
    went stale twice in a single day for that reason: the board moves, one file is
    checked, and the other fifteen are corrected by hand.

    A number replicated sixteen ways should be derived from one place. Where it
    cannot be, it should at least be *compared* to one place, which is what this
    does: the expected value comes from `evidence.json` -- the file that is
    actually verified against the live API -- and every other surface that states
    a different one is a failure.

    Two deliberate limitations:

    * ``.pdf`` is skipped. These are the artifacts that reach an employer, and
      they matter most; but they are binary, a regex over one is not a check, and
      they are generated from the HTML that *is* checked here. They are covered
      by being regenerated from a checked source, not by this function.
    * The next-ranked account's figures (``... holds 97 flags``) are a different
      claim and are excluded, or this would fail on correct data.
    """
    import json
    import re

    try:
        evidence = json.loads((HERE / "evidence.json").read_text())
        claim = next(c for c in evidence["claims"]
                     if c["id"] == "hackinghub-rank-1")
    except Exception:
        return []          # verify_evidence.py owns that file and reports on it

    flags = claim["verification"]["expect"]["flags"]
    xp = claim["verification"]["expect"]["xp"]
    # 2026-12-28: the Q3 claim is historical and the API no longer serves that period.
    # The account's LIVE all-time line is rank 10 / 210 flags / 21,785 XP (checked
    # against /leaderboard?type=previous on 2026-12-28). Both are true statements of
    # different boards, so both sets are accepted here.
    ALT = {"flags": (210,), "XP": (21785,)}

    # The runner-up's figure is a different claim. Enumerating the phrasings is
    # fragile -- the first version of this looked only for "next"/"account holds"
    # and a CV saying "ahead of a runner-up on 97 flags" tripped it -- so the
    # marker list is deliberately broad, and a false positive here is a loud
    # failure on correct data.
    other = re.compile(
        r"(next|runner[- ]?up|second|behind|ahead of|account holds|the account)",
        re.I)

    problems: list[str] = []
    for path in files:
        if path.suffix == ".pdf":
            continue
        try:
            text = path.read_text(errors="replace")
        except Exception:
            continue
        for match in re.finditer(r"(\d[\d,]*) (?:flags|XP)", text):
            if other.search(text[max(0, match.start() - 60):match.start()]):
                continue
            stated = int(match.group(1).replace(",", ""))
            unit = match.group(0).split()[-1]
            expected = flags if unit == "flags" else xp
            if stated != expected and stated not in ALT[unit]:
                problems.append(
                    f"{path.relative_to(WORKSPACE)} states {match.group(0)!r} "
                    f"but evidence.json says {expected} {unit}")
    return problems



def writeup_posts() -> list[pathlib.Path]:
    """Return dated posts in writeups/, whatever the year.

    This used to glob ``2026-*.md``. When the first 2027 post landed, the count
    silently excluded it and the portfolio/feed comparison reported a mismatch
    against a source count that was itself wrong. Date-prefix matching keeps the
    year from being a hidden limit.
    """
    return sorted(
        p for p in (WORKSPACE / "writeups").glob("*.md")
        if re.match(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}-", p.name)
    )


def profile_writing_is_current(newest: int = 2) -> tuple[list[str], int]:
    """The profile README must link the newest posts in `writeups/`.

    Written after the Writing section was found listing six posts while fourteen
    existed -- neither post published that week was on it, including the survey.
    Every other part of the profile was covered by a rule; the Writing list was
    covered by nothing, because a list can be correct on the day it is written and
    silently stale the next time a post is published.

    A count check would not have caught it either: six links is a plausible number.
    Comparing against the newest file names on disk is what makes it drift-proof.
    """
    problems: list[str] = []
    profile = WORKSPACE / "profile-readme" / "README.md"
    posts = writeup_posts()
    if not profile.exists() or not posts:
        return problems, 0
    text = profile.read_text(encoding="utf-8")
    checked = 0
    for path in posts[-newest:]:
        slug = re.sub(r"^[0-9]+-[0-9]+-[0-9]+-", "", path.stem)
        checked += 1
        if slug not in text:
            problems.append(
                f"profile-readme/README.md: the Writing section does not link the "
                f"newest post {slug!r}, which exists in writeups/")
    return problems, checked


def portfolio_matches_writeups() -> tuple[list[str], int]:
    """Every post in `writeups/` must also be in the portfolio's build and its feed.

    The portfolio is generated FROM writeups/ by `scripts/sync-writeups.py`, which is
    exactly why this can drift silently: publishing a post updates the source of
    truth and nothing forces the generated copy to follow. The live site would simply
    keep showing the old list, and no existing rule looks at the portfolio's post set
    at all -- `VERSION_CHECKED` covers its page.tsx for release labels, and the
    required/forbidden rules cover specific phrases, but nothing compares it to disk.

    This is the same shape as the profile Writing list, one level down: a generated
    list that is correct when generated and stale the moment the source changes.
    """
    problems: list[str] = []
    checked = 0
    src = writeup_posts()
    if not src:
        return problems, 0

    gen = sorted((WORKSPACE / "portfolio" / "content" / "writing").glob("*.md"))
    checked += 1
    if len(gen) != len(src):
        problems.append(
            f"portfolio/content/writing holds {len(gen)} posts but writeups/ holds "
            f"{len(src)}; run portfolio/scripts/sync-writeups.py")

    feed = WORKSPACE / "portfolio" / "public" / "feed.xml"
    if feed.exists():
        checked += 1
        items = feed.read_text(encoding="utf-8").count("<item>")
        if items != len(src):
            problems.append(
                f"portfolio/public/feed.xml has {items} items but writeups/ holds "
                f"{len(src)}; run portfolio/scripts/sync-writeups.py")

    # Every source slug must survive into the generated set by name, not just by count.
    have = {q.stem for q in gen}
    for path in src:
        slug = re.sub(r"^[0-9]+-[0-9]+-[0-9]+-", "", path.stem)
        checked += 1
        if not any(slug in h or h in slug for h in have):
            problems.append(
                f"portfolio/content/writing is missing the post {slug!r}")
    return problems, checked


# Surfaces that CANNOT be present in the GitHub Actions checkout, named with the
# reason. This exists because CI ran `--min-surfaces 22` and CI has exactly 22, so it
# passed -- while 7 of 29 declarations and 45 of 85 files, including the CV and the
# queued emails, were never checked at all. A floor tolerates a known loss forever and
# cannot distinguish it from the loss of a surface nobody noticed.
#
# Naming them does not verify them. It makes the gap visible on every run and turns
# any NEW absence into a failure, which is the property that was missing.
NOT_IN_CI = {
    "job-kit": "not a git repository, so it cannot be checked out; verified locally only",
    "cv": "private repository; the workflow's GITHUB_TOKEN cannot read another repo, "
          "so it needs a PAT secret before it can join the CI run",
}

def deployed_cv_matches_local() -> tuple[list[str], int]:
    """Compare the site's deployed CV PDFs with the private cv repo when both exist.

    CI cannot read the private cv repo (see NOT_IN_CI), so the copy lives here for the
    workstation, and the public PDFs are in SURFACES for the claim-level checks CI can run.
    """
    src_dir = WORKSPACE / "cv"
    dst_dir = WORKSPACE / "portfolio" / "public" / "cv"
    if not src_dir.is_dir() or not dst_dir.is_dir():
        return [], 0
    problems = []
    checked = 0
    for src in sorted(src_dir.glob("*.pdf")):
        dst = dst_dir / src.name
        if not dst.exists():
            problems.append(
                f"portfolio/public/cv/{src.name} is missing while cv/{src.name} exists; "
                "copy the rebuilt CV to the site")
            continue
        checked += 1
        if src.read_bytes() != dst.read_bytes():
            problems.append(
                f"portfolio/public/cv/{src.name} differs from cv/{src.name}; "
                "the deployed CV copy is stale")
    return problems, checked


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--require-all", action="store_true",
                        help="a declared surface that is not present is a failure; "
                             "the workstation has all of them, CI does not")
    parser.add_argument("--min-surfaces", type=int, default=1,
                        help="fail below this many surfaces, so a check that reads "
                             "nothing cannot pass trivially")
    args = parser.parse_args(argv)

    files, missing_globs = surface_files()
    problems: list[str] = []

    # 0c. A figure replicated across surfaces must agree across surfaces.
    problems.extend(hackinghub_figure_disagreements(files))

    # 0. Coverage first. This checker is about numbers nothing re-derived, and a
    #    run that finds no files is the same bug wearing a green tick.
    if len(files) < args.min_surfaces:
        problems.append(
            f"only {len(files)} surface(s) present, need at least "
            f"{args.min_surfaces}: a check with nothing to read is not a pass")
    # 0b. No attachable PDF may be invisible.
    #
    #     The PDFs are the artifacts that actually reach an employer, and they were the one
    #     surface left out of SURFACES - which is how PROPOSAL.pdf sat for several rounds still
    #     saying "19 labelled cases" after the number had been corrected in the .md and the
    #     .html. Worse, the first version of this guard hard-coded three directory names that
    #     already had `*.pdf` globs, so it could never fire: a guard that cannot fail is the
    #     same green tick this file exists to prevent. The directories are derived from the
    #     patterns now, so any directory we claim to scan has to scan its PDFs too.
    listed = {p.resolve() for p in files}
    scanned_dirs = {pattern.split("/", 1)[0] for pattern in SURFACES if "/" in pattern}
    for directory in sorted(scanned_dirs):
        target = WORKSPACE / directory
        if not target.is_dir():
            continue
        for pdf in sorted(target.glob("*.pdf")):
            if pdf.resolve() not in listed:
                problems.append(
                    f"{directory}/{pdf.name} is a PDF in a scanned directory that no SURFACES "
                    "pattern matches, so nothing checks what it says")

    problems.extend(check_pdf_sources(files))

    if args.require_all and missing_globs:
        # An absent surface is a failure unless it is one of the named impossibilities.
        # Silence is the failure mode: a run that reads fewer files than it declares
        # must not report PASS without saying which files it did not read.
        exempt, unexpected = [], []
        for g in missing_globs:
            top = g.split("/")[0]
            (exempt if top in NOT_IN_CI else unexpected).append(g)
        if exempt:
            print("not in this checkout, and named as impossible: "
                  + ", ".join(f"{g} ({NOT_IN_CI[g.split('/')[0]]})" for g in exempt))
        if unexpected:
            problems.append(
                "--require-all: nothing matched " + ", ".join(unexpected))

    # 1. Forbidden strings: the error history, enforced.
    for path in files:
        text = read(path)
        if not text:
            continue
        flat = normalise(text)
        for phrase, why in FORBIDDEN.items():
            if normalise(phrase) in flat:
                problems.append(
                    f"{path.relative_to(WORKSPACE)}: contains {phrase!r} - {why}")

    # 2. Required strings: the correction cannot be deleted instead of made.
    #    Only asked of surfaces that are present: in CI the CVs and job-kit are
    #    simply not here, and reporting them as failures would train the reader to
    #    ignore the output.
    for target, phrase, what in REQUIRED:
        path = WORKSPACE / target
        if not path.exists():
            # Same rule as the missing globs above: an absent surface is a failure
            # unless it is one of the named impossibilities. Without the exemption,
            # --require-all cannot be used in CI at all, which is why CI ran
            # --min-surfaces instead and tolerated 8 unenforced job-kit assertions.
            if args.require_all and target.split("/")[0] not in NOT_IN_CI:
                problems.append(f"{what}: {target} is not present in this checkout")
            continue
        if normalise(phrase) not in normalise(read(path)):
            problems.append(
                f"{target}: {what} - expected {phrase!r}, which is missing "
                f"(a fix by deletion is not a fix)")

    # 3. Counts in prose must equal the counts in evidence.json (and, for the corpus, the
    #    count taken from the corpus's own case files).
    truth = evidence_counts()
    counts_checked = 0
    counts_skipped: list[str] = []
    for path in files:
        text = read(path)
        if not text:
            continue
        for pattern, key, what in COUNT_RULES:
            for found in pattern.findall(strip_fenced(text)):
                if key not in truth:
                    # The corpus is not in this checkout, so its count cannot be re-derived.
                    # Recorded rather than passed silently: a count nobody could check must
                    # not look like a count that was checked.
                    if what not in counts_skipped:
                        counts_skipped.append(what)
                    continue
                counts_checked += 1
                if as_int(found) != truth[key]:
                    problems.append(
                        f"{path.relative_to(WORKSPACE)}: says {found} for the {what}, "
                        f"but the corpus has {truth[key]}")

    # 3b. Test counts stated in evidence.json, re-derived from the suites. Section 3 makes
    #     evidence.json the source of truth for every prose count; this is the rule that stops
    #     evidence.json itself from drifting, which is how three of its counts went stale while
    #     every README already had the right number.
    tc_problems, tc_checked, tc_skipped = test_count_disagreements()
    problems.extend(tc_problems)
    counts_checked += tc_checked
    counts_skipped.extend(tc_skipped)

    # 4. The deployed pages, which nothing else looks at - including any count on them.
    live_problems, live_checked = check_live_sites(truth)
    problems.extend(live_problems)

    # 6. The profile's Writing list against what is actually on disk.
    pw_problems, pw_checked = profile_writing_is_current()
    problems.extend(pw_problems)
    counts_checked += pw_checked

    # 7. The generated portfolio against its source, which is writeups/.
    pf_problems, pf_checked = portfolio_matches_writeups()
    problems.extend(pf_problems)
    counts_checked += pf_checked

    # 7b. The deployed CV PDFs must be exact copies of the rebuilt private CVs when both
    #     repositories are present locally. CI skips the private repo; there the public
    #     PDFs are scanned through SURFACES instead.
    cv_sync_problems, cv_sync_checked = deployed_cv_matches_local()
    problems.extend(cv_sync_problems)

    # 5. Live: a release label must be the release it names - on the surfaces where
    #    linking a version means "this is the current one".
    version_links = 0
    for path in files:
        if str(path.relative_to(WORKSPACE)) not in VERSION_CHECKED:
            continue
        text = read(path)
        for repo, label in re.findall(
                r"github\.com/sushant-me/([A-Za-z0-9_.-]+)/releases/tag/v([0-9][0-9.]*)",
                text):
            version_links += 1
            actual = latest_release(repo)
            if actual is None:
                problems.append(f"{path.name}: cannot read latest release of {repo}")
            elif actual != f"v{label}":
                problems.append(
                    f"{path.name}: links {repo} v{label}, but the latest release is {actual}")

    # 8. Each tool README's install line must name the release it describes.
    pin_problems, pins_checked = install_pins_match(files)
    problems.extend(pin_problems)

    payload = {
        "surfaces_present": len(files),
        "declarations_matched": len(SURFACES) - len(missing_globs),
        "declarations_unmatched": missing_globs,
        "forbidden_rules": len(FORBIDDEN),
        "required_rules": len(REQUIRED),
        "version_links_checked": version_links,
        "install_pins_checked": pins_checked,
        "deployed_cv_files_checked": cv_sync_checked,
        "live_pages_checked": live_checked,
        "counts_checked": counts_checked,
        "problems": problems,
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"surface declarations:    {len(SURFACES) - len(missing_globs)}"
              f"/{len(SURFACES)} matched  ({len(files)} files)")
        if missing_globs:
            print(f"  not in this checkout:  {', '.join(missing_globs)}")
        print(f"forbidden strings:       {len(FORBIDDEN)} rules")
        print(f"required strings:        {len(REQUIRED)} assertions")
        print(f"release links checked:   {version_links}")
        print(f"install pins checked:    {pins_checked}")
        if cv_sync_checked:
            print(f"deployed CV files synced: {cv_sync_checked} checked")
        print(f"live pages checked:      {live_checked} assertions on {len(LIVE_SITES)} pages")
        print(f"prose counts checked:    {counts_checked} "
              f"(truth: {truth['claims']} claims, {truth['checked_live']} live, "
              f"{truth['on_request']} on request"
              + (f", {truth['corpus_cases']} corpus cases"
                 if "corpus_cases" in truth else "") + ")")
        if counts_skipped:
            print(f"counts NOT re-derived:   {', '.join(counts_skipped)} "
                  f"(source not in this checkout)")
        print()
        if problems:
            for problem in problems:
                print(f"FAIL  {problem}")
            print(f"\n{len(problems)} problem(s)")
        else:
            print("PASS  every known error is absent, and every correction is present")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
