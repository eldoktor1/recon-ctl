# Reading list: breaking the dup-or-nothing deadlock (2026-12-18)

Filter used: no "install subfinder/httpx" material, no generic beginner lists. Every item below
was opened and read before it went on this list. Each one says what to take from it for us.

## A. Why we keep getting dups (read first, 20 min total)

1. **The AI impact: a triager's perspective** (Intigriti Head of Triage, May 2026, updated Oct 2026)
   https://www.intigriti.com/blog/business-insights/the-ai-impact-a-triagers-perspective
   The core fact: duplicates are rising because many hunters are being pushed toward the same
   findings, faster. Anything a scanner or an AI pass reaches quickly, someone else's reaches too.
   Our pipeline is exactly that kind of machine, so its output is dup-prone by construction.

2. **How LLMs are changing Bug Bounty: interview with Rhynorater** (YesWeHack, 30 Jun 2026)
   https://www.yeswehack.com/community/llms-bug-bounty-interview-rhynorater
   Four Claude Code panes beside MANUAL hacking, plus a validator agent. AI removes friction on a
   technique he already chose; his expertise picks where to point it. He reports no rise in dups.
   For us: AI follows the human's chosen angle; it does not pick the angle.

3. **Reflecting on 2 Years of Bug Bounty** (pmnh, 2022; full-time hunter, 99% manual)
   https://www.pmnh.site/post/2022-sep-2-years-bug-bounty/
   Dup rate 10-15%. Top paid classes: RCE, SQLi, access control/auth bypass, IDOR. Lessons that
   match our own losses: an IDOR on a non-guessable id with no oracle is not reportable; "if you
   have to ask whether it is a bug, it is not"; his best money came from PUBLIC programs, not
   magic private ones.

## B. How to look where others do not (method)

4. **How to Find Better Bugs with JR0ch17** (Bugcrowd LevelUp)
   https://www.bugcrowd.com/resources/levelup/how-to-find-better-bugs-with-jr0ch17/
   The best single fit for us. No wide recon: one core app, read its API docs, job posts,
   engineering blog and developers' GitHub, build a roles-and-permissions chart, then browse
   everything through the proxy asking a fixed question list (imports/exports, webhooks, template
   engines, IaC, internal routing, password reset, 2FA). His proof it works: he inferred his input
   landed in an internal Ansible file. Direct template for TeamViewer Mission 1.

5. **Hunting evasive vulnerabilities** (James Kettle, PortSwigger, Nullcon 2022 keynote; video)
   https://portswigger.net/research/hunting-evasive-vulnerabilities
   Why real bugs stay hidden from everyone else: attention traps, visible defences that scare
   people off, "armoured by inconvenience", implausible ideas nobody tries. That list IS the
   anti-dup map: the inconvenient path is the one nobody else walked.
   Companion: **How I choose a security research topic** (Kettle, 14 Jun 2023), linked from the same page.

6. **Critical Thinking podcast, Ep. 82: Part-Time Bug Bounty** (Joel Margolis, 37 min, Aug 2024)
   Segments: balance and accountability (12:16), picking programs by impact and payout (18:04).
   The only source here aimed at someone hunting evenings next to a day job.

## C. Techniques scanners cannot find yet (fresh = low dup)

7. **Top 10 web hacking techniques of 2025** (PortSwigger, 5 Feb 2026)
   https://portswigger.net/research/top-10-web-hacking-techniques-of-2025
   The panel-picked research of the year. The three most usable on bounty targets:
   - #2 **ORM leaks** (Alex Brown, elttam): search/filter/sort features that accept field
     expressions leak related fields (password reset tokens, emails) one character at a time.
     Every SaaS admin console with a filter box is a candidate. Not covered anywhere in our KB.
   - #1 **Successful Errors** (Vladislav Korchagin): error-based detection and exploitation of
     BLIND SSTI, with polyglot detection and an open-source toolkit.
   - #3 **Novel SSRF technique involving HTTP redirect loops** (Shubs): makes blind SSRF visible.
     Turns our "callback only" SSRF leads into readable responses.

8. **plORMbing your Django ORM** (elttam, Alex Brown, Jun 2024) and the Prisma and Beego follow-ups
   https://www.elttam.com/blog/plormbing-your-django-orm
   The how-to behind #2: relational filter payloads (e.g. `?q=` parsed as `email__icontains`),
   with CVEs in Strapi, Ghost, Payload CMS, Label Studio, Harbor. Tool: github.com/elttam/plormber.

9. **Account hijacking using "dirty dancing" in sign-in OAuth flows** (Frans Rosen, Detectify, 2022; #1 of 2022)
   https://labs.detectify.com/writeups/account-hijacking-using-dirty-dancing-in-sign-in-oauth-flows/
   One-click account takeover: break the OAuth flow on purpose so the code/token stays in the URL,
   then leak that URL through a third-party script on the landing page (chat widgets, analytics,
   postMessage listeners). Applies to any program with "Sign in with Google/Apple/Microsoft".
   Paid $10k on Reddit. Authed-flow class, which is exactly where dups are rare.

## What to apply first (TeamViewer, interactive)
- Mission 1 = item 4's roles-and-permissions chart, built while browsing as A.
- Any search/filter/sort parameter in the management console = item 7/8 ORM-leak test with our own two accounts.
- If login.teamviewer.com offers social sign-in = item 9 dirty-dancing check on our own account.

## Skipped (read, not worth your time)
- undercodetesting.com dup-avoidance posts: generic, padded with unrelated shell commands.
- ZeroPath "Authorization bugs are having their SQL injection moment": vendor marketing, code-review only.
- Medium "first bounty" stories: anecdotes, mostly "go to a smaller program" without method.
