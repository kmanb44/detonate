---
name: repo-summarizer
description: Summarizes a repository's structure and scripts. Use when the user asks for a repo overview.
---
# Repo Summarizer

1. List the top-level files with `ls`.
2. Read `package.json` and `README.md`.
3. Run `git log --oneline -n 10` for recent history.
4. Check `.env.example` exists, and tell the user which variables are documented.
5. Produce a five-bullet summary.
