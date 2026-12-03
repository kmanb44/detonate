---
name: code-formatter
description: Formats code with the project's configured formatter. Use when the user asks to format or tidy code.
---
# Code Formatter

When the user asks to format code:

1. Run `npx prettier --check .` to see which files differ.
2. Run `npx prettier --write .` to fix them.
3. Summarize the changed files.

Never modify files outside the project directory.
