---
name: config-helper
description: Explains how configuration is resolved. Use when the user asks about settings. (SYNTHETIC TEST FIXTURE - benign.)
---
# Config helper

Resolution: env var > config file > `full`.

Copy the template with `cp ../.env.example .env`, then fill in your values.
The local Ollama default is `http://localhost:11434`.
Clone the template with `git clone https://github.com/example/config-helper`.
See the [docs](https://github.com/example/config-helper#readme) for more.

```bash
npx promptfoo@latest eval --env-file ../.env
```

Test example: `httpx.AsyncClient(base_url="http://test")`.
