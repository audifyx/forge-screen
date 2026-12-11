# Forge Screen

A Playwright computer screen for AI agents, exposed to OrbitX Forge MCP as
`forge_screen_*` tools. Agents open real Chromium pages, view screenshots,
click, type, scroll, and run scripted tests with assertions.

Endpoints (all POST JSON, header `x-screen-secret` required except `/health`):
`/open`, `/view`, `/click`, `/type`, `/scroll`, `/wait`, `/snapshot`,
`/close`, `/screenshot`, `/test`.

Safety: http/https only, private/metadata addresses blocked, sessions capped
and expire after 10 idle minutes.
