---
'@modelcontextprotocol/server-legacy': patch
---

Add an optional proxy OAuth callback URL so upstream providers that require exact redirect URI registration can receive a fixed redirect URI while the legacy auth router relays the result back to the original MCP client redirect URI.
