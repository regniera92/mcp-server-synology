"""Multi-user mode: OAuth 2.1 sign-in, per-user DSM sessions, encrypted state.

Everything in this package is inert unless `MCP_MULTI_USER` (or
`server.multi_user.enabled` in settings.json) turns the mode on; the
single-user server never imports it at runtime.
"""
