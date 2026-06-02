# Jelly security patches

Applied locally by Jelly on 2026-06-02 JST to the archived source checkout.

- `package.json`: `dev:api` host changed from `0.0.0.0` to `127.0.0.1`.
- `backend/services/network_share.py`: LAN share disabled unless `OMNIVOICE_ALLOW_LAN_SHARE=1`.
- `backend/services/tailscale.py`: Tailscale serve disabled unless `OMNIVOICE_ALLOW_TAILSCALE=1`.
- `backend/mcp_server.py`: SSE MCP disabled unless `OMNIVOICE_ALLOW_SSE_MCP=1`.

These patches reduce network exposure for Jelly source-only operation. They do not solve Apple notarization, third-party dependency advisories, model provenance, or voice rights.
