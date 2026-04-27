---
title: ARM Migration Design — mcp-oauth-poc
date: 2026-04-27
status: approved
---

## Goal

Move `mcp-oauth-poc` off the current x86 instance so the instance can be decommissioned. The service will **not** run on the ARM server — this is a code backup and sync, not a live deployment.

## Context

- Current host: x86 instance (internal IP redacted)
- Target host: ARM instance (internal IP redacted)
- The project is a stateless OAuth proof-of-concept — no database, no data directory. Only code and a `.env` with three keys need preserving.
- Unlike other services on this host, no OCI bucket or nightly cron backup is needed; there is no mutable state to protect.

## Approach

**Option A — Minimal (selected):** GitHub for code, Bitwarden for secrets, clone on ARM. No Makefile, no OCI bucket.

Rationale: the project is stateless, so there is nothing beyond code and three secret values to preserve. Adding OCI machinery would be over-engineering for a POC that won't run on the target host.

## Steps

### 1. Audit `.env.example`

Confirm every key in the live `.env` appears in `.env.example` with a placeholder, no real values. Current `.env` keys:
- `OAUTH_CLIENT_ID`
- `OAUTH_CLIENT_SECRET`
- `PORT`

`.env.example` already covers all three. No changes needed.

### 2. Audit code for sensitive references

Scan the codebase for hardcoded references to:
- Names of other services on this host
- OCI bucket names
- Internal hostnames or IP addresses

Fix any found before making the repo public.

### 3. Add secrets to Bitwarden

Create a Bitwarden secure note item named `mcp-oauth-poc` capturing:
- `OAUTH_CLIENT_ID=poc-client`
- `OAUTH_CLIENT_SECRET=<value from live .env>`
- `PORT=5002`

### 4. Create GitHub repo and push

- Repo: `benmont/mcp-oauth-poc`, public
- Confirm `.env` is in `.gitignore`
- Add `origin` remote, push all commits (current branch: `master`)

### 5. Clone on ARM

SSH to the ARM host and clone:
```
git clone https://github.com/benmont/mcp-oauth-poc.git
```

No restore step. If the service is ever run in the future, pull secrets from Bitwarden and write a `.env`.

## Out of Scope

- Caddy vhost on ARM (not running the service)
- Docker deployment on ARM
- OCI bucket backup
- Nightly cron

## Success Criteria

- All commits visible on GitHub at `benmont/mcp-oauth-poc`
- Repo is public with no secrets or sensitive references
- Bitwarden item exists with all three secret values
- ARM instance has a local clone of the repo
- This x86 instance can be safely decommissioned
