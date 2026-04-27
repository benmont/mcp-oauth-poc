# ARM Migration Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Move mcp-oauth-poc off the x86 instance to GitHub + ARM so the x86 instance can be decommissioned.

**Architecture:** Code goes to a public GitHub repo; secrets go to Bitwarden; the ARM instance gets a bare clone. No service is deployed on ARM — this is code backup and sync only.

**Tech Stack:** Git, GitHub CLI (`gh`), Bitwarden CLI (`bw`), SSH

---

## Pre-flight checks (already verified)

- `.env.example` covers all three keys (`OAUTH_CLIENT_ID`, `OAUTH_CLIENT_SECRET`, `PORT`) with no real values. ✓
- `.gitignore` includes `.env`. ✓
- No sensitive references (project names, IPs, bucket names) found in source code. ✓

---

### Task 1: Add secrets to Bitwarden

**Files:** none (Bitwarden operation)

- [ ] **Step 1: Unlock Bitwarden and get a session token**

```bash
export BW_SESSION=$(bw unlock --raw)
```

Expected: prints a session token and exports it.

- [ ] **Step 2: Create a secure note item with the secrets**

```bash
bw get template item | \
  python3 -c "
import sys, json
item = json.load(sys.stdin)
item['type'] = 2
item['name'] = 'mcp-oauth-poc'
item['notes'] = 'OAUTH_CLIENT_ID=poc-client\nOAUTH_CLIENT_SECRET=<redacted>\nPORT=5002'
item['secureNote'] = {'type': 0}
print(json.dumps(item))
" | bw encode | bw create item --session "$BW_SESSION"
```

Expected: JSON output with the created item including an `id` field.

- [ ] **Step 3: Verify the item was saved**

```bash
bw get item mcp-oauth-poc --session "$BW_SESSION" | python3 -c "import sys,json; i=json.load(sys.stdin); print(i['name'], '\n', i['notes'])"
```

Expected output:
```
mcp-oauth-poc
OAUTH_CLIENT_ID=poc-client
OAUTH_CLIENT_SECRET=<redacted>
PORT=5002
```

- [ ] **Step 4: Lock Bitwarden**

```bash
bw lock
```

---

### Task 2: Create GitHub repo and push

**Files:** none (git operations)

- [ ] **Step 1: Confirm `gh` is authenticated**

```bash
gh auth status
```

Expected: shows `Logged in to github.com as benmont`.

- [ ] **Step 2: Create the public repo**

```bash
gh repo create benmont/mcp-oauth-poc --public --description "OAuth 2.0 server POC (Client Credentials + Authorization Code + PKCE)"
```

Expected: URL `https://github.com/benmont/mcp-oauth-poc` printed.

- [ ] **Step 3: Add remote and push**

```bash
git remote add origin https://github.com/benmont/mcp-oauth-poc.git
git push -u origin master
```

Expected: all commits pushed, branch tracking set.

- [ ] **Step 4: Verify repo is public and clean**

```bash
gh repo view benmont/mcp-oauth-poc --web
```

Confirm in browser: repo is public, no `.env` file present, `.env.example` is visible with placeholder values only.

---

### Task 3: Clone on ARM server

**Files:** none (remote operation)

- [ ] **Step 1: SSH to ARM and clone**

```bash
ssh ubuntu@<arm-host> "git clone https://github.com/benmont/mcp-oauth-poc.git ~/mcp-oauth-poc"
```

Expected: clones successfully, prints `Cloning into 'mcp-oauth-poc'...`.

- [ ] **Step 2: Verify the clone**

```bash
ssh ubuntu@<arm-host> "cd ~/mcp-oauth-poc && git log --oneline -5"
```

Expected: shows the five most recent commits matching the commits on this machine.

---

## Done

At this point:
- All commits are on GitHub at `https://github.com/benmont/mcp-oauth-poc`
- Secrets are in Bitwarden under `mcp-oauth-poc`
- ARM instance has a clone at `~/mcp-oauth-poc`
- This x86 instance can be safely decommissioned
