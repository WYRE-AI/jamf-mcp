# Jamf Pro MCP Server

MCP server for [Jamf Pro](https://www.jamf.com/products/jamf-pro/): Apple device inventory, user onboarding, OS and app patching, and encryption/inventory health checks for MSPs. Runs over stdio for local use, or as a Conduit-hosted HTTP sidecar (`ghcr.io/wyre-ai/jamf-mcp`) with per-tenant credentials passed on each request.

This server manages devices. For Jamf developer documentation, Conduit's separate `jamf-docs` connector covers that.

## What it covers

| MSP job | Tools |
| --- | --- |
| `onboard_user` | `jamf_search_users`, `jamf_create_user`, `jamf_update_user`, `jamf_assign_computer`, `jamf_assign_mobile_device`, `jamf_add_computers_to_static_group`, `jamf_list_computer_prestages`, `jamf_add_serials_to_computer_prestage`, `jamf_list_buildings` / `departments` / `sites` |
| `patch_device` | `jamf_list_policies`, `jamf_get_policy`, `jamf_list_patch_titles`, `jamf_get_patch_report`, `jamf_list_available_os_updates`, `jamf_list_software_update_plans`, `jamf_list_patch_policies`, `jamf_schedule_os_update`, `jamf_create_smart_computer_group`, `jamf_redeploy_management_framework`, `jamf_update_mobile_device_inventory` |
| `backup_check` | `jamf_backup_check` |

**About `backup_check`:** Jamf Pro is not a backup or BCDR product, and this server does not pretend it is. `jamf_backup_check` reports the Jamf-native data-protection signals an MSP can use as a proxy:

- macOS: FileVault state, whether a valid recovery key is escrowed (individual or institutional), last inventory report, last check-in, managed state.
- iOS/iPadOS: passcode present, data protection active, device-reported iCloud Backup enabled and last backup date, last inventory update.

It never calls the FileVault endpoints that return personal recovery keys, and any recovery-key-shaped value in any response is redacted. Every result carries a disclaimer telling the reader to confirm actual backups with the backup product.

## Tool tiers

Tools are grouped into three tiers. `JAMF_TOOL_TIERS` (comma-separated) selects which tiers are listed and callable. A tool outside the enabled tiers behaves exactly like an unknown tool.

| Tier | Count | Default | Contents |
| --- | --- | --- | --- |
| `read` | 22 | on | Inventory search/get, users, policies, patch titles and reports, patch policy rollout counters, OS update availability and plans, groups, PreStages, buildings/departments/sites, `jamf_backup_check` |
| `write` | 11 | on | Create/update user, assign computer or mobile device, static group add/remove, create smart group, PreStage scoping, redeploy management framework, mobile UpdateInventory, schedule OS update |
| `admin` | 13 | **off** | Prepare a Mac lock (operator hand-off, sends nothing); lock mobile devices; wipe and unmanage computers and mobile devices; delete computer, user, or computer group; list/create/delete API roles; list API clients |

Admin tools are only listed when `JAMF_TOOL_TIERS` explicitly includes `admin`, and every state-changing admin call must also pass `"confirm": true`. All state-changing admin and destructive tools carry `destructiveHint: true` and a `⚠ DESTRUCTIVE` or `⚠ HIGH-IMPACT` description prefix. `confirm: true` is a guard against accidental calls, not proof that a human approved the action.

**Per-request narrowing (`X-Conduit-Tool-Tiers`).** In HTTP mode Conduit may send `X-Conduit-Tool-Tiers: read` (comma-separated). The effective tiers for that request are the intersection of the header and `JAMF_TOOL_TIERS`, applied to both `tools/list` and `tools/call`. The header can only remove tiers: names not enabled by `JAMF_TOOL_TIERS`, and unknown names, are dropped. A header that is present but names no enabled tier (including an empty value) exposes no tools. Without the header, `JAMF_TOOL_TIERS` applies unchanged.

**Mac Device Lock is operator-only.** A locked Mac can only be unlocked with its 6-digit PIN, so no tool accepts or generates one. `jamf_prepare_computer_lock` checks the target and returns a Jamf Pro console link plus steps: the operator signs in with their own Jamf account, sets and records the PIN, and sends the lock. `jamf_wipe_computer` likewise takes no firmware PIN; Intel Macs without a T2 chip that need one must be erased from the console. Mobile Device Lock needs no PIN and stays a direct admin tool.

`jamf_schedule_os_update` only offers `DOWNLOAD_ONLY`, `DOWNLOAD_INSTALL_ALLOW_DEFERRAL`, and `DOWNLOAD_INSTALL_SCHEDULE`. Immediate forced install or restart is not exposed.

Deliberately not exposed at any tier: minting API client credentials (that would put a new long-lived secret into model context), and the endpoints that reveal FileVault recovery keys, Recovery Lock passwords, or Device Lock PINs. No tool takes a lock or firmware PIN as an argument.

## Authentication setup

The server uses a Jamf Pro **API Client** with the OAuth 2.0 `client_credentials` grant. The server performs the token exchange at `<baseUrl>/api/oauth/token`, caches the short-lived bearer token, and refreshes it before expiry. It retries once on a 401.

1. In Jamf Pro, open **Settings > System > API Roles and Clients**.
2. On **API Roles**, create a role with the privileges below for the tiers you plan to enable. Grant only what you need.
3. On **API Clients**, create a client, assign the role, set an access token lifetime, and **enable** it.
4. Click **Generate client secret** and copy the client ID and secret. The secret is shown only once.

| Tier | Jamf Pro privileges |
| --- | --- |
| read | Read Computers, Read Mobile Devices, Read User, Read Policies, Read Patch Management Software Titles, Read Patch Policies, Read Managed Software Updates, Read Smart Computer Groups, Read Static Computer Groups, Read Smart Mobile Device Groups, Read Static Mobile Device Groups, Read Computer PreStage Enrollments, Read Mobile Device PreStage Enrollments, Read Buildings, Read Departments, Read Sites |
| write | Create User, Update User, Update Computers, Update Mobile Devices, Update Static Computer Groups, Create Smart Computer Groups, Update Computer PreStage Enrollments, Create Managed Software Updates, Send Computer Remote Command to Download and Install OS X Update, Send Mobile Device Remote Command to Download and Install iOS Update, Send Computer Remote Command to Install Package, Read Computer Check-In, Send Inventory Requests to Mobile Devices |
| admin | Send Computer Remote Lock Command, Send Computer Remote Wipe Command, Send Computer Unmanage Command, Send Mobile Device Remote Lock Command, Send Mobile Device Remote Wipe Command, Unmanage Mobile Devices, View MDM command information in Jamf Pro API, Delete Computers, Delete User, Delete Static Computer Groups, Delete Smart Computer Groups, Read API Roles, Create API Roles, Delete API Roles, Read API Integrations |

The lock and mobile UpdateInventory privileges (Send Computer/Mobile Device Remote Lock Command, Send Inventory Requests to Mobile Devices) appear under **Jamf Pro Server Actions** and are not named in Jamf's published API spec, so confirm the exact names in the role editor. If a call fails with HTTP 403, the error names the endpoint. Add the missing privilege to the role.

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `JAMF_BASE_URL` | none | `https://<org>.jamfcloud.com` or your on-prem `https://` URL. Placeholders, `http://`, embedded credentials, query strings, and private/loopback/link-local literal addresses are rejected. |
| `JAMF_CLIENT_ID` / `JAMF_CLIENT_SECRET` | none | API Client credentials (stdio, or HTTP with `AUTH_MODE=env`). |
| `JAMF_TOOL_TIERS` | `read,write` | Tiers to expose. Unknown values stop startup. |
| `MCP_TRANSPORT` | `stdio` | `stdio` or `http`. |
| `AUTH_MODE` | `env` | `gateway` takes credentials only from `X-Jamf-*` headers and never falls back to the environment. Trimmed and case-insensitive. Once the HTTP server starts in gateway mode the process is locked to it, and an unparseable value at request time is treated as gateway. The image sets `gateway`. |
| `CONDUIT_S2S_SECRET` | none | Required for HTTP. At least 32 characters; placeholders and repeated patterns are refused. |
| `MCP_HTTP_HOST` / `MCP_HTTP_PORT` | `127.0.0.1` / `8080` | Bind address. The image uses `0.0.0.0`. |
| `MCP_ALLOWED_HOSTS` | unset | Optional comma-separated Host-header allowlist for `/mcp`. |
| `MCP_ALLOW_INSECURE_DEV` | unset | `1` allows HTTP without an S2S secret, loopback only. Local development only. |
| `JAMF_ALLOW_PRIVATE_BASE_URL` | unset | `1` allows `http://` and private hosts for on-prem labs and mocks. Ignored in gateway mode. |
| `JAMF_REQUEST_TIMEOUT_MS` | `30000` | Per-request timeout. |
| `JAMF_MAX_RESPONSE_CHARS` | `60000` | Output cap per tool call (applied after redaction). |
| `JAMF_MAX_UPSTREAM_BYTES` | `16777216` | Cap on any Jamf response body, enforced while streaming, before parsing or redaction (max 128 MiB). Token responses are capped at 64 KiB and error bodies at 64 KiB. |
| `JAMF_TOKEN_CACHE_MAX` | `256` | LRU cap on cached tokens. |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error`. Logs go to stderr and never include credentials or tool arguments. |

See [`.env.example`](.env.example).

## Running

### stdio (Claude Desktop, Cursor, local)

```bash
npm ci && npm run build
JAMF_BASE_URL=https://<your-org>.jamfcloud.com \
JAMF_CLIENT_ID=... JAMF_CLIENT_SECRET=... \
node dist/index.js
```

```json
{
  "mcpServers": {
    "jamf": {
      "command": "node",
      "args": ["/path/to/jamf-mcp/dist/index.js"],
      "env": {
        "JAMF_BASE_URL": "https://<your-org>.jamfcloud.com",
        "JAMF_CLIENT_ID": "<client id>",
        "JAMF_CLIENT_SECRET": "<client secret>"
      }
    }
  }
}
```

### Container / Conduit gateway

```bash
export CONDUIT_S2S_SECRET="$(openssl rand -hex 32)"
docker compose up --build
```

In gateway mode every `POST /mcp` must carry a valid `X-Gateway-S2S` HMAC header and all three credential headers:

| Header | Conduit credential field |
| --- | --- |
| `X-Jamf-Base-Url` | `baseUrl` |
| `X-Jamf-Client-Id` | `clientId` |
| `X-Jamf-Client-Secret` | `clientSecret` |
| `X-Conduit-Tool-Tiers` (optional) | per-tenant tier narrowing; see [Tool tiers](#tool-tiers) |

Suggested Conduit catalog settings: `headerMapping` as above, `baseUrlField: "baseUrl"`, and `rejectIfUnsafeBaseUrl` in `validate()`. The sidecar validates the base URL again on every request and returns 400 for unsafe or placeholder values.

`GET /health` is unauthenticated liveness only and reads no credentials.

## Security notes

- **Fail-closed HTTP startup.** The server exits without a strong S2S secret. With `AUTH_MODE=env` it also exits on missing or placeholder `JAMF_*` values. In stdio, the same problems surface as `isError` tool results.
- **Request-scoped credentials.** Gateway credentials live in an `AsyncLocalStorage` context for one stateless request. Nothing is written to `process.env`.
- **Token cache.** Keys are HMAC-SHA256 over base URL, client ID, and client secret, using a per-process random key. A wrong secret can never reuse another caller's token. The cache is LRU-capped, and concurrent exchanges for the same credentials are de-duplicated.
- **Input handling.** Only arguments declared in a tool's schema reach its handler. Ids must be numeric. Every path parameter rejects `.`, `..`, `/`, `\` and encoded separators. Sort and filter inputs are length- and shape-checked.
- **Egress (SSRF).** Every outbound call (OAuth token exchange and every API call) goes through one pinned transport. Each new connection resolves the hostname itself, rejects the whole DNS answer if any address is loopback, RFC 1918, CGNAT, link-local or cloud metadata (169.254.169.254, fd00:ec2::254), unique-local, multicast, documentation, or reserved space (including IPv4 embedded in IPv4-mapped, NAT64, and 6to4 IPv6), and connects the socket to exactly the address it validated. A DNS rebind between the token call and later API calls is refused at connect time. Literal private IPs are refused before any socket opens. `JAMF_ALLOW_PRIVATE_BASE_URL` is ignored in gateway mode at this layer too.
- **Transport limits.** Request bodies are capped at 1 MiB, upstream response bodies at `JAMF_MAX_UPSTREAM_BYTES`. Optional Host allowlist. Redirects from Jamf are never followed, so credentials cannot be bounced to another host. When the MCP client cancels a tool call or disconnects, the in-flight Jamf API call is aborted.
- **Output hygiene.** Responses are redacted before they are truncated: secret-named fields, recovery-key patterns, bearer tokens, JWTs, Classic XML secret elements, and the caller's own client secret.

## Development

```bash
npm ci
npm run lint        # eslint + destructive-tool warning lint
npm run typecheck
npm test            # vitest (mocked Jamf)
npm run build
npm run smoke:stdio # spawns dist/index.js against a local mock Jamf
```

CI runs the fleet reusable workflows (`wyre-technology/.github` mcp-server-ci and mcp-assert) plus gitleaks. Releases go through `WYRE-AI/reusable-workflows` to `ghcr.io/wyre-ai/jamf-mcp`.

## Acknowledgements

The tool surface was informed by [Jamf-Concepts/mcp-hub](https://github.com/Jamf-Concepts/mcp-hub) (MIT). No code was copied; this is an independent TypeScript implementation against the Jamf Pro API 11.33 and Classic API 11.32 references.

## Verifying the image

Release images on `ghcr.io/wyre-ai/jamf-mcp` are signed with
[cosign](https://docs.sigstore.dev/cosign/overview/) keyless signing (Sigstore,
GitHub OIDC) by the shared
[release workflow](https://github.com/WYRE-AI/reusable-workflows#verifying-the-image).
Releases published before signing was turned on are not signed.

**cosign v3 or later is required.** Images are signed with cosign v3, which uses
the new Sigstore bundle format; cosign v2 does not find the signature.

Resolve the tag to a digest, then verify the digest:

```bash
IMAGE=ghcr.io/wyre-ai/jamf-mcp
DIGEST=$(docker buildx imagetools inspect "$IMAGE:latest" --format '{{json .Manifest.Digest}}' | tr -d '"')

cosign verify "$IMAGE@$DIGEST" \
  --certificate-identity-regexp '^https://github\.com/WYRE-AI/reusable-workflows/\.github/workflows/mcp-server-release\.yml@.+$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository WYRE-AI/jamf-mcp \
  --certificate-github-workflow-ref refs/heads/main \
  --certificate-github-workflow-trigger push
```

Deploy by the `@sha256:...` digest, not a tag. Each release's workflow summary
prints the digest and this command with the values filled in.

## License

[Apache-2.0](LICENSE)
