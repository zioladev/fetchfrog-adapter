<div align="center">
  <img src=".github/fetchfrog-banner.png" alt="Checking It Twice: A Fetch Frog Story" width="100%" />
</div>

# Fetch Frog Adapter

Modern platforms don't always speak the same language as the infrastructure they depend on.

Fetch Frog Adapter bridges HTTPS and SFTP, retrieving externally hosted artifacts and returning byte-level evidence of what was observed.

Its responsibility is deliberately narrow: retrieve the file, calculate its fingerprint, and report the observation. The authority to determine whether that file is correct remains with the consuming system.

**Observation without judgment.**

## Why it exists

Approvals, delivery records and actual files don't always reside within the same system. A platform may hold the approved version of an artifact without having direct access to the infrastructure where that artifact was delivered.

Fetch Frog Adapter gives HTTPS-based consumers a way to observe files hosted outside their native environment without requiring changes to the underlying file transfer infrastructure.

Potential applications include:

- Supplier and customer deliverable verification
- Release artifact validation
- Operational file auditing
- Cross-platform approval and delivery workflows
- Evidence retrieval for AI agents

The adapter does not need to understand the workflow, the approved content or the business rules governing the artifact.

It only needs to observe it.

## Architecture

```text
Consuming platform
       │
       │ HTTPS · Authenticated request
       ▼
Fetch Frog Adapter
       │
       │ HTTPS or SFTP · Read
       ▼
External artifact
       │
       │ Retrieved bytes
       ▼
Fetch Frog Adapter
       │
       │ Structured observation
       ▼
Consuming platform
```

The adapter returns evidence through a versioned JSON contract. The consuming platform retains responsibility for interpreting that evidence against its own authoritative records.

There is no expected hash, comparison logic, match flag or verdict in the adapter.

## Capabilities

- Retrieve artifacts from explicitly allowlisted HTTPS hosts.
- Read files from a configured SFTP server using pinned host identity and key-only authentication.
- Calculate SHA-256 fingerprints directly from retrieved bytes.
- Report byte counts, artifact identity and observation timestamps.
- Return structured failure reasons when an observation cannot be completed.
- Optionally return the losslessly decoded UTF-8 content of small, permitted SFTP files.

Both retrieval protocols use the same observation contract, allowing consumers to work with a consistent evidence structure regardless of the underlying protocol.

## Design principles

### Separate observation from authority

The system retrieving an artifact does not need to know what constitutes an acceptable artifact. Keeping observation independent of comparison allows the same adapter to serve different consumers and verification workflows.

### Derive evidence from bytes

SHA-256 fingerprints and byte counts are calculated from the bytes actually received, not from server-provided checksums, ETags or declared file sizes.

### Do not manufacture certainty

Failed, interrupted or oversized reads do not produce successful observations or usable fingerprints.

For SFTP, the adapter requires a complete read through EOF and checks the received byte count against the file size reported when it was opened.

An inability to observe an artifact is not evidence of a match or a mismatch.

### Minimize exposure

File content is not returned by default. Optional text retrieval requires both an explicit request from the consumer and a directory permitted by the deployment configuration.

## API

The adapter exposes a single authenticated HTTPS endpoint:

```http
POST /api/observe
Authorization: Bearer <token>
Content-Type: application/json
```

### SFTP observation

```bash
curl -sS https://your-adapter.vercel.app/api/observe \
  -H "Authorization: Bearer $FETCHFROG_ADAPTER_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"uri":"sftp://sftp.example.com/deliverables/report.csv"}'
```

### HTTPS observation

```bash
curl -sS https://your-adapter.vercel.app/api/observe \
  -H "Authorization: Bearer $FETCHFROG_ADAPTER_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"uri":"https://assets.example.com/report.csv"}'
```

The requested destination must be permitted by the adapter's configuration.

## Observation contract

**Contract:** `fetchfrog.observation/v1`

A successful observation returns:

```json
{
  "contract": "fetchfrog.observation/v1",
  "status": "observed",
  "reason": null,
  "reason_detail": null,
  "artifact_uri": "sftp://sftp.example.com/deliverables/example.txt",
  "resolved_uri": "sftp://sftp.example.com/deliverables/example.txt",
  "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  "byte_count": 3,
  "observed_size": null,
  "size_basis": null,
  "observed_at": "2026-12-08T12:00:00.000Z"
}
```

Illustrative response for a file containing exactly the three bytes `abc`.

| Field | Description |
| --- | --- |
| `contract` | Versioned observation contract identifier |
| `status` | `observed` or `unable_to_read` |
| `reason` | Machine-readable failure reason |
| `reason_detail` | Human-readable diagnostic information; not intended for programmatic parsing |
| `artifact_uri` | Requested artifact identity |
| `resolved_uri` | Resolved source of the retrieved bytes |
| `sha256` | SHA-256 fingerprint of the received bytes |
| `byte_count` | Number of bytes hashed |
| `observed_size` | Size information when an artifact exceeds the configured limit |
| `size_basis` | Whether oversized-file information is declared or measured as a lower bound |
| `observed_at` | UTC timestamp when the observation completed or failed |

All base fields are present in every observation. Fields that do not apply are returned as `null`.

The TypeScript contract is defined in [`src/contract.ts`](src/contract.ts).

### Failed observations

A failed observation returns `status: unable_to_read`, a structured reason and a null fingerprint.

Supported failure reasons include:

| Category | Reason codes |
| --- | --- |
| Request restrictions | `invalid_uri`, `scheme_not_allowed`, `host_not_allowed` |
| Redirect restrictions | `redirect_not_allowed`, `too_many_redirects` |
| Remote access | `upstream_http_error`, `file_not_found`, `auth_failed` |
| Server identity | `host_key_mismatch` |
| Read integrity | `incomplete_read`, `oversized`, `timeout`, `fetch_failed` |

When an artifact exceeds the size limit, `size_basis` distinguishes between a size declared by the source and a lower bound established from bytes actually received.

### HTTP status codes

| HTTP status | Meaning |
| --- | --- |
| `200` | An observation was returned, including unsuccessful observations |
| `400` | Invalid request body |
| `401` | Missing or invalid authorization |
| `405` | Unsupported request method |
| `500` | Adapter configuration error |

Consumers must inspect the observation's `status` field rather than treating HTTP 200 as evidence of a successful read.

## Optional text retrieval

Some consumers need to explain a discrepancy after determining that two fingerprints differ.

For these workflows, an observation request can include:

```json
{
  "uri": "sftp://sftp.example.com/deliverables/report.txt",
  "include_text": true
}
```

Text is returned only when:

- The consumer explicitly requests it.
- The file is retrieved through SFTP from a permitted directory.
- The file is no larger than 8,000 bytes.
- The content is valid UTF-8 without unsupported control characters.

The returned text is derived from the same bytes used to calculate the fingerprint. A second retrieval is not performed.

When requested, the response includes `text` and `text_omitted`. If text cannot be returned, `text_omitted` explains why: `not_observed`, `not_allowed`, `too_large` or `not_text`.

Text availability does not affect the success of an otherwise valid observation.

Comparison and interpretation remain the responsibility of the consumer.

## Security

The adapter is designed as a restricted observer, not a general-purpose proxy.

### Request and network boundaries

- Bearer-token authentication.
- Explicit destination configuration.
- HTTPS redirect validation at every hop, with a maximum of five redirects.
- Configurable artifact size and whole-read timeout limits.
- Fail-closed behavior when required configuration is missing.

### SFTP boundaries

- One configured SFTP host and port per deployment.
- Public-address validation of resolved destinations.
- Connection to the exact validated address.
- Pinned ED25519 host-key verification before authentication.
- Key-only authentication, without password fallback.
- Read-only file operations.

The adapter does not write to the artifact server. Deployers should also enforce least-privilege access at the server level.

### Operational considerations

- Use a dedicated, minimally privileged SFTP account.
- Store private keys and adapter tokens as deployment secrets.
- Obtain the server's host-key fingerprint through a trusted administrative channel.
- Restrict optional text retrieval to directories containing files that authorized callers may access.
- Enforce directory isolation on the SFTP server itself; the adapter's text-directory restriction is based on the requested path.
- Treat observation responses as potentially sensitive. Artifact URIs may contain signed URL parameters.

## Configuration

See [`.env.example`](.env.example) for the environment variable template.

### General configuration

| Variable | Description |
| --- | --- |
| `FETCHFROG_ADAPTER_TOKEN` | Required bearer token, minimum 16 characters |
| `FETCHFROG_ALLOWED_HOSTS` | Required comma-separated HTTPS host allowlist; exact hostnames, no wildcards |
| `FETCHFROG_MAX_BYTES` | Maximum artifact size; defaults to 10,000,000 bytes |
| `FETCHFROG_FETCH_TIMEOUT_MS` | Whole-read timeout; defaults to 10,000 ms |

Generate a deployment token:

```bash
openssl rand -hex 32
```

### SFTP configuration

| Variable | Description |
| --- | --- |
| `FETCHFROG_SFTP_HOST` | Configured SFTP hostname or IP |
| `FETCHFROG_SFTP_PORT` | Defaults to 22 |
| `FETCHFROG_SFTP_USER` | Dedicated SFTP username |
| `FETCHFROG_SFTP_HOST_KEY_SHA256` | Trusted ED25519 host-key fingerprint |
| `FETCHFROG_SFTP_PRIVATE_KEY_B64` | Base64-encoded, unencrypted OpenSSH ED25519 private key |
| `FETCHFROG_SFTP_TEXT_DIRS` | Optional comma-separated directories permitted for text retrieval |

The host, username, fingerprint and private key are required when enabling SFTP.

To disable SFTP, leave its configuration unset. Partial required configuration is rejected.

The host-key fingerprint can be obtained from the server by an authorized administrator:

```bash
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

Never commit private keys or actual deployment tokens.

## Deployment

Built with TypeScript, Node.js and `ssh2`, the adapter is designed for deployment as a Vercel Node.js function.

Requirements:

- Node.js 20 or later
- Vercel deployment
- Network access to the configured artifact host
- An accessible, appropriately secured SFTP server when using SFTP

To deploy:

1. Import this repository into Vercel.
2. Use no framework preset or custom build/output configuration.
3. Configure the required environment variables.
4. Deploy the project.
5. Call the `/api/observe` endpoint from an authenticated consumer.

The included `vercel.json` configures a 30-second function duration. Keep the configured observation timeout below the deployment's function duration limit.

## Development and testing

```bash
git clone https://github.com/zioladev/fetchfrog-adapter.git
cd fetchfrog-adapter
npm ci
npm run check
```

The combined check runs:

- TypeScript type checking
- Automated tests using Vitest
- A compiled-code Node.js ESM smoke test

The test suite includes HTTPS response simulations and an in-process SFTP server, covering observation behavior, authentication, host identity, failure handling, configuration and optional text retrieval.

The ESM smoke test helps catch runtime module compatibility issues that may not appear during ordinary test execution.

## Repository structure

```text
api/
  observe.ts       Authenticated observation endpoint

src/
  observe.ts       HTTPS retrieval and protocol routing
  sftp.ts          SFTP retrieval and host verification
  contract.ts      Versioned observation types
  config.ts        Environment configuration
  auth.ts          Bearer-token authentication
  net-guard.ts     SFTP destination validation
  text.ts          Optional lossless text retrieval

test/              Automated tests
scripts/           Runtime smoke check
```

## Current scope and limitations

The adapter is intentionally limited in scope.

- It provides point-in-time observations, not continuous monitoring.
- Each SFTP deployment supports one configured server.
- It does not provide an atomic snapshot of a file being concurrently modified.
- HTTPS fingerprints describe the received response body; consumers must determine whether that response represents the intended complete artifact.
- HTTPS destination validation currently relies on an exact hostname allowlist rather than resolved-IP validation. Only configure trusted HTTPS hosts.
- The adapter does not determine correctness, retain approval authority or perform remediation.

These boundaries keep observation separate from the business decisions that depend on it.

## In practice: Checking It Twice

Fetch Frog Adapter was developed as part of **Checking It Twice**, a project for Atlassian Codegeist 2026.

The application connects Jira's approval records with files hosted on an external SFTP server. Atlassian Forge compares the approved fingerprint with the adapter's observation, while Jira, Rovo and Atlassian MCP provide human and agent-facing access to the resulting verification capability.

The adapter remains independent of Atlassian and contains no Jira-specific approval or verification logic.

The North Pole is the demonstration environment. The interoperability problem is not fictional.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).

Copyright 2026 Ziola LLC.

---

Built by [Ziola](https://ziola.dev).

*Observe independently. Verify where authority belongs.*
