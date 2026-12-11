<div align="center">
  <a href="https://fetchfrog.ziola.dev">
    <img src=".github/fetchfrog-banner.png" alt="Checking It Twice: A Fetch Frog Story — Watch the demo" width="100%" />
  </a>
</div>

# Fetch Frog Adapter

*Everything was approved. The audit has just begun.*

Nick approved a snow globe, a puzzle and a hot cocoa mug for Payton in Jira. The file on the North Pole’s SFTP server had all three.

It also had a pony.

**[▶ Watch the demo - Checking It Twice: A Fetch Frog Story (2:58)](https://youtu.be/cFyxgpWAT-c)**

## Checking It Twice

We built Fetch Frog for **Atlassian Codegeist 2026** to answer a question that comes up well beyond the North Pole: **Does the file on the server match what someone approved?**

This repository contains the **adapter**, the part of Fetch Frog that reads the file. The Forge app handles approvals and verification separately.

| Who | What they do |
| --- | --- |
| Jira | Holds the approved list and its SHA-256 fingerprint. |
| Fetch Frog Adapter | Reads the file from the server and calculates a fingerprint from the bytes it receives. |
| Forge | Compares the fingerprints and reports a match, a mismatch or an unverified result. |
| Rovo — North Pole Auditor | Audits approved lists across Jira and summarizes discrepancies. |
| Fetch Frog MCP (`rovo:mcp`) | Exposes the same read-only audit action to authorized external MCP clients. |

In the demo, the approved list was **34 bytes**. The adapter read **40 bytes**. The fingerprints differed. Forge then compared the contents and identified the extra gift.

The adapter never receives the approved fingerprint. It couldn’t tell you whether Nick authorized the pony.

We tested the audit through both Rovo and Claude, with Claude connecting externally through Atlassian MCP. Both returned four matches, one mismatch and one unauthorized pony.

## What the adapter returns

The adapter accepts authenticated HTTPS requests and reads files from a configured SFTP server or explicitly allowed HTTPS hosts. It has no Jira dependency. A team checking a supplier deliverable or a release artifact can use the same adapter and keep its own approval records.

For example, a consumer sends `POST /api/observe` with a bearer token and a JSON body:

```json
{
  "uri": "sftp://sftp.example.com/deliverables/report.csv"
}
```

The [observation contract](src/contract.ts) distinguishes two outcomes:

- **`observed`** — the adapter reports the source, SHA-256 fingerprint, byte count and observation time.
- **`unable_to_read`** — the adapter reports why the read failed and returns a null fingerprint.

**Check the observation status even when the HTTP response is `200`.** A failed read tells you nothing about whether the file matches.

File contents stay out of the response by default. For small, permitted SFTP files, a caller can request UTF-8 text with `include_text: true`. The text comes from the same bytes the adapter hashed. That’s how Forge can explain a mismatch without fetching the file again.

## Trust and limits

The adapter uses read-only SFTP operations, pins the server’s host key and authenticates with a key. It reads to the end of the file and checks the byte count against the size reported at open. This is a point-in-time observation. It cannot guarantee a consistent snapshot during a concurrent write or establish who changed a file or when.

Each deployment supports one SFTP server. Enforce directory isolation on that server: the optional text restriction checks the requested path. For HTTPS, allow only trusted hostnames. The adapter checks hostnames rather than resolved IP addresses and hashes the response body it receives. The caller must decide whether that body represents the complete artifact.

## Run the checks

With Node.js 20 or later:

```sh
git clone https://github.com/zioladev/fetchfrog-adapter.git
cd fetchfrog-adapter
npm ci
npm run check
```

The checks cover TypeScript, Vitest tests with simulated HTTPS responses and an in-process SFTP server, and a smoke test of the compiled code.

For deployment, start with [`.env.example`](.env.example) and [the configuration checks](src/config.ts). Store tokens and private keys as deployment secrets.

---

[Apache License 2.0](LICENSE) · © 2026 [Ziola LLC](https://ziola.dev)

*Observe independently. Verify where authority belongs.*
