# ByteSift

**Zero-upload, in-browser static inspector for mobile packages and extension artifacts, with cryptographically signed security reports on Nostr.**

ByteSift lets anyone drag an APK, XAPK/APKS split bundle, AAB, IPA, browser extension (CRX/XPI/ZIP), `AndroidManifest.xml`, or `classes.dex` into the browser and get an instant security and metadata dashboard: permissions and privacy keys, network endpoints, components, embedded secrets, and risk findings. **No file ever leaves the machine** — all unpacking, binary AXML decoding, and bytecode scanning run locally in browser memory. Reports can then be published to Nostr as signed `kind 35100` events, optionally protected by NIP-13 proof-of-work, and re-verified by anyone through a permalink.

Production instance: [**https://bytesift.nostrwat.ch/**](https://bytesift.nostrwat.ch/)

---

## Table of Contents

1. [Why ByteSift](#why-bytesift)
2. [Features](#features)
3. [Architecture](#architecture)
4. [Repository Layout](#repository-layout)
5. [The Report Schema](#the-report-schema)
6. [Nostr Integration](#nostr-integration)
7. [Security Model](#security-model)
8. [Configuration Reference](#configuration-reference)
9. [Installation & Deployment](#installation--deployment)
10. [Extending ByteSift](#extending-bytesift)
11. [Privacy & Threat Model](#privacy--threat-model)
12. [License & Third-Party Components](#license--third-party-components)

---

## Why ByteSift

Existing package analyzers such as VirusTotal and AppSweep generally require uploading the artifact to a third-party server. For malware analysts, enterprise security reviewers, and privacy-conscious users, that can be a non-starter: the sample may be confidential, or uploading it may reveal that someone is investigating monitored infrastructure.

ByteSift inverts that model:

- **Analysis is local.** The browser reads the file into an `ArrayBuffer`; ZIP parsing with JSZip, binary Android XML (AXML) decoding, Mach-O string scanning, and DEX string extraction all happen client-side.
- **Sharing is verifiable.** Instead of relying on a hosted database of results, reports are published as Schnorr-signed Nostr events of kind `35100`, addressed by the file’s SHA-256. Anyone opening `https://bytesift.nostrwat.ch/<sha256>` can retrieve events from public relays and verify the event ID and signature in the browser before displaying report content.
- **Trust is transparent.** Anyone can publish a report for any hash. Operator-curated trusted authors are surfaced first, but every report displays its author’s `npub`, allowing readers to judge sources independently.

ByteSift treats Nostr as a verifiable transport and attribution layer—not as a single source of truth. A signed report proves who published a claim and when; ByteSift’s local analyzer and the user’s own file help determine whether that claim can be reproduced.

---

## Features

### Analyzer (100% client-side)

| Capability | Detail |
|---|---|
| Android packages | `.apk`, `.xapk`/`.apks` split bundles, and `.aab` app bundles; parses binary UTF-8/UTF-16LE AXML string pools and extracts permissions, components, and services |
| iOS packages | `.ipa`; extracts `NS*UsageDescription` privacy keys and Mach-O binary strings |
| Browser extensions | `.crx`, `.xpi`, and `.zip`; audits `manifest.json`, including permissions and host rules |
| Raw artifacts | `AndroidManifest.xml` and `classes.dex` can be analyzed directly |
| Endpoint extraction | Chunked, non-blocking scanner detects `http(s)://`, `ws(s)://`, and IPv4 endpoints with schema/noise filtering |
| Secrets scanning | Detects embedded secrets and API-key-like strings within binary strings, with provenance sources |
| Risk findings | High-risk permission flagging, tracker detection, crypto usage, native libraries, and deep-link audit findings |
| Dashboard | Tabbed UI with Tailwind CSS and a dark theme: summary metrics, filterable tables, copyable endpoints, and JSON export |
| Live hash lookup | Once the SHA-256 is computed, file-drop mode queries relays in parallel and surfaces already-published reports for the same file, prioritizing trusted authors |

### Publishing (“Publish to Nostr”)

- One-click flow: validate report → select signer → build event → optional NIP-13 proof-of-work → sign → verify → broadcast → per-relay status and share links.
- **Pluggable signers:** NIP-07 browser extensions are supported today, including Alby, nos2x, and Flamingo. NIP-46 bunkers and local-key signers can be registered through the signer interface.
- **NIP-13 proof-of-work:** mined in parallel Web Workers; default difficulty is 16, with up to four workers.
- **NIP-65 relay discovery:** after signing, ByteSift reads the author’s signature-verified kind `10002` relay-list event and adds up to five of the author’s own write relays to the publication set.
- **Size discipline:** reports are slimmed before publication. Bulky telemetry, raw strings, scanned-file lists, and derivable fields are removed or capped so the event remains below the 64 KB Nostr event-size envelope; event content is capped at 56 KB. The full dataset remains local.
- **Explicit confirmation:** the dialog displays the exact SHA-256 and exactly what will become public before anything is signed or sent.
- **Per-relay feedback:** ByteSift tracks relay acceptance, supports retries for failed relays, and provides sharing through a permalink or NIP-19 `naddr`.

### Verification and viewing

- Permalink mode: `/<sha256>` retrieves `kind 35100` events with `#d = <sha256>` from configured relays.
- Every event is verified in the browser: event-ID recomputation, Schnorr signature verification through `verify.js`, `d`/`x` tag consistency, and basic schema validation.
- The newest report from each author is retained. Trusted authors, configured in PHP through `window.BYTESIFT_TRUSTED_AUTHORS`, are prioritized and rendered first, with comparison against other published reports.
- **Fails closed:** if the verifier module cannot be loaded, relay-sourced data is never displayed.
- Relay-sourced content is size-clamped—content is limited to 512 K characters and lists to 5,000 items—and HTML-escaped at render time.

---

## Architecture

```mermaid
flowchart LR
    subgraph Browser ["Browser (100% local)"]
        UI[index.php UI + js.js analyzer core] --> HASH[hash-wasm SHA-256<br/>sha256.umd.min.js]
        HASH --> EVT[bytesift:file-hashed event]
        UI --> VIEW[view.js<br/>lookup + hydrate]
        UI --> PUB[publish.js<br/>one-click publish]
        PUB --> PW[pw.js workers<br/>NIP-13 PoW]
        PUB --> SIG[NIP-07 signer extension]
        PUB --> RELAY[relay.js<br/>NIP-01 broadcast / query]
        VIEW --> RELAY
        RELAY --> VER[verify.js<br/>noble: Schnorr verify]
    end
    RELAY -- wss --> R[(Nostr relays<br/>damus · nos.lol · primal<br/>nostr.band · nostr.mom)]
    VIEW --> PHP[index.php /&lt;sha256&gt;<br/>canonical page + trusted authors]
```

Data flow:

1. **Analyze** — `index.php` renders the drop zone and dashboard shell; the analyzer core (`js.js`) unzips and scans the artifact locally, producing a report object keyed by the file’s SHA-256. The hash is computed with hash-wasm.
2. **Lookup in parallel** — once `bytesift:file-hashed` fires, `view.js` queries relays for existing `kind 35100` reports for that hash and renders them, trusted-first, while local analysis continues.
3. **Publish optionally** — `publish.js` validates, slims, and caps the report; confirms with the user; obtains a signature; mines proof-of-work; broadcasts through `relay.js`; and displays per-relay status plus share links.
4. **View** — anyone opening the permalink receives the PHP shell; `view.js` retrieves events from relays, verifies signatures client-side, and hydrates the same dashboard.

---

## Repository Layout

```text
bytesift/
├── index.php              # PHP page shell: meta/SEO, drop zone, dashboard, trusted-authors config
├── js/
│   ├── js.js              # Analyzer core: ZIP unpacking, AXML/DEX/Mach-O scanning, report build, state, rendering
│   ├── publish.js         # Publish to Nostr: validation, slimming, signers, PoW orchestration, broadcast, share links
│   ├── view.js            # Report lookup by SHA-256: relay query, signature verification, dashboard hydration
│   ├── verify.js          # @noble/curves + @noble/hashes bundle: Schnorr signature and event-ID verification (ES module)
│   ├── sha256.umd.min.js  # hash-wasm (MIT): WASM SHA-256 used for fast file hashing
│   ├── marked.min.js      # marked (MIT): Markdown rendering for report notes and annotations
│   ├── pw.js              # NIP-13 proof-of-work Web Worker
│   └── relay.js           # NIP-01 relay client: broadcast ("EVENT") and query ("REQ") with timeouts
├── css/styles.css         # App stylesheet (Tailwind via CDN plus custom rules)
├── images/logo/1/logo_24.webp
├── spec/                  # Optional: NIP-D0 specification, schema, and examples
└── README.md
```

> **Note:** `pw.js`, `relay.js`, and `js.js` are resolved relative to the loading script’s URL and are referenced from the headers of `publish.js` and `view.js`. Keep the `js/` directory layout intact.

---

## The Report Schema

The analyzer produces a JSON report object. The published event’s `content` is that JSON, serialized as a string.

| Field | Type | Description |
|---|---|---|
| `sha256` | string | 64 lowercase hexadecimal characters; mandatory. Also serves as the Nostr `d` identifier |
| `sha1`, `md5` | string | Optional; must be valid hexadecimal or they are removed before publication |
| `size` | number | File size in bytes; mandatory and must be at least 0 |
| `mimeType` | string | Optional; emitted as the `m` tag |
| `verdict` | string | Analyzer verdict, such as `clean`, `suspicious`, or `unknown`; emitted as the `verdict` tag |
| `permissions` | array | `{ name, risk, category? }`; category is re-derived by the viewer when it is the default |
| `endpoints` | array | `{ value, type? }`; HTTP(S), WebSocket(S), and IPv4 endpoints; type is re-derived when derivable |
| `components` | array | Manifest components and services |
| `secrets` | array | Detected secrets with provenance `sources`; only the first source is published |
| `backendServices` | array | Detected backend and service endpoints |
| `audit` | object | Sub-report containing `components`, `deepLinks`, `trackers`, `crypto`, `findings`, and `native.libs` |
| `summary` | object | Aggregate counters; totals remain accurate even after list capping |
| `truncated`, `truncatedLists` | boolean / map | Set by the publisher when lists were capped |

Publish-time transformations (`slimReport` and `fitReportToLimit`):

- **Always stripped:** `rawStrings`, `strings`, `scannedInternalFiles`, `scannedFileList`, `noiseEndpoints`, and `schemaNoiseEndpoints`.
- **Derivable fields removed** so the viewer can reconstruct them, reducing event size without losing displayed information.
- **Per-list caps** are applied according to the configuration reference. Endpoints are ranked raw IP, WebSocket, cleartext HTTP, and HTTPS first, then capped.
- **Safety net:** if content still exceeds 56 KB, the largest list is repeatedly halved until it fits. Publication aborts if it never does.

---

## Nostr Integration

### Event format (kind 35100)

ByteSift uses an addressable custom event in the `30000–39999` range:

```json
{
  "kind": 35100,
  "pubkey": "<64-hex author pubkey>",
  "created_at": 1735500000,
  "tags": [
    ["d", "<sha256>"],
    ["x", "<sha256>"],
    ["verdict", "suspicious"],
    ["m", "application/vnd.android.package-archive"],
    ["size", "4821740"],
    ["alt", "ByteSift security analysis report for SHA-256 <sha256>: suspicious"]
  ],
  "content": "<slimmed report JSON, ≤ 56 KB>"
}
```

- Both `d` and `x` carry the SHA-256; the viewer requires them to match the requested URL hash.
- **NIP-13 proof-of-work:** the default target is 16 leading zero bits. Set `0` to disable it. Difficulty 20 may take seconds; difficulty 24 or higher can become slow. Mining uses up to four parallel workers, displays progress, and can be cancelled.
- **NIP-19 `naddr`** is generated locally using the dependency-free Bech32 implementation in `publish.js`, which also provides `npubEncode` and `npubDecode`.

### Relay handling

- Default write/read relays: `wss://relay.damus.io`, `wss://nos.lol`, `wss://relay.primal.net`, `wss://relay.nostr.band`, and `wss://nostr.mom`.
- **NIP-65 discovery:** the signer’s kind `10002` event is fetched and signature-verified. Up to five of the author’s own write relays are added to the publication set.
- Per-relay connect and broadcast timeout: 7 seconds. Relay-discovery timeout: 3 seconds.
- Acceptance by some relays is explicitly **not** presented as a guarantee of global availability.
- Failed relays can be retried from the publish panel.

---

## Security Model

- **No upload path.** There is no server-side file handling; `index.php` only renders the page and caches assets using `filemtime` versioning.
- **Verify before display.** Every relay-sourced event is checked for a valid event ID, valid Schnorr signature using secp256k1/BIP-340 through `verify.js`, matching `d`/`x` tags, and basic schema sanity. Unsigned or unverified data is never rendered. If `verify.js` fails to load, lookup fails closed.
- **Untrusted rendering.** Relay content is size-clamped to 512 K characters of content and 5,000 items per list. Every rendered value is HTML-escaped. Analysis of attacker-supplied published reports is treated as a first-class concern.
- **Trusted authors, not censorship.** `$trustedAuthors` in `index.php` accepts hexadecimal pubkeys or `npub1…` identifiers, in priority order. It only reorders results; all verified reports remain visible with author attribution.
- **Publishing is explicit.** A confirmation dialog lists the SHA-256, verdict, and data that will become public before signing. Sensitive bulk fields are stripped client-side before any network call.
- **Proof-of-work is spam resistance, not truth.** NIP-13 raises the cost of mass publication but does not establish that a report is accurate.

---

## Configuration Reference

### `index.php`

| Setting | Default | Meaning |
|---|---|---|
| `$trustedAuthors` | `[]` | Ordered list of trusted publisher pubkeys, either 64-hex or `npub1…`; validated, de-duplicated, and injected as `window.BYTESIFT_TRUSTED_AUTHORS` |
| `?report=<hash>` or URL path | — | Accepts 32–128 hexadecimal characters, lowercases them as a SHA-256, and drives the canonical URL `https://bytesift.nostrwat.ch/<hash>` |

### `js/publish.js` (CONFIG block)

| Constant | Default | Meaning |
|---|---|---|
| `DEFAULT_RELAYS` | damus, nos.lol, primal, nostr.band, nostr.mom | Write and read relays |
| `TARGET_POW_DIFFICULTY` | `16` | NIP-13 leading zero bits; `0` disables proof-of-work |
| `RELAY_TIMEOUT_MS` | `7000` | Per-relay connect and `OK` wait timeout |
| `CONFIRM_BEFORE_PUBLISH` | `true` | Displays exactly what becomes public and requires a click |
| `DISCOVER_USER_RELAYS` | `true` | Adds the author’s NIP-65 write relays |
| `MAX_USER_RELAYS` | `5` | Cap on discovered user relays |
| `DISCOVERY_TIMEOUT_MS` | `3000` | NIP-65 lookup timeout |
| `REPORT_KIND` | `35100` | Addressable report kind |
| `PERMALINK_BASE` | `https://bytesift.nostrwat.ch/` | Share-link base |
| `MAX_CONTENT_BYTES` | `56 * 1024` | Content ceiling so the event remains below 64 KB |
| `LIST_CAPS` | See below | Per-list publication caps; dotted keys are supported |
| `STRIP_KEYS` | See report schema | Fields never published |
| `MAX_POW_WORKERS` | `4` | Parallel proof-of-work workers |

Default `LIST_CAPS`:

```js
{
  permissions: 300,
  endpoints: 200,
  components: 200,
  secrets: 100,
  backendServices: 50,
  "audit.components": 150,
  "audit.deepLinks": 100,
  "audit.trackers": 120,
  "audit.crypto": 40,
  "audit.findings": 80,
  "audit.native.libs": 100
}
```

### `js/view.js`

| Constant | Default |
|---|---|
| `QUERY_TIMEOUT_MS` | 7,000 ms per relay query |
| `MAX_CONTENT_CHARS` | 512 × 1024 |
| `MAX_ITEMS` | 5,000 per list |

### Globals exchanged between components

- `index.php` sets `window.BYTESIFT_REPORT` (requested SHA-256) and `window.BYTESIFT_TRUSTED_AUTHORS`.
- `publish.js` exposes `window.ByteSiftNostr`, including relays, `npubEncode`/`npubDecode`, and `registerSigner`.
- `js.js` emits `bytesift:file-hashed` when the SHA-256 is ready and `bytesift:published` after publication; `view.js` listens to both.

---

## Installation & Deployment

ByteSift is a static frontend with one PHP entry point. It has no database and performs no server-side analysis.

**Requirements:** any PHP 7 or PHP 8 web server. PHP is used only for templating, asset versioning, and the trusted-author list. HTTPS is strongly recommended because NIP-07 browser extensions generally require a secure context.

```bash
git clone [https://github.com/nocachy/bytesift.git](https://github.com/nocachy/bytesift.git)
cd bytesift

# Optional: configure trusted authors in index.php ($trustedAuthors)
php -S localhost:8080

# Open:
# http://localhost:8080
```

Routing: `/` serves the analyzer. `/<64-hex-sha256>` should rewrite to `index.php?report=<hash>` for permalink mode.

Runtime CDN dependencies:

- Tailwind CSS Play CDN
- JSZip 3.10.1
- Google Fonts: Inter and JetBrains Mono

To publish reports, install a NIP-07 browser extension such as AKA Profiles or nos2x.

---

## Extending ByteSift

- **Add a signer** — implement `{ id, label, missingMessage, isAvailable(), getPublicKey(), signEvent(template) }` and call `ByteSiftNostr.registerSigner(signer)`. NIP-46 bunkers and local-key signers can be added without changing the publish flow.
- **Adjust publication size policy** — edit `LIST_CAPS`, `STRIP_KEYS`, and `MAX_CONTENT_BYTES`. Capping is automatic and reported in the UI as “long lists trimmed; full data stays local.”
- **Add relays** — extend `DEFAULT_RELAYS`; user relays are added automatically through NIP-65.
- **Add analyzers** — extend the report object in `js.js`; unknown fields survive publication as long as they remain within the configured caps.
- **Mirror or self-host** — set `PERMALINK_BASE` and the canonical URL in `index.php` to your own domain.

---

## Privacy & Threat Model

- **What leaves the machine:** nothing during analysis. Only an explicit, confirmed publication sends data—and only the slimmed report JSON, such as hash, verdict, permissions, endpoints, and findings. The file, raw strings, and scanned-file list are never sent.
- **What the operator sees:** standard web-server logs of page visits. `/<sha256>` permalinks inherently reveal which hash a visitor looked up.
- **What relays see:** the signed event. It is public by design, tied to the author’s Nostr key, and optionally protected by NIP-13 proof-of-work.
- **Trust decisions remain with the reader:** trusted authors affect ordering only. Every report displays its signed author so users can weigh sources themselves.
- **Published reports are effectively permanent:** removing an event from one relay does not remove it from every relay, archive, or client.

---

## License & Third-Party Components

### ByteSift application code — GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)

ByteSift’s own application code is licensed under the **GNU Affero General Public License, version 3 or any later version** (`AGPL-3.0-or-later`).

This applies to ByteSift’s original code, including:

- `index.php`
- `js/js.js`
- `js/publish.js`
- `js/view.js`
- `js/pw.js`
- `js/relay.js`
- The Bech32 / NIP-19 implementation in `js/publish.js`
- `css/styles.css`
- Other original ByteSift source files, workers, parsers, and UI components

AGPL-3.0 is a free and open-source copyleft license. It is **not** a Business Source License (BSL), and it does **not** restrict production use to the original author.

Under AGPL-3.0-or-later, anyone may:

- Use ByteSift for any purpose, including commercial use.
- Copy, study, modify, and redistribute the software.
- Create and distribute derivative works.
- Self-host ByteSift or integrate it into their own products.

If someone modifies ByteSift and makes its functionality available to users over a network, AGPL-3.0 generally requires them to offer the corresponding source code of that modified version under AGPL-3.0-or-later.

The complete AGPL-3.0 license text must be included in the repository as `LICENSE`. The recommended source-file header is:

```text
ByteSift — local, zero-upload artifact analysis and Nostr reporting.
Copyright (C) 2026 ByteSift Contributors

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.
```

### Nostr NIP, report schema, and examples — CC0 1.0

To make the protocol independently implementable and suitable for a Nostr NIP proposal, the NIP specification, event/tag definitions, JSON report schema, and example reports are licensed separately under **CC0 1.0 (public domain dedication)**.

Recommended repository layout:

```text
spec/
├── LICENSE
├── nip-d0-artifact-analysis-reports.md
├── report-schema.json
└── examples/
    ├── apk-report.json
    ├── browser-extension-report.json
    └── npm-package-report.json
```

This allows other Nostr clients, relay operators, analyzer projects, and developers to implement the same event format without adopting AGPL or depending on ByteSift.

The NIP is implementation-neutral. ByteSift is a reference implementation, not the protocol itself.

### Commercial hosting and services

AGPL-3.0-or-later does not prevent commercial use. It preserves copyleft obligations for modified versions offered as a network service.

You may still offer commercial services around ByteSift, such as:

- Managed hosting
- Enterprise support
- Priority development
- Custom artifact parsers
- Private relay or report-hosting infrastructure
- SIEM, CI/CD, and policy integrations
- Professional security-analysis services

If you want future modules to remain proprietary, keep them outside the AGPL-licensed repository and license them separately. Do not mix proprietary code into the AGPL codebase without appropriate licensing arrangements.

### Embedded third-party components

Third-party components retain their original licenses. Their copyright and permission notices must be preserved and must not be removed.

| Component | File(s) | License | Copyright |
|---|---|---|---|
| hash-wasm | `js/sha256.umd.min.js` | MIT | © Dani Biro |
| marked | `js/marked.min.js` | MIT | © Christopher Jeffrey |
| @noble/curves, @noble/hashes | Bundled in `js/verify.js` | MIT | © Paul Miller |
| Bech32 / NIP-19 encoding | Implemented in `js/publish.js` | AGPL-3.0-or-later | © ByteSift Contributors |
| Tailwind CSS | Runtime CDN library | MIT | Tailwind Labs, Inc. |
| JSZip | Runtime CDN library | MIT | JSZip contributors |
| Inter | Google Fonts | SIL Open Font License 1.1 | The Inter project authors |
| JetBrains Mono | Google Fonts | SIL Open Font License 1.1 | JetBrains |

MIT-licensed third-party files may continue to be used, copied, modified, and redistributed under MIT independently of ByteSift’s AGPL-licensed application code. Preserve their original license headers, copyright notices, and attribution where required.

### License summary

| Component | License |
|---|---|
| ByteSift application code | AGPL-3.0-or-later |
| NIP-D0 specification | CC0-1.0 |
| Report JSON schema and examples | CC0-1.0 |
| Embedded third-party libraries | Their original licenses, primarily MIT |
| Fonts | SIL Open Font License 1.1 |
| ByteSift name, logo, domain, and official identity | Trademark / project identity policy, not an open-source code license |