# Contributing to ByteSift

Thanks for helping improve ByteSift! ByteSift is a **100% client-side static inspector** for mobile packages, browser extensions, and software supply-chain artifacts—backed by verifiable Nostr attestations (`kind: 35100`).

All contributions must preserve ByteSift's zero-upload guarantee and keep the UI fast and responsive on large binary archives.

## Core Principles

1. **Zero Server-Side File Uploads:** All archive unpacking, binary XML decoding, decompression (`DecompressionStream`), and bytecode/script scanning must run strictly in browser memory. Never transmit file contents or extracted strings to external servers.
2. **Static Analysis Only:** Never execute package code, install hooks, or dynamic evaluators. All inspected scripts (`setup.py`, npm lifecycle scripts, `.pth` files, bytecode) must be parsed strictly as inert text or binary buffers.
3. **Evidence-Backed Findings:** Security findings should attach structured evidence (`{source, path, value}`) so analysts can trace every alert directly to its file path, line number, or binary offset.
4. **Non-Blocking & Size-Bounded:** Large packages can exceed 100 MB. Scanners must process data in chunks, enforce sensible memory/file caps, and keep the main browser thread responsive.
5. **No Build-Step Bloat:** ByteSift runs on vanilla JavaScript, Tailwind CSS (CDN), and minimal PHP routing. Keep pull requests free of Node.js build pipelines or heavy frontend frameworks.

## Current Coverage & Roadmap

ByteSift currently supports static inspection for:
- **Mobile & Extensions:** `.apk`, `.xapk`, `.apks`, `.aab`, `.ipa`, `.crx`, `.xpi`, `.zip`, `AndroidManifest.xml`, `classes.dex`
- **Package Registries:** npm tarballs (`.tgz`), PyPI wheels (`.whl` with `RECORD` hash verification), and PyPI sdists (`.tar.gz`)

### High-Priority Roadmap Areas
1. **Local Artifact Diffing:** Side-by-side comparison of two local files (permissions, endpoints, scripts, and hashes) across all supported artifact types.
2. **Structured Evidence for Mobile Findings:** Backfilling existing APK/IPA audit findings with the `{source, path, value}` evidence schema used by npm/PyPI audits.
3. **Document & Archive Formats:** Static metadata, macro, embedded link, and script inspection for PDF and Office documents (`.pdf`, `.docx`, `.xlsx`, `.pptx`).
4. **Torrent Verifier:** Client-side `.torrent` bencode parser, tracker/file-tree inspector, and piece-hash verification.
5. **AI Model Metadata:** Safe header-only inspection of model artifacts (e.g., `.safetensors`, `.gguf`) for architecture metadata, tensor layouts, and unsafe serialization indicators without loading multi-gigabyte weights into RAM.
6. **Signature & Noise Tuning:** High-signal secret regexes, permission risk mappings, and false-positive reductions against benign package corpora.

## Running Locally

You can run ByteSift locally using PHP's built-in server or Docker:

```bash
# Using PHP directly
php -S 127.0.0.1:8080

# Or using Docker
docker build -t bytesift-dev .
docker run --rm -p 8080:8080 -v "\$PWD:/workspace:ro" bytesift-dev
```

*(If testing `/<sha256>` Nostr report lookup URLs locally, use a local `router.php` to rewrite 32–128 char hex paths to `index.php?report=$1`.)*

## Submitting a Pull Request

1. Fork the repository and create a descriptive branch (`git checkout -b feat/local-artifact-diff`).
2. Test your changes against both benign and edge-case fixtures to verify low false-positive rates and zero console errors.
3. Ensure all user-supplied and report-loaded strings render safely as inert text (`textContent` / escaped HTML).
4. Include a concise summary of what your PR adds or fixes—if adding detection rules, include redacted examples and false-positive test notes.
