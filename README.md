# Endpoint Integrity & Telemetry Agent

A defensive file-integrity monitor written in C for a local, authorized Linux lab. It creates a SHA-256 baseline of regular files, compares later snapshots, and emits structured security events for downstream analysis.

## What it demonstrates

- POSIX filesystem traversal with directory-relative descriptors; symbolic links and special files are skipped.
- SHA-256 through OpenSSL EVP (no custom cryptographic implementation).
- Atomic baseline replacement with a private temporary file; failed scans cannot replace a baseline.
- Added, modified, and deleted file events as JSON Lines.
- A deterministic, sorted baseline and exit codes suitable for automation.

## Build and run

Requirements: Linux/POSIX, C17 compiler, OpenSSL development headers, Make; Python 3 for tests.

```bash
make
make test
mkdir -p lab
printf 'trusted content\n' > lab/config.txt
./fim baseline lab trusted.baseline lab-host
printf 'changed content\n' > lab/config.txt
./fim check lab trusted.baseline lab-host > events.jsonl
```

Exit codes: **0** unchanged/success, **1** changes found, **2** error. Store the baseline outside the monitored directory on a trusted volume. A check does not modify the baseline.

## Architecture

```mermaid
flowchart LR
  R[Authorized directory] --> S[Safe snapshot]
  S --> H[SHA-256]
  H --> B[Sorted baseline]
  H --> C[Compare]
  B --> C
  C --> E[JSONL events]
```

## Event format

Events contain Unix timestamp, type (`file_added`, `file_modified`, `file_deleted`), analyst-selected source, relative path, and old/new digests. The JSON output can be imported by the companion Detection Engineering Engine. Paths with non-ASCII bytes are escaped bytewise; baseline path encoding is lossless.

## Security boundaries and limitations

Use only systems and directories you own or are authorized to monitor. The tool does not transmit data, read file contents into reports, follow symbolic links, run persistently, or attempt containment. A snapshot is not a filesystem transaction; simultaneous modifications, privilege escalation, or baseline tampering can undermine results. This is a learning-grade integrity monitor, not an enterprise EDR. A production deployment would need signed baselines, access control, authenticated event transport, and stronger consistency guarantees.

## Validation

Run the automated tests for a clean baseline, add/modify/delete detection, escaped filenames, skipped symlinks, and malformed/unsafe baseline handling. CI runs the same suite.

## Verification and review notes

The updated baseline reader refuses symbolic links, non-regular files (including FIFOs), files owned by another user, and group/world-writable baselines. Decoded paths must be relative and cannot contain empty, dot or parent-directory components. These checks reduce accidental trust in an unsafe baseline; they are not a signature or proof of integrity.

Run `make test` to reproduce the nine test methods. They cover clean and changed snapshots, escaped paths, symlink skipping, invalid/duplicate records, unsafe baseline placement, symlink/FIFO baseline rejection, invalid relative paths and unsafe permissions.

**Practice task:** explain the baseline format, add one authorized negative test, run the entire suite, and record the result and commit in the [lab notebook](https://github.com/mohammedalmalki-sa/my-journey-in-cs/tree/main/labs/cyber-defense).

Initial implementation and this refresh are AI-assisted. Independent student review and demonstration remain learning milestones.
