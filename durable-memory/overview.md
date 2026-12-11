# Overview and status

ocisim is a local Oracle Cloud Infrastructure emulator on 127.0.0.1:4599, built as a standalone native executable from a pinned floci-oci source tarball (see upstream.lock.json) plus an overlay of ocisim sources in src/main/java/ai/lmctl/ocisim/. Object Storage, Identity, Queue, Streaming, Vault, KMS and Secrets run in-process.

## Build and test

- Requires Python 3.12+, Maven 3.9+ and GraalVM JDK 25 with native-image on PATH.
- Build: python3 scripts/build.py (add --jvm for a JVM build).
- Tests: python3 scripts/test-cli.py dist/ocisim and python3 scripts/test-integration.py dist/ocisim.
- The version is derived by scripts/derive-release-version.sh from VERSION.

## Status

Open and enforced auth modes (--auth enforce) are implemented and covered by the integration matrix. See the auth chapter for design decisions. Next work is tracked by following the README feature list and upstream floci-oci updates.
