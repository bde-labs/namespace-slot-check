# namespace-slot-check

Check synthetic upgradeable-contract storage namespace constants offline.

[![Checks](https://github.com/bde-labs/namespace-slot-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/namespace-slot-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen) ![License: MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

Run against a local manifest:

```sh
uvx --from git+https://github.com/bde-labs/namespace-slot-check namespace-slot-check --json samples/valid.json
pipx install git+https://github.com/bde-labs/namespace-slot-check
namespace-slot-check --json samples/valid.json
python3 -B -m namespace_slot_check --json samples/valid.json
```

The sample path is available after cloning this repository. The result is:

```json
{
  "ok": true,
  "files": ["samples/valid.json"],
  "summary": {"errors": 0, "warnings": 0},
  "findings": []
}
```

An offline checker for synthetic upgradeable-contract manifests. Run:

```sh
python3 -B -m namespace_slot_check [--json] FILE...
```

Each JSON manifest contains `contract` (a nonblank name), `erc1967` (an array of objects with `label` and 32-byte hex `stated`), and `namespaces` (an array of objects with `id`, 32-byte hex `stated`, and `annotation`). The optional `layout_at` is a hex value of up to 32 bytes. Hex values use a lowercase `0x` prefix. Namespace annotations use `erc7201:<id>`. Unknown keys are rejected.

Checks are `keccak-self-test`, `erc1967-slot`, `erc7201-root`, and `collisions`. Mismatches may have the diagnosis codes `sha3-not-keccak`, `missing-minus-one`, `unpadded-intermediate`, or `missing-mask`. Warnings do not fail the check. Exit codes are 0 for no errors, 1 for findings with errors, and 2 for invalid input or self-test failure.

This tool checks constants against formulas only. It does not parse Solidity, does not compare storage layouts between versions (OpenZeppelin upgrades-core and slither-check-upgradeability do that), does not prove a contract is upgrade-safe, and is not security-audit advice. It does not compute multi-slot overlap ranges.

## Contributing

Report problems in [issues](https://github.com/bde-labs/namespace-slot-check/issues). Discuss changes in [Discussions](https://github.com/bde-labs/namespace-slot-check/discussions). Run `bash check` before submitting changes.
