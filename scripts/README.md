# Scripts

Both scripts are run by CI (see [`ci.yml`](../.github/workflows/ci.yml)). Run them from the
workspace root with Python 3.9 or later.

## `check-dependency-policy.py`

Static screening of the locked Cargo dependency graph. It rejects non-crates.io
sources, native and `-sys` crates, known C-backed cryptography and TLS crates,
and packages that ship native source or object files. With `--check-profiles`
it also checks that each consumer feature profile leaves out packages it should
not pull in (for example, no private-key packages in the default or RPC
profiles, and no network packages in offline profiles).

```sh
python3 scripts/check-dependency-policy.py --toolchain 1.91.0 --check-profiles
python3 scripts/check-dependency-policy.py --toolchain 1.91.0 \
  --no-default-features --target riscv32imac-unknown-none-elf
```

It is not a build, a sandbox or proof that no build script can invoke native
tools. Its unit tests live in `scripts/tests`:

```sh
python3 -m unittest discover -s scripts/tests -v
```

## `test-provider-wallet-regtest.py`

Runs the opt-in `planchet-provider` watch-wallet test against a disposable
Dogecoin Core 1.14.9 regtest node. Linux x86_64 only; it needs `curl`, `tar`
and the Rust 1.91.0 toolchain (`cargo +1.91.0`). It downloads the official
release archive, verifies its SHA-256 before running anything, starts an
isolated node, runs the ignored
`isolated_regtest_watch_import_read_and_rescan` test, and removes the node
afterwards.

```sh
python3 scripts/test-provider-wallet-regtest.py
```

To run the same test against your own isolated regtest node instead, see the
[`planchet-provider` README](../crates/planchet-provider/README.md).
