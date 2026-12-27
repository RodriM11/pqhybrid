<!-- SPDX-License-Identifier: Apache-2.0 -->

# Contributing to pqhybrid

The design of the library, and the requirements every change must follow, are in
[docs/DESIGN.md](docs/DESIGN.md).

## Requirements

- CMake ≥ 3.22, a C11 compiler (GCC or Clang), Python 3 with PyYAML.
- clang-format 18, for `scripts/format.sh`.
- Git with SHA-256 repository support: the repository uses SHA-256 object IDs. Use a recent Git
  (SHA-256 support appeared in Git 2.29); some Git GUIs and libgit2-based tools do not support
  it yet.

## Building and testing

OpenSSL 3.5 or later is required; point CMake at it with `OPENSSL_ROOT_DIR` when the system
OpenSSL is older (Ubuntu 24.04 ships 3.0). liboqs 0.17.0 or later is required for the default PQ
backend (`liboqs_ROOT`); with both installed, the tests also check the two PQ backends against
each other (`PQH_TEST_INTEROP`, ON by default).

```sh
cmake -S . -B build -DPQH_WERROR=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

## Changes

- All changes go through pull requests; only the maintainer merges.
- Every commit is signed off (Developer Certificate of Origin): add
  `Signed-off-by: Your Name <you@example.org>` matching the commit author, e.g. with
  `git commit -s`.
- Commit subjects and pull request titles follow
  [Conventional Commits](https://www.conventionalcommits.org/):
  `<type>(<scope>): <description>`.
- Run `scripts/format.sh --check`, `scripts/check_spdx.sh` and `python3 scripts/check_docs.py`
  before pushing. Every file carries an `SPDX-License-Identifier`.
- Push a series of commits at once rather than one by one: each push runs the full CI
  (docs/DESIGN.md, section 17), and a series pushed at once gets one result.
- Every function is documented: what it does, each input and output, and its result. In C, a
  `/** ... */` comment directly above its definition, or above its declaration in a header,
  with `@param` (or `@param[out]`, `@param[in,out]`) for every parameter and `@return` for
  every non-void function, giving lengths, NULL handling and the status codes returned; one
  comment may cover a group of header declarations with the same parameters. In Python, a
  docstring with an `Args:` section for every parameter and a `Returns:` section when a value
  is returned. This includes static helpers and test functions; a program's `main` is
  described by the file's header comment.
- After editing `algorithms.yml` or a `.def` file, run `python3 scripts/generate.py` and commit
  the generated files.
- After adding or removing algorithms, or changing an algorithm's outputs, run
  `python3 scripts/update_kats.py` and commit the `tests/vectors/**/*-pqhybrid.rsp` files; the pull request says why
  the values changed.
- New code comes with tests; a new construction comes with its document in
  `docs/constructions/kem/` or `docs/constructions/sig/`, following
  `docs/constructions/TEMPLATE.md`.

By contributing, you agree that your contributions are licensed under the Apache License 2.0.
