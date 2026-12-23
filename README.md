<!-- SPDX-License-Identifier: Apache-2.0 -->

# pqhybrid

A C library of hybrid KEMs and hybrid signatures: algorithms combining two or more independent
components, classical and/or post-quantum, according to published constructions (LAMPS
composite, X-Wing, the TLS hybrid groups, …).

- Crypto-agile API: algorithms are selected by name at runtime; no identifier in the API names
  an algorithm.
- Components come from interchangeable backends (OpenSSL, liboqs), one per role, selected at
  build time.
- Every algorithm is tested against the published test vectors of its specification.

**Status:** early development. The component layer, the OpenSSL and liboqs backends and the
hybrid KEMs are in place: LAMPS composite ML-KEM, X-Wing, RFC 10024, ML-KEM/X448 and HQC-KEM for
TLS 1.3, with key combiners for the raw-secret ones, the generic CFRG hybrid KEMs (UG and CG)
over ML-KEM or HQC with X25519, X448, P-256 or P-384, and RFC 9954 combinations of the
experimental NTRU-HPS and FrodoKEM with EC groups, ML-KEM or both (see
[docs/ALGORITHMS.md](docs/ALGORITHMS.md)).
Hybrid signatures are next (see [docs/DESIGN.md](docs/DESIGN.md), section 21.2).

## Documentation

- [Design](docs/DESIGN.md): architecture and design requirements
- [Algorithms](docs/ALGORITHMS.md): every construction and algorithm available
- [Backends](docs/BACKENDS.md): every backend and what it provides for each role
- [TODO](docs/TODO.md): deferred work
- [Contributing](CONTRIBUTING.md)

## Building

Requirements: CMake 3.22 or later, a C11 compiler (GCC or Clang), OpenSSL 3.5 or later (set
`OPENSSL_ROOT_DIR` if it is not the system's), liboqs 0.17.0 or later for the default PQ backend
(set `liboqs_ROOT` or `CMAKE_PREFIX_PATH`; not needed with `-DPQH_PQ_BACKEND=openssl`), and
Python 3 with PyYAML for the code generator and its tests.

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix /usr/local
```

Consumers use `find_package(pqhybrid)` and link `pqhybrid::pqhybrid`, or pkg-config `pqhybrid`.

## Licence

Apache License 2.0; see [LICENSE](LICENSE).
