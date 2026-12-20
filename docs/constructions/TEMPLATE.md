<!-- SPDX-License-Identifier: Apache-2.0 -->

<!--
Template for docs/constructions/<construction>.md (docs/DESIGN.md, section 19.1).
Keep every section; write "None." where a section does not apply.
The Algorithms section is filled by `pqh_info --markdown` between the markers.
-->

# <Construction name>

## Specification

Document, pinned version, status (RFC, working-group draft, individual draft), link.

## Overview

What the construction combines, and for which use (e.g. TLS 1.3 key share, X.509 composite
keys).

## Slots

| Slot | Type | Role | Family | Required flags | Presence |
|---|---|---|---|---|---|

## Encodings

For each value (public key, secret key, ciphertext or signature, shared secret): a byte layout
with offset, length and content of each part; the encoding of each component part, with a
reference to its standard; how variable-length parts are delimited; the wire-order rule; and
whether the encoding is defined by the spec or **pqhybrid-defined**.

## Combiner

Exact derivation of the shared secret or of the message representative.

## Per-algorithm parameters

Parameters each algorithm carries (label, prehash, …) and their role.

## Defining new algorithms

Whether `algorithms.yml` may define algorithms for this construction, and which fields a
definition gives.

## Input validation

Checks performed on each input, and the behaviour on failure (error, implicit rejection).

## Encoding capacities

External formats the encodings correspond to, which are supported, and which are not.

## Security notes

Properties and caveats.

## Deviations and limitations

Anything not implemented, or implemented differently from the spec.

## Testing

Vector sources, negative tests, experimental status.

## Algorithms

<!-- BEGIN GENERATED ALGORITHMS -->
<!-- END GENERATED ALGORITHMS -->
