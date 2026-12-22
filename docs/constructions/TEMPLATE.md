<!-- SPDX-License-Identifier: Apache-2.0 -->

<!--
Template for docs/constructions/kem/<construction>.md and docs/constructions/sig/<construction>.md
(docs/DESIGN.md, section 19.1).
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

The byte layouts come first, between the generated markers below: one diagram per algorithm,
drawn by `scripts/check_constructions.py --pqh-info <pqh_info> --fix` from the construction's
`pqh_<construction>_layout()`. (KEM constructions; signature constructions get them with the
first of them.) Introduce them with the wire-order rule and which values are
defined by the spec or **pqhybrid-defined**.

<!-- BEGIN GENERATED LAYOUTS -->
<!-- END GENERATED LAYOUTS -->

Then: the encoding of each component part, with a reference to its standard; how variable-length
parts are delimited; any fixed framing, drawn the same way by hand; and a sentence on how the
components are combined (side by side, or through the combiner).

## Combiner

Exact derivation of the shared secret or of the message representative, drawn as a data flow in a
`text` block: which component values feed the combiner, in which order, with their lengths. Also
draw any derivation of the component keys from the secret key (seed expansion, recomputed public
keys). Write "None." with the reason when the values are only concatenated.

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
