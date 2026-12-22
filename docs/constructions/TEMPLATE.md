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

Start with one byte-layout diagram per algorithm, in a `text` block: one column per component, in
wire order, and one row per value (public key, ciphertext or signature, shared secret, secret
key). Every part shows its content, its length and its byte range [first–last] within the value,
and each row ends with the total. A value that is not a concatenation (a seed, a combined secret)
spans all columns. Mark the values that are **pqhybrid-defined**.

Then: the encoding of each component part, with a reference to its standard; how variable-length
parts are delimited; any fixed framing, drawn the same way; and a sentence on how the components
are combined (side by side, or through the combiner).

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
