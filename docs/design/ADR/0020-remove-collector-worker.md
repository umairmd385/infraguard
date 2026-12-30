# ADR-0020: The Kubernetes collector runs in one process

Status: Implemented. Locally verified on Linux amd64. Not independently
reviewed. Supersedes ADR-0018 for the collector and the result check of ADR-0019.
The transport of ADR-0019 is unchanged.

## Problem

ADR-0019 made the broker derive the snapshot itself and accept only an identical
worker result. The process that holds the credential therefore parsed everything
the worker parsed. The worker added a second copy of the computation and nothing
the first did not already decide.

## Alternatives

| | A: keep the worker | B: remove the collector's worker | C: acquisition and isolated assessment |
|---|---|---|---|
| Parsed by the credential holder | all responses | all responses | framing and limited fields, if evaluation can be trusted alone |
| Credential and network exposure | broker process | one process | acquisition process |
| Worker compromise | cannot change the result | no worker | can change the result unless it is checked again |
| Evidence correctness | rests on the broker | rests on the one derivation | needs a new argument; a source digest does not show correct interpretation |
| Cost | a child process, a protocol, per-architecture seccomp tables | none | protected source storage, a result format and a trust analysis |

## Decision

B. A is complexity with no benefit for this collector. C is worth having only
once source evidence is stored encrypted and there is an answer to what checks
the evaluator, neither of which exists yet.

The sandbox's worker support (`internal/sandbox/worker*.go`) is kept and
tested, without a caller, for a parser that the credential holder does not have
to repeat.

## Migration

`connection_isolation: isolated_worker` appeared in no release. A grant that
names it is refused with a message naming the replacement; it is never run as
something else. Replace it with `application_only`, which now states the fact for
every pinned collection: the connection is restricted by application code only.
Independent endpoint enforcement is the system unit in ADR-0019.

## Consequences

A flaw in the JSON decoder or the snapshot code runs in the process that holds
the token. `FuzzCollect` covers that code with arbitrary responses.
