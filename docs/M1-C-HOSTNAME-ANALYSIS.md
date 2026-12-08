# Hostname fix `a45c846`: root cause and effect on scope

## Failure
CI `qualify` of `7c9995a` (run 48012414758, amd64), target `FuzzCanonical`:
`not idempotent: "0ℵ" -> "xn--0-0hc" -> "", not a valid hostname`.
The input is kept in `internal/hostname/testdata/fuzz/FuzzCanonical/e08505766ced0b62`.

## Cause
`Canonical` converted its input once with `idna.Lookup.ToASCII` and then checked only the
ASCII shape of the labels. For some compatibility characters that conversion returns a
label which the same profile refuses when it is given that label back. So `Canonical`
could return a name it would not accept. The behaviour is observed; why the library
accepts it on the first pass was **not** traced into the `x/net` source (the likely rule
is the right-to-left check, since U+2135 maps to Hebrew U+05D0). The code predates M1-C
and is also on `main`.

## Fix
After the conversion, the result must convert to itself, otherwise the input is refused.
The change is five added lines with one early return.

## Effect on the authorization boundary
- **No broadening.** The only change is an added refusal: every input accepted now was
  accepted before, with the same output. This follows from the diff.
- **Idempotence.** An accepted name is `[a-z0-9.-]`, within the length limits, and has been
  shown to convert to itself, so a second call returns it. `FuzzCanonical` asserts this.
- **Callers** (all non-test uses): `config` (scope domains, excluded domains, DKIM selector
  keys), `authz` `allowsName`, `findings` asset names.
- **Excluded domains.** An invalid entry fails the whole configuration load; it is not
  dropped. So a newly refused exclusion cannot silently widen scope. Such a configuration
  that loaded before now fails to load.
- **DNS and connections.** `netguard` does not normalise the asset. `Issue` requires an
  exact (check, asset) pair from the plan, built from the run's canonical domains, and that
  string is used for the query, TLS server name and HTTP `Host`. CNAME targets are only
  lower-cased and followed through the resolver; they are not authorised names, and the
  connection address is judged separately.

## Before the fix
By reading the code, such a name failed closed: `allowsName` canonicalises again and
refuses the encoded form. This was **not** tested end to end. The pre-fix behaviour of
`Canonical` itself is reproduced in the package (`hostname/pre-fix-behaviour.log`).

## Regression protection
`TestRefusesNamesWhoseCanonicalFormIsNotAName` (fails on `7c9995a`, log
`hostname/pre-fix-test-failure.log`), the corpus entry, and mutation `M1C-HOSTNAME-STABLE`.
