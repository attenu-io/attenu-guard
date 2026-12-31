# Standards alignment

*Companion to the Internet-Draft
[draft-asor-wimse-agent-delegation-chain](https://datatracker.ietf.org/doc/draft-asor-wimse-agent-delegation-chain/),
an individual submission (revision `-04`, dated 2026-12-07). This page lists what the draft reuses from
existing standards, what it defines, and what `attenu-guard` implements of it. Checked against the
`-04` text and attenu-guard 0.23.0 on 2026-12-28.*

## What attenu-guard implements

Both libraries implement the draft as an opt-in profile, named `"02"`. The `-01` profile remains the
default. The Python library (`attenu-guard` 0.23.0 on PyPI) mints Delegation Tokens and verifies chains.
The TypeScript library (`attenu-guard` 0.17.0 on npm) verifies chains and mints nothing.

Neither library does the following:

- **Holder binding (step 6 of the verification algorithm).** Neither library checks the proof of
  possession. Under the `"02"` profile every token must carry a `cnf` object, and the Python library
  refuses to mint a token whose `cnf` has none of the members `jkt`, `jwk` or `x5t#S256`; it does not
  validate the member's value. A caller that needs a captured token to be refused has to check the
  DPoP proof itself.
- **Token status (step 7).** Neither library reads a Token Status List.
- **Accounting for cumulative constraints.** Each library checks the cumulative constraints of the last
  token against totals the caller supplies. It keeps no totals itself.

The draft's own Implementation Status section describes the same state in more detail.

## What the draft reuses

| Layer | Reused | Standard |
|---|---|---|
| Token container | A JWT signed with JWS; header and payload serialized with JCS | RFC 7519, RFC 7515, RFC 8785 |
| Access-token profile | The `application/at+jwt` type and the claims it requires: `iss`, `exp`, `aud`, `sub`, `client_id`, `iat`, `jti` | RFC 9068 |
| Authority | The `authorization_details` claim, with a detail type the draft defines | RFC 9396 (Rich Authorization Requests) |
| Holder binding | A `cnf` claim carrying the JWK thumbprint of the holder's key, proven per request with DPoP. A profile for mTLS-bound tokens is left to a later revision | RFC 7800, RFC 9449 |
| Revocation | Short lifetimes first. A token may carry a Token Status List reference. An online revocation endpoint may be offered in addition | RFC 10100 (Token Status List; the `-04` cites it as draft-ietf-oauth-status-list), RFC 7009 |
| Signatures | Ed25519 required; ES256 and ML-DSA optional; fully-specified algorithm names | RFC 8032, RFC 8037, RFC 9864, RFC 9964 |

## What the draft defines

The draft defines an authorization detail type, `agent_delegation`, with a constraint vocabulary and
subsumption rules. It links tokens into a chain: each child commits to its parent's exact bytes
(`par_hash`), `del_depth` and `del_max_depth` bound the chain's length, and every token names the same
principal in `sub`. An offline algorithm verifies the chain. It enforces monotonic attenuation (a
child's authority is within its parent's), bounded depth, monotonic expiry and principal invariance.
The draft also names the verification outcomes and requests a registry of constraint types.

OAuth 2.0 Token Exchange (RFC 8693) records prior actors in a nested `act` claim but does not enforce
anything across them. Its Section 4.1 says: "Prior actors identified by any nested "act" claims are
informational only and are not to be considered in access control decisions."

## Objections the draft answers

- **Why not macaroons?** Macaroons verify with the root secret, so every verifier would hold the minting
  key. The draft uses public-key signatures. See the section "Why not macaroons; algorithm agility".
- **The parent stays valid after a child is derived from it.** True, and the draft says so. It names
  three mitigations to be considered together: short-lived, holder-bound tokens; the `par_hash`
  commitment; status-list revocation. See "Parent tokens remain valid after attenuation". Of the three,
  attenu-guard enforces expiry and `par_hash`; it does not check holder binding or token status (above).
- **Presenting a child with a broader token as its parent.** Step 2 of the algorithm refuses it: the
  child's `par_hash` digests the parent's exact Signing Input. See "Chain splicing".
- **Earlier work.** The draft names SDSI/SPKI (RFC 2693) as the standards-track ancestor and discusses
  macaroons and Biscuit in "The gap in existing mechanisms". Its relationship to the OAuth actor drafts
  has its own section.
