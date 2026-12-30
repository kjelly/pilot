# Approval signature format (version 1)

This is the format of a signed approval and a signed revocation
(kjelly/pilot#706, fields from #671). It is implemented once, in
`internal/approvalsig`; `pilot`, `pilot-approve` and `pilot-admin-intake` use
that package and do not carry their own copy. The signing tool is described in
[`pilot-approve.md`](./pilot-approve.md).

Scope of this document: the purposes a signature can have, the bytes that are
signed, the signature, the one-line output string, the approval id, the
approver roster files and the refusal codes. Not covered, because they are not
built yet: how an approval is delivered and stored, how the encrypted secrets
attached to an approval are encrypted and delivered, policy limits, and how a
plan digest is computed (plan id and digest are opaque strings here).

## Purposes

A purpose is one kind of thing that is signed. The package keeps a fixed table
of purposes (`internal/approvalsig/purpose.go`); version 1 has two:

| Purpose | Namespace | Signed content |
|---|---|---|
| `approval` | `pilot-approval-v1` | [Approval](#approval) |
| `revocation` | `pilot-revocation-v1` | [Revocation](#revocation) |

The namespace is `pilot-<purpose>-v<version>`. It is the SSH signature
namespace, the first line of the signed content and the first part of the
output string. A namespace that is not on the table is refused everywhere:
signing (before the key is asked for anything), verifying, the output string
helpers and the roster. Nothing outside the package can add to the table.

### Adding a purpose

1. Define the content type and its canonical text: a header line that is the
   new namespace, then fixed fields in a fixed order, as described under
   [Signed content](#signed-content).
2. Write its parse function. It must accept only the canonical form (parse,
   write out again, compare the bytes) and refuse everything else with the
   codes of this document.
3. Add one entry to the table: the purpose name, its version and the parse
   function.
4. Add the exported sign and verify functions for callers, and test vectors.

The signature code, the output string and the roster consult the table and
need no change; `TestAThirdPurposeIsOnlyATableEntry` holds that true with a
made-up purpose. A roster line may then name the new namespace in
`namespaces="..."`. Note that a line without a `namespaces` option allows
every purpose, including one added later: give keys a `namespaces` option
when a new purpose must not be open to all existing approvers.

Each purpose defines its own protection against replay inside its signed
content. The signature only proves that a key signed these bytes for this
purpose; it does not make a second use of the same string detectable. An
approval carries a nonce and a required expiry time; a revocation carries the
id of what it revokes and a time, and applying it twice changes nothing. A new
purpose whose effect is not harmless to repeat (a request to power a machine
off, for example) needs at least a nonce and an expiry time in its content,
and a consumer that records which nonces it has acted on.

## Three ids that are not interchangeable

| Id | Made by | What it names |
|---|---|---|
| Run id | the CI platform | one CI run |
| Plan id | pilot, at preview | one deployment plan; opaque in this format, together with its digest |
| Approval id | computed from the signed content (below) | one approval |

A period approval names no plan and can be used by many runs, and an approval
can arrive without any CI run, so none of the three can stand in for another.

## Signed content

The signed content is ASCII text: a header line, then `key=value` lines.

- Every line, the last one included, ends with one LF (`0x0a`). No CR, no byte
  order mark, no byte outside `0x20`–`0x7e` and LF.
- The fields appear exactly once, in the order listed. Nothing else may appear.
- The header is the namespace, which states the kind and the format version.
- An optional value that is not set is written `-`. A scope field that covers
  everything is written `*`. An empty value is never "all": it is invalid.
- Only the canonical spelling is accepted: a verifier parses the content,
  writes it out again and refuses it unless the bytes are identical.

### Approval

Header: `pilot-approval-v1`

| # | Field | Value |
|---|---|---|
| 1 | `type` | `one-time` or `period` |
| 2 | `binding` | `plan` or `scope` |
| 3 | `environment` | one name; there is no wildcard for the environment |
| 4a | `plan-id` | binding `plan` only: opaque, 1–256 of `A-Z a-z 0-9 . _ : + / = @ -` |
| 5a | `plan-digest` | binding `plan` only: same character set |
| 4b | `operations` | binding `scope` only: list of names, or `*` |
| 5b | `components` | binding `scope` only: list of names, or `*` |
| 6b | `hosts` | binding `scope` only: list of host names, or `*` |
| 7 | `not-before` | time, or `-` (valid from the moment it is accepted) |
| 8 | `expires` | time; required |
| 9 | `max-uses` | `1`–`1000000` without sign or leading zero, or `-` |
| 10 | `attachments` | digests of the encrypted secrets that travel with the approval: a list of 1–8 entries, or `-` for none; required |
| 11 | `nonce` | 32 lowercase hexadecimal characters (16 random bytes) |

Rules between fields:

- `one-time` is always bound to a plan and carries `max-uses=-`.
- `period` is bound to a scope or to a plan. The three shapes are therefore
  one-time/plan, period/scope and period/plan.
- With binding `plan` the three scope lines are absent; with binding `scope`
  the two plan lines are absent. A missing line is invalid, not "all".
- `expires` must be later than `not-before` when both are set.

Values:

- A name is `[a-z0-9][a-z0-9._-]{0,62}`. A host name is the same with a
  length of up to 253. Upper case is refused, not folded.
- A list is one or more names joined by `,`, sorted by byte value, no name
  twice. `*` stands alone; it cannot be mixed with names.
- A time is UTC in whole seconds, written `YYYY-MM-DDTHH:MM:SSZ`. Offsets and
  fractional seconds are refused.
- An attachment entry is `<kind>:sha256:<digest>`: the kind is a name, the
  digest is the SHA-256 of the ciphertext as 64 lowercase hexadecimal
  characters. Entries are joined by `,` and sorted by the byte value of the
  whole entry; a kind appears at most once; there are at most 8. An empty
  value, a missing line, upper case and any other digest algorithm are
  invalid. Every shape of approval may carry attachments.

#### Attachments

An approval may come with encrypted secrets: the SSH private key a deployment
uses, or the key that decrypts its secrets source. The signed content carries
the SHA-256 of each ciphertext, so the signature covers which ciphertexts
belong to the approval and a ciphertext cannot be exchanged for another.

- The format gives the kind no meaning and says nothing about how a ciphertext
  is produced or what it looks like. `Attachment.Matches` checks that a
  ciphertext has the digest of an entry, in constant time; `AttachmentOf`
  computes an entry from a ciphertext.
- The ciphertexts are not in the signed content and not in the output string,
  which stays `<namespace>.<payload>.<signature>`. How they reach the deploy
  host together with the approval is later work.
- Until that exists, a program that accepts approvals **must refuse** an
  approval whose `attachments` is not `-`. It must not ignore the field: the
  approver bound secrets to the approval, and carrying it out without them is
  not what was signed. `VerifiedApproval.RequireNoAttachments` does this and
  refuses with `attachments_unsupported`; every consumer calls it after
  `VerifyApproval`.
- A revocation has no `attachments` field.

Example (period approval bound to a scope):

```text
pilot-approval-v1
type=period
binding=scope
environment=prod
operations=apply,preview
components=host-monitoring,ntp
hosts=*
not-before=2026-12-29T05:00:00Z
expires=2026-12-29T09:00:00Z
max-uses=3
attachments=-
nonce=101112131415161718191a1b1c1d1e1f
```

Example (one-time approval that carries one attachment):

```text
pilot-approval-v1
type=one-time
binding=plan
environment=prod
plan-id=plan-20261229-0001
plan-digest=sha256:3f6a0c9d1e2b4a5f60718293a4b5c6d7e8f9011223344556677889900aabbccd
not-before=-
expires=2026-12-29T09:00:00Z
max-uses=-
attachments=ssh-deploy-key:sha256:419f0475b01d55f0bb4d386601f76b4a9649d23d56fdad151bd0f1f4b75da345
nonce=000102030405060708090a0b0c0d0e0f
```

### Revocation

Header: `pilot-revocation-v1`

| # | Field | Value |
|---|---|---|
| 1 | `approval-id` | the full approval id; a prefix is refused |
| 2 | `environment` | the environment of that approval |
| 3 | `time` | when the revocation was signed |

A revocation applies to an approval only when both the approval id and the
environment are equal to the approval's, so it cannot be sent against another
approval. It has no `attachments` field.

## Approval id

```text
approval id = "apr-" + first 40 hexadecimal characters of SHA-256(signed content)
```

- The id is not a field of the signed content (it could not be: it is computed
  from it). The signing side and every verifying side compute it from the same
  bytes, so the approver sees it when signing, all delivery channels, pilot and
  the audit record see the same value, and sending an approval a second time
  gives the same id instead of a second approval.
- It covers every field, `attachments` included: two approvals that differ
  only in an attachment digest have different ids. The nonce is what makes two
  approvals with otherwise equal fields two approvals.
- It does not cover the signature or the key. An ECDSA signature can be
  rewritten into an equivalent one without the key; the id does not change
  when that happens. Two approvers who sign byte-identical content (the same
  nonce, which only happens on purpose) get the same id; a store that keeps
  approvals keys them by id and signer. A revocation names the approval id
  only, so revoking an id revokes the approvals of every signer under that
  id at once.
- Length. 40 hexadecimal characters are 160 bits. Two unrelated approvals
  collide with probability about n²/2¹⁶¹ for n approvals: negligible at any
  number a deployment will ever sign. Constructing two different contents with
  one id on purpose costs about 2⁸⁰ hash computations, and only the approver
  who signs both could use the result. A shorter id (128 bits) would bring
  that to 2⁶⁴, which is within reach of a determined attacker; a longer one
  buys nothing an operator needs.
- Comparison is on the whole id. No interface accepts the first few
  characters.

## Signature

The signed content is signed in the OpenSSH signature format
(`PROTOCOL.sshsig`, the format of `ssh-keygen -Y sign`), with:

| Item | Value |
|---|---|
| Namespace | the namespace of the purpose ([Purposes](#purposes)): `pilot-approval-v1` for an approval, `pilot-revocation-v1` for a revocation |
| Message hash | `sha512` only |
| Reserved field | empty |
| Key types | `ssh-ed25519`; `ecdsa-sha2-nistp256`; `ssh-rsa` with a modulus of at least 3072 bits |
| Signature algorithm | `ssh-ed25519`; `ecdsa-sha2-nistp256`; `rsa-sha2-512` |

Everything else is refused: certificates, the FIDO security key types
(`sk-`), other curves, DSA, shorter RSA keys, RSA with SHA-1 or SHA-256,
another message hash, trailing data.

Hardware keys:

- A key held in a PIV smart card or another PKCS#11 token, in a TPM or in a
  Secure Enclave appears to SSH as a plain `ecdsa-sha2-nistp256` or `ssh-rsa`
  key (the hardware signs; the key type does not say so). Such keys are
  accepted like any other key of those types, usually through an SSH agent.
- The FIDO security key types `sk-ssh-ed25519@openssh.com` and
  `sk-ecdsa-sha2-nistp256@openssh.com` are not supported in version 1 and are
  refused with `key_type_unsupported`, also when the signature is genuine
  (the test vectors hold one of each). Their signature carries a flags byte
  (user presence, user verification) and a counter that a verifier has to
  judge. Supporting them later means deciding and testing which flags are
  required and what is done with the counter, not only adding the two names
  to the list.

The namespace is part of what the key signs, so a signature for one purpose
is not a signature for another, and neither is a signature made by other
software (`git`, `file`, ...). The format version is in the namespace: a version 2
would use other namespaces, and a version 1 verifier refuses it.

The implementation is in the package and never runs `ssh-keygen`. The tests
check it against `ssh-keygen` in both directions.

## Output string

```text
<namespace>.<base64url(signed content)>.<base64url(signature blob)>
```

- base64url (RFC 4648 §5) without padding. The signature blob is the binary
  SSH signature, the same bytes `ssh-keygen` wraps in
  `-----BEGIN SSH SIGNATURE-----`.
- The string is one line of `A-Z a-z 0-9 - _ .`. An approval is about 630
  characters with Ed25519, 720 with ECDSA P-256 and 1,530 with RSA 3072.
- A verifier ignores white space and a byte order mark around the string
  (they come from copy and paste) and nothing inside it. A string longer than
  16,384 characters is refused.
- Signing and `FromSSHSignature` never produce more than 16,384 characters:
  they check their own output the way a verifier reads it and refuse with
  `too_large` instead of returning a string the verifier would refuse (they
  return no string). How many hosts fit depends on the key type, because the
  signature blob is part of the string: about 370 hosts with RSA 3072 and
  about 390 with Ed25519 (measured with 28-character names and a short
  scope). `FromSSHSignature` also refuses an empty message or an empty
  signature as `malformed`.

Verification, in this order: the shape of the string and its namespace; the
signature blob; the key type; the namespace, hash and algorithm in the blob;
the signature; then the signed content (header, fields, canonical form). It
returns the signer's public key, the parsed content and the approval id.

Verification answers "this key signed this valid content". It does not check
the time (`CheckTime`: usable from `not-before`, no longer usable at
`expires`), whether the key is an approver's (the roster), or any policy.

### Checking a signature with ssh-keygen

`SSHSignature` splits a string into the message and an armored signature
file; `FromSSHSignature` does the reverse. With the two files and a roster
file:

```bash
ssh-keygen -Y verify -f prod.allowed_signers -I alice \
  -n pilot-approval-v1 -s approval.sig < approval.txt
```

## Approver roster

The roster is a directory with one file per environment, named
`<environment>.allowed_signers`. Which environments an approver may approve
for is which files list the key. Other files in the directory are ignored.

Each file is an OpenSSH allowed-signers file and can be given to
`ssh-keygen -Y verify -f` as it is. pilot reads a strict subset:

```text
identity [options] keytype base64-key [comment]
```

| Part | Accepted |
|---|---|
| identity | one name of `A-Z a-z 0-9 . _ @ + -`; no list, no pattern |
| `namespaces="..."` | optional; one or more namespaces from the table of [purposes](#purposes), each written in full and at most once. Omitted means every purpose |
| `valid-after="..."`, `valid-before="..."` | optional; `YYYYMMDDZ`, `YYYYMMDDHHMMZ` or `YYYYMMDDHHMMSSZ`. The `Z` is required: without it OpenSSH reads the time in the verifying machine's local zone. Both ends are included, as in OpenSSH |
| key | the key types listed under Signature |

Anything else (`cert-authority`, an unknown option, an unquoted value, a time
without `Z`, another key type, one key under two identities) makes the whole
file invalid, and an invalid file fails the load of the whole roster: a broken
file never quietly becomes "nobody" or "fewer people".

Rotation is two lines for one identity, each key with its own window. A key
may be listed more than once; one line that allows the signature is enough.

The package only reads a roster. Registering, rotating and revoking approvers
are later work.

## Refusal codes

Codes are stable; the text after them is not.

| Code | Meaning |
|---|---|
| `malformed` | the string, the signature blob or the signed content is not shaped as the format requires, including a missing field and a non-canonical spelling |
| `too_large` | the string is longer than 16,384 characters; also what signing and `FromSSHSignature` answer when the string they would make is longer |
| `format_version_unsupported` | the string or the signed content states another format version |
| `namespace_mismatch` | the signature was made for another purpose |
| `key_type_unsupported` | key type, key size, signature algorithm or message hash not on the list |
| `signature_invalid` | the signature does not verify for the content under the key it names |
| `field_invalid` | a field has a value that is not allowed: no expiry, an empty list, a rule between fields broken |
| `approval_not_yet_valid` | before `not-before` |
| `approval_expired` | at or after `expires` |
| `revocation_mismatch` | the revocation names another approval id or environment |
| `attachments_unsupported` | the approval carries attachment digests and the program cannot take delivery of attachments (`RequireNoAttachments`) |
| `roster_invalid` | a roster file or directory cannot be used as written |
| `signer_unknown` | the key is not listed for the environment |
| `signer_namespace_not_allowed` | the key is listed, but not for this kind of signature |
| `signer_not_yet_valid` | before the key's `valid-after` |
| `signer_expired` | after the key's `valid-before` |

## Test vectors

`internal/approvalsig/testdata/vectors.json`:

| Section | Content | A conforming implementation |
|---|---|---|
| `canonical` | fields, canonical text, approval id | produces the text and the id from the fields, and the fields from the text |
| `invalid_canonical` | text and code | refuses the text with the code |
| `signed` | public key, string, canonical text, approval id; signed by pilot and by `ssh-keygen`, for each key type | accepts the string and returns that key, text and id |
| `invalid_signed` | string and code; `signature_genuine` says whether the signature itself is good | refuses the string with the code |

The file holds public keys and signatures only. The private keys were
generated for one run and discarded, so the vectors test verification and
encoding; a signing implementation is tested by verifying what it signs
(ECDSA signatures differ on every run in any case). Regenerating replaces
every key and signature and leaves the canonical section as it is (unless
the format itself changed):

```bash
go test ./internal/approvalsig -run TestVectors -update-vectors
```
