# IP records

| Date | Covers | Type | Record hash | Signer | Tag |
|---|---|---|---|---|---|
| 2026-11-27 | Commit `68048f3`: a signing API on AWS, TypeScript source, Terraform, tests and documentation. No authorship claimed in third-party libraries, published standards and the generated lock files. | software, hash-only | [`21222b382811e7dd5fc14e5c11c1cb3572a31f169188d8b41eba676218c9d6cd`](https://iptrust.org/v/21222b382811e7dd5fc14e5c11c1cb3572a31f169188d8b41eba676218c9d6cd) | Gregory J. Ward | `ip-2026-11-27` |

A record is evidence that the committed content existed by the time of its anchor and that the signer made
the statement; it does not create or register any right. Anchoring completes some hours after submission.

## Verifying

Verification needs the evidence package for the record, which the author holds and which is not committed
here. With it in `.iptrust/`:

```
git worktree add /tmp/at-tag-aws-signing-service ip-2026-11-27
cp -r .iptrust /tmp/at-tag-aws-signing-service/
(cd /tmp/at-tag-aws-signing-service && iptrust2 verify 21222b382811e7dd5fc14e5c11c1cb3572a31f169188d8b41eba676218c9d6cd --fetch-headers)
git worktree remove --force /tmp/at-tag-aws-signing-service
```

Expect `verdict: valid` and `content: matched` once both chains have anchored.
