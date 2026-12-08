# Changesets

Every pull request that changes behaviour, the public API, a profile entry or a supported-version
claim adds a changeset:

```sh
npx changeset
```

Pick `patch` / `minor` / `major` (before 1.0 a `minor` may break, and the changeset text says how).
The text is the changelog entry: what changed for a user of the library, in one or two sentences.

`0.x` versions are git tags only; nothing is published until launch (see `PROVENANCE.md` and the
release workflow, which is dormant until the repository is public and `private` is removed from
`package.json`).
