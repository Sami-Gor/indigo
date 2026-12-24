# Public Release Checklist

Before changing a repo to public, creating a public fork, or pushing a private
branch to a public remote:

- [ ] `LICENSE`, `NOTICE` and `THIRD_PARTY_NOTICES.md` present and current.
- [ ] `bash tools/check_public_hygiene.sh tree` returns zero findings.
- [ ] `bash tools/scan_secrets.sh history` returns zero findings.
- [ ] CI `secret-scan` is green on the release commit.
- [ ] No absolute user-home paths (macOS/Linux home directories or Windows user profiles) in changed files.
- [ ] No private keys, `.env` files, tokens or credentials in the delta.
- [ ] `git log --use-mailmap --format='%aN <%aE>' | sort -u` reviewed for private addresses.
- [ ] No internal hostnames, ticket IDs or customer data in commit messages.
- [ ] GitHub secret scanning and push protection are enabled.
- [ ] If this is a fork: `bash tools/check_public_hygiene.sh range upstream/main`.
- [ ] A fresh clone or second reviewer checks the public diff.
