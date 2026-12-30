# Security

## Visiting hostile sites

Every external site is treated as an attacker.

| Risk | What is done |
|---|---|
| Reaching internal systems (SSRF) | Only public addresses on ports 80 and 443. Multicast, private, link-local, NAT64 and other special ranges are refused. The address is checked and then connected to directly, so DNS cannot change in between. Each redirect is checked again |
| Interacting with the site | Only GET. Scripts never run, forms are never sent and cookies are never kept |
| Exhausting resources | Limits on size, number of redirects and total time, including replies that trickle in slowly |
| Unwanted files | Only text pages and small icons are read. The raw page and icon are not stored, only the facts taken from them |
| Attacks through reports | Page content is escaped, reports carry a strict content policy, and names are written `bad[.]com` |
| Spreadsheet formulas in the CSV | Cells that could start a formula are neutralised |

The worker is the only part with internet access, and it runs as an ordinary user on a read-only file system. The checks are in `phish_hunter/safe_http.py`, tested in `tests/test_safe_http.py`.

## Accounts

- Passwords are hashed with Argon2id. The minimum length is 12.
- Session tokens are random and stored only as hashes. Cookies are HTTP-only, same-site and, over HTTPS, secure.
- Changes need a CSRF token as well as the cookie.
- Sign-in, registration, invitations, scans and password changes are rate limited.
- The role is read from the database on each request, so removing someone takes effect at once.
- Another organization's data answers 404, so its existence is not revealed.
- Sign-ins, changes to people, brands and scans go to an audit log.

## Secrets

Secrets come from environment variables, and `.env` is ignored by Git. The sample password is refused in production.

## Known gaps

- Registering with an email that is taken says so, because there is no email to confirm by. Close registration to avoid this.
- There is no two-factor sign-in, single sign-on or password reset.
- No outside party has reviewed or tested the security.

## Report a problem

Please use **Security > Report a vulnerability** on the GitHub repository instead of a public issue. If that button is missing, the owner needs to turn on private vulnerability reporting in the repository settings.

## Use it responsibly

Scan brands you own or are allowed to protect. A high score is not proof, so check a finding before you report or block a domain.
