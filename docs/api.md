# API guide

The interface uses this API, and so can scripts. All paths start with `/api`. The complete list of fields is generated from the code: open `/api/docs` for a page you can try requests on, or `/api/openapi.json`. The page loads its viewer from a public CDN.

## Sign in

Sessions use a cookie. Any request that changes something must also send the `X-CSRF-Token` header, whose value comes back when you sign in.

```python
import httpx

api = httpx.Client(base_url="http://localhost:8080/api")
me = api.post("/auth/login", json={"email": "ana@corp.com", "password": "..."}).raise_for_status().json()
api.headers["X-CSRF-Token"] = me["csrf_token"]

brand = api.post("/brands", json={"name": "Corp", "primary_domain": "corp.com"}).raise_for_status().json()
scan = api.post(f"/brands/{brand['id']}/scans", json={}).raise_for_status().json()
print(api.get(f"/scans/{scan['id']}").json()["status"])
```

There are no API keys. A script signs in as a person, so give it an account of its own.

## Endpoints

The role is the lowest one that may call it.

| Request | Role | Purpose |
|---|---|---|
| `GET /auth/config` | none | Whether registration is open |
| `POST /auth/register`, `/auth/login` | none | Create an account, sign in |
| `POST /auth/logout`, `/auth/password`, `/auth/switch` | viewer | Sign out, change password, change organization |
| `GET /auth/me` | viewer | Who is signed in |
| `POST /invitations/lookup`, `/invitations/accept` | none | Read and accept an invitation link |
| `GET /overview` | viewer | Numbers and lists for the first page |
| `GET /meta` | viewer | Techniques, endings and scoring rules |
| `GET /brands`, `/brands/{id}` | viewer | Brands with their counts |
| `POST /brands`, `PUT /brands/{id}` | analyst | Add or change a brand |
| `DELETE /brands/{id}` | analyst | Remove a brand and its data |
| `POST /brands/{id}/scans` | analyst | Queue a scan |
| `GET /scans`, `/scans/{id}`, `/scans/{id}/findings` | viewer | Scans, progress and results |
| `POST /scans/{id}/cancel`, `/scans/{id}/retry` | analyst | Stop a scan, or run it again |
| `GET /scans/{id}/compare` | viewer | Changes since another scan |
| `GET /scans/{id}/report.html`, `.pdf`, `.json` | viewer | Download a report |
| `GET /domains`, `/domains.csv` | viewer | Threat list with filters, and its export |
| `GET /domains/{id}` | viewer | All evidence for one domain |
| `PATCH /domains/{id}/case` | analyst | Status and assignee |
| `POST /domains/{id}/notes`, `DELETE …/notes/{note}` | analyst | Notes |
| `GET /organization`, `/members` | viewer | The organization and its people |
| `PATCH /organization` | admin | Name and how long history is kept |
| `POST /organizations`, `/organizations/demo` | viewer | Create an organization or the demo workspace |
| `DELETE /organizations/demo` | admin | Delete your demo workspace |
| `PATCH` or `DELETE /members/{user}` | admin | Change a role, remove a person |
| `GET` or `POST /invitations`, `DELETE /invitations/{id}` | admin | Manage invitations |
| `GET /audit` | admin | Audit log |
| `GET /health/live`, `/health/ready` | none | For monitoring |

## Errors

Errors have one shape. `fields` is present when particular inputs were wrong.

```json
{ "error": { "message": "Some fields need attention.", "fields": { "primary_domain": "..." } } }
```

| Status | Meaning |
|---|---|
| 401 | Not signed in |
| 403 | Your role does not allow it, or the CSRF token is missing |
| 404 | It does not exist, or belongs to another organization |
| 409 | It conflicts with the current state, such as a scan already running |
| 422 | Some input is not valid |
| 429 | Too many requests. `Retry-After` says how long to wait |
