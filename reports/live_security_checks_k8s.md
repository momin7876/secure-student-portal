# Live security checks

Run at 2026-12-22 21:49 UTC against https://localhost:8443. **17 of 17 passed.**

| Attack or action | Expected defence | Result | Seen |
|---|---|---|---|
| Connect with old TLS 1.2 | Only TLS 1.3 is allowed | PASS | 1.2 refused, 1.3 accepted |
| Look for missing security headers | Headers on every page | PASS | 4 of 4 present |
| Open records without login | Redirect to login | PASS | 302 |
| Call API with no token | 401 | PASS | 401 |
| Call API with a valid token (normal use) | 200, own records only | PASS | 200, 2 own records |
| Change role to faculty inside the JWT | Signature check fails, 401 | PASS | 401 |
| Send unsigned JWT (alg none) | Only RS256 accepted, 401 | PASS | 401 |
| Student opens another student's record (IDOR) | Ownership check, 403 | PASS | 403 |
| SQL injection in search | Parameterised query, no extra rows | PASS | 200, 0 rows |
| Student changes own grade | Role check, 403 | PASS | 403 |
| Forged form without CSRF token | 400 | PASS | 400 |
| Invalid grade value | Allow-list validation, 400 | PASS | 400 |
| Stored XSS in remarks | Shown as text, not run | PASS | escaped |
| Faculty edits a record (normal use) | Saved | PASS | 200 |
| Admin changes a grade | Separation of duties, 403 | PASS | 403 |
| Reuse a stolen cookie after logout | Session deleted on server, redirect to login | PASS | 302 |
| Flood the API | Rate limit, 429 | PASS | 429 after 116 requests |
