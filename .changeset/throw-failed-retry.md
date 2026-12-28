---
"@germ-network/oauth4swift": patch
---

Fix `authResponse(for:)` returning a failed response after a token refresh. When a 401 led to a refresh and the retried request failed too, that response was returned as if it had succeeded; it is now thrown as `OAuth.Errors.httpResponse`, as a failure on the first request already was. This includes a second 401.
