---
"@guardian/pan-domain-node": patch
---

Security hardening, consistent with the Scala pan-domain-authentication library: signed cookie data with duplicate keys or with segments that have no `=` is now rejected as `invalid-cookie` (previously the first occurrence of a duplicate key was used, and malformed segments were ignored). `createCookie` now refuses to sign values containing `&`.
