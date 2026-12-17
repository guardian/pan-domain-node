---
"@guardian/pan-domain-node": patch
---

Security fix: when the cached public keys are stale, concurrent requests now share a single in-flight S3 fetch, and failed fetches back off exponentially (1s up to 30s) while continuing to serve the cached keys. Previously every request with a well-formed (even unsigned) cookie triggered its own S3 request while the cache was stale or S3 was failing. The S3 client also now has connection/request timeouts.
