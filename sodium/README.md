# Sodium

Sodium is Naproxide's dedicated same-site API request lane.

When a proxied page calls `fetch()` or `XMLHttpRequest` for an endpoint on the same upstream origin as the page, the client runtime routes that request through `/sodium/` instead of the general `/s/` route.

Sodium uses its own bounded Undici connection pools with persistent connections. DNS results are checked against the public-address policy and pinned into the connection lookup, so the address validated by Naproxide is the address used for the connection. Responses continue to stream to the page; Sodium does not cache private or dynamic API data.

The general proxy and Sodium have separate connection pools so API traffic can reuse connections without competing with the broader asset/page traffic.
