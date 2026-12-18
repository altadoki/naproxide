# Sodium

Sodium is Naproxide's dedicated lane for requests made by a proxied site back to its own origin.

## Routed request types

The browser runtime sends same-origin requests through `/sodium/` when they use:

- `fetch()`, including Request objects
- `XMLHttpRequest`
- `EventSource` server-sent event streams
- `navigator.sendBeacon()`
- HTML form submissions, including POST forms

Sodium uses a separate bounded Undici connection pool with persistent connections. It preserves request methods and bodies, forwards relevant request headers (including Last-Event-ID for EventSource reconnects), and streams upstream response bodies. EventSource streams are not cut off by the proxy's ordinary 30-second request timeout, and proxy buffering is disabled for those responses. Hosting platforms can still impose their own maximum connection duration. It does not invent public cache rules for private or dynamic API responses.

## XML

The regular proxy preserves XML media types and rewrites common URL-bearing attributes plus RSS/Atom/sitemap `link` and `loc` elements so their links continue through Naproxide. XML is not injected with an HTML script.

## Verification challenges

Naproxide detects common anti-bot verification responses and displays a clear notice. Sodium does not bypass CAPTCHA, browser verification, access controls, or site anti-bot checks. Use the site's official API or an allowlisted integration where available.

## WebSockets

WebSocket tunneling is not provided by this Sodium module. It requires HTTP upgrade support in the hosting runtime; the current serverless deployment path does not provide a reliable upgrade endpoint. EventSource and fetch-based streaming are supported.

## Connection profiles

The general proxy and Sodium keep separate pools so in-site API traffic can reuse its connections without sharing the same pool as ordinary page and asset traffic.
