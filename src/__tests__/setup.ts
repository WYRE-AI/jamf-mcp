import { setTransport } from '../egress.js';

// Suites stub globalThis.fetch to fake Jamf. Route the socket layer there;
// outboundFetch's protocol and IP-literal checks still run first.
// egress.test.ts restores the real pinned transport for its own cases.
setTransport((url, init) => globalThis.fetch(url, { method: init.method, headers: init.headers, body: init.body, signal: init.signal, redirect: 'manual' }));
