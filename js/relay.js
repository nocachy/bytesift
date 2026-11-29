/**
 * ByteSift — local, zero-upload artifact analysis and Nostr reporting.
 * Copyright (C) 2026 ByteSift Contributors
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

/*
 * ByteSift — Nostr relay broadcaster (web worker)
 *
 * Protocol
 *   main -> worker : { type: 'publish', requestId, event, relays: [wss://…], timeoutMs = 7000 }
 *                    { type: 'close' }                       (close all sockets)
 *       event = fully SIGNED event { id, pubkey, created_at, kind, tags, content, sig }
 *
 *                    { type: 'query', requestId, relays, filter, timeoutMs = 7000 }
 *                        -> { type: 'query-result', requestId, events: [{ ...event, relays: [url…] }],
 *                             perRelay: [{ relay, status: 'eose'|'timeout'|'error', count, message }] }
 *                        (events are deduped by id; ids are re-hashed and bad ones dropped. Signatures are NOT checked here.)
 *
 *   worker -> main : { type: 'relay-status', requestId, relay, status, message }
 *                        status: 'connecting' | 'sent' | 'ok' | 'rejected' | 'timeout' | 'error'
 *                    { type: 'done', requestId, okCount, total, results: [{ relay, status, message }] }
 *                    { type: 'error', requestId, message }   (bad request)
 *
 * Sockets are opened on demand, reused across publishes, and closed after IDLE_CLOSE_MS of inactivity.
 * The per-relay timeout covers connect + waiting for ["OK", id, true|false, msg].
 */

const IDLE_CLOSE_MS = 60000;
const sockets = new Map();  // url -> { ws, ready: Promise<WebSocket>, lastUsed }
const waiters = new Map();  // `${url}|${eventId}` -> { url, finish(status, message) }
const subs = new Map();     // `${url}|${subId}` -> { url, onEvent(ev), finish(status, message) }

function post(msg) { self.postMessage(msg); }

function normalizeRelay(u) {
    try {
        const url = new URL(String(u).trim());
        if (url.protocol !== 'wss:' && url.protocol !== 'ws:') return null;
        let href = url.href;
        if (url.pathname === '/' && !url.search && !url.hash) href = href.slice(0, -1); // wss://host/ -> wss://host
        return href;
    } catch (_) { return null; }
}

function validateSignedEvent(ev) {
    return ev && typeof ev === 'object'
        && /^[0-9a-f]{64}$/.test(ev.id || '')
        && /^[0-9a-f]{64}$/.test(ev.pubkey || '')
        && /^[0-9a-f]{128}$/.test(ev.sig || '')
        && Number.isInteger(ev.created_at) && Number.isInteger(ev.kind)
        && Array.isArray(ev.tags) && typeof ev.content === 'string';
}

function failWaitersFor(url, message) {
    for (const w of [...waiters.values()]) if (w.url === url) w.finish('error', message);
    for (const s of [...subs.values()]) if (s.url === url) s.finish('error', message);
}

function getSocket(url) {
    const existing = sockets.get(url);
    if (existing && existing.ws.readyState <= WebSocket.OPEN) { // CONNECTING or OPEN
        existing.lastUsed = Date.now();
        return existing.ready;
    }

    const ws = new WebSocket(url);
    const entry = { ws, lastUsed: Date.now(), ready: null };
    entry.ready = new Promise((resolve, reject) => {
        ws.onopen = () => resolve(ws);
        ws.onerror = () => reject(new Error('Connection failed'));
    });
    entry.ready.catch(() => {}); // avoid unhandled rejection noise; callers handle it
    sockets.set(url, entry);

    ws.onmessage = (ev) => {
        entry.lastUsed = Date.now();
        let data;
        try { data = JSON.parse(ev.data); } catch (_) { return; }
        if (!Array.isArray(data)) return;
        if (data[0] === 'OK') {
            const w = waiters.get(`${url}|${data[1]}`);
            if (!w) return;
            const accepted = data[2] === true;
            const msg = typeof data[3] === 'string' ? data[3] : '';
            // "duplicate:" means the relay already has this exact event — count as success.
            w.finish(accepted || /^duplicate:/i.test(msg) ? 'ok' : 'rejected', msg);
        }
        else if (data[0] === 'EVENT' || data[0] === 'EOSE' || data[0] === 'CLOSED') {
            const sub = subs.get(`${url}|${data[1]}`);
            if (!sub) return;
            if (data[0] === 'EVENT') sub.onEvent(data[2]);
            else if (data[0] === 'EOSE') sub.finish('eose', '');
            else sub.finish('error', typeof data[2] === 'string' ? data[2] : 'Subscription closed by relay');
        }
        // NOTICE / AUTH ignored. (NIP-42 auth-required relays will answer OK false "auth-required:…".)
    };
    ws.onclose = () => {
        if (sockets.get(url) === entry) sockets.delete(url);
        failWaitersFor(url, 'Connection closed');
    };
    return entry.ready;
}

function publishToRelay(requestId, url, event, timeoutMs) {
    return new Promise((resolve) => {
        const key = `${url}|${event.id}`;
        let done = false;
        const timer = setTimeout(() => finish('timeout', `No response within ${Math.round(timeoutMs / 1000)}s`), timeoutMs);

        function finish(status, message) {
            if (done) return;
            done = true;
            clearTimeout(timer);
            waiters.delete(key);
            post({ type: 'relay-status', requestId, relay: url, status, message: message || '' });
            resolve({ relay: url, status, message: message || '' });
        }

        post({ type: 'relay-status', requestId, relay: url, status: 'connecting', message: '' });
        getSocket(url).then((ws) => {
            if (done) return;
            waiters.set(key, { url, finish });          // register BEFORE sending so a fast OK is never missed
            try {
                ws.send(JSON.stringify(['EVENT', event]));
                post({ type: 'relay-status', requestId, relay: url, status: 'sent', message: '' });
            } catch (err) {
                finish('error', err && err.message ? err.message : 'Send failed');
            }
        }).catch((err) => finish('error', err && err.message ? err.message : 'Connection failed'));
    });
}

async function eventIdOf(ev) {
    const ser = JSON.stringify([0, ev.pubkey, ev.created_at, ev.kind, ev.tags, ev.content]);
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(ser));
    return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}

function queryRelay(requestId, url, filter, timeoutMs, onEvent) {
    return new Promise((resolve) => {
        const subId = ('bs' + requestId).slice(0, 60);
        const key = `${url}|${subId}`;
        let done = false, count = 0, ws = null;
        const timer = setTimeout(() => finish('timeout', `No response within ${Math.round(timeoutMs / 1000)}s`), timeoutMs);

        function finish(status, message) {
            if (done) return;
            done = true;
            clearTimeout(timer);
            subs.delete(key);
            try { if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(['CLOSE', subId])); } catch (_) {}
            resolve({ relay: url, status, count, message: message || '' });
        }

        getSocket(url).then((sock) => {
            if (done) return;
            ws = sock;
            subs.set(key, { url, finish, onEvent: (ev) => { count++; onEvent(url, ev); } });
            ws.send(JSON.stringify(['REQ', subId, filter]));
        }).catch((err) => finish('error', err && err.message ? err.message : 'Connection failed'));
    });
}

async function handleQuery(m) {
    const { requestId } = m;
    const relays = [...new Set((m.relays || []).map(normalizeRelay).filter(Boolean))];
    if (!relays.length || !m.filter || typeof m.filter !== 'object') {
        return post({ type: 'error', requestId, message: 'Query needs a filter and at least one valid relay URL' });
    }
    const timeoutMs = m.timeoutMs > 0 ? m.timeoutMs : 7000;
    const raw = [];
    const perRelay = await Promise.all(relays.map(url =>
        queryRelay(requestId, url, m.filter, timeoutMs, (u, ev) => raw.push({ url: u, ev }))));

    const byId = new Map();
    for (const { url, ev } of raw) {
        try {
            if (!ev || typeof ev !== 'object' || !/^[0-9a-f]{64}$/.test(ev.id || '')) continue;
            if (!/^[0-9a-f]{64}$/.test(ev.pubkey || '') || !/^[0-9a-f]{128}$/.test(ev.sig || '')) continue;
            if (!Number.isInteger(ev.created_at) || !Number.isInteger(ev.kind) || !Array.isArray(ev.tags) || typeof ev.content !== 'string') continue;
            if (byId.has(ev.id)) { byId.get(ev.id).relays.push(url); continue; }
            if ((await eventIdOf(ev)) !== ev.id) continue;      // relay sent a mangled / forged id
            byId.set(ev.id, { id: ev.id, pubkey: ev.pubkey, created_at: ev.created_at, kind: ev.kind, tags: ev.tags, content: ev.content, sig: ev.sig, relays: [url] });
        } catch (_) { /* skip malformed */ }
    }
    post({ type: 'query-result', requestId, events: [...byId.values()], perRelay });
}

self.onmessage = async (e) => {
    const m = e.data || {};

    if (m.type === 'close') {
        for (const { ws } of sockets.values()) try { ws.close(); } catch (_) {}
        sockets.clear();
        return;
    }
    if (m.type === 'query') return handleQuery(m);
    if (m.type !== 'publish') return;

    const { requestId } = m;
    if (!validateSignedEvent(m.event)) {
        return post({ type: 'error', requestId, message: 'Event must be fully signed (id, pubkey, created_at, kind, tags, content, sig)' });
    }
    const relays = [...new Set((m.relays || []).map(normalizeRelay).filter(Boolean))];
    if (!relays.length) return post({ type: 'error', requestId, message: 'No valid relay URLs (wss://…) supplied' });

    const timeoutMs = m.timeoutMs > 0 ? m.timeoutMs : 7000;
    const results = await Promise.all(relays.map(url => publishToRelay(requestId, url, m.event, timeoutMs)));
    post({
        type: 'done',
        requestId,
        okCount: results.filter(r => r.status === 'ok').length,
        total: results.length,
        results
    });
};

// Close sockets that have been idle for a while (and have nothing pending).
setInterval(() => {
    const now = Date.now();
    for (const [url, entry] of sockets) {
        const pending = [...waiters.values(), ...subs.values()].some(w => w.url === url);
        if (!pending && now - entry.lastUsed > IDLE_CLOSE_MS) {
            try { entry.ws.close(); } catch (_) {}
            sockets.delete(url);
        }
    }
}, 15000);