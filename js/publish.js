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
 * ByteSift — 1-click "Publish to Nostr"
 *
 * Flow: validate report -> pick signer (NIP-07 today, pluggable) -> getPublicKey -> (NIP-13 PoW in pw.js workers)
 *       -> signEvent -> verify -> broadcast via relay.js -> per-relay status + share links.
 *
 * Signers are objects { id, label, missingMessage, isAvailable(), getPublicKey(), signEvent(template) }.
 * Add more (NIP-46 bunker, local key, …) with ByteSiftNostr.registerSigner(signer).
 *
 * Depends on (all classic scripts, loaded before this one): js.js (buildReportData, state, copyToClipboard).
 * Workers pw.js / relay.js / sha256.umd.min.js are resolved relative to THIS script's URL.
 */
(function () {
	'use strict';

	// =====================================================================
	// CONFIG
	// =====================================================================
	const DEFAULT_RELAYS = [
		'wss://relay.damus.io',
		'wss://nos.lol',
		'wss://relay.primal.net',
		'wss://relay.nostr.band',
		'wss://nostr.mom'
	];
	const TARGET_POW_DIFFICULTY = 20;     // leading zero bits (NIP-13). 0 disables PoW. ~16 = instant, 20 = a few seconds, 24+ = slow.
	const RELAY_TIMEOUT_MS = 7000;        // per relay: connect + wait for ["OK", ...]
	const CONFIRM_BEFORE_PUBLISH = true;  // show the exact SHA-256 + what becomes public, and require a click
	const DISCOVER_USER_RELAYS = true;    // also publish to the signer's own write relays (NIP-65, kind 10002)
	const MAX_USER_RELAYS = 5;
	const DISCOVERY_TIMEOUT_MS = 3000;
	const REPORT_KIND = 35100;            // addressable (30000–39999)
	const PERMALINK_BASE = 'https://bytesift.nostrwat.ch/';
	const MAX_CONTENT_BYTES = 56 * 1024;  // hard ceiling for the content JSON; tags + envelope keep the whole event < 64 KB
	// Per-list caps applied BEFORE publishing (full data stays local: analyze the file again or use "Download JSON Report").
	// Dotted keys address nested lists. Totals remain visible in report.summary.
	const LIST_CAPS = {
		permissions: 300, endpoints: 200, components: 200, secrets: 100, backendServices: 50,
		'audit.components': 150, 'audit.deepLinks': 100, 'audit.trackers': 120, 'audit.crypto': 40,
		'audit.findings': 80, 'audit.native.libs': 100, 'audit.pkg.deps.list': 150, 'audit.pkg.natives': 40, 'audit.pkg.notable': 30
	};
	// Never published, even if a future version of the analyzer adds them: bulky telemetry.
	const STRIP_KEYS = ['rawStrings', 'strings', 'scannedInternalFiles', 'scannedFileList', 'noiseEndpoints', 'schemaNoiseEndpoints'];
	const MAX_POW_WORKERS = 4;
	const NADDR_RELAY_HINTS = 2;          // how many accepting relays to embed in the naddr

	const SCRIPT_BASE = (document.currentScript && document.currentScript.src) ? new URL('.', document.currentScript.src).href : 'js/';
	const SHA256_RE = /^[0-9a-f]{64}$/;

	// =====================================================================
	// EVENT CONSTRUCTION
	// =====================================================================
	function buildReportEvent(reportData, pubkey) {
		const sha = reportData.sha256;
		const verdict = reportData.verdict || 'unknown';
		const tags = [
			['d', sha],
			['x', sha],
			['verdict', verdict]
		];
		if (reportData.mimeType) tags.push(['m', reportData.mimeType]);
		tags.push(['size', String(reportData.size)]);
		if (reportData.artifact && /^[a-z0-9-]{1,40}$/.test(reportData.artifact.type || '')) tags.push(['artifact-type', reportData.artifact.type]);
		if (reportData.artifact && typeof reportData.artifact.purl === 'string' && /^pkg:[\w.+-]+\/[^\s]{1,300}$/.test(reportData.artifact.purl)) tags.push(['i', reportData.artifact.purl]);   // single-letter tag: relays can index it
		tags.push(['alt', `ByteSift security analysis report for SHA-256 ${sha}: ${verdict}`]);

		return {
			kind: REPORT_KIND,
			created_at: Math.floor(Date.now() / 1000),
			pubkey,
			tags,
			content: JSON.stringify(reportData)
		};
	}

	function validateReportData(r) {
		if (!r || typeof r !== 'object') throw new PublishError('No report available to publish.', 'validate');
		if (typeof r.sha256 !== 'string' || !SHA256_RE.test(r.sha256)) {
			throw new PublishError('This report has no valid SHA-256 (64 lowercase hex chars), so it cannot be published.', 'validate');
		}
		if (!Number.isFinite(r.size) || r.size < 0) throw new PublishError('Report is missing a valid file size.', 'validate');
		return r;
	}

	// List keys may be dotted paths, e.g. "audit.components".
	const getPath = (o, p) => p.split('.').reduce((a, k) => (a == null ? a : a[k]), o);
	const setPath = (o, p, v) => { const ks = p.split('.'); const last = ks.pop(); const t = ks.reduce((a, k) => (a == null ? a : a[k]), o); if (t) t[last] = v; };
	const HEX = (v, n) => typeof v === 'string' && new RegExp('^[0-9a-f]{' + n + '}$').test(v);
	const enc = new TextEncoder();
	const jsonBytes = (o) => enc.encode(JSON.stringify(o)).length;

	// Endpoints worth keeping first: raw IPs, WebSockets, then cleartext http, then https.
	const endpointRank = (e) => { const v = String((e && e.value) || ''); return /^\d{1,3}(\.\d{1,3}){3}/.test(v) || (e && e.type === 'IPv4') ? 0 : /^wss?:/i.test(v) ? 1 : /^http:/i.test(v) ? 2 : 3; };

	// Fields the viewer can re-derive are not published (view.js derives them again).
	const deriveEndpointType = (v) => { const m = String(v).match(/^(https?|wss?):\/\//i); return m ? m[1].toUpperCase() : 'IPv4'; };
	const derivePermCategory = (n) => (String(n).startsWith('android.permission.') ? 'Android System Permission' : 'Custom App Permission');

	// Step 1: strip bulky telemetry, drop derivable fields and cap every list. Marks report.truncated = true when anything was cut.
	function slimReport(report) {
		STRIP_KEYS.forEach(k => { delete report[k]; });
		if (Array.isArray(report.permissions)) report.permissions = report.permissions.map(p => (p.category && p.category !== derivePermCategory(p.name) ? { name: p.name, risk: p.risk, category: p.category } : { name: p.name, risk: p.risk }));
		if (Array.isArray(report.endpoints)) report.endpoints = report.endpoints.map(e => (e.type && e.type !== deriveEndpointType(e.value) ? { value: e.value, type: e.type } : { value: e.value }));
		if (Array.isArray(report.secrets)) report.secrets = report.secrets.map(x => ({ ...x, sources: (x.sources || []).slice(0, 1) }));
		if (!HEX(report.sha1, 40)) delete report.sha1;
		if (!HEX(report.md5, 32)) delete report.md5;
		const cut = {};
		if (Array.isArray(report.endpoints)) report.endpoints = report.endpoints.map((e, i) => [endpointRank(e), i, e]).sort((a, b) => a[0] - b[0] || a[1] - b[1]).map(x => x[2]);
		for (const [k, cap] of Object.entries(LIST_CAPS)) {
			const v = getPath(report, k);
			if (Array.isArray(v) && v.length > cap) { cut[k] = v.length; setPath(report, k, v.slice(0, cap)); }
		}
		if (Object.keys(cut).length) { report.truncated = true; report.truncatedLists = cut; }
		return report;
	}

	// Step 2 (safety net): if still over MAX_CONTENT_BYTES, halve the biggest list until it fits.
	function fitReportToLimit(report) {
		if (jsonBytes(report) <= MAX_CONTENT_BYTES) return report;
		const lists = Object.keys(LIST_CAPS);
		const len = (k) => { const v = getPath(report, k); return Array.isArray(v) ? v.length : 0; };
		const bytes = (k) => JSON.stringify(getPath(report, k) || []).length;
		const cut = { ...(report.truncatedLists || {}) };

		let guard = 300;
		while (jsonBytes(report) > MAX_CONTENT_BYTES && guard-- > 0) {
			let biggest = null;
			for (const k of lists) if (len(k) > 0 && (!biggest || bytes(k) > bytes(biggest))) biggest = k;
			if (!biggest) break;
			if (!(biggest in cut)) cut[biggest] = len(biggest);
			setPath(report, biggest, getPath(report, biggest).slice(0, Math.floor(len(biggest) / 2)));
		}
		report.truncated = true;
		report.truncatedLists = cut;
		if (jsonBytes(report) > MAX_CONTENT_BYTES) throw new PublishError('Report is too large to publish even after trimming.', 'validate');
		return report;
	}

	// =====================================================================
	// BECH32 / NIP-19 naddr (no dependencies)
	// =====================================================================
	const B32 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
	function b32Polymod(values) {
		const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
		let chk = 1;
		for (const v of values) {
			const top = chk >>> 25;
			chk = ((chk & 0x1ffffff) << 5) ^ v;
			for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= GEN[i];
		}
		return chk;
	}
	function toWords(bytes) {
		const out = [];
		let acc = 0, bits = 0;
		for (const b of bytes) {
			acc = (acc << 8) | b;
			bits += 8;
			while (bits >= 5) { bits -= 5; out.push((acc >>> bits) & 31); }
			acc &= (1 << bits) - 1;
		}
		if (bits > 0) out.push((acc << (5 - bits)) & 31);
		return out;
	}
	function bech32Encode(hrp, bytes) {
		const words = toWords(bytes);
		const hrpExp = [...hrp].map(c => c.charCodeAt(0) >> 5).concat([0], [...hrp].map(c => c.charCodeAt(0) & 31));
		const mod = b32Polymod(hrpExp.concat(words, [0, 0, 0, 0, 0, 0])) ^ 1;
		const checksum = [0, 1, 2, 3, 4, 5].map(i => (mod >>> (5 * (5 - i))) & 31);
		return hrp + '1' + words.concat(checksum).map(w => B32[w]).join('');
	}
	function hexToBytes(hex) {
		const out = new Uint8Array(hex.length / 2);
		for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
		return out;
	}
	function encodeNaddr({ identifier, pubkey, kind, relays = [] }) {
		const enc = new TextEncoder();
		const tlv = [];
		const push = (type, bytes) => { tlv.push(type, bytes.length, ...bytes); };
		push(0, enc.encode(identifier));
		relays.forEach(r => push(1, enc.encode(r)));
		push(2, hexToBytes(pubkey));
		push(3, new Uint8Array([(kind >>> 24) & 255, (kind >>> 16) & 255, (kind >>> 8) & 255, kind & 255]));
		return bech32Encode('naddr', Uint8Array.from(tlv));
	}

	function bech32Decode(str) {
		str = String(str).toLowerCase();
		const pos = str.lastIndexOf('1');
		if (pos < 1 || pos + 7 > str.length) throw new Error('Invalid bech32 string');
		const hrp = str.slice(0, pos);
		const data = [...str.slice(pos + 1)].map(c => { const i = B32.indexOf(c); if (i < 0) throw new Error('Invalid bech32 character'); return i; });
		const hrpExp = [...hrp].map(c => c.charCodeAt(0) >> 5).concat([0], [...hrp].map(c => c.charCodeAt(0) & 31));
		if (b32Polymod(hrpExp.concat(data)) !== 1) throw new Error('Invalid bech32 checksum');
		let acc = 0, bits = 0;
		const out = [];
		for (const w of data.slice(0, -6)) {
			acc = (acc << 5) | w; bits += 5;
			while (bits >= 8) { bits -= 8; out.push((acc >>> bits) & 255); }
			acc &= (1 << bits) - 1;
		}
		return { hrp, bytes: Uint8Array.from(out) };
	}
	const bytesToHex = (b) => Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
	function npubEncode(hex) { return bech32Encode('npub', hexToBytes(hex)); }
	function npubDecode(npub) {
		const { hrp, bytes } = bech32Decode(npub);
		if (hrp !== 'npub' || bytes.length !== 32) throw new Error('Not a valid npub');
		return bytesToHex(bytes);
	}

	// =====================================================================
	// SIGNERS (NIP-07 now; register more later)
	// =====================================================================
	const SIGNERS = [{
		id: 'nip07',
		label: 'NIP-07 browser extension',
		missingMessage: 'No Nostr signer found. Install or unlock a NIP-07 browser extension (Alby, nos2x, Flamingo…) and try again.',
		isAvailable: () => !!(window.nostr && typeof window.nostr.getPublicKey === 'function' && typeof window.nostr.signEvent === 'function'),
		getPublicKey: () => window.nostr.getPublicKey(),
		signEvent: (template) => window.nostr.signEvent(template)
	}];
	function registerSigner(signer) {
		const ok = signer && signer.id && ['isAvailable', 'getPublicKey', 'signEvent'].every(k => typeof signer[k] === 'function');
		if (!ok) throw new Error('Signer needs id, isAvailable(), getPublicKey() and signEvent()');
		const i = SIGNERS.findIndex(x => x.id === signer.id);
		if (i >= 0) SIGNERS[i] = signer; else SIGNERS.push(signer);
	}
	// First available signer wins (registration order). Swap for a picker UI when there are several.
	const pickSigner = () => SIGNERS.find(s => { try { return s.isAvailable(); } catch (_) { return false; } }) || null;

	// =====================================================================
	// CRYPTO HELPERS
	// =====================================================================
	async function computeEventId(ev) {
		const ser = JSON.stringify([0, ev.pubkey, ev.created_at, ev.kind, ev.tags, ev.content]);
		const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(ser));
		return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
	}
	function leadingZeroBits(hex) {
		let bits = 0;
		for (const ch of hex) {
			const n = parseInt(ch, 16);
			if (n === 0) { bits += 4; continue; }
			bits += Math.clz32(n) - 28;
			break;
		}
		return bits;
	}

	// =====================================================================
	// PoW (pw.js) — parallel workers
	// =====================================================================
	function minePow(template, difficulty, onProgress, job) {
		return new Promise((resolve, reject) => {
			const n = Math.max(1, Math.min(MAX_POW_WORKERS, (navigator.hardwareConcurrency || 2) - 1));
			const counts = new Array(n).fill(0);
			const workers = [];
			const stop = () => workers.forEach(w => w.terminate());
			job.cancel = () => { stop(); reject(new PublishError('Publishing cancelled.', 'cancelled')); };

			for (let i = 0; i < n; i++) {
				let w;
				try { w = new Worker(SCRIPT_BASE + 'pw.js'); }
				catch (err) { stop(); return reject(new PublishError('Could not start PoW worker: ' + err.message, 'pow')); }
				workers.push(w);
				w.onmessage = (ev) => {
					const m = ev.data || {};
					if (m.type === 'progress') {
						counts[i] = m.hashes;
						onProgress(counts.reduce((a, b) => a + b, 0));
					} else if (m.type === 'found') {
						stop();
						resolve({ event: m.event, id: m.id });
					} else if (m.type === 'error') {
						stop();
						reject(new PublishError('Proof-of-work failed: ' + m.message, 'pow'));
					}
				};
				w.onerror = (ev) => { stop(); reject(new PublishError('PoW worker error: ' + (ev.message || 'could not load pw.js / sha256.umd.min.js'), 'pow')); };
				w.postMessage({ type: 'mine', event: template, difficulty, startNonce: i, step: n });
			}
		});
	}

	// =====================================================================
	// Relay broadcast (relay.js)
	// =====================================================================
	let relayWorker = null;
	function broadcast(signed, relays, onStatus) {
		return new Promise((resolve, reject) => {
			if (!relayWorker) relayWorker = new Worker(SCRIPT_BASE + 'relay.js');
			const w = relayWorker;
			const requestId = Date.now().toString(36) + Math.random().toString(36).slice(2);
			let settled = false;

			const cleanup = () => { settled = true; clearTimeout(safety); w.removeEventListener('message', onMsg); w.removeEventListener('error', onErr); };
			const onMsg = (ev) => {
				const m = ev.data || {};
				if (m.requestId !== requestId) return;
				if (m.type === 'relay-status') onStatus(m);
				else if (m.type === 'done') { cleanup(); resolve(m); }
				else if (m.type === 'error') { cleanup(); reject(new PublishError(m.message, 'relay')); }
			};
			const onErr = () => { if (!settled) { cleanup(); relayWorker = null; reject(new PublishError('Relay worker failed to load (js/relay.js).', 'relay')); } };
			const safety = setTimeout(() => { if (!settled) { cleanup(); reject(new PublishError('Relay broadcast timed out.', 'relay')); } }, RELAY_TIMEOUT_MS + 5000);

			w.addEventListener('message', onMsg);
			w.addEventListener('error', onErr);
			w.postMessage({ type: 'publish', requestId, event: signed, relays, timeoutMs: RELAY_TIMEOUT_MS });
		});
	}

	// =====================================================================
	// UI
	// =====================================================================
	class PublishError extends Error {
		constructor(message, code) { super(message); this.code = code; }
	}

	const $ = (id) => document.getElementById(id);
	const published = new Map();   // sha256 -> { results, links }   (session-level duplicate guard)
	let busy = false;
	let job = { cancel: null };

	const currentSha = () => (typeof state !== 'undefined' && state.sha256) || '';

	function setButton(label, { disabled = false, working = false } = {}) {
		const btn = $('publishNostrBtn');
		if (!btn) return;
		$('publishNostrLabel').textContent = label;
		btn.disabled = disabled;
		btn.classList.toggle('opacity-60', disabled);
		btn.classList.toggle('cursor-not-allowed', disabled);
		btn.classList.toggle('animate-pulse', working);
	}

	function setStatus(text, tone = 'info') {
		const el = $('nostrStatus');
		if (!el) return;
		$('nostrPublishPanel').classList.remove('hidden');
		el.textContent = text;
		el.className = 'text-sm font-medium ' + ({
			info: 'text-slate-200', success: 'text-emerald-400', error: 'text-rose-400', warn: 'text-amber-400'
		}[tone] || 'text-slate-200');
	}

	function showCancel(visible) { $('nostrCancelBtn').classList.toggle('hidden', !visible); }

	function renderRelays(map) {
		const list = $('nostrRelayList');
		list.textContent = '';
		const colors = { connecting: 'bg-slate-500', sent: 'bg-sky-400', ok: 'bg-emerald-400', rejected: 'bg-rose-400', timeout: 'bg-amber-400', error: 'bg-rose-400' };
		const labels = { connecting: 'Connecting…', sent: 'Waiting for OK…', ok: 'Accepted', rejected: 'Rejected', timeout: 'Timed out', error: 'Error' };
		for (const [relay, r] of map) {
			const row = document.createElement('div');
			row.className = 'flex items-center justify-between gap-3 text-xs font-mono py-1';
			const left = document.createElement('div');
			left.className = 'flex items-center gap-2 min-w-0';
			const dot = document.createElement('span');
			dot.className = 'w-2 h-2 rounded-full shrink-0 ' + (colors[r.status] || 'bg-slate-500');
			const name = document.createElement('span');
			name.className = 'truncate text-slate-300';
			name.textContent = relay.replace(/^wss?:\/\//, '');
			left.append(dot, name);
			const right = document.createElement('span');
			right.className = 'text-slate-400 truncate max-w-[55%] text-right';
			// relay messages are untrusted text -> textContent only
			right.textContent = (labels[r.status] || r.status) + (r.message && r.status !== 'ok' ? ` — ${r.message}` : '');
			row.append(left, right);
			list.appendChild(row);
		}
	}

	function renderLinks(links) {
		const box = $('nostrLinks');
		box.textContent = '';
		for (const [label, value] of [['Permalink', links.permalink], ['naddr', links.naddr]]) {
			const row = document.createElement('div');
			row.className = 'flex items-center gap-2';
			const tag = document.createElement('span');
			tag.className = 'text-xs text-slate-400 w-16 shrink-0';
			tag.textContent = label;
			const input = document.createElement('input');
			input.type = 'text'; input.readOnly = true; input.value = value;
			input.className = 'flex-grow min-w-0 px-2 py-1 bg-slate-950 border border-slate-700 rounded text-xs font-mono text-slate-200';
			input.addEventListener('focus', () => input.select());
			const btn = document.createElement('button');
			btn.type = 'button';
			btn.className = 'px-2.5 py-1 text-xs rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200';
			btn.textContent = 'Copy';
			btn.addEventListener('click', async () => {
				try { await navigator.clipboard.writeText(value); btn.textContent = 'Copied'; setTimeout(() => btn.textContent = 'Copy', 1500); }
				catch (_) { if (typeof copyToClipboard === 'function') copyToClipboard(value, `${label} copied.`); }
			});
			row.append(tag, input, btn);
			box.appendChild(row);
		}
		box.classList.remove('hidden');
	}

	function resetPanel() {
		const panel = $('nostrPublishPanel');
		if (!panel) return;
		panel.classList.add('hidden');
		$('nostrStatus').textContent = '';
		$('nostrRelayList').textContent = '';
		$('nostrLinks').textContent = '';
		$('nostrLinks').classList.add('hidden');
		showCancel(false);
		['nostrConfirm', 'nostrRetryBtn'].forEach(id => { const x = $(id); if (x) x.remove(); });
	}

	// Called when a new report is displayed (or the user resets).
	function refreshForCurrentReport() {
		if (busy) return;
		resetPanel();
		const viewOnly = typeof state !== 'undefined' && state.viewOnly;     // report opened from Nostr, not analyzed locally
		$('publishNostrBtn').classList.toggle('hidden', !!viewOnly);
		if (viewOnly) return;
		const sha = currentSha();
		if (!sha) { setButton('Publish to Nostr', { disabled: true }); $('publishNostrBtn').title = 'SHA-256 unavailable in this browser context'; return; }
		$('publishNostrBtn').title = 'Sign this report with your Nostr extension and publish it to relays';
		const prev = published.get(sha);
		if (prev) {
			setButton('Published ✓', { disabled: true });
			renderRelays(prev.results);
			renderLinks(prev.links);
			if (prev.ctx) showRetry(prev.ctx, prev.results);
			setStatus(`Published to ${prev.okCount}/${prev.results.size} relays · ${(prev.contentBytes / 1024).toFixed(1)} KB${prev.truncated ? ' (long lists trimmed)' : ''}`, 'success');
		} else {
			setButton('Publish to Nostr');
		}
	}

	// =====================================================================
	// Relay discovery (NIP-65) — the signer's own write relays, signature-verified
	// =====================================================================
	async function loadVerifier() {
		try { const mod = await import(SCRIPT_BASE + 'verify.js'); return typeof mod.verifyEvent === 'function' ? mod.verifyEvent : null; }
		catch (_) { return null; }
	}
	function queryOnce(filter, relays, timeoutMs) {
		return new Promise((resolve, reject) => {
			let w;
			try { w = new Worker(SCRIPT_BASE + 'relay.js'); } catch (err) { return reject(err); }
			const requestId = 'd' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
			const finish = (fn, v) => { clearTimeout(safety); w.terminate(); fn(v); };
			const safety = setTimeout(() => finish(reject, new Error('timeout')), timeoutMs + 3000);
			w.onmessage = (ev) => { const m = ev.data || {}; if (m.requestId !== requestId) return; if (m.type === 'query-result') finish(resolve, m); else if (m.type === 'error') finish(reject, new Error(m.message)); };
			w.onerror = () => finish(reject, new Error('relay worker failed'));
			w.postMessage({ type: 'query', requestId, relays, filter, timeoutMs });
		});
	}
	async function discoverUserRelays(pubkey) {
		try {
			const [res, verifyEvent] = await Promise.all([queryOnce({ kinds: [10002], authors: [pubkey], limit: 5 }, DEFAULT_RELAYS, DISCOVERY_TIMEOUT_MS), loadVerifier()]);
			if (!verifyEvent) return [];
			const evs = res.events.filter(e => e.kind === 10002 && e.pubkey === pubkey && verifyEvent({ id: e.id, pubkey: e.pubkey, created_at: e.created_at, kind: e.kind, tags: e.tags, content: e.content, sig: e.sig }));
			evs.sort((a, b) => b.created_at - a.created_at);
			if (!evs.length) return [];
			const out = [];
			for (const t of evs[0].tags) {
				if (!Array.isArray(t) || t[0] !== 'r' || typeof t[1] !== 'string') continue;
				if (t[2] && t[2] !== 'write') continue;                       // read-only relay
				let u; try { u = new URL(t[1]); } catch (_) { continue; }
				const loopback = u.protocol === 'ws:' && /^(localhost|127\.0\.0\.1|\[::1\])$/.test(u.hostname);   // dev only
				if (u.protocol !== 'wss:' && !loopback) continue;             // never downgrade to plain ws:// on the internet
				let href = u.href; if (u.pathname === '/' && !u.search && !u.hash) href = href.slice(0, -1);
				if (!out.includes(href) && !DEFAULT_RELAYS.includes(href)) out.push(href);
				if (out.length >= MAX_USER_RELAYS) break;
			}
			return out;
		} catch (_) { return []; }                                           // discovery is best-effort, never blocks publishing
	}

	// =====================================================================
	// Pre-publish review
	// =====================================================================
	function confirmPublish(report, contentBytes) {
		return new Promise((resolve) => {
			const panel = $('nostrPublishPanel');
			panel.classList.remove('hidden');
			const box = document.createElement('div');
			box.id = 'nostrConfirm';
			box.className = 'rounded-xl border border-amber-500/40 bg-amber-500/5 p-4 space-y-3';
			const add = (parent, tag, cls, text) => { const n = document.createElement(tag); n.className = cls; if (text != null) n.textContent = text; parent.appendChild(n); return n; };
			const row = (label, value, mono) => { const d = add(box, 'div', 'text-xs flex flex-wrap gap-x-3'); add(d, 'span', 'w-24 shrink-0 text-slate-400', label); add(d, 'span', 'text-slate-200 break-all ' + (mono ? 'font-mono' : ''), value); };
			const n = (k) => (Array.isArray(report[k]) ? report[k].length : 0);
			const total = (k, sk) => (report.summary && Number.isFinite(report.summary[sk]) ? report.summary[sk] : n(k));

			add(box, 'h4', 'text-sm font-semibold text-amber-200', 'Review before publishing');
			add(box, 'p', 'text-xs text-slate-300', 'Your local analysis is private. Publishing creates a PUBLIC Nostr event signed with your key. Relays may keep copies indefinitely, so treat it as permanent.');
			row('File', `${report.fileName || '(unnamed)'} · ${report.format || 'unknown format'} · ${Number(report.size || 0).toLocaleString()} bytes`);
			row('SHA-256', report.sha256, true);
			if (report.sha1) row('SHA-1', report.sha1, true);
			if (report.md5) row('MD5', report.md5, true);
			add(box, 'p', 'text-xs text-amber-300', 'Check that the SHA-256 matches the file you intend to attest to.');
			const verdict = report.verdict || 'unknown';
			row('Your claim', `Verdict “${verdict}” — a claim made under your key, not a fact.` + (report.risk && report.risk.basis ? ' Basis: ' + report.risk.basis.join('; ') : ''));
			row('Included', [`${n('permissions')} permissions`, `${n('endpoints')} of ${total('endpoints', 'activeEndpoints')} endpoints`, `${n('components')} of ${total('components', 'components')} components`, `${n('secrets')} secrets (values masked)`, report.audit ? `${(report.audit.findings || []).length} audit findings` : null].filter(Boolean).join(' · '));
			row('Not included', 'raw strings, internal file list, noise endpoints. Size ' + (contentBytes / 1024).toFixed(1) + ' KB.');

			const btns = add(box, 'div', 'flex gap-2 pt-1');
			const ok = add(btns, 'button', 'px-3 py-1.5 text-xs font-semibold rounded-lg bg-purple-600 hover:bg-purple-500 text-white', 'Publish publicly');
			const no = add(btns, 'button', 'px-3 py-1.5 text-xs rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200', 'Cancel');
			ok.type = no.type = 'button';
			const done = (v) => { window.removeEventListener('bytesift:file-hashed', onNewFile); box.remove(); resolve(v); };
			const onNewFile = () => done(false);                                  // another file was dropped: never publish for the old one
			window.addEventListener('bytesift:file-hashed', onNewFile);
			ok.addEventListener('click', () => done(true));
			no.addEventListener('click', () => done(false));
			panel.insertBefore(box, $('nostrRelayList'));
			setStatus('Waiting for your confirmation…');
		});
	}

	// =====================================================================
	// Result handling (shared by the first broadcast and by "Retry failed relays")
	// =====================================================================
	function applyResult(ctx, relayMap) {
		const ok = [...relayMap.entries()].filter(([, r]) => r.status === 'ok').map(([u]) => u);
		if (!ok.length) return false;
		const links = {
			permalink: PERMALINK_BASE + ctx.sha,
			naddr: encodeNaddr({ identifier: ctx.sha, pubkey: ctx.pubkey, kind: REPORT_KIND, relays: ok.slice(0, NADDR_RELAY_HINTS) })
		};
		published.set(ctx.sha, { results: relayMap, okCount: ok.length, links, contentBytes: ctx.contentBytes, truncated: ctx.truncated, ctx });
		if (currentSha() === ctx.sha) {
			renderRelays(relayMap);
			renderLinks(links);
			setStatus(`Published to ${ok.length}/${relayMap.size} relays · ${(ctx.contentBytes / 1024).toFixed(1)} KB${ctx.truncated ? ' (long lists trimmed; full data stays local)' : ''}${ctx.extra ? ` · includes ${ctx.extra} of your own relay${ctx.extra > 1 ? 's' : ''} (NIP-65)` : ''}${ctx.warn || ''}. Relay acceptance is not a global guarantee.`, 'success');
			setButton('Published ✓', { disabled: true });
			showRetry(ctx, relayMap);
			window.dispatchEvent(new CustomEvent('bytesift:published', { detail: { sha256: ctx.sha } }));
		}
		return true;
	}

	function showRetry(ctx, relayMap) {
		const old = $('nostrRetryBtn'); if (old) old.remove();
		const failed = [...relayMap.entries()].filter(([, r]) => r.status !== 'ok').map(([u]) => u);
		if (!failed.length || currentSha() !== ctx.sha) return;
		const b = document.createElement('button');
		b.id = 'nostrRetryBtn'; b.type = 'button';
		b.className = 'px-3 py-1.5 text-xs rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200';
		b.textContent = `Retry ${failed.length} failed relay${failed.length > 1 ? 's' : ''}`;
		b.addEventListener('click', async () => {
			b.disabled = true; b.textContent = 'Retrying…';
			failed.forEach(u => relayMap.set(u, { status: 'connecting', message: '' }));
			renderRelays(relayMap);
			try {
				const done = await broadcast(ctx.signed, failed, (m) => { relayMap.set(m.relay, { status: m.status, message: m.message }); if (currentSha() === ctx.sha) renderRelays(relayMap); });
				done.results.forEach(r => relayMap.set(r.relay, { status: r.status, message: r.message }));
			} catch (err) { failed.forEach(u => relayMap.set(u, { status: 'error', message: err && err.message ? err.message : 'retry failed' })); }
			if (!applyResult(ctx, relayMap)) {
				renderRelays(relayMap);
				setStatus('Still no relay accepted the report. Try again later or check your relay list.', 'error');
				showRetry(ctx, relayMap);
			}
		});
		$('nostrRelayList').insertAdjacentElement('afterend', b);
	}

	// =====================================================================
	// 1-CLICK FLOW
	// =====================================================================
	async function onPublishClick() {
		if (busy) return;
		busy = true;                     // lock synchronously: no double-clicks
		job = { cancel: null };
		resetPanel();

		let sha = '';
		const stillCurrent = () => currentSha() === sha;
		try {
			// 0. Validate report BEFORE anything else (no PoW / signing on bad data)
			if (typeof state !== 'undefined' && state.hashReady) { setStatus('Finishing file hashes…'); await state.hashReady; }   // SHA-1 + MD5 run in the background
			const report = fitReportToLimit(slimReport(validateReportData(buildReportData())));
			const contentBytes = jsonBytes(report);
			sha = report.sha256;
			if (published.has(sha)) throw new PublishError('This report was already published in this session.', 'duplicate');

			// 0b. Let the user see exactly what becomes public (and the exact hash) before anything is signed
			if (CONFIRM_BEFORE_PUBLISH) {
				setButton('Review before publishing…', { disabled: true, working: false });
				if (!(await confirmPublish(report, contentBytes))) throw new PublishError('Publishing cancelled. Nothing was signed or sent.', 'cancelled');
			}

			// 1. Any signer available?
			const signer = pickSigner();
			if (!signer) throw new PublishError(SIGNERS.map(x => x.missingMessage).filter(Boolean)[0] || 'No Nostr signer available.', 'signer');

			// 2. Pubkey (required before PoW: it is part of the event id)
			setButton('Waiting for signer…', { disabled: true, working: true });
			setStatus('Requesting your public key…');
			let pubkey;
			try { pubkey = await signer.getPublicKey(); }
			catch (err) { throw new PublishError('Public key request was denied or failed' + (err && err.message ? `: ${err.message}` : '.'), 'signer'); }
			if (typeof pubkey !== 'string' || !SHA256_RE.test(pubkey.toLowerCase())) throw new PublishError('Signer returned an invalid public key.', 'signer');
			pubkey = pubkey.toLowerCase();

			// 2b. Relays: configured defaults + the signer's own write relays (NIP-65), best-effort
			const relays = DEFAULT_RELAYS.slice();
			let extra = 0;
			if (DISCOVER_USER_RELAYS) {
				setStatus('Looking up your relay list (NIP-65)…');
				for (const u of await discoverUserRelays(pubkey)) if (!relays.includes(u)) { relays.push(u); extra++; }
			}

			let template = buildReportEvent(report, pubkey);
			let minedId = null;

			// 3. PoW
			if (TARGET_POW_DIFFICULTY > 0) {
				setButton('Mining PoW…', { disabled: true, working: true });
				setStatus(`Mining proof-of-work (${TARGET_POW_DIFFICULTY} bits)…`);
				showCancel(true);
				const mined = await minePow(template, TARGET_POW_DIFFICULTY, (hashes) => {
					if (stillCurrent()) setStatus(`Mining proof-of-work (${TARGET_POW_DIFFICULTY} bits)… ${hashes.toLocaleString()} hashes`);
				}, job);
				showCancel(false);
				template = mined.event;
				minedId = mined.id;
			}

			// 4. Sign
			setButton('Awaiting signature…', { disabled: true, working: true });
			setStatus(`Approve the signature in your signer (${signer.label || signer.id})…`);
			let signed;
			try { signed = await signer.signEvent(JSON.parse(JSON.stringify(template))); }
			catch (err) {
				const msg = (err && (err.message || String(err))) || '';
				if (!msg || /reject|denied|declin|cancel|refus|user/i.test(msg)) throw new PublishError('Signing cancelled.', 'cancelled');
				throw new PublishError('Signing failed: ' + msg, 'sign');
			}
			if (!signed || typeof signed !== 'object' || !/^[0-9a-f]{128}$/.test(signed.sig || '')) {
				throw new PublishError('Signer returned an invalid signed event.', 'sign');
			}
			signed.pubkey = (signed.pubkey || pubkey).toLowerCase();
			if (signed.pubkey !== pubkey) throw new PublishError('Signed event pubkey does not match the signer key.', 'sign');

			// Make sure the extension returned a well-formed event (and did not alter PoW'd fields)
			const expectedId = await computeEventId(signed);
			if (signed.id && signed.id !== expectedId) throw new PublishError('Signed event id is inconsistent; refusing to broadcast.', 'sign');
			signed.id = expectedId;
			let warn = '';
			if (TARGET_POW_DIFFICULTY > 0 && leadingZeroBits(signed.id) < TARGET_POW_DIFFICULTY) {
				warn = ' (your signer modified the event, so the proof-of-work was not preserved)';
			} else if (minedId && minedId !== signed.id) {
				warn = ' (event id changed during signing)';
			}

			// 5. Broadcast
			setButton('Broadcasting…', { disabled: true, working: true });
			setStatus('Broadcasting to relays…' + warn);
			const relayMap = new Map(relays.map(r => [r, { status: 'connecting', message: '' }]));
			if (stillCurrent()) renderRelays(relayMap);
			const done = await broadcast(signed, relays, (m) => {
				relayMap.set(m.relay, { status: m.status, message: m.message });
				if (!stillCurrent()) return;
				const ok = [...relayMap.values()].filter(r => r.status === 'ok').length;
				renderRelays(relayMap);
				setStatus(`Broadcasting… ${ok}/${relayMap.size} relays confirmed`);
			});

			// 6. Result
			done.results.forEach(r => relayMap.set(r.relay, { status: r.status, message: r.message }));
			const ctx = { signed, sha, pubkey, contentBytes, truncated: !!report.truncated, warn, extra };
			if (!applyResult(ctx, relayMap)) {
				if (stillCurrent()) { renderRelays(relayMap); showRetry(ctx, relayMap); }
				throw new PublishError('No relay accepted the report. You can retry the relays below.', 'relay');
			}
		} catch (err) {
			showCancel(false);
			const code = err && err.code;
			const message = err instanceof PublishError ? err.message : 'Unexpected error: ' + (err && err.message ? err.message : err);
			if (!(err instanceof PublishError)) console.error(err);
			setStatus(message, code === 'cancelled' ? 'warn' : 'error');
			// restore button (a duplicate means it is already published -> keep locked)
			if (code === 'duplicate') setButton('Published ✓', { disabled: true });
			else setButton('Publish to Nostr');
		} finally {
			busy = false;
			job = { cancel: null };
			if (!currentSha() || (sha && currentSha() !== sha)) refreshForCurrentReport();
		}
	}

	// =====================================================================
	// WIRING
	// =====================================================================
	function init() {
		const btn = $('publishNostrBtn');
		if (!btn) return;
		btn.addEventListener('click', onPublishClick);
		$('nostrCancelBtn').addEventListener('click', () => { if (job.cancel) job.cancel(); });
		window.addEventListener('bytesift:report-ready', refreshForCurrentReport);
		const reset = $('resetBtn');
		if (reset) reset.addEventListener('click', () => { if (!busy) resetPanel(); });
		window.addEventListener('beforeunload', () => { if (relayWorker) relayWorker.postMessage({ type: 'close' }); });
	}

	window.ByteSiftNostr = { buildReportEvent, encodeNaddr, npubEncode, npubDecode, registerSigner, slimReport, fitReportToLimit, DEFAULT_RELAYS, TARGET_POW_DIFFICULTY, PERMALINK_BASE, REPORT_KIND, MAX_CONTENT_BYTES, LIST_CAPS };
	init();
})();