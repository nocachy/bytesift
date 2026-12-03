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
 * ByteSift — open a published report by hash  (https://bytesift.nostrwat.ch/<sha256>)
 *
 * Two modes share one verified lookup (lookupReports):
 *   A. Permalink  /<sha256>  -> show the report (below).
 *   B. File drop  (js.js fires 'bytesift:file-hashed' as soon as SHA-256 exists) -> query relays IN PARALLEL with the local
 *      analysis and list existing reports (trusted authors first, one per author) in #nostrReportMeta.
 *
 * 1. Read the SHA-256 from window.BYTESIFT_REPORT (set by index.php) or the URL path.
 * 2. Ask the relays (relay.js 'query') for kind 35100 events with #d = <sha256>.
 * 3. Verify (event id + Schnorr signature via verify.js / noble, d/x tags == URL hash, schema), pick the newest
 *    per author (trusted authors first), hydrate the existing dashboard `state` and let js.js render it.
 *    If verify.js cannot be loaded the lookup FAILS CLOSED: unsigned-checked relay data is never displayed.
 *
 * Everything coming from relays is untrusted: it is validated and clamped here, and js.js
 * escapes all values when rendering.
 *
 * Needs (loaded before this file): js.js, publish.js (ByteSiftNostr: relays + npub helpers).
 * Globals set by index.php: window.BYTESIFT_REPORT (hash), window.BYTESIFT_TRUSTED_AUTHORS (hex / npub list).
 * Files in the same folder: relay.js, verify.js (ES module exporting verifyEvent).
 */
(function () {
	'use strict';

	const REPORT_KIND = 35100;
	const QUERY_TIMEOUT_MS = 7000;
	const MAX_CONTENT_CHARS = 512 * 1024;
	const MAX_ITEMS = 5000;
	const NOSTR = window.ByteSiftNostr || {};
	const SHA256_RE = /^[0-9a-f]{64}$/;
	const SCRIPT_BASE = (document.currentScript && document.currentScript.src) ? new URL('.', document.currentScript.src).href : 'js/';
	const RELAYS = (window.ByteSiftNostr && window.ByteSiftNostr.DEFAULT_RELAYS) || [];

	// Trusted publishers come from index.php ($trustedAuthors). Anyone can publish a kind-35100 report
	// for any hash, so a trusted author's report is shown first, ahead of newer reports from strangers.
	function normalizeTrusted(list) {
		const out = [];
		for (const raw of Array.isArray(list) ? list : []) {
			const v = String(raw || '').trim().toLowerCase();
			let hex = '';
			if (/^[0-9a-f]{64}$/.test(v)) hex = v;
			else if (/^npub1/.test(v) && NOSTR.npubDecode) { try { hex = NOSTR.npubDecode(v); } catch (_) {} }
			if (hex && !out.includes(hex)) out.push(hex);        // order = priority
		}
		return out;
	}
	const TRUSTED_AUTHORS = normalizeTrusted(window.BYTESIFT_TRUSTED_AUTHORS);
	const npubOf = (hex) => (NOSTR.npubEncode ? NOSTR.npubEncode(hex) : hex);

	const $ = (id) => document.getElementById(id);
	const str = (v, max) => (typeof v === 'string' ? v : v == null ? '' : String(v)).slice(0, max);
	const arr = (v) => (Array.isArray(v) ? v.slice(0, MAX_ITEMS) : []);

	function leadingZeroBits(hex) {
		let bits = 0;
		for (const ch of hex) { const n = parseInt(ch, 16); if (n === 0) { bits += 4; continue; } bits += Math.clz32(n) - 28; break; }
		return bits;
	}

	function requestedHash() {
		const fromPhp = (typeof window.BYTESIFT_REPORT === 'string' && window.BYTESIFT_REPORT) || '';
		if (fromPhp) return fromPhp.toLowerCase();
		const m = location.pathname.match(/\/([0-9a-fA-F]{32,128})\/?$/);
		return m ? m[1].toLowerCase() : '';
	}

	// verify.js is an ES module; dynamic import() works from this classic script (absolute URL, not page-relative).
	async function loadVerifier() {
		try {
			const mod = await import(SCRIPT_BASE + 'verify.js');
			return typeof mod.verifyEvent === 'function' ? mod.verifyEvent : null;
		} catch (err) {
			console.error('verify.js failed to load', err);
			return null;
		}
	}

	// ---------------------------------------------------------------- relay query
	function queryRelays(filter) {
		return new Promise((resolve, reject) => {
			let w;
			try { w = new Worker(SCRIPT_BASE + 'relay.js'); } catch (err) { return reject(err); }
			const requestId = Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
			const finish = (fn, v) => { clearTimeout(safety); w.terminate(); fn(v); };
			const safety = setTimeout(() => finish(reject, new Error('Relay lookup timed out.')), QUERY_TIMEOUT_MS + 5000);
			w.onmessage = (ev) => {
				const m = ev.data || {};
				if (m.requestId !== requestId) return;
				if (m.type === 'query-result') finish(resolve, m);
				else if (m.type === 'error') finish(reject, new Error(m.message));
			};
			w.onerror = () => finish(reject, new Error('Could not start relay worker (js/relay.js).'));
			w.postMessage({ type: 'query', requestId, relays: RELAYS, filter, timeoutMs: QUERY_TIMEOUT_MS });
		});
	}

	// ---------------------------------------------------------------- validation
	function tagValue(ev, name) { const t = ev.tags.find(t => Array.isArray(t) && t[0] === name); return t ? String(t[1] || '') : ''; }

	function parseReport(ev, sha) {
		if (ev.kind !== REPORT_KIND) return null;
		if (tagValue(ev, 'd') !== sha) return null;
		const x = tagValue(ev, 'x'); if (x && x !== sha) return null;
		if (ev.content.length > MAX_CONTENT_CHARS) return null;
		let r; try { r = JSON.parse(ev.content); } catch (_) { return null; }
		if (!r || typeof r !== 'object' || r.schema !== 'bytesift.report/1') return null;
		if (String(r.sha256 || '').toLowerCase() !== sha) return null;
		return r;
	}

	// Query relays, verify every event (id + Schnorr signature via verify.js), keep valid reports for this hash,
	// newest per author, trusted authors first. Throws {code:'verifier'} if verify.js cannot load (fail closed).
	async function lookupReports(sha) {
		const [res, verifyEvent] = await Promise.all([
			queryRelays({ kinds: [REPORT_KIND], '#d': [sha], limit: 50 }),
			loadVerifier()
		]);
		if (!verifyEvent) { const e = new Error('signature verifier unavailable'); e.code = 'verifier'; throw e; }

		const candidates = [];
		for (const ev of res.events) {
			const report = parseReport(ev, sha);
			if (!report) continue;
			let ok = false;
			try { ok = verifyEvent({ id: ev.id, pubkey: ev.pubkey, created_at: ev.created_at, kind: ev.kind, tags: ev.tags, content: ev.content, sig: ev.sig }); } catch (_) {}
			if (!ok) continue;
			ev._report = report;
			candidates.push(ev);
		}
		// newest event per author (replaceable semantics)
		const perAuthor = new Map();
		for (const ev of candidates.sort((a, b) => b.created_at - a.created_at || b.id.localeCompare(a.id))) {
			if (!perAuthor.has(ev.pubkey)) perAuthor.set(ev.pubkey, ev);
		}
		let list = [...perAuthor.values()];
		if (TRUSTED_AUTHORS.length) {
			const rank = (e) => { const i = TRUSTED_AUTHORS.indexOf(e.pubkey); return i < 0 ? 1e9 : i; };
			list = list.sort((a, b) => rank(a) - rank(b));         // stable: trusted first (in configured order), rest newest-first
		}
		return { list, perRelay: res.perRelay, candidates: res.events.length };
	}

	// ---------------------------------------------------------------- hydrate dashboard state
	function hydrate(r, sha) {
		const riskOk = { 'High Risk': 1, 'Sensitive': 1, 'Normal': 1 };
		const confOk = { High: 1, Medium: 1, Low: 1 };
		const SRC = ['published report'];

		state.fileName = str(r.fileName, 260) || sha;
		state.fileSize = Number.isFinite(r.size) && r.size >= 0 ? r.size : 0;
		state.detectedFormat = str(r.format, 80) || 'Unknown format';
		state.appIdentifier = str(r.appId, 300) || 'Unknown';
		const n = Number.isInteger(r.scannedFiles) ? Math.min(Math.max(r.scannedFiles, 0), 1e6) : 0;
		state.scannedFiles = new Array(n).fill('(not included in published report)');
		state.sha256 = sha;
		state.mimeType = str(r.mimeType, 100);
		state.viewOnly = true;

		state.permissions = arr(r.permissions).filter(p => p && p.name).map(p => {
			const name = str(p.name, 300);
			const rule = PERMISSION_RULES.find(x => x.pattern.test(name));
			return {
				name,
				category: str(p.category, 80) || (name.startsWith('android.permission.') ? 'Android System Permission' : 'Custom App Permission'),
				riskLevel: riskOk[p.risk] ? p.risk : 'Normal',
				description: rule ? `${rule.label}: ${rule.desc}` : 'Declared in the analyzed package',
				sources: SRC.slice()
			};
		});
		state.endpoints = arr(r.endpoints).filter(e => e && e.value).map(e => ({ value: str(e.value, 1000), type: str(e.type, 40) || ((String(e.value).match(/^(https?|wss?):\/\//i) || [])[1] || 'IPv4').toUpperCase().replace('IPV4', 'IPv4'), isNoise: false, sources: SRC.slice() }));
		state.components = arr(r.components).filter(c => c && c.name).map(c => ({ name: str(c.name, 500), type: str(c.type, 80) || 'Component', sources: SRC.slice() }));
		state.secrets = arr(r.secrets).filter(s => s && s.type).map(s => ({
			confidence: confOk[s.confidence] ? s.confidence : 'Low',
			type: str(s.type, 100),
			value: str(s.value, 300),
			sources: SRC.slice()
		}));
		const detected = new Set(arr(r.backendServices).map(x => str(x, 80)));
		state.backendServices = BACKEND_SERVICE_DEFS.map(d => ({ id: d.id, name: d.name, detected: detected.has(d.name), evidence: [] }));
		state.rawStrings = [];
		state.audit = (window.ByteSiftAudit && window.ByteSiftAudit.fromReport) ? window.ByteSiftAudit.fromReport(r.audit) : null;
		if (state.audit && !r.audit) state.audit.empty = true;
	}

	// ---------------------------------------------------------------- meta card
	function renderMeta(sel, all, report, perRelay, sha) {
		const box = $('nostrReportMeta');
		if (!box) return;
		box.textContent = '';
		box.dataset.mode = 'view';
		const npub = npubOf(sel.pubkey);
		const trusted = TRUSTED_AUTHORS.includes(sel.pubkey);

		const row = (label, valueNode) => {
			const d = document.createElement('div');
			d.className = 'flex flex-wrap items-center gap-x-3 gap-y-1 text-xs';
			const l = document.createElement('span'); l.className = 'w-24 shrink-0 text-slate-400'; l.textContent = label;
			d.append(l, valueNode); box.appendChild(d);
		};
		const text = (t, cls = 'text-slate-200 font-mono break-all') => { const s = document.createElement('span'); s.className = cls; s.textContent = t; return s; };

		const head = document.createElement('div');
		head.className = 'flex flex-wrap items-center gap-2 pb-1';
		const verdict = str(report.verdict, 20) || 'unknown';
		const vcls = { clean: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30', suspicious: 'bg-amber-500/15 text-amber-300 border-amber-500/30', malicious: 'bg-rose-500/15 text-rose-300 border-rose-500/30' }[verdict] || 'bg-slate-700/40 text-slate-300 border-slate-600';
		const badge = text('Claimed verdict: ' + verdict, 'px-2.5 py-0.5 rounded-md border text-xs font-semibold ' + vcls);
		const title = text('Published Nostr report', 'text-sm font-semibold text-white');
		head.append(title, badge);
		box.appendChild(head);

		row('Author', text(npub, 'text-slate-200 font-mono break-all'));
		row('Trust', trusted
			? text('ByteSift-signed report: signed by a key this site is configured to trust. Still a claim by that publisher, not proof the app is safe.', 'text-emerald-300')
			: text('Unverified third-party report: no established trust relationship with this publisher. The verdict is only their claim.', TRUSTED_AUTHORS.length ? 'text-amber-300' : 'text-slate-400'));
		if (report.analyzer && typeof report.analyzer === 'object') row('Analyzer', text(`${str(report.analyzer.name, 40)} ${str(report.analyzer.version, 20)}`.trim(), 'text-slate-200 font-mono'));
		const risk = report.risk && typeof report.risk === 'object' ? report.risk : null;
		if (risk && Array.isArray(risk.basis) && risk.basis.length) row('Basis', text(risk.basis.slice(0, 6).map(b => str(b, 160)).join(' · '), 'text-slate-300'));
		if (risk && Array.isArray(risk.limitations) && risk.limitations.length) row('Limitations', text(risk.limitations.slice(0, 6).map(b => str(b, 160)).join(' '), 'text-slate-500'));
		row('Published', text(new Date(sel.created_at * 1000).toLocaleString(), 'text-slate-200'));
		if (report.artifact && typeof report.artifact === 'object') row('Artifact', text([str(report.artifact.type, 40), [str(report.artifact.name, 120), str(report.artifact.version, 40)].filter(Boolean).join(' ')].filter(Boolean).join(' · '), 'text-slate-200 font-mono'));
		row('SHA-256', text(sha));
		if (/^[0-9a-f]{40}$/.test(report.sha1 || '')) row('SHA-1', text(report.sha1));
		if (/^[0-9a-f]{32}$/.test(report.md5 || '')) row('MD5', text(report.md5));
		const seen = sel.relays.length;
		const asked = perRelay.length;
		row('Seen on', text(`${seen} of ${asked} relays`, 'text-slate-200'));
		const pow = leadingZeroBits(sel.id);
		if (pow >= 8) row('Proof of work', text(`${pow} bits (NIP-13)`, 'text-slate-200'));
		row('Signature', text('Verified in your browser ✓', 'text-emerald-400'));

		const lists = (report.truncatedLists && typeof report.truncatedLists === 'object') ? report.truncatedLists
			: (report.truncated && typeof report.truncated === 'object') ? report.truncated : null;   // older reports
		if (report.truncated && lists) {
			const kept = (k) => { const v = k.split('.').reduce((a, p) => (a == null ? a : a[p]), report); return Array.isArray(v) ? v.length : null; };
			const parts = Object.entries(lists).slice(0, 12).map(([k, total]) => { const n = kept(k); return `${str(k, 30)} ${n == null ? '' : n + ' of '}${Number(total) || '?'}`; });
			row('Note', text('Long lists were trimmed to fit relay limits (' + parts.join(', ') + '). Analyze the file locally for the full data. Secret values are masked.', 'text-amber-300'));
		} else {
			row('Note', text('Secret values are masked in published reports.', 'text-slate-400'));
		}

		// Author switcher when several people published a report for this hash
		if (all.length > 1) {
			const select = document.createElement('select');
			select.className = 'bg-slate-950 border border-slate-700 text-xs text-slate-200 rounded px-2 py-1 max-w-full';
			all.forEach((e, i) => {
				const o = document.createElement('option');
				const np = npubOf(e.pubkey) + (TRUSTED_AUTHORS.includes(e.pubkey) ? ' (ByteSift-signed)' : '');
				o.value = String(i); o.textContent = `${np.slice(0, 14)}… — ${new Date(e.created_at * 1000).toLocaleDateString()}`;
				if (e === sel) o.selected = true;
				select.appendChild(o);
			});
			select.addEventListener('change', () => show(all[Number(select.value)], all, perRelay, sha));
			row(`${all.length} authors`, select);
		}
		box.classList.remove('hidden');
	}

	function show(ev, all, perRelay, sha) {
		const report = ev._report;
		hydrate(report, sha);
		renderMeta(ev, all, report, perRelay, sha);
		finalizeAndRenderDashboard();
		$('resetBtn').querySelector('span').textContent = 'Analyze a File';
	}

	// ---------------------------------------------------------------- main
	function fail(msg, type, showDrop) {
		loadingState.classList.add('hidden');
		if (showDrop !== false) dropZoneContainer.classList.remove('hidden');
		showNotification(msg, type || 'warning');
	}

	async function run() {
		const sha = requestedHash();
		if (!sha) return;                                   // plain home page, nothing to do

		dropZoneContainer.classList.add('hidden');
		loadingState.classList.remove('hidden');

		if (!SHA256_RE.test(sha)) {
			return fail('Only 64-character SHA-256 hashes can be looked up. MD5 / SHA-1 lookups are not supported.');
		}
		if (!RELAYS.length) return fail('No relays configured (publish.js DEFAULT_RELAYS).', 'error');

		try {
			updateProgress('Looking up report…', `Asking ${RELAYS.length} Nostr relays for ${sha.slice(0, 12)}…`, 30);
			let found;
			try { found = await lookupReports(sha); }
			catch (err) { if (err && err.code === 'verifier') return fail('Could not load the signature verifier (js/verify.js), so this report cannot be trusted or shown.', 'error'); throw err; }
			const res = { perRelay: found.perRelay };
			let list = found.list;

			// optional ?author=<hex|npub> to pick a specific publisher
			const wanted = new URLSearchParams(location.search).get('author');
			let sel = list[0];
			if (wanted) {
				let hex = wanted.toLowerCase();
				if (/^npub1/.test(hex) && NOSTR.npubDecode) { try { hex = NOSTR.npubDecode(hex); } catch (_) {} }
				sel = list.find(e => e.pubkey === hex) || sel;
			}

			if (!sel) {
				const reached = res.perRelay.filter(r => r.status === 'eose').length;
				if (reached === 0) return fail('Could not reach any relay to look up this report. Check your connection and try again.', 'error');
				return fail(`No ByteSift report has been published for this hash (${reached}/${res.perRelay.length} relays answered). You can analyze the file yourself and publish one.`);
			}
			show(sel, list, res.perRelay, sha);
		} catch (err) {
			console.error(err);
			fail('Report lookup failed: ' + (err && err.message ? err.message : err), 'error');
		}
	}

	// =================================================================
	// Mode B: existing reports for a file the user just dropped
	// =================================================================
	let lookupToken = 0;
	const num = (v) => (Number.isFinite(v) && v >= 0 ? Math.min(v, 1e9) : 0);
	const VERDICT_CLS = { clean: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30', suspicious: 'bg-amber-500/15 text-amber-300 border-amber-500/30', malicious: 'bg-rose-500/15 text-rose-300 border-rose-500/30', unknown: 'bg-slate-700/40 text-slate-300 border-slate-600' };
	const verdictOf = (r) => (Object.prototype.hasOwnProperty.call(VERDICT_CLS, r && r.verdict) ? r.verdict : 'unknown');
	const el = (tag, cls, txt) => { const n = document.createElement(tag); if (cls) n.className = cls; if (txt != null) n.textContent = txt; return n; };

	function syncMetaVisibility() {
		const box = $('nostrReportMeta'), dash = $('resultsDashboard');
		if (!box) return;
		const has = box.childElementCount > 0 && (box.dataset.mode === 'view' || box.dataset.mode === 'shared');
		box.classList.toggle('hidden', !(has && dash && !dash.classList.contains('hidden')));
	}
	function clearMeta() {
		const box = $('nostrReportMeta');
		if (!box) return;
		box.textContent = ''; box.dataset.mode = ''; box.dataset.sha = '';
		box.classList.add('hidden');
	}

	// Facts about the set of reports, never one blended score.
	function distributionText(list) {
		const counts = {};
		list.forEach(e => { const v = verdictOf(e._report); counts[v] = (counts[v] || 0) + 1; });
		const versions = [...new Set(list.map(e => { const a = e._report.analyzer; return a && typeof a === 'object' ? `${str(a.name, 20)} ${str(a.version, 12)}`.trim() : 'unknown analyzer'; }))];
		const newest = Math.max(...list.map(e => e.created_at)), oldest = Math.min(...list.map(e => e.created_at));
		const d = (t) => new Date(t * 1000).toLocaleDateString();
		return `${list.length} distinct publisher${list.length === 1 ? '' : 's'} · claimed verdicts: ${Object.entries(counts).map(([k, v]) => `${v} ${k}`).join(', ')} · analyzers: ${versions.slice(0, 4).join(', ')} · ${oldest === newest ? d(newest) : d(oldest) + ' – ' + d(newest)}`;
	}
	const highTitles = (r) => (Array.isArray(r.audit && r.audit.findings) ? r.audit.findings.filter(f => f && f.sev === 'High' && typeof f.title === 'string').map(f => f.title.slice(0, 120)) : null);
	function commonHighFindings(list) {
		const sets = list.map(e => highTitles(e._report)).filter(Boolean);
		if (sets.length < 2) return null;
		return sets[0].filter(t => sets.every(s => s.includes(t))).slice(0, 5);
	}

	function renderSharedReports(sha, list) {
		const box = $('nostrReportMeta');
		if (!box) return;
		box.textContent = '';
		box.dataset.mode = 'shared'; box.dataset.sha = sha;

		const head = el('div', 'flex flex-wrap items-center gap-2');
		head.append(el('h3', 'text-sm font-semibold text-white', 'Shared Nostr reports for this file'), el('span', 'px-2 py-0.5 rounded-full text-xs bg-purple-500/20 text-purple-300', String(list.length)));
		box.appendChild(head);
		const anyTrusted = list.some(e => TRUSTED_AUTHORS.includes(e.pubkey));
		box.appendChild(el('p', 'text-xs text-slate-400', 'Other people already published a ByteSift report for this exact SHA-256. Signatures were verified in your browser.'
			+ (TRUSTED_AUTHORS.length && !anyTrusted ? ' None of these authors is on the trusted list.' : '')));

		box.appendChild(el('p', 'text-xs text-slate-300', distributionText(list)));
		const common = commonHighFindings(list);
		if (common !== null) box.appendChild(el('p', 'text-xs ' + (common.length ? 'text-slate-300' : 'text-slate-500'), common.length ? `High findings that every report with audit data agrees on: ${common.join('; ')}.` : 'These reports do not share any High-severity finding.'));

		for (const ev of list.slice(0, 5)) {
			const r = ev._report, trusted = TRUSTED_AUTHORS.includes(ev.pubkey), npub = npubOf(ev.pubkey);
			const row = el('div', 'flex flex-wrap items-center gap-x-3 gap-y-1 rounded-lg border px-3 py-2 ' + (trusted ? 'border-emerald-500/40 bg-emerald-500/5' : 'border-slate-800 bg-slate-950/50'));
			row.appendChild(el('span', 'font-mono text-xs ' + (trusted ? 'text-emerald-300' : 'text-slate-200'), npub.slice(0, 14) + '…' + npub.slice(-6)));
			row.appendChild(el('span', 'text-[11px] ' + (trusted ? 'text-emerald-400' : 'text-slate-500'), trusted ? 'ByteSift-signed report' : 'Unverified third-party report'));
			const v = verdictOf(r);
			row.appendChild(el('span', 'px-2 py-0.5 rounded-md border text-[11px] font-semibold ' + VERDICT_CLS[v], 'claims: ' + v));
			const s = (r.summary && typeof r.summary === 'object') ? r.summary : {};
			const high = Array.isArray(r.audit && r.audit.findings) ? r.audit.findings.filter(f => f && f.sev === 'High').length : 0;
			row.appendChild(el('span', 'text-xs text-slate-400', `${new Date(ev.created_at * 1000).toLocaleDateString()} · ${ev.relays.length} relay${ev.relays.length === 1 ? '' : 's'} · ${num(s.permissions)} permissions (${num(s.highRiskPermissions)} high-risk) · ${num(s.secrets)} secrets` + (high ? ` · ${high} high finding${high === 1 ? '' : 's'}` : '')));
			const a = el('a', 'ml-auto text-xs text-cyan-400 hover:text-cyan-300 underline', 'Open report ↗');
			a.href = (NOSTR.PERMALINK_BASE || '/') + sha + '?author=' + npub; a.target = '_blank'; a.rel = 'noopener';
			row.appendChild(a);
			box.appendChild(row);
		}
		if (list.length > 5) box.appendChild(el('p', 'text-xs text-slate-500', `+${list.length - 5} more author${list.length - 5 === 1 ? '' : 's'}`));
		const cmp = el('p', 'text-xs'); cmp.id = 'nostrCompare'; box.appendChild(cmp);
		box._first = list[0];
		syncMetaVisibility();
		updateCompare();
	}

	// Once the local analysis is done, say whether it agrees with the top-ranked shared report.
	function updateCompare() {
		const box = $('nostrReportMeta'), cmp = $('nostrCompare');
		if (!box || !cmp || box.dataset.mode !== 'shared' || typeof state === 'undefined' || state.sha256 !== box.dataset.sha || typeof computeVerdict !== 'function') return;
		const dash = $('resultsDashboard');
		if (!dash || dash.classList.contains('hidden')) return;
		const first = box._first, theirs = verdictOf(first._report), mine = computeVerdict();
		const who = TRUSTED_AUTHORS.includes(first.pubkey) ? 'the ByteSift-signed report' : 'the newest report';
		const theirHigh = highTitles(first._report), localHigh = (state.audit && Array.isArray(state.audit.findings)) ? state.audit.findings.filter(f => f.sev === 'High').map(f => f.title) : [];
		const lines = ['SHA-256 matches the file you dropped.'];
		lines.push(mine === theirs ? `Your local analysis reaches the same claim: “${mine}”.` : `Your local analysis says “${mine}”, but ${who} claims “${theirs}”. Compare the findings before trusting either.`);
		if (theirHigh && theirHigh.length) { const rep = theirHigh.filter(t => localHigh.includes(t)); lines.push(`${rep.length} of ${theirHigh.length} High finding${theirHigh.length === 1 ? '' : 's'} in ${who} reproduced locally.`); }
		cmp.className = 'text-xs space-y-0.5 ' + (mine === theirs ? 'text-emerald-400' : 'text-amber-300');
		cmp.textContent = '';
		lines.forEach(t => { const d = document.createElement('div'); d.textContent = t; cmp.appendChild(d); });
	}

	// Fire-and-forget: never blocks or fails the local analysis.
	async function fetchAndRenderNostrReports(sha) {
		const token = ++lookupToken;
		if (!SHA256_RE.test(sha) || !RELAYS.length) return;
		try {
			const found = await lookupReports(sha);
			if (token !== lookupToken || typeof state === 'undefined' || state.sha256 !== sha) return;   // user moved on to another file
			if (!found.list.length) { clearMeta(); return; }
			renderSharedReports(sha, found.list);
		} catch (err) {
			console.warn('Shared report lookup failed:', err && err.message ? err.message : err);
		}
	}

	window.addEventListener('bytesift:file-hashed', (e) => {
		const sha = e && e.detail && e.detail.sha256;
		if (!sha) return;
		clearMeta();
		fetchAndRenderNostrReports(sha);                         // runs while js.js keeps unpacking
	});
	window.addEventListener('bytesift:published', (e) => {
		const sha = e && e.detail && e.detail.sha256;
		if (sha) setTimeout(() => { if (typeof state !== 'undefined' && state.sha256 === sha) fetchAndRenderNostrReports(sha); }, 1500);
	});
	window.addEventListener('bytesift:report-ready', () => {
		const box = $('nostrReportMeta');
		if (box && box.dataset.mode === 'view' && !(typeof state !== 'undefined' && state.viewOnly)) clearMeta();   // stale permalink card
		syncMetaVisibility();
		updateCompare();
	});
	$('resetBtn').addEventListener('click', () => {
		lookupToken++;                                            // drop any in-flight lookup
		clearMeta();
		const base = location.pathname.replace(/[0-9a-fA-F]{32,128}\/?$/, '');
		try { history.replaceState(null, '', base || '/'); } catch (_) {}
		window.BYTESIFT_REPORT = '';
	});

	window.ByteSiftLookup = lookupReports;                                   // used by diff.js
	window.ByteSiftTrust = { isTrusted: (hex) => TRUSTED_AUTHORS.includes(hex), npubOf };

	run();
})();