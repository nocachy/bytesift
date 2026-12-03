/*
 * ByteSift — format registry (documents, packages, containers, AI models, firmware, data, certificates, archives).
 *
 * Every analyzer registers itself here with { id, priority, match(ctx), analyze(ctx) } and returns a plain result:
 *   { type, family, format, rows:[{k,v}], tags:[...], lists:[{title,items:[...]}], findings:[...], name?, version?, mime? }
 * The registry turns that into state.audit.file, which has ONE report schema, one card, and a generic diff, so adding a
 * format never needs changes in audit.js, diff.js or the report code.
 *
 * Load order: fmt-core.js first, then the fmt-*.js analyzer files, all after audit.js.
 * js.js calls ByteSiftFormats.analyzeFile(file, buffer, ext) for everything the older routes did not claim, and
 * ByteSiftFormats.analyzeLarge(file) before reading a very large file into memory.
 *
 * All analysis is static: nothing is executed, unpacked to disk, or sent anywhere.
 */
(function () {
	'use strict';

	const S = (v, n) => (typeof v === 'string' ? v : v == null ? '' : String(v)).slice(0, n);
	const A = (v, n) => (Array.isArray(v) ? v.slice(0, n) : []);
	const N = (v) => (Number.isFinite(v) && v >= 0 ? Math.min(v, Number.MAX_SAFE_INTEGER) : 0);
	const hex = (u8) => Array.from(u8, b => b.toString(16).padStart(2, '0')).join('');
	const clip = (s, n = 160) => String(s).trim().replace(/\s+/g, ' ').slice(0, n);
	const human = (n) => { const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0, v = n; while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; } return `${v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)} ${u[i]}`; };
	const ev = (source, path, value) => ({ source: S(source, 160), path: S(path, 100), value: S(value, 160) });
	const mk = (sev, cat, title, detail, evidence) => ({ sev, cat, title: S(title, 200), detail: S(detail || '', 400), evidence: A(evidence, 3) });
	const ensure = () => { if (!state.audit) state.audit = window.newAuditState(); return state.audit; };
	const td = (label) => new TextDecoder(label || 'utf-8');
	const latin1 = (u8, a = 0, b = u8.length) => td('latin1').decode(u8.subarray(a, b));
	const sha = async (alg, data) => hex(new Uint8Array(await crypto.subtle.digest(alg, data)));

	const entropy = (u8) => {
		if (!u8.length) return 0; const step = u8.length > 16 * 1024 * 1024 ? Math.ceil(u8.length / (16 * 1024 * 1024)) : 1;
		const c = new Uint32Array(256); let n = 0; for (let i = 0; i < u8.length; i += step) { c[u8[i]]++; n++; }
		let e = 0; for (let i = 0; i < 256; i++) if (c[i]) { const p = c[i] / n; e -= p * Math.log2(p); } return Math.round(e * 100) / 100;
	};
	function indexOfBytes(u8, pat, from = 0) {
		const first = pat[0]; let i = u8.indexOf(first, from);
		outer: while (i >= 0 && i + pat.length <= u8.length) { for (let k = 1; k < pat.length; k++) if (u8[i + k] !== pat[k]) { i = u8.indexOf(first, i + 1); continue outer; } return i; }
		return -1;
	}
	const bytes = (s) => Uint8Array.from(s, c => c.charCodeAt(0));

	// ---- compression / archives -----------------------------------------------------------------------------
	async function pipe(u8, format, max = 256 * 1024 * 1024) {
		if (typeof DecompressionStream === 'undefined') throw new Error('This browser cannot decompress data (DecompressionStream is missing). Use a current Chrome, Edge, Firefox or Safari.');
		const reader = new Blob([u8]).stream().pipeThrough(new DecompressionStream(format)).getReader(); const parts = []; let total = 0;
		for (;;) { const { done, value } = await reader.read(); if (done) break; total += value.length; if (total > max) { reader.cancel(); throw new Error(`Decompressed data exceeds ${human(max)}; stopped to protect the browser.`); } parts.push(value); }
		const out = new Uint8Array(total); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out;
	}
	const isGzip = (u8) => u8.length > 2 && u8[0] === 0x1f && u8[1] === 0x8b;
	const gunzip = (u8, max) => pipe(u8, 'gzip', max);
	// zlib (PDF Flate, PNG ...) first; raw deflate as the fallback
	const inflate = async (u8, max) => { try { return await pipe(u8, 'deflate', max); } catch (e) { return await pipe(u8, 'deflate-raw', max); } };

	function parseTar(b, limit = 200000) {
		const out = []; let o = 0; let longName = '';
		while (o + 512 <= b.length && out.length < limit) {
			if (b[o] === 0) { if (b.subarray(o, o + 512).every(x => x === 0)) break; }
			const str = (a, n) => { let s = ''; for (let i = a; i < a + n && b[o + i]; i++) s += String.fromCharCode(b[o + i]); return s; };
			let name = str(0, 100); const prefix = str(345, 155); const size = parseInt(str(124, 12).trim() || '0', 8) || 0; const type = str(156, 1) || '0';
			if (prefix && str(257, 5) === 'ustar') name = prefix + '/' + name;
			const start = o + 512; let nm = longName || name; longName = '';
			if (type === 'L') { longName = latin1(b, start, start + size).replace(/\0.*$/, ''); }
			else if (type === 'x' || type === 'g') { const m = /\d+ path=([^\n]+)\n/.exec(latin1(b, start, start + size)); if (m && type === 'x') longName = m[1]; }
			else out.push({ name: nm, size, type, start, mode: parseInt(str(100, 8).trim() || '0', 8) || 0, link: str(157, 100) });
			o = start + Math.ceil(size / 512) * 512;
		}
		return out;
	}
	const tarFile = (b, e) => b.subarray(e.start, e.start + e.size);
	const isTar = (u8) => u8.length >= 512 && latin1(u8, 257, 262) === 'ustar';
	async function openTar(u8) {                                     // gzip-wrapped or plain tar -> { bytes, entries }
		const raw = isGzip(u8) ? await gunzip(u8) : u8;
		return { bytes: raw, entries: parseTar(raw).filter(e => e.type === '0' || e.type === '7' || e.type === '\0') };
	}

	// ---- secrets ---------------------------------------------------------------------------------------------
	const redact = (s) => (s.length <= 8 ? s.slice(0, 2) + '…' : s.slice(0, 6) + '…' + s.slice(-2));
	const SECRETS = [
		['High', 'Unencrypted private key', /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----/g, false],
		['High', 'AWS access key id', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, true],
		['High', 'GitHub token', /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b/g, true],
		['High', 'Slack token', /\bxox[baprs]-[A-Za-z0-9-]{10,}/g, true],
		['High', 'Stripe live key', /\b[sr]k_live_[0-9a-zA-Z]{20,}/g, true],
		['Medium', 'Google API key', /\bAIza[0-9A-Za-z_-]{35}\b/g, true],
		['Medium', 'JSON Web Token', /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, true],
		['Medium', 'Credentials inside a URL', /\b[a-z][a-z0-9+.-]*:\/\/[^\s:@\/'"]{1,64}:[^\s@\/'"]{3,64}@[^\s'"]+/gi, true],
		['Medium', 'Hard-coded password or secret', /\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)["']?\s*[:=]\s*["'][^"'\s]{6,}["']/gi, true]
	];
	function secretScan(text, source, cat) {
		const out = [];
		for (const [sev, title, re, mask] of SECRETS) {
			re.lastIndex = 0; const hits = []; let m; while ((m = re.exec(text)) && hits.length < 3) hits.push(m);
			if (!hits.length) continue;
			if (title === 'Unencrypted private key' && /BEGIN ENCRYPTED/.test(hits[0][0])) continue;
			out.push(mk(sev, cat, `${title}${hits.length > 1 ? 's' : ''} found in ${source}`, 'Secrets that ship inside a file are readable by everyone who receives it. Rotate anything that was real.', hits.map(h => ev(source, title, mask ? redact(h[0]) : h[0].slice(0, 40)))));
		}
		return out;
	}
	const URL_RE = /\b(?:https?|ftp|wss?):\/\/[^\s"'<>)\]}\\]+/gi;
	const feedEndpoints = (text, source) => { if (typeof scanTextChunkForEndpoints === 'function' && text) scanTextChunkForEndpoints(text.length > 4 * 1024 * 1024 ? text.slice(0, 4 * 1024 * 1024) : text, source); };
	const HIDDEN = /[\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]|[\u{e0000}-\u{e007f}]/u;

	// ---- DER / ASN.1 -----------------------------------------------------------------------------------------
	function tlv(u8, p, end = u8.length) {
		if (p + 2 > end) return null; const tag = u8[p]; let l = u8[p + 1], q = p + 2;
		if (l & 0x80) { const nb = l & 0x7f; if (nb < 1 || nb > 4 || q + nb > end) return null; l = 0; for (let i = 0; i < nb; i++) l = l * 256 + u8[q++]; }
		if (q + l > end) return null; return { tag, start: p, hdr: q - p, vStart: q, vEnd: q + l, end: q + l };
	}
	const kids = (u8, n) => { const out = []; let p = n.vStart; while (p < n.vEnd) { const k = tlv(u8, p, n.vEnd); if (!k) break; out.push(k); p = k.end; } return out; };
	const oidStr = (u8, n) => { const b = u8.subarray(n.vStart, n.vEnd); if (!b.length) return ''; const a = [Math.floor(b[0] / 40), b[0] % 40]; let v = 0; for (let i = 1; i < b.length; i++) { v = v * 128 + (b[i] & 0x7f); if (!(b[i] & 0x80)) { a.push(v); v = 0; } } return a.join('.'); };
	const derStr = (u8, n) => (n.tag === 0x1e ? td('utf-16be').decode(u8.subarray(n.vStart, n.vEnd)) : td(n.tag === 0x0c ? 'utf-8' : 'latin1').decode(u8.subarray(n.vStart, n.vEnd)));
	const derTime = (u8, n) => { const s = latin1(u8, n.vStart, n.vEnd); const m = n.tag === 0x17 ? /^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?Z$/.exec(s) : /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?Z$/.exec(s); if (!m) return null; const y = n.tag === 0x17 ? (+m[1] >= 50 ? 1900 + +m[1] : 2000 + +m[1]) : +m[1]; return new Date(Date.UTC(y, +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0))); };

	// ---- registry --------------------------------------------------------------------------------------------
	const reg = [];
	const register = (def) => { reg.push(def); reg.sort((a, b) => (a.priority || 50) - (b.priority || 50)); };

	const FAMILIES = ['Mobile', 'Extension', 'Desktop', 'Document', 'Package', 'Container', 'AI', 'Firmware', 'Data', 'Security', 'Archive', 'Torrent', 'Other'];
	const LIMITATIONS = [
		'Static analysis only: the file was not executed, opened in its native application, or sent anywhere.',
		'Compressed or encrypted content that this browser tool cannot expand is reported as such, not inspected.',
		'"No indicators found" does not mean the file is safe.'
	];

	// Files that older routes in js.js already own: never claimed by the catch-all.
	const OWNED_EXT = /^(?:apk|aab|apks|xapk|ipa|crx|xpi|dex|xml)$/;

	function ctxOf(file, buffer, ext) {
		const u8 = new Uint8Array(buffer); const head = u8.subarray(0, 16);
		return { file, buffer, u8, ext: String(ext || '').toLowerCase(), head, name: file.name, isZip: u8[0] === 0x50 && u8[1] === 0x4b && (u8[2] === 3 || u8[2] === 5), isGzip: isGzip(u8), text: () => td().decode(u8.subarray(0, Math.min(u8.length, 32 * 1024 * 1024))) };
	}

	function commit(res, file) {
		const au = ensure();
		const f = { kind: 'file', family: res.family || 'Other', type: res.type || 'file', format: res.format || 'File', rows: res.rows || [], tags: res.tags || [], lists: res.lists || [], findings: res.findings || [] };
		au.file = f; au.empty = false;
		state.detectedFormat = f.format; state.mimeType = res.mime || state.mimeType || 'application/octet-stream'; state.appIdentifier = res.name || file.name;
		state.artifact = { type: f.type, name: res.name || file.name, version: res.version || undefined };
		if (!state.scannedFiles.length) state.scannedFiles.push(file.name);
		return true;
	}

	async function analyzeFile(file, buffer, ext) {
		const ctx = ctxOf(file, buffer, ext);
		for (const def of reg) {
			let ok = false; try { ok = def.match(ctx); } catch (_) { ok = false; }
			if (!ok) continue;
			updateProgress(`Reading ${def.label || def.id}...`, def.hint || 'Structure, embedded content and risk indicators', 40);
			let res = null;
			try { res = await def.analyze(ctx); } catch (e) { console.warn(`Analyzer ${def.id} failed`, e); if (def.strict) throw new Error(`This ${def.label || def.id} file could not be analysed: ${e && e.message ? e.message : 'unreadable structure'}.`); }
			if (res) return commit(res, file);
		}
		if (ctx.isZip || OWNED_EXT.test(ctx.ext) || (ctx.u8[0] === 0x43 && ctx.u8[1] === 0x72 && ctx.u8[2] === 0x32 && ctx.u8[3] === 0x34)) return false;   // ZIP-family and CRX: the existing routes
		return commit(await generic(ctx), file);
	}

	// Catch-all: identify, hash-independent triage, strings. Never throws "not a ZIP".
	const MAGICS = [
		['ELF executable', [0x7f, 0x45, 0x4c, 0x46]], ['Mach-O (32-bit)', [0xfe, 0xed, 0xfa, 0xce]], ['Mach-O (32-bit)', [0xce, 0xfa, 0xed, 0xfe]], ['Mach-O (64-bit)', [0xfe, 0xed, 0xfa, 0xcf]], ['Mach-O (64-bit)', [0xcf, 0xfa, 0xed, 0xfe]],
		['Universal Mach-O / Java class', [0xca, 0xfe, 0xba, 0xbe]], ['Windows executable (MZ)', [0x4d, 0x5a]], ['gzip', [0x1f, 0x8b]], ['bzip2', [0x42, 0x5a, 0x68]], ['xz', [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]],
		['Zstandard', [0x28, 0xb5, 0x2f, 0xfd]], ['7-Zip', [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]], ['RAR', [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07]], ['SQLite database', bytes('SQLite format 3\0')],
		['Parquet', bytes('PAR1')], ['OLE2 compound file', [0xd0, 0xcf, 0x11, 0xe0]], ['PNG image', [0x89, 0x50, 0x4e, 0x47]], ['JPEG image', [0xff, 0xd8, 0xff]], ['GIF image', bytes('GIF8')], ['PDF', bytes('%PDF')],
		['SquashFS', bytes('hsqs')], ['SquashFS (big-endian)', bytes('sqsh')], ['Device tree blob', [0xd0, 0x0d, 0xfe, 0xed]], ['U-Boot uImage', [0x27, 0x05, 0x19, 0x56]], ['Android boot image', bytes('ANDROID!')], ['Cabinet (MSCF)', bytes('MSCF')],
		['QEMU qcow disk', [0x51, 0x46, 0x49, 0xfb]], ['VMDK disk', bytes('KDMV')], ['Python pickle', [0x80, 0x02]], ['Python pickle', [0x80, 0x04]], ['Python pickle', [0x80, 0x05]], ['GGUF model', bytes('GGUF')]
	];
	const identify = (u8) => { for (const [name, sig] of MAGICS) { let ok = u8.length >= sig.length; for (let i = 0; ok && i < sig.length; i++) if (u8[i] !== sig[i]) ok = false; if (ok) return name; } return ''; };
	const looksText = (u8) => { const n = Math.min(u8.length, 4096); let bad = 0; for (let i = 0; i < n; i++) { const c = u8[i]; if (c === 0 || (c < 9) || (c > 13 && c < 32)) bad++; } return n > 0 && bad / n < 0.02; };

	async function generic(ctx) {
		const { u8, ext } = ctx; const id = identify(u8); const text = looksText(u8);
		const rows = [{ k: 'Size', v: human(u8.length) }, { k: 'Detected as', v: id || (text ? 'Plain text' : 'Unknown binary data') }, { k: 'Entropy', v: `${entropy(u8)} bits/byte` }];
		const findings = [mk('Info', 'Other', `${id || (text ? 'Text file' : 'Unrecognised file type')}${ext ? ' (.' + ext + ')' : ''}`, 'No dedicated analyzer exists for this type, so it was identified, scanned for strings, and checked for secrets.', [])];
		const ent = entropy(u8); if (!text && u8.length > 65536 && ent >= 7.5) findings.push(mk('Low', 'Other', 'Data is encrypted or compressed', 'Entropy this close to 8 bits per byte means the content cannot be read as it is.', [ev('file', 'entropy', String(ent))]));
		const scan = text ? ctx.text() : latin1(u8, 0, Math.min(u8.length, 32 * 1024 * 1024));
		findings.push(...secretScan(scan, 'the file', 'Other')); feedEndpoints(scan, ctx.name);
		return { type: 'file', family: 'Other', format: id || (text ? 'Text file' : 'Binary file'), rows, tags: [], lists: [], findings };
	}

	// Files too large to hold in memory: header-level analysis only (see ByteSiftFormats.large for registered handlers).
	const large = [];
	async function analyzeLarge(file) {
		for (const h of large) { try { if (await h.match(file)) { const res = await h.analyze(file); if (res) return commit(res, file); } } catch (e) { console.warn('large analyzer failed', e); } }
		return false;
	}

	// ---- report round trip + card ---------------------------------------------------------------------------
	function sanitize(d) {
		if (!d || typeof d !== 'object') return null;
		return {
			kind: 'file', family: FAMILIES.includes(d.family) ? d.family : 'Other', type: S(d.type, 40), format: S(d.format, 160),
			rows: A(d.rows, 60).filter(r => r && r.k).map(r => ({ k: S(r.k, 60), v: S(r.v, 400) })),
			tags: A(d.tags, 20).map(t => S(t, 60)),
			lists: A(d.lists, 6).filter(l => l && l.title).map(l => ({ title: S(l.title, 80), items: A(l.items, 60).map(i => S(i, 240)) })), findings: []
		};
	}
	function forReport(d) { const c = JSON.parse(JSON.stringify(d)); delete c.findings; return c; }
	function renderCard(d, h) {
		const { esc, card, chip } = h;
		const rows = d.rows.map(r => `<div class="flex flex-wrap gap-x-3 text-xs"><span class="w-32 shrink-0 text-slate-500">${esc(r.k)}</span><span class="text-slate-200 break-all">${esc(r.v)}</span></div>`).join('');
		const tags = d.tags.length ? `<div class="mt-3 flex flex-wrap gap-1.5">${d.tags.map(t => chip(t)).join('')}</div>` : '';
		const lists = d.lists.map(l => `<details class="mt-3"><summary class="text-xs text-slate-400 cursor-pointer">${esc(l.title)} (${l.items.length})</summary><div class="mt-2 max-h-72 overflow-auto space-y-0.5">${l.items.map(i => `<div class="text-[11px] font-mono text-slate-300 break-all">${esc(i)}</div>`).join('')}</div></details>`).join('');
		return card(d.format || 'File', `<div class="space-y-1.5">${rows}</div>${tags}${lists}<p class="mt-3 text-[11px] text-slate-500">Static analysis only. Nothing was executed or opened in its native application.</p>`, esc(d.family));
	}

	window.ByteSiftFormats = { register, analyzeFile, analyzeLarge, large, sanitize, forReport, renderCard, LIMITATIONS, FAMILIES, reg,
		util: { S, A, N, hex, clip, human, ev, mk, ensure, td, latin1, sha, entropy, indexOfBytes, bytes, pipe, gunzip, inflate, isGzip, parseTar, tarFile, isTar, openTar, secretScan, redact, feedEndpoints, URL_RE, HIDDEN, tlv, kids, oidStr, derStr, derTime, identify, looksText, MAGICS } };
})();
