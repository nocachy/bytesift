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
 * ByteSift — document auditor: Office Open XML (docx / xlsx / pptx and macro-enabled variants) and legacy
 * Office (doc / xls / ppt). Fully client side. Nothing is opened, rendered or executed: macros and
 * embedded files are read as bytes and described.
 *
 * Observations, not verdicts: "contains active content" is a fact; "malicious" is an interpretation. Every finding carries
 * evidence ({source, path, value}) so another analyst can reproduce it.
 *
 *   OOXML    VBA macros (CFB + MS-OVBA decompression), Excel 4.0 macro sheets, DDE, remote templates / linked objects /
 *            remote images, embedded OLE packages, ActiveX, hidden sheets, metadata
 *   OLE2     Word / Excel / PowerPoint 97-2003: VBA, XLM macro sheets (BIFF BOUNDSHEET), embedded packages, summary info
 *
 * Limits are stated in the report: encrypted content cannot be inspected.
 * Classic script, loaded after audit.js / pkg.js. Uses globals from js.js (state, JSZip, scanTextChunkForEndpoints, updateProgress).
 */
(function () {
	'use strict';

	const LIM = { PART: 8 * 1024 * 1024, SCAN_TOTAL: 48 * 1024 * 1024, INFLATE: 64 * 1024 * 1024, ZIP_PART: 64 * 1024 * 1024, ZIP_TOTAL: 768 * 1024 * 1024 };
	const S = (v, n) => (typeof v === 'string' ? v : v == null ? '' : String(v)).slice(0, n);
	const A = (v, n) => (Array.isArray(v) ? v.slice(0, n) : []);
	const N = (v) => (Number.isFinite(v) && v >= 0 ? Math.min(v, 1e9) : 0);
	const tdUtf8 = new TextDecoder('utf-8');
	const hex = (u8) => Array.from(u8, b => b.toString(16).padStart(2, '0')).join('');
	const yieldUI = () => new Promise(r => setTimeout(r, 0));
	const clip = (s, n = 180) => String(s).trim().replace(/\s+/g, ' ').slice(0, n);
	const ev = (source, path, value) => ({ source: S(source, 200), path: S(path, 120), value: S(value, 200) });
	const mk = (sev, title, detail, evidence) => ({ sev, cat: 'Document', title: S(title, 200), detail: S(detail || '', 400), evidence: A(evidence, 4) });
	const ensure = () => { if (!state.audit) state.audit = window.newAuditState(); return state.audit; };
	const AUD = () => window.ByteSiftAudit;

	const LIMITATIONS = [
		'Static analysis only: the document was never opened, rendered or executed; macros were read as text.',
		'Encrypted or password-protected content cannot be inspected.',
		'Obfuscated, compressed or non-standard-encoded content can hide behaviour from these checks.',
		'"No indicators found" does not mean the document is safe.'
	];

	const latin1 = (u8) => { let s = ''; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000)); return s; };
	const sha256Hex = async (u8) => hex(new Uint8Array(await crypto.subtle.digest('SHA-256', u8)));
	const EXEC_EXT = /\.(?:exe|dll|scr|com|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|lnk|jar|msi|msp|cpl|pif|reg|sh|py|rb|pl|iso|img|chm|xll|wll|sct)$/i;
	const ARCHIVE_EXT = /\.(?:zip|rar|7z|gz|tar|cab|ace)$/i;

	async function inflate(u8, format = 'deflate') {
		if (typeof DecompressionStream === 'undefined') throw new Error('This browser cannot decompress document streams (DecompressionStream is missing).');
		const reader = new Blob([u8]).stream().pipeThrough(new DecompressionStream(format)).getReader();
		const chunks = []; let total = 0;
		try {
			for (;;) {
				const { done, value } = await reader.read();
				if (done) break;
				total += value.length;
				if (total > LIM.INFLATE) { await reader.cancel(); break; }
				chunks.push(value);
			}
		} catch (_) { /* corrupt tail: keep what was produced */ }
		const out = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0)); let o = 0;
		for (const c of chunks) { out.set(c, o); o += c.length; }
		return out;
	}

	// =====================================================================
	// OLE2 / CFB reader (legacy Office, vbaProject.bin, embedded packages, encrypted OOXML)
	// =====================================================================
	function parseCfb(b) {
		if (!b || b.length < 512 || !(b[0] === 0xd0 && b[1] === 0xcf && b[2] === 0x11 && b[3] === 0xe0 && b[4] === 0xa1 && b[5] === 0xb1)) return null;
		const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
		const ss = 1 << dv.getUint16(30, true), mss = 1 << dv.getUint16(32, true);
		if ((ss !== 512 && ss !== 4096) || mss > 4096) return null;
		const dirStart = dv.getUint32(48, true), cutoff = dv.getUint32(56, true), mfStart = dv.getUint32(60, true), difStart = dv.getUint32(68, true), nDif = dv.getUint32(72, true);
		const END = 0xfffffffc;
		const sector = (i) => { const o = (i + 1) * ss; return o + ss <= b.length ? b.subarray(o, o + ss) : null; };
		const sdv = (sec) => new DataView(sec.buffer, sec.byteOffset, ss);
		const fatIds = [];
		for (let i = 0; i < 109; i++) { const v = dv.getUint32(76 + i * 4, true); if (v < END) fatIds.push(v); }
		for (let d = difStart, g = 0; d < END && g < nDif + 2; g++) {
			const sec = sector(d); if (!sec) break;
			const x = sdv(sec);
			for (let i = 0; i < ss / 4 - 1; i++) { const v = x.getUint32(i * 4, true); if (v < END) fatIds.push(v); }
			d = x.getUint32(ss - 4, true);
		}
		const fat = [];
		for (const id of fatIds) { const sec = sector(id); if (!sec) continue; const x = sdv(sec); for (let i = 0; i < ss / 4; i++) fat.push(x.getUint32(i * 4, true)); }
		const chain = (start, table) => {
			const out = []; const seen = new Set(); let c = start;
			while (c < END && !seen.has(c) && out.length < 1e6) { seen.add(c); out.push(c); c = table[c]; if (c === undefined) break; }
			return out;
		};
		const readChain = (start) => {
			const ids = chain(start, fat); const out = new Uint8Array(ids.length * ss); let o = 0;
			for (const id of ids) { const sec = sector(id); if (!sec) break; out.set(sec, o); o += ss; }
			return out.subarray(0, o);
		};
		const dirBytes = readChain(dirStart);
		const entries = [];
		for (let i = 0; (i + 1) * 128 <= dirBytes.length; i++) {
			const o = i * 128, dd = new DataView(dirBytes.buffer, dirBytes.byteOffset + o, 128);
			const nameLen = Math.min(dd.getUint16(64, true), 64);
			let name = ''; for (let k = 0; k + 1 < nameLen - 1 + 1 && k < nameLen - 2; k += 2) name += String.fromCharCode(dd.getUint16(k, true));
			entries.push({ idx: i, name, type: dirBytes[o + 66], left: dd.getUint32(68, true), right: dd.getUint32(72, true), child: dd.getUint32(76, true), start: dd.getUint32(116, true), size: dd.getUint32(120, true), clsid: hex(dirBytes.subarray(o + 80, o + 96)) });
		}
		if (!entries.length) return null;
		const root = entries[0];
		const miniStream = readChain(root.start).subarray(0, root.size);
		const miniFat = []; { const mb = readChain(mfStart); const x = new DataView(mb.buffer, mb.byteOffset, mb.byteLength); for (let i = 0; i + 4 <= mb.length; i += 4) miniFat.push(x.getUint32(i, true)); }
		const NO = 0xffffffff;
		const siblings = (first) => { const out = [], st = [first], seen = new Set(); while (st.length) { const i = st.pop(); if (i === NO || i >= entries.length || seen.has(i)) continue; seen.add(i); out.push(i); st.push(entries[i].left, entries[i].right); } return out; };
		entries[0].path = '';
		const queue = [[root.child, '']];
		while (queue.length) {
			const [first, prefix] = queue.shift();
			for (const i of siblings(first)) { const e = entries[i]; e.path = prefix + e.name; if (e.type === 1 && e.child !== NO) queue.push([e.child, e.path + '/']); }
		}
		const read = (e) => {
			if (!e || e.type !== 2) return null;
			if (e.size < cutoff) {
				const ids = chain(e.start, miniFat); const out = new Uint8Array(ids.length * mss); let o = 0;
				for (const id of ids) { const s0 = id * mss; if (s0 + mss > miniStream.length) { const part = miniStream.subarray(s0); out.set(part, o); o += part.length; break; } out.set(miniStream.subarray(s0, s0 + mss), o); o += mss; }
				return out.subarray(0, Math.min(o, e.size));
			}
			return readChain(e.start).subarray(0, e.size);
		};
		return { entries: entries.filter(e => e.path !== undefined && e.type !== 0), read, find: (re) => entries.find(e => e.path && re.test(e.path)), findAll: (re) => entries.filter(e => e.path && re.test(e.path)) };
	}

	// =====================================================================
	// MS-OVBA: decompression + VBA project
	// =====================================================================
	function ovbaDecompress(u8, start = 0) {
		if (u8[start] !== 1) throw new Error('Not an OVBA compressed container');
		const out = [];
		let pos = start + 1;
		while (pos + 2 <= u8.length) {
			const header = u8[pos] | (u8[pos + 1] << 8);
			const size = (header & 0x0fff) + 3;
			const compressed = (header >> 15) & 1;
			const chunkEnd = Math.min(pos + size, u8.length);
			pos += 2;
			const chunkStart = out.length;
			if (!compressed) { for (let i = 0; i < 4096 && pos < u8.length; i++) out.push(u8[pos++]); }
			else {
				while (pos < chunkEnd) {
					const flags = u8[pos++];
					for (let bit = 0; bit < 8 && pos < chunkEnd; bit++) {
						if (!(flags & (1 << bit))) out.push(u8[pos++]);
						else {
							const token = u8[pos] | (u8[pos + 1] << 8); pos += 2;
							const diff = out.length - chunkStart;
							const bitCount = Math.max(Math.ceil(Math.log2(Math.max(diff, 1))), 4);
							const lengthMask = 0xffff >> bitCount;
							const length = (token & lengthMask) + 3, offset = ((token & ~lengthMask & 0xffff) >> (16 - bitCount)) + 1;
							for (let i = 0; i < length; i++) out.push(out[out.length - offset]);
						}
					}
				}
			}
			pos = chunkEnd;
		}
		return Uint8Array.from(out);
	}

	function extractVba(cfb) {
		const dirEntry = cfb.find(/(^|\/)VBA\/dir$/i);
		if (!dirEntry) return null;
		const vbaDir = dirEntry.path.replace(/dir$/i, '');
		const dir = ovbaDecompress(cfb.read(dirEntry));
		const dv = new DataView(dir.buffer, dir.byteOffset, dir.byteLength);
		const mods = []; let cur = null, pos = 0;
		const dec = new TextDecoder('latin1');
		while (pos + 6 <= dir.length) {
			const id = dv.getUint16(pos, true); const size = dv.getUint32(pos + 2, true);
			if (id === 0x0009) { pos += 6 + 6; continue; }                         // PROJECTVERSION: size field is "reserved", then 4+2 bytes
			const data = dir.subarray(pos + 6, pos + 6 + size);
			if (id === 0x0019) { cur = { name: dec.decode(data), stream: '', offset: 0, type: 'module' }; mods.push(cur); }
			else if (cur && id === 0x001a) cur.stream = dec.decode(data);
			else if (cur && id === 0x0031 && size >= 4) cur.offset = new DataView(data.buffer, data.byteOffset, 4).getUint32(0, true);
			else if (cur && id === 0x0021) cur.type = 'procedural';
			else if (cur && id === 0x0022) cur.type = 'document / class / form';
			pos += 6 + size;
		}
		const out = [];
		for (const m of mods) {
			const st = cfb.find(new RegExp('^' + vbaDir.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + m.stream.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '$', 'i'));
			if (!st) continue;
			try { const src = ovbaDecompress(cfb.read(st), m.offset); out.push({ name: m.name, type: m.type, source: dec.decode(src), srcBytes: src }); } catch (_) { out.push({ name: m.name, type: m.type, source: '', srcBytes: new Uint8Array(0) }); }
		}
		return out;
	}

	// PowerPoint 97-2003 keeps embedded OLE objects (including the VBA project) as zlib-compressed OLE storages
	// (ExOleObjStg, record 0x1011) inside the 'PowerPoint Document' stream.
	async function pptStorages(cfb) {
		const e = cfb.find(/^PowerPoint Document$/); if (!e) return [];
		const u8 = cfb.read(e); if (!u8 || u8.length < 8) return [];
		const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
		const atoms = [];
		const walk = (start, end, depth) => {
			let p = start;
			while (p + 8 <= end && atoms.length < 200) {
				const verInst = dv.getUint16(p, true), type = dv.getUint16(p + 2, true), len = dv.getUint32(p + 4, true), body = p + 8;
				if (body + len > end) break;
				if (type === 0x1011) atoms.push({ compressed: ((verInst >> 4) & 0xfff) === 1, data: u8.subarray(body, body + len) });
				else if ((verInst & 0xf) === 0xf && depth < 12) walk(body, body + len, depth + 1);
				p = body + len;
			}
		};
		walk(0, u8.length, 0);
		const out = [];
		for (const a of atoms) {
			try { const raw = a.compressed ? await inflate(a.data.subarray(4)) : a.data; const inner = parseCfb(raw); if (inner) out.push(inner); } catch (_) { /* not an OLE storage */ }
		}
		return out;
	}
	async function pptVbaModules(cfb) {
		const out = [];
		for (const inner of await pptStorages(cfb)) { try { const mods = extractVba(inner); if (mods && mods.length) out.push(...mods); } catch (_) {} }
		return out;
	}

	const VBA_AUTO = /\b(AutoOpen|AutoExec|AutoNew|AutoClose|AutoExit|Auto_Open|Auto_Close|Auto_Activate|Workbook_Open|Workbook_Activate|Workbook_BeforeClose|Workbook_NewSheet|Document_Open|Document_New|Document_Close|Presentation_Open|Document_BeforeClose)\b/i;
	// CreateObject / GetObject alone are everywhere in benign macros (Scripting.Dictionary): only the risky ProgIDs count.
	const VBA_EXEC = /\b(Shell|WScript\.Shell|Wscript\.Exec|MacScript|SendKeys|CallByName|Application\.Run|ShellExecute)\b|\b(?:CreateObject|GetObject)\s*\(\s*["'](?:WScript|Shell\.Application|Scripting\.FileSystemObject|Schedule\.Service|InternetExplorer|htmlfile|winmgmts|Outlook\.Application)|\bWin32_Process\b|\b(powershell|cmd(?:\.exe)?\s*\/c|mshta|cscript|wscript|rundll32|regsvr32|certutil|bitsadmin)\b/i;
	const VBA_DOWNLOAD = /\b(URLDownloadToFile|URLDownloadToFileA|XMLHTTP|MSXML2\.|WinHttp\.WinHttpRequest|ADODB\.Stream|InternetOpen|InternetReadFile|Net\.WebClient|DownloadFile|DownloadString)\b/i;
	const VBA_MEM = /\b(VirtualAlloc|VirtualProtect|WriteProcessMemory|CreateThread|RtlMoveMemory|CallWindowProc|NtAllocateVirtualMemory)\b/i;
	const VBA_FILE = /\bEnviron\s*\(\s*["']?(?:TEMP|APPDATA|USERPROFILE)|\bKill\s+\S|\bRegWrite\b|\bOpen\s+[^\n]{0,80}\s+For\s+(?:Output|Binary)\b|\bSaveToFile\b/i;
	function scanVba(source) {
		const lines = source.split(/\r?\n/); const hits = [];
		const add = (id, sev, title, re) => { const i = lines.findIndex(l => re.test(l)); if (i >= 0) hits.push({ id, sev, title, line: i + 1, snippet: clip(lines[i]) }); };
		add('auto', 'Medium', 'Runs automatically when the document is opened', VBA_AUTO);
		add('exec', 'High', 'Starts programs or scripting objects', VBA_EXEC);
		add('download', 'High', 'Downloads data from the network', VBA_DOWNLOAD);
		add('memory', 'High', 'Uses Windows memory / thread APIs (shellcode pattern)', VBA_MEM);
		add('file', 'Medium', 'Writes files or touches the registry', VBA_FILE);
		const chr = (source.match(/\bChr[W$]?\s*\(/gi) || []).length;
		if (chr >= 25) { const i = lines.findIndex(l => /\bChr[W$]?\s*\(/i.test(l)); hits.push({ id: 'obfuscation', sev: 'Medium', title: `String built from ${chr} Chr() calls (obfuscation)`, line: i + 1, snippet: clip(lines[i]) }); }
		return hits;
	}

	function vbaFindings(modules, partName, F, facts) {
		const mac = [];
		let anyAuto = false, anyDanger = false;
		const evid = [];
		for (const m of modules) {
			const hits = m.source ? scanVba(m.source) : [];
			const auto = hits.some(h => h.id === 'auto'), danger = hits.some(h => ['exec', 'download', 'memory'].includes(h.id));
			anyAuto = anyAuto || auto; anyDanger = anyDanger || danger;
			mac.push({ name: S(m.name, 80), part: S(partName, 120), type: m.type, size: m.srcBytes.length, sha256: '', auto, keywords: [...new Set(hits.map(h => h.id))].slice(0, 6) });
			for (const h of hits) if (h.sev === 'High' || h.id === 'auto') evid.push({ sev: h.sev, title: h.title, ev: ev(`${partName} · ${m.name}`, 'line ' + h.line, h.snippet) });
		}
		facts.macros.push(...mac);
		return { anyAuto, anyDanger, evid, count: modules.length };
	}
	async function hashMacros(modules, mac) {
		for (let i = 0; i < modules.length; i++) { const m = mac.find(x => x.name === S(modules[i].name, 80) && !x.sha256); if (m) m.sha256 = await sha256Hex(modules[i].srcBytes); }
	}

	// =====================================================================
	// Embedded OLE packages (Ole10Native) + summary information + BIFF sheets
	// =====================================================================
	function parseOle10Native(u8) {
		try {
			if (u8.length < 12) return null;
			let p = 6;                                               // u32 total size, u16 flags
			const cs = () => { let e = p; while (e < u8.length && u8[e] !== 0) e++; const s = latin1(u8.subarray(p, e)); p = e + 1; return s; };
			const label = cs(), path = cs();
			p += 2 + 2;                                               // flags2, unknown
			const tl = new DataView(u8.buffer, u8.byteOffset + p, 4).getUint32(0, true); p += 4 + tl;
			const dl = new DataView(u8.buffer, u8.byteOffset + p, 4).getUint32(0, true); p += 4;
			return { label, path, size: dl, data: u8.subarray(p, p + dl) };
		} catch (_) { return null; }
	}
	function parseSummary(u8) {
		try {
			const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
			const secOff = dv.getUint32(44, true); const nProps = dv.getUint32(secOff + 4, true);
			const out = {};
			for (let i = 0; i < nProps && i < 64; i++) {
				const id = dv.getUint32(secOff + 8 + i * 8, true), o = secOff + dv.getUint32(secOff + 12 + i * 8, true);
				const t = dv.getUint32(o, true);
				if (t === 0x1e) { const l = dv.getUint32(o + 4, true); out[id] = latin1(u8.subarray(o + 8, o + 8 + Math.max(0, l - 1))); }
				else if (t === 0x1f) { const l = dv.getUint32(o + 4, true); let s = ''; for (let k = 0; k < l - 1; k++) s += String.fromCharCode(dv.getUint16(o + 8 + k * 2, true)); out[id] = s; }
				else if (t === 0x40) { const ft = dv.getUint32(o + 4, true) + dv.getUint32(o + 8, true) * 4294967296; const ms = ft / 10000 - 11644473600000; if (ms > 0 && ms < 4e12) out[id] = new Date(ms).toISOString(); }
			}
			return { title: out[2], author: out[4], lastModifiedBy: out[8], created: out[12], modified: out[13], application: out[18] };
		} catch (_) { return {}; }
	}
	function biffSheets(u8) {
		const out = []; let p = 0; out.encrypted = false;
		const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
		let guard = 0;
		while (p + 4 <= u8.length && guard++ < 200000) {
			const type = dv.getUint16(p, true), len = dv.getUint16(p + 2, true);
			if (type === 0x0085 && len >= 8) {
				const vis = u8[p + 4 + 4], dt = u8[p + 4 + 5]; const cch = u8[p + 4 + 6], fl = u8[p + 4 + 7];
				let name = ''; const o = p + 4 + 8;
				if (fl & 1) for (let k = 0; k < cch; k++) name += String.fromCharCode(dv.getUint16(o + k * 2, true)); else name = latin1(u8.subarray(o, o + cch));
				out.push({ name: S(name, 60), type: dt === 0 ? 'worksheet' : dt === 1 ? 'XLM macro sheet' : dt === 2 ? 'chart' : dt === 6 ? 'VB module' : 'other', state: vis === 0 ? 'visible' : vis === 1 ? 'hidden' : 'veryHidden' });
			}
			if (type === 0x002f) { out.encrypted = true; out.length = 0; return out; }   // FILEPASS: the rest of the workbook is encrypted, sheet records would be garbage
			if (type === 0x000a) break;                                        // EOF of the globals substream
			p += 4 + len;
		}
		return out;
	}

	// =====================================================================
	// Shared reporting helpers
	// =====================================================================
	const newFacts = (kind, format) => ({ kind, format, meta: {}, macros: [], externals: [], embedded: [], sheets: [], dde: [], encrypted: false, counts: {}, findings: [] });
	function embeddedFinding(F, facts, name, size, part) {
		const exec = EXEC_EXT.test(name);
		facts.embedded.push({ name: S(name, 160), size: N(size), part: S(part, 160), exec });
		return exec;
	}
	function macroFindings(F, facts, v, partLabel) {
		if (!v.count) return;
		const bad = v.evid.filter(e => e.sev === 'High');
		F.push(mk(v.anyAuto && v.anyDanger ? 'High' : v.anyDanger ? 'High' : 'Medium', v.anyAuto && v.anyDanger ? 'VBA macros run automatically and start programs or download data' : v.anyDanger ? 'VBA macros that start programs or download data' : `Contains VBA macros (${v.count} module${v.count > 1 ? 's' : ''})`,
			v.anyAuto ? 'At least one macro runs automatically when the document is opened (after macros are enabled).' : 'Macros run only after the user enables them. Review the source before doing so.',
			(bad.length ? bad : v.evid).slice(0, 4).map(e => e.ev)));
		if (v.anyAuto && !v.anyDanger) { /* covered above */ }
	}

	// =====================================================================
	// OOXML
	// =====================================================================
	// Numeric character references are decoded first: "&#104;ttp://evil" is a valid way to hide a URL scheme from a naive scanner.
	const cp = (m, n) => (n > 0 && n <= 0x10ffff && !(n >= 0xd800 && n <= 0xdfff) ? String.fromCodePoint(n) : m);
	const xmlUnesc = (s) => String(s).replace(/&#x([0-9a-f]{1,6});/gi, (m, h) => cp(m, parseInt(h, 16))).replace(/&#(\d{1,7});/g, (m, d) => cp(m, +d)).replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&');
	// Attribute values may be quoted with ' or " (Office accepts both), and may contain '>'.
	const attr = (tag, name) => { const m = tag.match(new RegExp('(?:^|\\s)' + name + '\\s*=\\s*(?:"([^"]*)"|\'([^\']*)\')')); return m ? xmlUnesc(m[1] !== undefined ? m[1] : m[2]) : ''; };
	const tagRe = (n) => new RegExp('<' + n + '\\b((?:[^>"\']|"[^"]*"|\'[^\']*\')*?)\\/?>', 'g');
	const decodeXml = (u) => {
		if (u.length >= 2 && u[0] === 0xff && u[1] === 0xfe) return new TextDecoder('utf-16le').decode(u.subarray(2));
		if (u.length >= 2 && u[0] === 0xfe && u[1] === 0xff) return new TextDecoder('utf-16be').decode(u.subarray(2));
		return tdUtf8.decode(u);
	};
	const usize = (f) => { const d = f && f._data; return d && Number.isFinite(d.uncompressedSize) ? d.uncompressedSize : 0; };
	const tagText = (xml, re) => { const m = xml.match(re); return m ? xmlUnesc(m[1]).trim() : ''; };
	// 'unc' = a network location Windows will contact (\\\\host\\share, //host/share, file://host/share). A local file:///C:/... path is NOT remote.
	// 'script' = a scheme that runs code or a protocol handler (javascript:, ms-msdt: ...).
	const targetKind = (raw) => {
		const t = String(raw).replace(/[\x00-\x1f]/g, '').trim();
		if (/^(?:\\\\|\/\/)/.test(t)) return 'unc';
		const f = /^file:(\/{0,3})(.*)$/i.exec(t);
		if (f) return (/^[a-z]:[\\/]/i.test(f[2]) || (f[1].length === 3 && !/^\\\\/.test(f[2]))) ? 'other' : 'unc';
		if (/^https?:\/\//i.test(t)) return 'http';
		if (/^ftp:/i.test(t)) return 'ftp';
		if (/^mailto:/i.test(t)) return 'mailto';
		if (/^(?:javascript|vbscript|data|ms-msdt|ms-officecmd|ms-appinstaller|search-ms|search|shell|ms-its|its|mk|mhtml):/i.test(t)) return 'script';
		return 'other';
	};

	async function analyzeOoxml(file, buffer, zip) {
		const names = Object.keys(zip.files).filter(k => !zip.files[k].dir);
		// Every read is bounded: a zip bomb (tiny file, gigabytes inflated) must not take the tab down.
		let inflatedTotal = 0; const skipped = [];
		const read = async (n, cap = LIM.ZIP_PART) => {
			const f = zip.file(n); if (!f) return null;
			const us = usize(f);
			if (us > cap || inflatedTotal + us > LIM.ZIP_TOTAL) { skipped.push({ name: n, size: us }); return null; }
			const u = await f.async('uint8array'); inflatedTotal += u.length; return u;
		};
		const text = async (n, max = LIM.PART) => { const u = await read(n); return u ? decodeXml(u.subarray(0, max)) : ''; };
		const hasPart = (re) => names.some(n => re.test(n));
		const ct = await text('[Content_Types].xml');
		// Decide by the main part, not by the content types: a PowerPoint or Word file with an embedded chart lists the Excel
		// content type too, and used to be reported as an Excel workbook.
		const kind = hasPart(/^word\/document[^/]*\.xml$/i) ? 'Word' : hasPart(/^xl\/workbook[^/]*\.(?:xml|bin)$/i) ? 'Excel' : hasPart(/^ppt\/presentation[^/]*\.xml$/i) ? 'PowerPoint'
			: /ms-word|wordprocessingml\.(?:document|template)/.test(ct) ? 'Word' : /ms-excel\.(?:sheet|addin|template)|spreadsheetml\.(?:sheet|template)/.test(ct) ? 'Excel' : /ms-powerpoint|presentationml\.(?:presentation|slideshow|template)/.test(ct) ? 'PowerPoint' : 'Office';
		const macroEnabled = /macroEnabled/.test(ct);
		const facts = newFacts('ooxml', `${kind} document (Office Open XML${macroEnabled ? ', macro-enabled' : ''})`);
		const F = facts.findings;

		// ---- metadata
		const core = await text('docProps/core.xml'), app = await text('docProps/app.xml');
		facts.meta = { author: tagText(core, /<dc:creator[^>]*>([^<]*)</), lastModifiedBy: tagText(core, /<cp:lastModifiedBy[^>]*>([^<]*)</), created: tagText(core, /<dcterms:created[^>]*>([^<]*)</), modified: tagText(core, /<dcterms:modified[^>]*>([^<]*)</), title: tagText(core, /<dc:title[^>]*>([^<]*)</), application: tagText(app, /<Application>([^<]*)</), company: tagText(app, /<Company>([^<]*)</), template: tagText(app, /<Template>([^<]*)</) };

		// ---- relationships: remote templates, linked objects, remote images, hyperlinks
		const relParts = names.filter(n => /\.rels$/i.test(n)).slice(0, 600);
		let hyperlinks = 0;
		for (const rp of relParts) {
			const xml = await text(rp);
			for (const m of xml.matchAll(tagRe('Relationship'))) {
				const tag = m[1]; if (attr(tag, 'TargetMode').toLowerCase() !== 'external') continue;
				const target = attr(tag, 'Target'), type = attr(tag, 'Type').split('/').pop(), kindT = targetKind(target);
				if (type === 'hyperlink') { hyperlinks++; if (kindT === 'script' || ((kindT === 'unc' || kindT === 'ftp') && facts.externals.length < 100)) facts.externals.push({ part: rp, type, target: S(target, 300), kind: kindT }); continue; }
				if (facts.externals.length < 100) facts.externals.push({ part: rp.replace(/_rels\/|\.rels$/g, ''), type, target: S(target, 300), kind: kindT });
			}
		}
		facts.counts.hyperlinks = hyperlinks;
		const ext = (re) => facts.externals.filter(e => re.test(e.type));
		const remote = (e) => e.kind === 'http' || e.kind === 'ftp' || e.kind === 'unc';
		const tpl = ext(/^attachedTemplate$/).filter(remote);
		if (tpl.length) F.push(mk('High', 'Remote template injection: loads a template from a remote location when opened', 'Attackers use this to pull in macros or content after delivery, past mail filters.', tpl.slice(0, 3).map(e => ev(e.part, e.type, e.target))));
		// Follina pattern (CVE-2022-30190): an external OLE object that points at an HTML page, usually with a trailing "!".
		const follina = ext(/^oleObject$/).filter(e => e.kind === 'http' && (/!$/.test(e.target) || /\.html?(?:[?#].*)?$/i.test(e.target)));
		if (follina.length) F.push(mk('High', 'Loads a remote HTML object as an OLE link (Follina / MSDT pattern)', 'An external oleObject relationship that points at a web page is how CVE-2022-30190 (Follina) delivered code. Treat it as hostile unless you know why it is there.', follina.slice(0, 3).map(e => ev(e.part, e.type, e.target))));
		const linked = ext(/^(?:oleObject|package|externalLinkPath|externalLink|frame|subDocument|slide|video|audio|media)$/);
		// Relationships that load by themselves (templates, objects, images) are High; a hyperlink only fires when somebody clicks it.
		const uncLinks = facts.externals.filter(e => e.kind === 'unc' && e.type !== 'attachedTemplate' && e.type !== 'hyperlink');
		if (uncLinks.length) F.push(mk('High', 'Links to a UNC / file:// network path', 'Opening the document makes Windows contact the remote host, which can leak the user\'s NTLM hash.', uncLinks.slice(0, 3).map(e => ev(e.part, e.type, e.target))));
		const uncHyper = facts.externals.filter(e => e.kind === 'unc' && e.type === 'hyperlink');
		if (uncHyper.length) F.push(mk('Low', 'Hyperlink to a network share or file:// path', 'Following the link makes Windows contact that host, which can leak the user\'s NTLM hash.', uncHyper.slice(0, 3).map(e => ev(e.part, e.type, e.target))));
		const nonUncLinked = linked.filter(e => e.kind !== 'unc' && !follina.includes(e));
		if (nonUncLinked.length) F.push(mk(nonUncLinked.some(e => e.kind === 'http' || e.kind === 'ftp') ? 'Medium' : 'Low', `${nonUncLinked.length} linked external object${nonUncLinked.length > 1 ? 's' : ''}`, 'The document pulls content from another location when opened or updated.', nonUncLinked.slice(0, 3).map(e => ev(e.part, e.type, e.target))));
		const imgs = ext(/^image$/).filter(e => e.kind === 'http');
		if (imgs.length) F.push(mk('Low', `${imgs.length} remote image${imgs.length > 1 ? 's' : ''} loaded when opened`, 'A remote image can act as a tracking pixel that reports when and from where the file was opened.', imgs.slice(0, 3).map(e => ev(e.part, e.type, e.target))));
		const scriptLinks = facts.externals.filter(e => e.kind === 'script');
		if (scriptLinks.length) F.push(mk('High', 'Link with a script or protocol-handler scheme', 'javascript:, vbscript:, ms-msdt: and similar schemes run code or hand control to another program.', scriptLinks.slice(0, 3).map(e => ev(e.part, e.type, e.target))));

		// ---- DDE, PowerPoint program actions
		const partsToScan = names.filter(n => /^(?:word\/(?:document|header\d*|footer\d*|footnotes|endnotes)\.xml|xl\/externalLinks\/externalLink\d+\.xml|ppt\/slides\/slide\d+\.xml)$/i.test(n));
		const pptActions = [];
		for (const pn of partsToScan.slice(0, 60)) {
			const xml = await text(pn);
			const instr = [...xml.matchAll(/<w:instrText[^>]*>([^<]*)<\/w:instrText>/g)].map(m => xmlUnesc(m[1])).join('') + ' ' + [...xml.matchAll(/<w:fldSimple[^>]*\bw:instr\s*=\s*(?:"([^"]*)"|'([^']*)')/g)].map(m => xmlUnesc(m[1] !== undefined ? m[1] : m[2])).join(' ');
			const dm = instr.match(/\bDDE(?:AUTO)?\b[^\r\n]{0,200}/i);
			if (dm) facts.dde.push(S(clip(dm[0], 200), 200));
			const dl = xml.match(/<ddeLink\b[^>]*>/i); if (dl) facts.dde.push(S(`${attr(dl[0], 'ddeService')} | ${attr(dl[0], 'ddeTopic')}`, 200));
			if (/<a:fld[^>]*type="[^"]*dde/i.test(xml)) facts.dde.push('PowerPoint DDE field');
			const pa = xml.match(/\baction\s*=\s*["'](ppaction:\/\/(?:program|macro)[^"']*)["']/i);
			if (pa) pptActions.push(ev(pn, 'action', xmlUnesc(pa[1])));
		}
		if (pptActions.length) F.push(mk('Medium', 'A PowerPoint shape or link runs a program or macro', 'ppaction://program and ppaction://macro actions start another program when the slide is clicked or hovered.', pptActions.slice(0, 3)));
		for (const bn of names.filter(n => /^xl\/externalLinks\/[^/]+\.bin$/i.test(n)).slice(0, 20)) {              // .xlsb stores DDE links in binary records (UTF-16LE strings)
			const bu = await read(bn); if (!bu) continue;
			for (const align of [0, 1]) {                                                // binary records can start UTF-16 strings at an odd offset
				let t16 = ''; for (let i = align; i + 1 < Math.min(bu.length, 1 << 20); i += 2) t16 += String.fromCharCode(bu[i] | (bu[i + 1] << 8));
				const bm = /\b(?:cmd|powershell|mshta|cscript|wscript|rundll32|regsvr32)\b/i.exec(t16);
				if (bm) { facts.dde.push(S(clip(t16.slice(bm.index, bm.index + 120).replace(/[^\x20-\x7e]+/g, ' '), 200), 200)); break; }
			}
		}
		for (const sn of names.filter(n => /^xl\/worksheets\/sheet\d+\.xml$/i.test(n)).slice(0, 40)) {
			const xml = await text(sn); const m = xml.match(/<f[^>]*>([^<]*\b(?:cmd|powershell|mshta|cscript|wscript|regsvr32|rundll32)\s*\|[^<]*)<\/f>/i);
			if (m) facts.dde.push(S(clip(xmlUnesc(m[1]), 200), 200));
		}
		if (facts.dde.length) F.push(mk('High', 'DDE: the document can launch a program', 'Dynamic Data Exchange fields and formulas run commands once the user accepts a prompt; they are a common malware delivery trick.', facts.dde.slice(0, 3).map(d => ev('document content', 'DDE', d))));

		// ---- macros
		const vbaParts = names.filter(n => /vbaProject\.bin$/i.test(n));
		for (const vp of vbaParts.slice(0, 3)) {
			let mods = null, why = '';
			try {
				const vu = await read(vp, LIM.PART);
				if (!vu) why = 'the part is too large to read';
				else { const cfb = parseCfb(vu); if (!cfb) why = 'it is not a readable OLE2 container'; else mods = extractVba(cfb); }
			} catch (e) { why = 'the VBA directory stream is damaged'; console.warn('VBA parse failed', vp, e); }
			if (mods && mods.length) { const v = vbaFindings(mods, vp, F, facts); await hashMacros(mods, facts.macros); macroFindings(F, facts, v); }
			else F.push(mk('Medium', 'Contains a VBA project that could not be read', `The macro project exists but no module source could be extracted${why ? ' (' + why + ')' : ''}. Damaged macro streams are sometimes used to slip past scanners while Office still runs them.`, [ev(vp, 'part', 'vbaProject.bin')]));
		}
		if (vbaParts.length && !macroEnabled && /\.(?:docx|xlsx|pptx)$/i.test(file.name || '')) F.push(mk('Medium', 'A VBA project in a file named as macro-free', 'The extension says no macros are allowed, but the package carries vbaProject.bin and its content type is not macro-enabled.', [ev(vbaParts[0], 'part', 'vbaProject.bin')]));

		// ---- sheets and Excel 4.0 macros
		const wbxml = await text('xl/workbook.xml');
		const wbrels = {};
		if (wbxml) { const rx = await text('xl/_rels/workbook.xml.rels'); for (const m of rx.matchAll(tagRe('Relationship'))) wbrels[attr(m[1], 'Id')] = attr(m[1], 'Target').replace(/^\/?(?:xl\/)?/, ''); }
		const listedMacro = new Set();
		if (wbxml) for (const m of wbxml.matchAll(tagRe('sheet'))) {
			const st = attr(m[1], 'state') || 'visible';
			const rid = attr(m[1], 'r:id') || ((m[1].match(/\s[\w.-]+:id\s*=\s*"([^"]*)"/) || [])[1] || '');
			const tg = wbrels[rid] || '';
			const type = /^macrosheets\//i.test(tg) ? 'XLM macro sheet' : /^chartsheets\//i.test(tg) ? 'chart' : /^dialogsheets\//i.test(tg) ? 'dialog' : 'worksheet';
			if (type === 'XLM macro sheet') listedMacro.add('xl/' + tg.toLowerCase());
			if (facts.sheets.length < 60) facts.sheets.push({ name: S(attr(m[1], 'name'), 60), type, state: st });
		}
		const xlmParts = names.filter(n => /^xl\/macrosheets\/[^/]+\.xml$/i.test(n));
		for (const n of xlmParts.filter(n => !listedMacro.has(n.toLowerCase())).slice(0, 10)) facts.sheets.push({ name: S(n.split('/').pop(), 60), type: 'XLM macro sheet', state: 'visible' });
		const xlmSheets = facts.sheets.filter(s => s.type === 'XLM macro sheet');
		if (xlmParts.length || xlmSheets.length) {
			const hidden = xlmSheets.some(s => s.state !== 'visible');
			F.push(mk(hidden ? 'High' : 'Medium', `Contains Excel 4.0 (XLM) macro sheet${(xlmParts.length || xlmSheets.length) > 1 ? 's' : ''}${hidden ? ' (hidden)' : ''}`, 'XLM macros are an old format that many scanners handle poorly; they are frequently abused.', (xlmParts.length ? xlmParts : xlmSheets.map(s => s.name)).slice(0, 3).map(n => ev(n, 'part', 'macro sheet'))));
			for (const n of xlmParts.slice(0, 10)) {
				const xml = await text(n); const m = xml.match(/<f[^>]*>([^<]*\b(?:EXEC|CALL|REGISTER|FOPEN|FWRITE(?:LN)?|URLDownloadToFile\w*)\s*\([^<]*)<\/f>/i);
				if (m) { F.push(mk('High', 'Excel 4.0 macro sheet starts programs, calls DLLs or writes files', 'EXEC, CALL, REGISTER and file functions in an XLM sheet are the usual way these macros load malware.', [ev(n, 'formula', clip(xmlUnesc(m[1]), 180))])); break; }
			}
		}
		if (/<definedName\b[^>]*\bname\s*=\s*["'](?:_xlnm\.)?Auto_Open["']/i.test(wbxml)) F.push(mk('High', 'Defined name Auto_Open (runs XLM macros on open)', '', [ev('xl/workbook.xml', 'definedName', 'Auto_Open')]));
		const vh = facts.sheets.filter(s => s.state === 'veryHidden'); if (vh.length) F.push(mk('Medium', `${vh.length} very-hidden sheet${vh.length > 1 ? 's' : ''}`, 'Very-hidden sheets cannot be unhidden from the normal Excel UI.', vh.slice(0, 3).map(s => ev('xl/workbook.xml', 'sheet state', `${s.name}: veryHidden`))));

		// ---- embedded objects / ActiveX
		const EQ_CLSID = /^02ce020000000000c000000000000046$/;
		let equation = null;
		for (const en of names.filter(n => /\/embeddings\/[^/]+$/i.test(n)).slice(0, 60)) {
			const u = await read(en); let label = en.split('/').pop(), size = u ? u.length : usize(zip.file(en));
			if (!u) { embeddedFinding(F, facts, label, size, en); continue; }
			const cfb = parseCfb(u);
			if (cfb) {
				const o = cfb.find(/(^|\/)\x01Ole10Native$/); if (o) { const p = parseOle10Native(cfb.read(o)); if (p) { label = p.label || label; size = p.size; } }
				if (!equation && (cfb.find(/(^|\/)Equation Native$/) || EQ_CLSID.test(cfb.entries[0].clsid))) equation = en;
				try { const em = extractVba(cfb); if (em && em.length) { const v = vbaFindings(em, en, F, facts); await hashMacros(em, facts.macros); macroFindings(F, facts, v); } } catch (_) { /* not a VBA host */ }
			} else if (u[0] === 0x50 && u[1] === 0x4b) {                                // an embedded OOXML file can carry its own macros
				try {
					const z2 = await JSZip.loadAsync(u); const vp2 = Object.keys(z2.files).find(k => /vbaProject\.bin$/i.test(k)); const f2 = vp2 && z2.file(vp2);
					if (f2 && usize(f2) <= LIM.PART) { const c2 = parseCfb(await f2.async('uint8array')); const em = c2 && extractVba(c2); if (em && em.length) { const v = vbaFindings(em, `${en} › ${vp2}`, F, facts); await hashMacros(em, facts.macros); macroFindings(F, facts, v); } }
				} catch (_) { /* not a readable zip */ }
			}
			embeddedFinding(F, facts, label, size, en);
		}
		if (equation) { facts.counts.equation = 1; F.push(mk('Medium', 'Embeds an Equation Editor object', 'The old Equation Editor (Equation.3) is the target of CVE-2017-11882 and related exploits; legitimate use today is rare.', [ev(equation, 'OLE object', 'Equation Native')])); }
		const execEmb = facts.embedded.filter(e => e.exec);
		if (execEmb.length) F.push(mk('High', `${execEmb.length} embedded executable or script file${execEmb.length > 1 ? 's' : ''}`, 'The document carries a runnable file the user may be tricked into opening.', execEmb.slice(0, 3).map(e => ev(e.part, 'embedded file', `${e.name} (${e.size} bytes)`))));
		const otherEmb = facts.embedded.filter(e => !e.exec);
		if (otherEmb.length) F.push(mk('Low', `${otherEmb.length} embedded object${otherEmb.length > 1 ? 's' : ''}`, '', otherEmb.slice(0, 3).map(e => ev(e.part, 'embedded', `${e.name} (${e.size} bytes)`))));
		const ax = names.filter(n => /\/activeX\//i.test(n)); if (ax.length) { facts.counts.activeX = ax.length; F.push(mk('Medium', 'Contains ActiveX controls', 'ActiveX is rarely needed in documents and has a long exploit history.', ax.slice(0, 3).map(n => ev(n, 'part', 'ActiveX')))); }
		if (names.some(n => /^_xmlsignatures\//i.test(n))) F.push(mk('Info', 'The package carries a digital signature part', 'The signature was not cryptographically verified here.', [ev('_xmlsignatures', 'part', 'present')]));

		// ---- code scan of text parts for URLs (feeds the Endpoints tab)
		let budget = LIM.SCAN_TOTAL;
		for (const n of names.filter(n => /\.(?:xml|rels)$/i.test(n) && !/^\[Content_Types\]/.test(n)).slice(0, 400)) { if (budget <= 0) break; const t = await text(n, 1024 * 1024); budget -= t.length; if (typeof scanTextChunkForEndpoints === 'function') scanTextChunkForEndpoints(t, n); }
		if (typeof state !== 'undefined' && state.scannedFiles.length < 5000) state.scannedFiles.push(...names.slice(0, 200));
		facts.counts.parts = names.length;
		if (skipped.length) { facts.counts.skipped = skipped.length; F.push(mk('Low', `${skipped.length} part${skipped.length > 1 ? 's' : ''} not inspected because of size`, 'Parts that inflate to a very large size were skipped to protect the browser. Unusual compression ratios can also be a sign of a decompression bomb.', skipped.slice(0, 3).map(x => ev(x.name, 'uncompressed size', x.size + ' bytes')))); }
		return { facts, app: kind };
	}

	// =====================================================================
	// Legacy OLE2 Office
	// =====================================================================
	async function analyzeOle(file, buffer, pre) {
		const cfb = pre || parseCfb(new Uint8Array(buffer));
		if (!cfb) {                                                       // OLE2 signature, but the sector tables are unusable (truncated or deliberately damaged)
			const bad = newFacts('ole', 'OLE2 compound file (unreadable)');
			bad.findings.push(mk('Low', 'Malformed OLE2 container: it could not be parsed', 'The file starts with the OLE2 signature but its directory or sector tables are damaged or truncated. Parsers more tolerant than this one may still open it, so nothing here says the content is harmless.', [ev('OLE header', 'structure', 'unreadable')]));
			return { facts: bad, app: 'Office' };
		}
		const has = (re) => !!cfb.find(re);
		const kind = has(/^WordDocument$/) ? 'Word 97-2003 document' : has(/^(?:Workbook|Book)$/) ? 'Excel 97-2003 workbook' : has(/^PowerPoint Document$/) ? 'PowerPoint 97-2003 presentation' : 'OLE2 compound file';
		const facts = newFacts('ole', kind); const F = facts.findings;
		if (has(/^EncryptedPackage$/) && has(/^EncryptionInfo$/)) {
			facts.encrypted = true; facts.format = 'Encrypted Office Open XML document';
			F.push(mk('Low', 'Password-protected Office document: contents cannot be inspected', 'Encrypted packages hide their content from static analysis. Attackers sometimes use a known password in the lure text to bypass scanners.', [ev('OLE streams', 'EncryptedPackage', 'present')]));
			return { facts, app: 'Office' };
		}
		const si = cfb.find(/^\x05SummaryInformation$/); if (si) facts.meta = parseSummary(cfb.read(si));
		// Legacy Word (FIB fEncrypted) and PowerPoint (CurrentUser header token) mark encryption in a fixed place.
		try {
			const wd = cfb.find(/^WordDocument$/), cu = cfb.find(/^Current User$/);
			const wu = wd && cfb.read(wd), cuu = cu && cfb.read(cu);
			if (wu && wu.length > 12 && ((wu[0x0a] | (wu[0x0b] << 8)) & 0x0100)) facts.encrypted = true;
			if (cuu && cuu.length >= 16 && new DataView(cuu.buffer, cuu.byteOffset, cuu.byteLength).getUint32(12, true) === 0xf3d1c4df) facts.encrypted = true;
			if (facts.encrypted) F.push(mk('Low', 'Password-protected document: parts of it were not inspected', 'The document body is encrypted, so text, embedded objects and Excel 4.0 macros inside it cannot be read reliably.', [ev('OLE streams', 'encryption flag', 'set')]));
		} catch (_) { /* flag not readable */ }
		try {
			let mods = extractVba(cfb), unreadable = false;
			if (mods && !mods.length) unreadable = true;
			if (!mods || !mods.length) { const pm = await pptVbaModules(cfb); if (pm.length) { mods = pm; unreadable = false; } }
			if (mods && mods.length) { const v = vbaFindings(mods, 'VBA project', F, facts); await hashMacros(mods, facts.macros); macroFindings(F, facts, v); }
			else if (unreadable) F.push(mk('Medium', 'Contains a VBA project that could not be read', 'The macro project exists but no module source could be extracted. Damaged macro streams are sometimes used to slip past scanners while Office still runs them.', [ev('OLE streams', 'VBA/dir', 'present')]));
		} catch (e) {
			console.warn('VBA parse failed', e);
			F.push(mk('Medium', 'Contains a VBA project that could not be read', 'The macro project exists but its directory stream is damaged. Damaged macro streams are sometimes used to slip past scanners while Office still runs them.', [ev('OLE streams', 'VBA/dir', 'damaged')]));
		}
		const wb = cfb.find(/^(?:Workbook|Book)$/);
		if (wb) {
			const bs = biffSheets(cfb.read(wb));
			if (bs.encrypted) { facts.encrypted = true; F.push(mk('Low', 'Password-protected workbook: sheets and macros were not fully inspected', 'The workbook stream is encrypted (FILEPASS record), so sheet names, hidden sheets and Excel 4.0 macros cannot be read reliably.', [ev('Workbook stream', 'FILEPASS', 'present')])); }
			facts.sheets = Array.from(bs);
			const xlm = facts.sheets.filter(s => s.type === 'XLM macro sheet');
			if (xlm.length) F.push(mk(xlm.some(s => s.state !== 'visible') ? 'High' : 'Medium', `Contains ${xlm.length} Excel 4.0 (XLM) macro sheet${xlm.length > 1 ? 's' : ''}${xlm.some(s => s.state !== 'visible') ? ' (hidden)' : ''}`, 'XLM macros are an old format that many scanners handle poorly; they are frequently abused.', xlm.slice(0, 3).map(s => ev('Workbook stream', 'BOUNDSHEET', `${s.name}: ${s.state}`))));
			const vh = facts.sheets.filter(s => s.type !== 'XLM macro sheet' && s.state === 'veryHidden'); if (vh.length) F.push(mk('Medium', `${vh.length} very-hidden sheet${vh.length > 1 ? 's' : ''}`, '', vh.slice(0, 3).map(s => ev('Workbook stream', 'BOUNDSHEET', `${s.name}: veryHidden`))));
		}
		const holders = [cfb, ...(await pptStorages(cfb))];                     // PowerPoint nests its objects one level down
		let equation = null;
		for (const h of holders) {
			for (const o of h.findAll(/(^|\/)\x01Ole10Native$/).slice(0, 40)) { const p = parseOle10Native(h.read(o)); if (p) embeddedFinding(F, facts, p.label || o.path, p.size, o.path); }
			if (!equation) { const eq = h.find(/(^|\/)Equation Native$/); if (eq) equation = eq.path; }
		}
		if (equation) { facts.counts.equation = 1; F.push(mk('Medium', 'Embeds an Equation Editor object', 'The old Equation Editor (Equation.3) is the target of CVE-2017-11882 and related exploits; legitimate use today is rare.', [ev(equation, 'OLE stream', 'Equation Native')])); }
		const execEmb = facts.embedded.filter(e => e.exec);
		if (execEmb.length) F.push(mk('High', `${execEmb.length} embedded executable or script file${execEmb.length > 1 ? 's' : ''}`, '', execEmb.slice(0, 3).map(e => ev(e.part, 'Ole10Native', `${e.name} (${e.size} bytes)`))));
		if (facts.embedded.length > execEmb.length) F.push(mk('Low', `${facts.embedded.length - execEmb.length} embedded object(s)`, '', facts.embedded.filter(e => !e.exec).slice(0, 3).map(e => ev(e.part, 'Ole10Native', `${e.name} (${e.size} bytes)`))));
		if (typeof state !== 'undefined') state.scannedFiles.push(...cfb.entries.filter(e => e.type === 2).slice(0, 200).map(e => e.path));
		facts.counts.streams = cfb.entries.filter(e => e.type === 2).length;
		return { facts, app: kind.split(' ')[0] };
	}

	// =====================================================================
	// Entry point (called from js.js)
	// =====================================================================
	const OOXML_EXT = /^(?:docx|docm|dotx|dotm|xlsx|xlsm|xlsb|xltx|xltm|xlam|pptx|pptm|potx|potm|ppsx|ppsm|sldx|sldm|ppam)$/;
	// Extensions that are commonly wrong (a .doc that is really a .docx, an .xls that is really OLE2 ...). The signature decides, not the name.
	const LOOSE_EXT = /^(?:doc|dot|xls|xlt|xla|ppt|pot|pps|ppa|wbk|msg|bin|tmp|dat|zip|rtf|)$/;
	const OLE_EXT = /^(?:doc|dot|wbk|xls|xlt|xla|ppt|pot|pps|ppa|msg|bin|docx|docm|dotx|dotm|xlsx|xlsm|xlsb|xltx|xltm|xlam|pptx|pptm|potx|potm|ppsx|ppsm)$/;
	const MIME = { docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation', ole: 'application/x-ole-storage' };

	async function analyzeDocumentFile(file, buffer, ext) {
		ext = String(ext || '').toLowerCase();
		const head = new Uint8Array(buffer, 0, Math.min(1100, buffer.byteLength));
		const isCfb = head[0] === 0xd0 && head[1] === 0xcf && head[2] === 0x11 && head[3] === 0xe0 && head[4] === 0xa1 && head[5] === 0xb1;
		const isZip = head[0] === 0x50 && head[1] === 0x4b && (head[2] === 3 || head[2] === 5);
		let r = null, type = '', mime = '';
		if (isCfb) {
			const named = OLE_EXT.test(ext);
			let cfb = null;
			if (!named) {                                                  // unknown extension: only take it if the streams say "Office"
				cfb = parseCfb(new Uint8Array(buffer));
				if (!cfb || !cfb.find(/^(?:WordDocument|Workbook|Book|PowerPoint Document|EncryptedPackage)$/)) return false;
			}
			updateProgress('Reading Office file...', 'Parsing OLE streams and macros', 40);
			try { r = await analyzeOle(file, buffer, cfb); } catch (e) { console.error(e); throw new Error('This Office file could not be analysed: ' + (e && e.message ? e.message : 'unreadable OLE2 structure') + '.'); }
			type = 'ole-' + (r.app || 'office').toLowerCase(); mime = MIME.ole;
		} else if (isZip && (OOXML_EXT.test(ext) || LOOSE_EXT.test(ext))) {
			let zip; try { zip = await JSZip.loadAsync(buffer); } catch (_) { return false; }
			if (!zip.file('[Content_Types].xml')) return false;
			if (!OOXML_EXT.test(ext) && !Object.keys(zip.files).some(n => /^(?:word|xl|ppt)\//i.test(n))) return false;   // an OPC package that is not Office (nupkg, vsix, xps ...)
			updateProgress('Reading Office document...', 'Relationships, macros, DDE and embedded objects', 40);
			try { r = await analyzeOoxml(file, buffer, zip); } catch (e) { console.error('Office analysis failed', e); return false; }   // fall back to the generic archive scan
			const k = { Word: 'docx', Excel: 'xlsx', PowerPoint: 'pptx' }[r.app];
			type = 'ooxml-' + (k || 'office'); mime = MIME[k] || 'application/zip';
		} else return false;

		const au = ensure();
		au.doc = r.facts; au.empty = false;
		state.detectedFormat = r.facts.format;
		state.mimeType = mime;
		state.appIdentifier = file.name;
		state.artifact = { type, name: file.name };
		if (!state.scannedFiles.length) state.scannedFiles.push(file.name);
		return true;
	}

	// =====================================================================
	// Report round trip + UI
	// =====================================================================
	function sanitize(d) {
		if (!d || typeof d !== 'object') return null;
		const sevOk = (x) => ['High', 'Medium', 'Low', 'Info'].includes(x) ? x : 'Info';
		const m = d.meta && typeof d.meta === 'object' ? d.meta : {};
		return {
			kind: ['ooxml', 'ole'].includes(d.kind) ? d.kind : 'ooxml', format: S(d.format, 120),
			meta: { title: S(m.title, 200), author: S(m.author, 120), lastModifiedBy: S(m.lastModifiedBy, 120), creator: S(m.creator, 120), application: S(m.application, 120), company: S(m.company, 120), template: S(m.template, 120), created: S(m.created, 40), modified: S(m.modified, 40) },
			macros: A(d.macros, 40).filter(x => x && x.name).map(x => ({ name: S(x.name, 80), part: S(x.part, 120), type: S(x.type, 40), size: N(x.size), sha256: /^[0-9a-f]{64}$/.test(x.sha256 || '') ? x.sha256 : '', auto: !!x.auto, keywords: A(x.keywords, 6).map(k => S(k, 20)) })),
			externals: A(d.externals, 100).filter(x => x && x.target).map(x => ({ part: S(x.part, 160), type: S(x.type, 40), target: S(x.target, 300), kind: ['http', 'ftp', 'unc', 'mailto', 'script', 'other'].includes(x.kind) ? x.kind : 'other' })),
			embedded: A(d.embedded, 40).filter(x => x && x.name).map(x => ({ name: S(x.name, 160), size: N(x.size), part: S(x.part, 160), exec: !!x.exec })),
			sheets: A(d.sheets, 60).filter(x => x && x.name).map(x => ({ name: S(x.name, 60), type: S(x.type, 30), state: ['visible', 'hidden', 'veryHidden'].includes(x.state) ? x.state : 'visible' })),
			dde: A(d.dde, 10).map(x => S(x, 200)), encrypted: !!d.encrypted,
			counts: Object.fromEntries(Object.entries(d.counts && typeof d.counts === 'object' ? d.counts : {}).slice(0, 12).map(([k, v]) => [S(k, 24), N(v)])),
			findings: []
		};
	}
	function forReport(d) { const c = JSON.parse(JSON.stringify(d)); delete c.findings; return c; }

	function renderCard(d, h) {
		const { esc, card, chip, SEV } = h;
		const row = (l, v, mono) => (v ? `<div class="flex flex-wrap gap-x-3 text-xs"><span class="w-28 shrink-0 text-slate-500">${esc(l)}</span><span class="text-slate-200 break-all ${mono ? 'font-mono' : ''}">${esc(v)}</span></div>` : '');
		const m = d.meta;
		const flags = [];
		if (d.encrypted) flags.push(chip('Encrypted', SEV.Low));
		if (d.macros.length) flags.push(chip(`VBA macros ×${d.macros.length}`, SEV.Medium));
		if (d.dde.length) flags.push(chip('DDE', SEV.High));
		const macros = d.macros.length ? `<div class="mt-3"><div class="text-xs text-slate-500 mb-1">VBA modules</div>${d.macros.map(x => `<div class="text-xs font-mono break-all py-0.5">${x.auto ? chip('auto-run', SEV.Medium) : ''} ${x.keywords.filter(k => k !== 'auto').map(k => chip(k, SEV.High)).join(' ')} <span class="text-slate-200">${esc(x.name)}</span> <span class="text-slate-500">${esc(x.type)} · ${x.size} bytes${x.sha256 ? ' · sha256 ' + esc(x.sha256.slice(0, 12)) + '…' : ''}</span></div>`).join('')}</div>` : '';
		const ext = d.externals.length ? `<details class="mt-3"><summary class="text-xs text-slate-400 cursor-pointer">${d.externals.length} external reference${d.externals.length > 1 ? 's' : ''}</summary><div class="mt-2 space-y-0.5">${d.externals.slice(0, 60).map(e => `<div class="text-[11px] font-mono break-all">${chip(e.type, e.kind === 'unc' || e.type === 'attachedTemplate' ? SEV.High : undefined)} <span class="text-slate-300">${esc(e.target)}</span></div>`).join('')}</div></details>` : '';
		const emb = d.embedded.length ? `<div class="mt-3"><div class="text-xs text-slate-500 mb-1">Embedded files / objects</div>${d.embedded.slice(0, 20).map(e => `<div class="text-xs font-mono break-all">${e.exec ? chip('executable', SEV.High) : ''} ${esc(e.name)} <span class="text-slate-500">${e.size ? e.size + ' bytes' : ''}</span></div>`).join('')}</div>` : '';
		const sheets = d.sheets.some(s => s.state !== 'visible' || s.type !== 'worksheet') ? `<div class="mt-3 text-xs">${d.sheets.filter(s => s.state !== 'visible' || s.type !== 'worksheet').slice(0, 12).map(s => chip(`${s.name}: ${s.type}${s.state !== 'visible' ? ', ' + s.state : ''}`, SEV.Medium)).join(' ')}</div>` : '';
		const body = `<div class="space-y-1.5">${row('Format', d.format)}${row('Title', m.title)}${row('Author', m.author)}${row('Last modified by', m.lastModifiedBy)}${row('Creator', m.creator)}${row('Application', m.application)}${row('Company', m.company)}${row('Template', m.template)}${row('Created', m.created)}${row('Modified', m.modified)}</div>${flags.length ? `<div class="mt-3 flex flex-wrap gap-1.5">${flags.join('')}</div>` : ''}${macros}${d.dde.length ? `<div class="mt-3 text-xs font-mono break-all">${d.dde.slice(0, 3).map(x => `<div>${chip('DDE', SEV.High)} ${esc(x)}</div>`).join('')}</div>` : ''}${ext}${emb}${sheets}<p class="mt-3 text-[11px] text-slate-500">The document was not opened or executed. Macros and embedded files were read as bytes only.</p>`;
		return card(d.kind === 'ole' ? 'Office document (legacy)' : 'Office document', body, esc(d.kind));
	}

	window.addEventListener('bytesift:report-ready', () => {
		try { if (typeof state !== 'undefined' && state.audit && state.audit.doc) { const b = document.querySelector('.tab-btn[data-tab="audit"]'); if (b) b.click(); } } catch (_) {}
	});

	window.analyzeDocumentFile = analyzeDocumentFile;
	window.ByteSiftDoc = { pptStorages, pptVbaModules, analyzeDocumentFile, sanitize, forReport, renderCard, parseCfb, ovbaDecompress, extractVba, scanVba, parseOle10Native, biffSheets, parseSummary, LIMITATIONS, analyzeOoxml, analyzeOle };
})();