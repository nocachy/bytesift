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
 * ByteSift — GGUF model auditor (llama.cpp / Ollama / LM Studio weights). Fully client side.
 *
 * Only the header is read (file.slice), never the weights, so a 40 GB model is inspected in milliseconds and nothing
 * large ever sits in browser memory. The header holds everything that matters for a supply-chain review:
 *
 *   metadata      architecture, name, license, source URLs, tokenizer, the Jinja chat template
 *   tensor table  names, shapes, quantization types and byte offsets (checked against the real file size)
 *
 * What is checked (observations, not verdicts):
 *   - chat template: Jinja injection gadgets (the pattern behind CVE-2024-34359 in llama-cpp-python), invisible Unicode,
 *     remote markdown images / links (prompt-injection exfiltration), shell one-liners in any metadata string
 *   - header integrity: counts that cannot fit in the file, strings / arrays longer than the file, impossible n_dims,
 *     dimension overflow, duplicate keys or tensor names, tensor ranges outside / overlapping / misaligned, bytes after
 *     the last tensor, truncated downloads, token ids outside the vocabulary
 *   - the weights themselves are NOT inspected: a GGUF header says nothing about whether the numbers are poisoned
 *
 * Classic script, loaded after audit.js. Uses globals from js.js (state, updateProgress, scanTextChunkForEndpoints).
 * Exposes window.ByteSiftGguf and (for js.js) window.ByteSiftGguf.sniff / analyzeFile.
 */
(function () {
	'use strict';

	const LIM = { HEADER_START: 8 * 1024 * 1024, HEADER_CAP: 256 * 1024 * 1024, STR: 64 * 1024 * 1024, HASH_CAP: 8 * 1024 * 1024 * 1024, HASH_CHUNK: 8 * 1024 * 1024, META_KEEP: 120, TEMPLATE: 512 * 1024, STRINGS_TOTAL: 2 * 1024 * 1024 };
	const S = (v, n) => (typeof v === 'string' ? v : v == null ? '' : String(v)).slice(0, n);
	const A = (v, n) => (Array.isArray(v) ? v.slice(0, n) : []);
	const N = (v) => (Number.isFinite(v) && v >= 0 ? Math.min(v, Number.MAX_SAFE_INTEGER) : 0);
	const hex = (u8) => Array.from(u8, b => b.toString(16).padStart(2, '0')).join('');
	const clip = (s, n = 160) => String(s).trim().replace(/\s+/g, ' ').slice(0, n);
	const ev = (source, path, value) => ({ source: S(source, 160), path: S(path, 100), value: S(value, 160) });
	const mk = (sev, title, detail, evidence) => ({ sev, cat: 'Model', title: S(title, 200), detail: S(detail || '', 400), evidence: A(evidence, 3) });
	const ensure = () => { if (!state.audit) state.audit = window.newAuditState(); return state.audit; };
	const tdUtf8 = new TextDecoder('utf-8');
	const alignUp = (n, a) => Math.ceil(n / a) * a;
	const human = (n) => { const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0, v = n; while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; } return `${v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)} ${u[i]}`; };
	const compact = (n) => (n >= 1e9 ? (n / 1e9).toFixed(n >= 1e10 ? 1 : 2) + ' B' : n >= 1e6 ? (n / 1e6).toFixed(1) + ' M' : n >= 1e3 ? (n / 1e3).toFixed(1) + ' K' : String(n));

	const LIMITATIONS = [
		'Static analysis of the GGUF header only: the weights were not read, loaded or run.',
		'A clean header says nothing about whether the weights were poisoned, backdoored or fine-tuned to misbehave.',
		'Chat-template checks look for known injection patterns; a template is code, and novel tricks can pass.',
		'"No indicators found" does not mean the model is safe.'
	];

	// ggml tensor types: [name, elements per block, bytes per block]
	const GGML = {
		0: ['F32', 1, 4], 1: ['F16', 1, 2], 2: ['Q4_0', 32, 18], 3: ['Q4_1', 32, 20], 6: ['Q5_0', 32, 22], 7: ['Q5_1', 32, 24], 8: ['Q8_0', 32, 34], 9: ['Q8_1', 32, 36],
		10: ['Q2_K', 256, 84], 11: ['Q3_K', 256, 110], 12: ['Q4_K', 256, 144], 13: ['Q5_K', 256, 176], 14: ['Q6_K', 256, 210], 15: ['Q8_K', 256, 292],
		16: ['IQ2_XXS', 256, 66], 17: ['IQ2_XS', 256, 74], 18: ['IQ3_XXS', 256, 98], 19: ['IQ1_S', 256, 50], 20: ['IQ4_NL', 32, 18], 21: ['IQ3_S', 256, 110], 22: ['IQ2_S', 256, 82], 23: ['IQ4_XS', 256, 136],
		24: ['I8', 1, 1], 25: ['I16', 1, 2], 26: ['I32', 1, 4], 27: ['I64', 1, 8], 28: ['F64', 1, 8], 29: ['IQ1_M', 256, 56], 30: ['BF16', 1, 2], 34: ['TQ1_0', 256, 54], 35: ['TQ2_0', 256, 66], 39: ['MXFP4', 32, 17]
	};
	const FTYPE = { 0: 'F32', 1: 'F16', 2: 'Q4_0', 3: 'Q4_1', 7: 'Q8_0', 8: 'Q5_0', 9: 'Q5_1', 10: 'Q2_K', 11: 'Q3_K_S', 12: 'Q3_K_M', 13: 'Q3_K_L', 14: 'Q4_K_S', 15: 'Q4_K_M', 16: 'Q5_K_S', 17: 'Q5_K_M', 18: 'Q6_K', 19: 'IQ2_XXS', 20: 'IQ2_XS', 21: 'Q2_K_S', 22: 'IQ3_XS', 23: 'IQ3_XXS', 24: 'IQ1_S', 25: 'IQ4_NL', 26: 'IQ3_S', 27: 'IQ3_M', 28: 'IQ2_S', 29: 'IQ2_M', 30: 'IQ4_XS', 31: 'IQ1_M', 32: 'BF16', 36: 'TQ1_0', 37: 'TQ2_0', 38: 'MXFP4_MOE' };
	const KV_NAMES = ['uint8', 'int8', 'uint16', 'int16', 'uint32', 'int32', 'float32', 'bool', 'string', 'array', 'uint64', 'int64', 'float64'];
	const KV_SIZE = [1, 1, 2, 2, 4, 4, 4, 1, 0, 0, 8, 8, 8];

	// =====================================================================
	// SHA-256 over a File in chunks (WebCrypto has no incremental API, and a 20 GB model cannot be one ArrayBuffer)
	// =====================================================================
	const K256 = new Uint32Array([
		0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
		0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
		0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
		0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);
	function Sha256() { this.h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]); this.w = new Uint32Array(64); this.tail = new Uint8Array(64); this.tl = 0; this.len = 0; }
	Sha256.prototype.block = function (d, o) {
		const h = this.h, w = this.w;
		for (let i = 0; i < 16; i++, o += 4) w[i] = (d[o] << 24) | (d[o + 1] << 16) | (d[o + 2] << 8) | d[o + 3];
		for (let i = 16; i < 64; i++) {
			const a = w[i - 15], b = w[i - 2];
			w[i] = (w[i - 16] + (((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3)) + w[i - 7] + (((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10))) | 0;
		}
		let a = h[0], b = h[1], c = h[2], d2 = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
		for (let i = 0; i < 64; i++) {
			const t1 = (hh + (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) + ((e & f) ^ (~e & g)) + K256[i] + w[i]) | 0;
			const t2 = ((((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
			hh = g; g = f; f = e; e = (d2 + t1) | 0; d2 = c; c = b; b = a; a = (t1 + t2) | 0;
		}
		h[0] = (h[0] + a) | 0; h[1] = (h[1] + b) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + d2) | 0; h[4] = (h[4] + e) | 0; h[5] = (h[5] + f) | 0; h[6] = (h[6] + g) | 0; h[7] = (h[7] + hh) | 0;
	};
	Sha256.prototype.update = function (u8) {
		this.len += u8.length; let p = 0;
		if (this.tl) { const n = Math.min(64 - this.tl, u8.length); this.tail.set(u8.subarray(0, n), this.tl); this.tl += n; p = n; if (this.tl === 64) { this.block(this.tail, 0); this.tl = 0; } }
		for (; p + 64 <= u8.length; p += 64) this.block(u8, p);
		if (p < u8.length) { this.tail.set(u8.subarray(p), 0); this.tl = u8.length - p; }
	};
	Sha256.prototype.digest = function () {
		const bits = this.len * 8, pad = new Uint8Array(((this.tl < 56) ? 64 : 128) - this.tl);
		pad[0] = 0x80; const dv = new DataView(pad.buffer);
		dv.setUint32(pad.length - 8, Math.floor(bits / 4294967296), false); dv.setUint32(pad.length - 4, bits >>> 0, false);
		const len = this.len; this.update(pad); this.len = len;
		const out = new Uint8Array(32), od = new DataView(out.buffer); for (let i = 0; i < 8; i++) od.setUint32(i * 4, this.h[i] >>> 0, false);
		return hex(out);
	};
	async function sha256File(file, onProgress, alive) {
		const sh = new Sha256();
		for (let o = 0; o < file.size; o += LIM.HASH_CHUNK) {
			if (alive && !alive()) return '';
			sh.update(new Uint8Array(await file.slice(o, Math.min(file.size, o + LIM.HASH_CHUNK)).arrayBuffer()));
			if (onProgress) onProgress(Math.min(1, (o + LIM.HASH_CHUNK) / file.size));
			await new Promise(r => setTimeout(r, 0));
		}
		return sh.digest();
	}
	const sha256Bytes = async (u8) => hex(new Uint8Array(await crypto.subtle.digest('SHA-256', u8)));

	// =====================================================================
	// Header parser (synchronous over a prefix buffer; throws NeedMore when the buffer ends before the header does)
	// =====================================================================
	class NeedMore extends Error { }
	class Bad extends Error { constructor(msg, kind) { super(msg); this.kind = kind || 'malformed'; } }

	function parseHeader(u8, fileSize) {
		const R = { version: 0, le: true, tensorCount: 0, kvCount: 0, kv: [], meta: new Map(), raw: new Map(), strings: [], dupKeys: [], tensors: [], infoEnd: 0, error: '', errorKind: '' };
		const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
		let p = 0, le = true, ver = 0, stringBudget = LIM.STRINGS_TOTAL;
		const need = (n, what) => {
			if (!(n >= 0) || p + n > fileSize) throw new Bad(`${what} runs past the end of the file`, 'truncated');
			if (p + n > u8.length) throw new NeedMore();
		};
		const u32 = (what) => { need(4, what); const v = dv.getUint32(p, le); p += 4; return v; };
		const u64 = (what) => {
			need(8, what); const v = dv.getBigUint64(p, le); p += 8;
			if (v > 9007199254740991n) throw new Bad(`${what} is a 64-bit value larger than any real file`, 'malformed');
			return Number(v);
		};
		const count = (what) => (ver >= 2 ? u64(what) : u32(what));
		const readStr = (what, keep) => {
			const n = count(`${what} length`);
			if (n > fileSize) throw new Bad(`${what} is declared ${n} bytes long, longer than the whole file`, 'malformed');
			if (n > LIM.STR) throw new Bad(`${what} is declared ${human(n)} long`, 'malformed');
			need(n, what);
			const sub = u8.subarray(p, p + n); p += n;
			return { n, sub, text: keep === 0 ? '' : tdUtf8.decode(keep && n > keep ? sub.subarray(0, keep) : sub) };
		};
		const scalar = (type) => {
			switch (type) {
				case 0: need(1, 'value'); return u8[p++];
				case 1: need(1, 'value'); return dv.getInt8(p++);
				case 2: need(2, 'value'); { const v = dv.getUint16(p, le); p += 2; return v; }
				case 3: need(2, 'value'); { const v = dv.getInt16(p, le); p += 2; return v; }
				case 4: return u32('value');
				case 5: need(4, 'value'); { const v = dv.getInt32(p, le); p += 4; return v; }
				case 6: need(4, 'value'); { const v = dv.getFloat32(p, le); p += 4; return Math.round(v * 1e6) / 1e6; }
				case 7: need(1, 'value'); return u8[p++] !== 0;
				case 10: need(8, 'value'); { const v = dv.getBigUint64(p, le); p += 8; return v <= 9007199254740991n ? Number(v) : v.toString(); }
				case 11: need(8, 'value'); { const v = dv.getBigInt64(p, le); p += 8; return (v <= 9007199254740991n && v >= -9007199254740991n) ? Number(v) : v.toString(); }
				case 12: need(8, 'value'); { const v = dv.getFloat64(p, le); p += 8; return v; }
			}
			throw new Bad(`unknown metadata value type ${type}`, 'malformed');
		};
		const array = (depth) => {
			const et = u32('array element type'), len = count('array length');
			if (et > 12) throw new Bad(`unknown array element type ${et}`, 'malformed');
			if (depth > 4) throw new Bad('arrays nested more than 4 levels deep', 'malformed');
			const min = et === 8 ? (ver >= 2 ? 8 : 4) : et === 9 ? 12 : KV_SIZE[et];
			if (len * min > fileSize) throw new Bad(`an array of ${len} elements cannot fit in the file`, 'malformed');
			const sample = [];
			if (et === 8) {
				for (let i = 0; i < len; i++) { const s = readStr('array string', i < 4 ? 80 : 0); if (i < 4) sample.push(s.text); }
			} else if (et === 9) {
				for (let i = 0; i < len; i++) { const sub = array(depth + 1); if (i < 2) sample.push(`[${sub.len} items]`); }
			} else {
				need(len * KV_SIZE[et], 'array data');
				const save = p; for (let i = 0; i < Math.min(len, 4); i++) sample.push(scalar(et));
				p = save + len * KV_SIZE[et];
			}
			return { t: 'array', et: KV_NAMES[et], len, sample };
		};

		try {
			need(24, 'header');
			if (!(u8[0] === 0x47 && u8[1] === 0x47 && u8[2] === 0x55 && u8[3] === 0x46)) throw new Bad('missing the GGUF signature', 'malformed');
			ver = dv.getUint32(4, true);
			if (ver === 0 || ver > 0xffff) { const be = dv.getUint32(4, false); if (be >= 1 && be <= 0xffff) { le = false; ver = be; } }
			R.version = ver; R.le = le; p = 8;
			if (ver < 1 || ver > 3) { if (ver >= 1 && ver <= 0xffff) { /* newer than this parser: still try the v3 layout */ ver = 3; } else throw new Bad(`unrecognised GGUF version ${R.version}`, 'malformed'); }
			R.tensorCount = count('tensor count'); R.kvCount = count('metadata count');
			if (R.tensorCount * 24 > fileSize) throw new Bad(`${R.tensorCount} tensors cannot fit in a ${human(fileSize)} file`, 'malformed');
			if (R.kvCount * 13 > fileSize) throw new Bad(`${R.kvCount} metadata entries cannot fit in a ${human(fileSize)} file`, 'malformed');
			for (let i = 0; i < R.kvCount; i++) {
				const k = readStr('metadata key', 4096);
				if (k.n > 65535) throw new Bad('a metadata key is longer than 64 KiB', 'malformed');
				const key = k.text, type = u32('value type');
				let entry;
				if (type > 12) throw new Bad(`metadata value type ${type} (key ${clip(key, 60)}) is not defined`, 'malformed');
				if (type === 8) {
					const isTpl = key.startsWith('tokenizer.chat_template');
					const s = readStr('metadata string', isTpl ? LIM.TEMPLATE : 8192);
					entry = { k: key, t: 'string', v: s.text, len: s.n, truncated: s.n > (isTpl ? LIM.TEMPLATE : 8192) };
					if (isTpl) R.raw.set(key, s.sub);
					if (!isTpl && stringBudget > 0) { R.strings.push({ k: key, text: s.text.slice(0, 8192) }); stringBudget -= Math.min(s.text.length, 8192); }
				} else if (type === 9) {
					const a = array(0); entry = { k: key, t: 'array', et: a.et, len: a.len, sample: a.sample };
				} else entry = { k: key, t: KV_NAMES[type], v: scalar(type) };
				if (R.meta.has(key)) R.dupKeys.push(key);
				R.meta.set(key, entry); R.kv.push(entry);
			}
			for (let i = 0; i < R.tensorCount; i++) {
				const nm = readStr('tensor name', 512), nd = u32('n_dims');
				if (nd > 64) throw new Bad(`tensor ${clip(nm.text, 40)} declares ${nd} dimensions`, 'malformed');
				const dims = []; for (let d = 0; d < nd; d++) dims.push(count('tensor dimension'));
				const type = u32('tensor type'), offset = u64('tensor offset');
				R.tensors.push({ name: nm.text, nameLen: nm.n, nd, dims, type, offset });
			}
			R.infoEnd = p;
		} catch (e) { if (e instanceof Bad) { R.error = e.message; R.errorKind = e.kind; R.infoEnd = p; } else throw e; }
		return R;
	}

	async function readHeader(file) {
		let cap = Math.min(file.size, LIM.HEADER_START);
		for (;;) {
			const u8 = new Uint8Array(await file.slice(0, cap).arrayBuffer());
			try { return parseHeader(u8, file.size); }
			catch (e) {
				if (!(e instanceof NeedMore)) throw e;
				if (cap >= Math.min(file.size, LIM.HEADER_CAP)) { const R = parseHeader(new Uint8Array(0), 0); R.error = `the header is larger than ${human(LIM.HEADER_CAP)}`; R.errorKind = 'malformed'; return R; }
				cap = Math.min(file.size, cap * 2, LIM.HEADER_CAP);
			}
		}
	}

	// =====================================================================
	// Chat-template and string checks
	// =====================================================================
	const SSTI = /__[a-z][a-z_]*__|\|\s*attr\s*\(|\b(?:subprocess|os\.system|os\.popen|__import__)\b|\.\s*(?:popen|mro)\s*\(/i;
	const HIDDEN_UNICODE = /[\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]|[\u{e0000}-\u{e007f}]/u;
	const MD_REMOTE = /!?\[[^\]]*\]\(\s*https?:\/\/[^)\s]+/i;
	const URL_RE = /\b(?:https?|ftp|wss?):\/\/[^\s"'<>)\]}]+/gi;
	const SHELL = /\b(?:curl|wget)\b[^\n]{0,120}\|\s*(?:ba|z)?sh\b|\bpowershell(?:\.exe)?\s+-(?:e|enc|c|nop|w)\b|\bbase64\s+(?:-d|--decode)\b|\bnc(?:at)?\s+-[a-z]*e\b|\/bin\/(?:ba)?sh\s+-c\b|\bchmod\s+\+x\b/i;

	function scanTemplate(key, text) {
		const out = [];
		const m = text.match(SSTI);
		if (m) out.push(mk('High', 'Chat template contains Jinja injection patterns', 'A chat template is code that some runtimes render with Jinja. Attribute chains such as __globals__ or __class__ are how template injection reaches the interpreter (CVE-2024-34359 in llama-cpp-python before 0.2.72). Legitimate templates do not need them.', [ev('GGUF metadata', key, clip(text.slice(Math.max(0, m.index - 30), m.index + 90)))]));
		const mi = text.match(MD_REMOTE);
		if (mi) out.push(mk('Medium', 'Chat template emits a remote markdown image or link', 'A remote image in generated text can leak the conversation to another server when a chat UI renders it (prompt-injection exfiltration).', [ev('GGUF metadata', key, clip(mi[0]))]));
		const urls = [...new Set(text.match(URL_RE) || [])].filter(u => !mi || !mi[0].includes(u));
		if (urls.length) out.push(mk('Low', `Chat template contains ${urls.length} URL${urls.length > 1 ? 's' : ''}`, 'Templates normally hold only role markers and formatting.', urls.slice(0, 3).map(u => ev('GGUF metadata', key, u))));
		if (HIDDEN_UNICODE.test(text)) out.push(mk('Medium', 'Chat template contains invisible Unicode characters', 'Zero-width, bidirectional-control or tag characters can hide instructions from a human reader while the model still receives them.', [ev('GGUF metadata', key, 'U+' + (text.match(HIDDEN_UNICODE)[0].codePointAt(0).toString(16).toUpperCase().padStart(4, '0')))]));
		if (text.length > 32768) out.push(mk('Low', 'Unusually large chat template', 'Most templates are a few kilobytes.', [ev('GGUF metadata', key, `${text.length} characters`)]));
		return out;
	}

	// =====================================================================
	// Analysis: header -> facts + findings
	// =====================================================================
	async function build(R, fileSize, fileName) {
		const F = [];
		const g = { kind: 'gguf', format: '', version: R.version, endian: R.le ? 'little' : 'big', fileSize, tensorCount: R.tensors.length, declaredTensors: R.tensorCount, kvCount: R.kv.length,
			alignment: 32, dataOffset: 0, expectedEnd: 0, params: 0, tensorBytes: 0, info: {}, meta: [], types: [], layoutSha256: '', template: null, vocab: 0, error: R.error, findings: F };
		const M = (k) => { const e = R.meta.get(k); return e && e.t !== 'array' ? e.v : undefined; };
		const arch = typeof M('general.architecture') === 'string' ? M('general.architecture') : '';

		// ---- header-level findings
		if (R.error) F.push(R.errorKind === 'truncated'
			? mk('Medium', 'The file ends inside the GGUF header (truncated or corrupt)', `The parser stopped: ${R.error}. A download that was cut short looks like this; so does a file crafted to confuse loaders.`, [ev('GGUF header', 'parse', clip(R.error))])
			: mk('High', 'Malformed GGUF header', `The parser stopped: ${R.error}. Header fields that point outside the file are the pattern behind several memory-corruption bugs in GGUF loaders; do not load this file with an unpatched runtime.`, [ev('GGUF header', 'parse', clip(R.error))]));
		if (R.version === 1) F.push(mk('Low', 'GGUF version 1 (obsolete)', 'Current runtimes no longer read version 1 files.', [ev('GGUF header', 'version', '1')]));
		else if (R.version > 3) F.push(mk('Medium', `GGUF version ${R.version} is newer than this analyzer`, 'Fields were read with the version 3 layout and may be misinterpreted.', [ev('GGUF header', 'version', String(R.version))]));
		if (!R.le) F.push(mk('Info', 'Big-endian GGUF file', 'Most runtimes only read little-endian files.', [ev('GGUF header', 'byte order', 'big-endian')]));
		if (R.dupKeys.length) F.push(mk('Medium', `${new Set(R.dupKeys).size} duplicate metadata key${new Set(R.dupKeys).size > 1 ? 's' : ''}`, 'Loaders disagree on which duplicate wins, so two tools can see two different models.', [...new Set(R.dupKeys)].slice(0, 3).map(k => ev('GGUF metadata', k, 'defined more than once'))));
		if (R.kv.some(e => /[\x00-\x1f\x7f]/.test(e.k))) F.push(mk('Medium', 'Metadata key with control characters', '', [ev('GGUF metadata', 'key', clip(R.kv.find(e => /[\x00-\x1f\x7f]/.test(e.k)).k.replace(/[\x00-\x1f\x7f]/g, '?')))]));
		if (!R.error && !arch) F.push(mk('Low', 'No general.architecture in the metadata', 'Loaders need it to pick a model implementation.', []));

		// ---- alignment + data section
		let alignment = 32; const al = M('general.alignment');
		if (al !== undefined) { if (typeof al === 'number' && al >= 1 && al <= 1048576 && (al & (al - 1)) === 0) alignment = al; else F.push(mk('Medium', 'Invalid general.alignment', 'The alignment must be a power of two; loaders divide and mask with it.', [ev('GGUF metadata', 'general.alignment', String(al))])); }
		g.alignment = alignment; g.dataOffset = alignUp(R.infoEnd, alignment);

		// ---- tensors
		const byType = new Map(); const seenNames = new Set(); const dupNames = [];
		let params = 0, bytes = 0, badDims = [], overflow = [], nonBlock = [], unknownTypes = new Set(), longNames = 0, ctlNames = 0, sizeKnown = true;
		const ranges = [];
		const layout = [];
		for (const t of R.tensors) {
			if (seenNames.has(t.name)) dupNames.push(t.name); else seenNames.add(t.name);
			if (t.nameLen >= 64) longNames++;
			if (/[\x00-\x1f\x7f]/.test(t.name)) ctlNames++;
			layout.push(`${t.name}|${t.type}|${t.dims.join('x')}`);
			if (t.nd < 1 || t.nd > 4) badDims.push(t);
			let el = 1; for (const d of t.dims) { el *= d; if (!(el <= Number.MAX_SAFE_INTEGER)) { el = NaN; break; } }
			const ti = GGML[t.type];
			let tb = NaN;
			if (!Number.isFinite(el)) { overflow.push(t); sizeKnown = false; }
			else if (!ti) { unknownTypes.add(t.type); sizeKnown = false; }
			else {
				if (t.dims.length && t.dims[0] % ti[1] !== 0) nonBlock.push(t);
				else { tb = (el / ti[1]) * ti[2]; if (!Number.isSafeInteger(tb)) { tb = NaN; sizeKnown = false; } }
			}
			if (Number.isFinite(el)) params += el;
			if (Number.isFinite(tb)) { bytes += tb; ranges.push({ t, start: g.dataOffset + t.offset, end: g.dataOffset + t.offset + tb }); }
			const key = t.type; const row = byType.get(key) || { id: key, t: ti ? ti[0] : `type ${key}`, count: 0, params: 0, bytes: 0 };
			row.count++; if (Number.isFinite(el)) row.params += el; if (Number.isFinite(tb)) row.bytes += tb; byType.set(key, row);
		}
		g.params = params; g.tensorBytes = bytes;
		g.types = [...byType.values()].sort((a, b) => b.bytes - a.bytes || b.count - a.count).slice(0, 16);
		if (layout.length) g.layoutSha256 = await sha256Bytes(new TextEncoder().encode(layout.join('\n')));

		if (dupNames.length) F.push(mk('Medium', `${new Set(dupNames).size} duplicate tensor name${new Set(dupNames).size > 1 ? 's' : ''}`, 'Loaders reject duplicate tensor names or silently keep one of them.', [...new Set(dupNames)].slice(0, 3).map(n => ev('GGUF tensor table', clip(n, 90), 'listed more than once'))));
		if (badDims.length) F.push(mk('High', `${badDims.length} tensor${badDims.length > 1 ? 's' : ''} with an impossible number of dimensions`, 'ggml tensors have 1 to 4 dimensions. Loaders that copy the dimensions into a fixed array of four were exploitable with larger values.', badDims.slice(0, 3).map(t => ev('GGUF tensor table', clip(t.name, 90), `n_dims = ${t.nd}`))));
		if (overflow.length) F.push(mk('High', `${overflow.length} tensor${overflow.length > 1 ? 's' : ''} whose size overflows`, 'The product of the dimensions exceeds what a 64-bit size can hold, a classic integer-overflow trigger in loaders.', overflow.slice(0, 3).map(t => ev('GGUF tensor table', clip(t.name, 90), t.dims.join(' × ')))));
		if (nonBlock.length) F.push(mk('Medium', `${nonBlock.length} tensor${nonBlock.length > 1 ? 's' : ''} whose row length is not a multiple of the quantization block`, 'llama.cpp refuses these; the declared size cannot be computed.', nonBlock.slice(0, 3).map(t => ev('GGUF tensor table', clip(t.name, 90), `${GGML[t.type][0]}, ne[0] = ${t.dims[0]}`))));
		if (unknownTypes.size) F.push(mk('Low', `Tensor type${unknownTypes.size > 1 ? 's' : ''} this analyzer does not know: ${[...unknownTypes].slice(0, 5).join(', ')}`, 'Sizes and layout checks were skipped for the file.', []));
		if (longNames) F.push(mk('Low', `${longNames} tensor name${longNames > 1 ? 's' : ''} of 64 bytes or more`, 'ggml stores names in a 64-byte field.', []));
		if (ctlNames) F.push(mk('Medium', `${ctlNames} tensor name${ctlNames > 1 ? 's' : ''} with control characters`, '', []));

		// ---- layout against the real file size
		if (!R.error && sizeKnown && ranges.length) {
			ranges.sort((a, b) => a.start - b.start);
			let maxEnd = 0, overlaps = [], gaps = 0, biggestGap = 0, mis = [];
			for (let i = 0; i < ranges.length; i++) {
				const r = ranges[i]; maxEnd = Math.max(maxEnd, r.end);
				if (r.t.offset % alignment !== 0) mis.push(r.t);
				if (i) { const prev = ranges[i - 1]; if (r.start < prev.end && r.end > r.start && prev.end > prev.start) overlaps.push([prev.t, r.t]); else { const gap = r.start - alignUp(prev.end, alignment); if (gap > 0) { gaps += gap; biggestGap = Math.max(biggestGap, gap); } } }
			}
			if (ranges[0].t.offset >= alignment) { gaps += ranges[0].t.offset; biggestGap = Math.max(biggestGap, ranges[0].t.offset); }
			g.expectedEnd = maxEnd;
			if (maxEnd > fileSize) F.push(mk('Medium', `The file is ${human(maxEnd - fileSize)} shorter than its tensors need`, 'The tensor table points past the end of the file: an incomplete download, a truncated copy, or a header crafted to make a loader read out of bounds.', [ev('GGUF tensor table', 'last tensor ends at', `${maxEnd} bytes; file is ${fileSize} bytes`)]));
			else if (fileSize - maxEnd >= alignment) F.push(mk(fileSize - maxEnd > 65536 ? 'Medium' : 'Low', `${human(fileSize - maxEnd)} of unexplained data after the last tensor`, 'GGUF files normally end with the last tensor. Extra bytes can be harmless padding or an appended payload.', [ev('GGUF tensor table', 'last tensor ends at', `${maxEnd} bytes; file is ${fileSize} bytes`)]));
			if (overlaps.length) F.push(mk('Medium', `${overlaps.length} overlapping tensor range${overlaps.length > 1 ? 's' : ''}`, 'Two tensors claim the same bytes. Some writers share data deliberately, but it is also a way to confuse integrity checks.', overlaps.slice(0, 3).map(([a, b]) => ev('GGUF tensor table', clip(b.name, 70), `overlaps ${clip(a.name, 60)}`))));
			if (mis.length) F.push(mk('Medium', `${mis.length} tensor offset${mis.length > 1 ? 's' : ''} not aligned to ${alignment} bytes`, 'Loaders that memory-map the file expect aligned offsets.', mis.slice(0, 3).map(t => ev('GGUF tensor table', clip(t.name, 90), `offset ${t.offset}`))));
			if (gaps >= 4096) F.push(mk('Low', `${human(gaps)} of gaps between tensors`, 'Writers pack tensors back to back. A gap is space nothing in the header accounts for.', [ev('GGUF tensor table', 'largest gap', `${biggestGap} bytes`)]));
		}

		// ---- metadata views
		const arrLen = (k) => { const e = R.meta.get(k); return e && e.t === 'array' ? e.len : 0; };
		const tokens = arrLen('tokenizer.ggml.tokens'); g.vocab = tokens;
		const emb = R.tensors.find(t => /^token_embd\.weight$/.test(t.name));
		if (tokens && emb && emb.dims.length >= 2 && tokens > emb.dims[1]) F.push(mk('Medium', 'Vocabulary is larger than the embedding matrix', 'Some token ids would index past the end of the embedding table.', [ev('GGUF metadata', 'tokenizer.ggml.tokens', `${tokens} tokens`), ev('GGUF tensor table', 'token_embd.weight', `${emb.dims[1]} rows`)]));
		const badIds = ['bos', 'eos', 'padding', 'unknown', 'separator'].map(n => [`tokenizer.ggml.${n}_token_id`, M(`tokenizer.ggml.${n}_token_id`)]).filter(([, v]) => typeof v === 'number' && tokens && v >= tokens && v < 4294967295);
		if (badIds.length) F.push(mk('Medium', 'Special token id outside the vocabulary', 'An id past the end of the token list is an out-of-bounds read waiting to happen in a loader that does not check.', badIds.slice(0, 3).map(([k, v]) => ev('GGUF metadata', k, `${v} (vocabulary has ${tokens})`))));
		if (tokens && arrLen('tokenizer.ggml.scores') && arrLen('tokenizer.ggml.scores') !== tokens) F.push(mk('Low', 'Token scores and tokens differ in length', '', [ev('GGUF metadata', 'tokenizer.ggml.scores', `${arrLen('tokenizer.ggml.scores')} vs ${tokens}`)]));

		// ---- strings: shell commands, hidden Unicode, URLs (endpoints tab)
		const joined = [];
		for (const s of R.strings) {
			if (SHELL.test(s.text)) F.push(mk('High', 'A metadata string contains a shell command', 'Model cards and descriptions never need to carry a command that downloads or pipes into a shell.', [ev('GGUF metadata', s.k, clip(s.text.match(SHELL)[0], 140))]));
			else if (HIDDEN_UNICODE.test(s.text)) F.push(mk('Medium', 'A metadata string contains invisible Unicode characters', 'Hidden characters can smuggle instructions to a model or a reviewer.', [ev('GGUF metadata', s.k, 'U+' + s.text.match(HIDDEN_UNICODE)[0].codePointAt(0).toString(16).toUpperCase().padStart(4, '0'))]));
			joined.push(s.text);
		}
		const urls = [...new Set(joined.join('\n').match(URL_RE) || [])];
		if (typeof scanTextChunkForEndpoints === 'function' && joined.length) scanTextChunkForEndpoints(joined.join('\n'), 'GGUF metadata');

		// ---- chat template(s)
		const tplKeys = [...R.raw.keys()];
		const tpls = [];
		for (const k of tplKeys) {
			const e = R.meta.get(k); const sha = await sha256Bytes(R.raw.get(k));
			tpls.push({ key: S(k, 80), length: e.len, sha256: sha, preview: S(e.v, 600) });
			F.push(...scanTemplate(k, e.v));
		}
		g.template = tpls.find(t => t.key === 'tokenizer.chat_template') || tpls[0] || null; g.templates = tpls.slice(0, 8);

		// ---- info + metadata for the card / report
		const pick = (k) => { const v = M(k); return v === undefined ? '' : S(v, 300); };
		const ft = M('general.file_type');
		g.info = {
			arch: S(arch, 60), name: pick('general.name'), basename: pick('general.basename'), finetune: pick('general.finetune'), version: pick('general.version'), sizeLabel: pick('general.size_label'),
			type: pick('general.type'), license: pick('general.license'), url: pick('general.url'), repo: pick('general.source.huggingface.repository') || pick('general.source.repo_url') || pick('general.repo_url'), sourceUrl: pick('general.source.url'),
			author: pick('general.author') || pick('general.organization'), quantizedBy: pick('general.quantized_by'), description: pick('general.description'),
			fileType: typeof ft === 'number' ? (FTYPE[ft] || `ftype ${ft}`) : '', quantVersion: M('general.quantization_version') ?? '',
			context: M(`${arch}.context_length`) ?? '', embedding: M(`${arch}.embedding_length`) ?? '', layers: M(`${arch}.block_count`) ?? '', heads: M(`${arch}.attention.head_count`) ?? '', kvHeads: M(`${arch}.attention.head_count_kv`) ?? '',
			experts: M(`${arch}.expert_count`) ?? '', tokenizer: pick('tokenizer.ggml.model'), splitNo: M('split.no') ?? '', splitCount: M('split.count') ?? ''
		};
		if (g.info.type === 'adapter' || R.meta.has('adapter.type')) F.push(mk('Info', 'LoRA / adapter file', 'An adapter changes the behaviour of a base model it is loaded onto; review it like the base model.', [ev('GGUF metadata', 'general.type', g.info.type || 'adapter')]));
		if (g.info.splitCount) F.push(mk('Info', `Split model: part ${Number(g.info.splitNo) + 1} of ${g.info.splitCount}`, 'Each part carries its own header; inspect every part.', []));
		g.meta = R.kv.slice(0, LIM.META_KEEP).map(e => e.t === 'array' ? { k: S(e.k, 100), t: `array<${e.et}>`, v: `${e.len} items${e.sample.length && e.et !== 'string' ? ': ' + e.sample.slice(0, 3).join(', ') + (e.len > 3 ? ', …' : '') : e.sample.length ? ': ' + e.sample.slice(0, 3).map(x => clip(x, 24)).join(' · ') + (e.len > 3 ? ' · …' : '') : ''}` }
			: e.k.startsWith('tokenizer.chat_template') ? { k: S(e.k, 100), t: 'string', v: `[${e.len} characters]` } : { k: S(e.k, 100), t: e.t, v: S(typeof e.v === 'string' ? e.v : String(e.v), 300) });
		if (urls.length) F.push(mk('Info', `${urls.length} URL${urls.length > 1 ? 's' : ''} in the metadata`, 'Usually the model card and source repository.', urls.slice(0, 3).map(u => ev('GGUF metadata', 'string value', u))));

		const bpw = params ? (bytes * 8) / params : 0; g.bpw = Math.round(bpw * 100) / 100;
		const dominant = g.types.filter(t => t.bytes > 0)[0];
		g.format = `GGUF v${R.version}${arch ? ' · ' + arch : ''}${g.info.fileType ? ' · ' + g.info.fileType : dominant ? ' · ' + dominant.t : ''}`;
		F.unshift(mk('Info', `${arch || 'Unknown architecture'} model, ${compact(params)} parameters`, `${R.tensors.length} tensors${bpw ? `, about ${bpw.toFixed(2)} bits per weight` : ''}${g.types.length ? '. Types: ' + g.types.slice(0, 4).map(t => `${t.t} ×${t.count}`).join(', ') : ''}.`, []));
		return g;
	}

	// =====================================================================
	// Entry points (called from js.js before the file is read into memory)
	// =====================================================================
	async function sniff(file) {
		if (!file || file.size < 8) return false;
		const h = new Uint8Array(await file.slice(0, 4).arrayBuffer());
		return h[0] === 0x47 && h[1] === 0x47 && h[2] === 0x55 && h[3] === 0x46;
	}

	async function analyzeFile(file) {
		updateProgress('Reading GGUF header...', 'Metadata and tensor table only; the weights are not loaded', 20);
		const R = await readHeader(file);
		const g = await build(R, file.size, file.name);
		const au = ensure(); au.gguf = g; au.empty = false;
		state.detectedFormat = g.format;
		state.mimeType = 'application/octet-stream';
		state.appIdentifier = g.info.name || file.name;
		state.artifact = { type: 'gguf-model', name: g.info.name || g.info.basename || file.name, version: g.info.version || undefined };
		state.scannedFiles.push(file.name);
		state.hashReady = Promise.resolve();

		// SHA-256 identifies the model in published reports and lookups. It needs every byte, so it is the slow part.
		const same = () => state.fileName === file.name && state.fileSize === file.size;
		if (file.size <= LIM.HASH_CAP) {
			try {
				const sha = await sha256File(file, (f) => updateProgress('Hashing model...', `${human(Math.round(f * file.size))} of ${human(file.size)} read`, 20 + Math.round(f * 75)), same);
				if (sha && same()) { state.sha256 = sha; window.dispatchEvent(new CustomEvent('bytesift:file-hashed', { detail: { sha256: sha, size: file.size } })); }
			} catch (e) { console.warn('SHA-256 of the model failed:', e); }
		} else g.findings.push(mk('Info', 'SHA-256 not computed', `Files above ${human(LIM.HASH_CAP)} are not hashed in the browser (it would take minutes). Hash it with sha256sum and compare against the publisher's value.`, []));
		return true;
	}

	// =====================================================================
	// Report round trip + UI
	// =====================================================================
	function sanitize(d) {
		if (!d || typeof d !== 'object') return null;
		const i = d.info && typeof d.info === 'object' ? d.info : {};
		const t = d.template && typeof d.template === 'object' ? d.template : null;
		const tp = (x) => ({ key: S(x && x.key, 80), length: N(x && x.length), sha256: /^[0-9a-f]{64}$/.test((x && x.sha256) || '') ? x.sha256 : '', preview: S(x && x.preview, 600) });
		const info = {}; for (const k of ['arch', 'name', 'basename', 'finetune', 'version', 'sizeLabel', 'type', 'license', 'url', 'repo', 'sourceUrl', 'author', 'quantizedBy', 'description', 'fileType', 'tokenizer']) info[k] = S(i[k], 300);
		for (const k of ['quantVersion', 'context', 'embedding', 'layers', 'heads', 'kvHeads', 'experts', 'splitNo', 'splitCount']) info[k] = (typeof i[k] === 'number' && Number.isFinite(i[k])) ? i[k] : S(i[k], 20);
		return {
			kind: 'gguf', format: S(d.format, 120), version: N(d.version), endian: d.endian === 'big' ? 'big' : 'little', fileSize: N(d.fileSize), tensorCount: N(d.tensorCount), declaredTensors: N(d.declaredTensors), kvCount: N(d.kvCount),
			alignment: N(d.alignment), dataOffset: N(d.dataOffset), expectedEnd: N(d.expectedEnd), params: N(d.params), tensorBytes: N(d.tensorBytes), bpw: Number.isFinite(d.bpw) ? Math.min(Math.max(d.bpw, 0), 64) : 0, vocab: N(d.vocab),
			info, error: S(d.error, 300),
			meta: A(d.meta, LIM.META_KEEP).filter(x => x && x.k).map(x => ({ k: S(x.k, 100), t: S(x.t, 30), v: S(x.v, 300) })),
			types: A(d.types, 16).filter(x => x && x.t).map(x => ({ id: N(x.id), t: S(x.t, 20), count: N(x.count), params: N(x.params), bytes: N(x.bytes) })),
			layoutSha256: /^[0-9a-f]{64}$/.test(d.layoutSha256 || '') ? d.layoutSha256 : '',
			template: t ? tp(t) : null, templates: A(d.templates, 8).filter(x => x && x.key).map(tp),
			findings: []
		};
	}
	function forReport(d) { const c = JSON.parse(JSON.stringify(d)); delete c.findings; return c; }

	function renderCard(d, h) {
		const { esc, card, chip, SEV } = h; const i = d.info || {};
		const row = (l, v, mono) => (v !== '' && v != null ? `<div class="flex flex-wrap gap-x-3 text-xs"><span class="w-28 shrink-0 text-slate-500">${esc(l)}</span><span class="text-slate-200 break-all ${mono ? 'font-mono' : ''}">${esc(v)}</span></div>` : '');
		const total = d.types.reduce((n, t) => n + t.bytes, 0) || 1;
		const types = d.types.length ? `<div class="mt-3"><div class="text-xs text-slate-500 mb-1">Tensor types (by size)</div><div class="space-y-1">${d.types.slice(0, 8).map(t => `<div class="flex items-center gap-2 text-xs"><span class="w-20 shrink-0 font-mono text-slate-200">${esc(t.t)}</span><div class="flex-1 h-1.5 rounded bg-slate-800 overflow-hidden"><div class="h-full bg-cyan-500/70" style="width:${Math.max(1, Math.round((t.bytes / total) * 100))}%"></div></div><span class="w-44 shrink-0 text-right text-slate-400">${t.count} tensors · ${esc(human(t.bytes))}</span></div>`).join('')}</div></div>` : '';
		const tpl = d.template ? `<div class="mt-3 text-xs"><div class="text-slate-500 mb-1">Chat template · ${d.template.length} characters · sha256 <span class="font-mono text-slate-300">${esc(d.template.sha256.slice(0, 16))}…</span></div>${d.template.preview ? `<details><summary class="text-slate-400 cursor-pointer">Show the start of the template</summary><pre class="mt-2 p-2 rounded bg-slate-950 border border-slate-800 text-[11px] text-slate-300 whitespace-pre-wrap break-all max-h-64 overflow-auto">${esc(d.template.preview)}${d.template.length > d.template.preview.length ? '\n…' : ''}</pre></details>` : ''}</div>` : '';
		const meta = d.meta.length ? `<details class="mt-3"><summary class="text-xs text-slate-400 cursor-pointer">${d.kvCount} metadata entries</summary><div class="mt-2 space-y-0.5 max-h-80 overflow-auto">${d.meta.map(m => `<div class="text-[11px] font-mono break-all"><span class="text-slate-500">${esc(m.k)}</span> <span class="text-slate-600">${esc(m.t)}</span> <span class="text-slate-300">${esc(m.v)}</span></div>`).join('')}</div></details>` : '';
		const flags = [];
		if (d.error) flags.push(chip('Header problem', SEV.High));
		if (d.endian === 'big') flags.push(chip('big-endian'));
		if (d.expectedEnd && d.expectedEnd > d.fileSize) flags.push(chip('truncated', SEV.Medium));
		const body = `<div class="space-y-1.5">${row('Format', d.format)}${row('Name', i.name)}${row('Architecture', i.arch)}${row('Parameters', d.params ? `${compact(d.params)} (${d.tensorCount} tensors)` : '')}${row('Quantization', [i.fileType, d.bpw ? d.bpw.toFixed(2) + ' bits/weight' : ''].filter(Boolean).join(' · '))}${row('Context length', i.context)}${row('Layers', i.layers)}${row('Embedding size', i.embedding)}${row('Experts', i.experts)}${row('Vocabulary', d.vocab ? `${d.vocab} tokens${i.tokenizer ? ' (' + i.tokenizer + ')' : ''}` : '')}${row('License', i.license)}${row('Author', i.author)}${row('Quantized by', i.quantizedBy)}${row('Source', i.repo || i.sourceUrl || i.url)}${row('Description', i.description)}${row('Layout', `alignment ${d.alignment} · weights start at byte ${d.dataOffset}`)}${row('Tensor layout', d.layoutSha256 ? d.layoutSha256.slice(0, 16) + '…' : '', true)}</div>${flags.length ? `<div class="mt-3 flex flex-wrap gap-1.5">${flags.join('')}</div>` : ''}${types}${tpl}${meta}<p class="mt-3 text-[11px] text-slate-500">Only the header was read. The weights were not loaded, and a header cannot show whether they were tampered with.</p>`;
		return card('Language model (GGUF)', body, esc(d.endian === 'big' ? 'big-endian' : 'GGUF'));
	}

	window.addEventListener('bytesift:report-ready', () => {
		try { if (typeof state !== 'undefined' && state.audit && state.audit.gguf) { const b = document.querySelector('.tab-btn[data-tab="audit"]'); if (b) b.click(); } } catch (_) { }
	});

	window.ByteSiftGguf = { sniff, analyzeFile, sanitize, forReport, renderCard, parseHeader, readHeader, build, sha256File, Sha256, LIMITATIONS, GGML, LIM };
})();