/*
 * ByteSift — analyzers: AI model files (.safetensors, pickle-based .bin/.pt/.pth/.ckpt, .onnx), firmware images
 * (.bin .img .fw), Windows Installer (.msi) and 7z / RAR archives (identified, not unpacked).
 * Registered into window.ByteSiftFormats (fmt-core.js).
 *
 * Model files are often many GB: safetensors is read through file.slice (header only) via the "large" route, so a
 * 20 GB file is inspected without loading it. Pickle files can run code when loaded; ByteSift walks the opcodes and
 * reports the imports, it never executes them.
 */
(function () {
	'use strict';
	const F = window.ByteSiftFormats; if (!F) return;
	const { S, A, hex, clip, human, ev, mk, latin1, td, secretScan, feedEndpoints, HIDDEN, indexOfBytes, bytes, entropy, URL_RE } = F.util;
	const row = (k, v) => ({ k, v: String(v) });
	const uniq = (a) => [...new Set(a)];
	const SHELL = /\b(?:curl|wget)\b[^\n]{0,120}\|\s*(?:ba|z)?sh\b|\bpowershell(?:\.exe)?\s+-(?:e|enc|c|nop|w)\b|\bbase64\s+(?:-d|--decode)\b|\/bin\/(?:ba)?sh\s+-c\b/i;

	// =====================================================================
	// safetensors
	// =====================================================================
	const DTYPE = { F64: 8, F32: 4, F16: 2, BF16: 2, I64: 8, I32: 4, I16: 2, I8: 1, U64: 8, U32: 4, U16: 2, U8: 1, BOOL: 1, F8_E4M3: 1, F8_E5M2: 1, F8_E8M0: 1, C64: 8 };
	function safetensors(headerBytes, n, fileSize, name) {
		const cat = 'Model'; const findings = [], rows = [], tags = ['no pickle']; let text = td().decode(headerBytes);
		let j; try { j = JSON.parse(text); } catch (e) { findings.push(mk('High', cat, 'Header is not valid JSON', `${clip(e.message, 120)}. Loaders that trust the header can misbehave on malformed ones.`, [ev('safetensors header', 'parse', clip(e.message, 100))])); return { type: 'safetensors', family: 'AI', format: 'safetensors (malformed header)', rows: [row('Size', human(fileSize)), row('Header bytes', n)], tags: [], lists: [], findings }; }
		const meta = j.__metadata__ && typeof j.__metadata__ === 'object' ? j.__metadata__ : {}; const keys = Object.keys(j).filter(k => k !== '__metadata__'); const dataLen = fileSize - 8 - n;
		let params = 0, bytesTotal = 0; const byType = {}; const bad = [], mismatch = [], ranges = [];
		for (const k of keys) {
			const t = j[k]; if (!t || typeof t.dtype !== 'string' || !Array.isArray(t.shape) || !Array.isArray(t.data_offsets) || t.data_offsets.length !== 2) { bad.push(k); continue; }
			const [b, e] = t.data_offsets; if (!Number.isSafeInteger(b) || !Number.isSafeInteger(e) || b < 0 || e < b) { bad.push(k); continue; }
			let el = 1; for (const d of t.shape) { if (!Number.isSafeInteger(d) || d < 0) { el = NaN; break; } el *= d; if (!Number.isSafeInteger(el)) { el = NaN; break; } }
			const sz = DTYPE[t.dtype]; if (!sz || !Number.isFinite(el)) { bad.push(k); continue; }
			if (el * sz !== e - b) mismatch.push(k); params += el; bytesTotal += e - b; byType[t.dtype] = (byType[t.dtype] || 0) + el; ranges.push([b, e, k]);
		}
		rows.push(row('Tensors', keys.length)); rows.push(row('Parameters', params >= 1e9 ? (params / 1e9).toFixed(2) + ' B' : params >= 1e6 ? (params / 1e6).toFixed(1) + ' M' : String(params))); rows.push(row('Tensor data', human(bytesTotal))); rows.push(row('Header size', human(n)));
		const types = Object.entries(byType).sort((a, b) => b[1] - a[1]); if (types.length) rows.push(row('Dtypes', types.map(([k, v]) => `${k} ${v >= 1e6 ? (v / 1e6).toFixed(1) + 'M' : v}`).join(', ')));
		for (const [k, v] of Object.entries(meta).slice(0, 10)) rows.push(row('meta: ' + S(k, 30), clip(String(v), 120)));
		if (bad.length) findings.push(mk('High', cat, `${bad.length} tensor entr${bad.length > 1 ? 'ies' : 'y'} with impossible shape, dtype or offsets`, 'Negative or overflowing numbers in the header are how malformed files try to make a loader read out of bounds.', bad.slice(0, 3).map(k => ev('safetensors header', clip(k, 80), JSON.stringify(j[k]).slice(0, 100)))));
		if (mismatch.length) findings.push(mk('Medium', cat, `${mismatch.length} tensor${mismatch.length > 1 ? 's' : ''} whose byte range does not match shape × dtype`, 'The declared data size and the shape disagree.', mismatch.slice(0, 3).map(k => ev('safetensors header', clip(k, 80), `${j[k].dtype} ${JSON.stringify(j[k].shape)} offsets ${j[k].data_offsets.join('..')}`))));
		ranges.sort((a, b) => a[0] - b[0]); let pos = 0, gap = 0, over = 0; for (const [b, e] of ranges) { if (b > pos) gap += b - pos; else if (b < pos) over++; pos = Math.max(pos, e); }
		if (ranges.length) { if (pos > dataLen) findings.push(mk('Medium', cat, `The file is ${human(pos - dataLen)} shorter than its tensors need`, 'Truncated download, or offsets pointing past the end of the file.', [ev('safetensors', 'last tensor ends at', `${pos} bytes; data section is ${dataLen}`)])); else if (dataLen - pos > 0) findings.push(mk(dataLen - pos > 65536 ? 'Medium' : 'Low', cat, `${human(dataLen - pos)} of data after the last tensor`, 'The format has no trailing section; extra bytes can hold a payload.', [ev('safetensors', 'unreferenced bytes', String(dataLen - pos))])); if (gap > 0) findings.push(mk('Low', cat, `${human(gap)} of gaps between tensors`, 'Tensors should be packed back to back.', [])); if (over) findings.push(mk('Medium', cat, `${over} overlapping tensor range${over > 1 ? 's' : ''}`, 'Two tensors claim the same bytes.', [])); }
		if (n > 25 * 1024 * 1024) findings.push(mk('Low', cat, `Very large header (${human(n)})`, 'Typical headers are a few hundred KB; the format caps them at 100 MB.', []));
		const ms = Object.entries(meta).map(([k, v]) => `${k}=${v}`).join('\n'); findings.push(...secretScan(ms, 'the metadata', cat)); if (SHELL.test(ms)) findings.push(mk('High', cat, 'Metadata contains a shell command', '', [ev('safetensors __metadata__', 'value', clip(SHELL.exec(ms)[0], 120))])); if (HIDDEN.test(ms)) findings.push(mk('Medium', cat, 'Invisible Unicode in the metadata', '', [])); feedEndpoints(ms, name);
		findings.unshift(mk('Info', cat, `safetensors: ${keys.length} tensors, ${params >= 1e9 ? (params / 1e9).toFixed(2) + ' B' : (params / 1e6).toFixed(1) + ' M'} parameters`, 'safetensors holds only numbers: unlike pickle files it cannot run code when loaded. The weights themselves were not read, so poisoning cannot be ruled out.', []));
		return { type: 'safetensors', family: 'AI', format: 'safetensors model', mime: 'application/octet-stream', rows, tags, lists: [{ title: 'Tensors', items: keys.slice(0, 60).map(k => `${k} ${j[k].dtype} [${(j[k].shape || []).join(', ')}]`) }, { title: 'Metadata', items: Object.entries(meta).slice(0, 30).map(([k, v]) => `${k} = ${clip(String(v), 120)}`) }].filter(l => l.items.length), findings };
	}
	const stHeader = (u8, fileSize) => { if (u8.length < 10) return null; const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength); const n = Number(dv.getBigUint64(0, true)); return { n, ok: n > 1 && n <= fileSize - 8 && u8[8] === 0x7b }; };
	F.register({
		id: 'safetensors', label: 'safetensors', priority: 8, hint: 'JSON header, tensor table and byte ranges',
		match: (c) => c.ext === 'safetensors' || (() => { const h = stHeader(c.u8, c.u8.length); return !!(h && h.ok && c.u8[9] === 0x22 && /^(?:safetensors|st|index)$|^$/.test(c.ext)); })(),
		async analyze(c) {
			const h = stHeader(c.u8, c.u8.length); if (!h) throw new Error('file too short');
			if (h.n > c.u8.length - 8) return { type: 'safetensors', family: 'AI', format: 'safetensors (malformed)', rows: [row('Size', human(c.u8.length))], tags: [], lists: [], findings: [mk('High', 'Model', 'Header length exceeds the file', `The header claims ${h.n} bytes in a ${c.u8.length}-byte file. A length that points past the end is the pattern behind loader memory bugs, or the file is truncated.`, [ev('safetensors', 'header length', String(h.n))])] };
			if (c.u8[8] === 0x80 && c.u8[9] >= 2 && c.u8[9] <= 5) { /* pickle disguised below */ }
			if (!h.ok) { const pk = c.u8[0] === 0x80 && c.u8[1] >= 2 && c.u8[1] <= 5; return { type: 'safetensors', family: 'AI', format: 'Not a safetensors file', rows: [row('Size', human(c.u8.length))], tags: [], lists: [], findings: [mk(pk ? 'High' : 'Medium', 'Model', pk ? 'Named safetensors but is a Python pickle' : 'Named safetensors but the header is not JSON', pk ? 'A pickle can run code when loaded. The safe-looking name is a disguise.' : 'The first 8 bytes are not a valid header length followed by JSON.', [ev('file', 'first bytes', hex(c.u8.subarray(0, 12)))])] }; }
			return safetensors(c.u8.subarray(8, 8 + h.n), h.n, c.u8.length, c.name);
		}
	});

	async function hashLarge(file) {
		const G = window.ByteSiftGguf; state.hashReady = Promise.resolve(); if (!(G && G.sha256File) || file.size > 8 * 1024 * 1024 * 1024) return;
		const same = () => state.fileName === file.name && state.fileSize === file.size;
		try { const sha256 = await G.sha256File(file, (f) => updateProgress('Hashing file...', `${human(Math.round(f * file.size))} of ${human(file.size)} read`, 30 + Math.round(f * 65)), same); if (sha256 && same()) { state.sha256 = sha256; window.dispatchEvent(new CustomEvent('bytesift:file-hashed', { detail: { sha256: sha256, size: file.size } })); } } catch (e) { console.warn('hash failed', e); }
	}
	F.large.push({
		match: async (file) => file.size > 64 * 1024 * 1024 && /\.safetensors$/i.test(file.name),
		async analyze(file) {
			updateProgress('Reading safetensors header...', 'Header only; the weights are not loaded', 20);
			const head = new Uint8Array(await file.slice(0, 8).arrayBuffer()); const n = Number(new DataView(head.buffer).getBigUint64(0, true));
			if (n > file.size - 8 || n > 512 * 1024 * 1024) return { type: 'safetensors', family: 'AI', format: 'safetensors (malformed)', rows: [row('Size', human(file.size))], tags: [], lists: [], findings: [mk('High', 'Model', 'Header length exceeds the file', `The header claims ${n} bytes in a ${file.size}-byte file.`, [ev('safetensors', 'header length', String(n))])] };
			const hdr = new Uint8Array(await file.slice(8, 8 + n).arrayBuffer()); if (hdr[0] !== 0x7b) return { type: 'safetensors', family: 'AI', format: 'Not a safetensors file', rows: [row('Size', human(file.size))], tags: [], lists: [], findings: [mk('Medium', 'Model', 'Named safetensors but the header is not JSON', '', [ev('file', 'first header byte', String(hdr[0]))])] };
			const res = safetensors(hdr, n, file.size, file.name); await hashLarge(file); return res;
		}
	});
	F.large.push({   // anything else too big to hold in memory: identify, hash, say so
		match: async (file) => file.size > 1536 * 1024 * 1024,
		async analyze(file) {
			const head = new Uint8Array(await file.slice(0, 8 * 1024 * 1024).arrayBuffer()); const id = F.util.identify(head); const txt = latin1(head); const findings = [mk('Info', 'Other', `${human(file.size)} file identified as ${id || 'unknown data'}`, 'Files this large are not loaded into the browser. Only the first 8 MB were examined; the SHA-256 covers the whole file.', [])];
			findings.push(...secretScan(txt, 'the first 8 MB', 'Other')); feedEndpoints(txt, file.name); await hashLarge(file);
			return { type: 'file', family: 'Other', format: id || 'Large binary file', rows: [row('Size', human(file.size)), row('Detected as', id || 'unknown'), row('Examined', 'first 8 MB')], tags: ['not fully analysed'], lists: [], findings };
		}
	});

	// =====================================================================
	// Pickle (torch .bin / .pt / .pth / .ckpt / .pkl)
	// =====================================================================
	const PK_DANGER_MOD = /^(?:os|posix|nt|subprocess|sys|socket|shutil|runpy|pty|ctypes|webbrowser|importlib|commands|urllib2?|urllib\.request|http\.client|requests|ftplib|smtplib|telnetlib|marshal|pickle|cPickle|_pickle|code|codeop|multiprocessing|pip|setuptools|asyncio\.subprocess|platform|tempfile|glob|pathlib\.Path)$/;
	const PK_DANGER_BUILTIN = /^(?:eval|exec|compile|__import__|open|input|breakpoint|execfile|reload)$/;
	const PK_SAFE = /^(?:collections\.(?:OrderedDict|defaultdict|deque|Counter)|torch\.[\w.]+|torch\._utils\.[\w]+|numpy\.[\w.]+|_codecs\.encode|(?:builtins|__builtin__)\.(?:set|frozenset|list|dict|tuple|int|float|bytes|bytearray|complex|slice|range|object|str|bool)|argparse\.Namespace|datetime\.[\w]+|fractions\.Fraction|decimal\.Decimal|copyreg\._reconstructor|re\._compile|transformers\.[\w.]+|sklearn\.[\w.]+|scipy\.[\w.]+|pandas\.[\w.]+|lightning[\w.]*|pytorch_lightning[\w.]*|omegaconf[\w.]*)$/;
	function scanPickle(u8, limit = 256 * 1024 * 1024) {
		const out = { globals: new Set(), reduces: 0, ok: true, pickles: 0 }; const n = Math.min(u8.length, limit); const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength); let p = 0; const strs = [];
		const line = () => { let s = ''; while (p < n && u8[p] !== 10) s += String.fromCharCode(u8[p++]); p++; return s; };
		const push = (s) => { strs.push(s); if (strs.length > 8) strs.shift(); };
		const str = (len) => { if (len < 0 || p + len > n) throw new Error('truncated'); const s = latin1(u8, p, Math.min(p + len, p + 256)); p += len; return s; };
		try {
			while (p < n) {
				const op = u8[p++];
				switch (op) {
					case 0x80: p += 1; break; case 0x95: p += 8; break; case 0x2e: out.pickles++; if (u8[p] !== 0x80 && !(u8[p] === 0x28)) { if (p >= n) return out; } break;
					case 0x28: case 0x30: case 0x31: case 0x32: case 0x4e: case 0x52: case 0x61: case 0x62: case 0x64: case 0x7d: case 0x65: case 0x6c: case 0x5d: case 0x6f: case 0x73: case 0x74: case 0x29: case 0x75: case 0x51: case 0x81: case 0x85: case 0x86: case 0x87: case 0x88: case 0x89: case 0x8f: case 0x90: case 0x91: case 0x92: case 0x94: case 0x97: case 0x98: if (op === 0x52) out.reduces++; break;
					case 0x46: case 0x49: case 0x4c: case 0x50: case 0x67: case 0x70: line(); break;
					case 0x53: case 0x56: push(line()); break;
					case 0x47: p += 8; break; case 0x4a: case 0x6a: case 0x72: p += 4; break; case 0x4b: case 0x68: case 0x71: case 0x82: p += 1; break; case 0x4d: case 0x83: p += 2; break; case 0x84: p += 4; break;
					case 0x54: case 0x58: case 0x42: { const l = dv.getUint32(p, true); p += 4; const s = str(l); if (op === 0x58) push(s); break; }
					case 0x55: case 0x43: case 0x8c: { const l = u8[p++]; const s = str(l); if (op === 0x8c) push(s); break; }
					case 0x8a: p += 1 + u8[p]; break; case 0x8b: { const l = dv.getUint32(p, true); p += 4 + l; break; }
					case 0x8d: case 0x8e: case 0x96: { const l = Number(dv.getBigUint64(p, true)); p += 8; const s = str(l); if (op === 0x8d) push(s); break; }
					case 0x63: { const m = line(), nm = line(); out.globals.add(`${m}.${nm}`); break; }
					case 0x69: { const m = line(), nm = line(); out.globals.add(`${m}.${nm}`); break; }
					case 0x93: { if (strs.length >= 2) out.globals.add(`${strs[strs.length - 2]}.${strs[strs.length - 1]}`); break; }
					default: out.ok = false; return out;
				}
				if (out.globals.size > 400) return out;
			}
		} catch (_) { out.ok = false; }
		return out;
	}
	const PK_EXT = /^(?:bin|pt|pth|ckpt|pkl|pickle|model|joblib)$/;
	F.register({
		id: 'pickle', label: 'pickle model', priority: 11, hint: 'Pickle opcodes: modules the file imports when loaded',
		match: (c) => (c.u8[0] === 0x80 && c.u8[1] >= 2 && c.u8[1] <= 5 && c.u8[2] !== undefined && !c.isZip) || (c.isZip && PK_EXT.test(c.ext)) || /^(?:pkl|pickle)$/.test(c.ext),
		async analyze(c) {
			const cat = 'Model'; let blobs = [], zipNames = [];
			if (c.isZip) { const zip = await JSZip.loadAsync(c.buffer); zipNames = Object.keys(zip.files).filter(k => !zip.files[k].dir); const pk = zipNames.filter(n => /\.pkl$/i.test(n)); if (!pk.length) return null; for (const n of pk.slice(0, 20)) blobs.push({ n, u8: await zip.file(n).async('uint8array') }); }
			else { if (!(c.u8[0] === 0x80 || c.ext === 'pkl' || c.ext === 'pickle')) return null; blobs.push({ n: c.name, u8: c.u8 }); }
			const globals = new Set(); let reduces = 0, readable = 0; for (const b of blobs) { const s = scanPickle(b.u8); s.globals.forEach(g => globals.add(g)); reduces += s.reduces; if (s.ok) readable++; }
			const all = [...globals]; const danger = all.filter(g => { const i = g.lastIndexOf('.'); const m = g.slice(0, i), nm = g.slice(i + 1); return PK_DANGER_MOD.test(m) || /^(?:builtins|__builtin__)$/.test(m) && PK_DANGER_BUILTIN.test(nm) || /^(?:builtins|__builtin__)$/.test(m) && /^(?:getattr|setattr|globals|locals|vars)$/.test(nm); });
			const odd = all.filter(g => !danger.includes(g) && !PK_SAFE.test(g)); const findings = [], rows = [row('Pickle streams', blobs.length), row('Imported callables', all.length), row('REDUCE calls', reduces)]; if (zipNames.length) rows.push(row('Archive entries', zipNames.length));
			if (danger.length) findings.push(mk('High', cat, `Pickle imports code-execution functions: ${danger.slice(0, 3).join(', ')}`, 'Loading a pickle runs whatever its imports and REDUCE steps say. These modules reach the operating system, so loading this file with torch.load or pickle.load can run attacker code. Do not load it; ask for safetensors instead.', danger.slice(0, 3).map(g => ev('pickle opcodes', 'GLOBAL', g))));
			else if (odd.length) findings.push(mk('Medium', cat, `Pickle imports ${odd.length} callable${odd.length > 1 ? 's' : ''} outside the usual ML set`, 'Unfamiliar imports are not necessarily hostile, but each one is code that runs at load time. Review them before loading.', odd.slice(0, 3).map(g => ev('pickle opcodes', 'GLOBAL', g))));
			if (readable < blobs.length) findings.push(mk('Medium', cat, 'Part of the pickle could not be walked', 'An unknown opcode or truncated stream stops the scan, so imports after that point were not seen.', [ev('pickle opcodes', 'unreadable streams', `${blobs.length - readable} of ${blobs.length}`)]));
			if (!danger.length && !odd.length && readable === blobs.length) findings.push(mk('Info', cat, 'Pickle imports only common tensor-library callables', 'Pickle remains an unsafe format: this check lists imports, it cannot prove a pickle harmless.', []));
			return { type: 'pickle', family: 'AI', format: c.isZip ? 'PyTorch checkpoint (zip + pickle)' : 'Python pickle', mime: 'application/octet-stream', rows, tags: danger.length ? ['runs code on load'] : ['pickle'], lists: [{ title: 'Imported callables', items: all.slice(0, 80) }].filter(l => l.items.length), findings };
		}
	});

	// =====================================================================
	// ONNX (protobuf)
	// =====================================================================
	function pb(u8, p, end, cb) {
		while (p < end) {
			let key = 0, s = 0; for (;;) { if (p >= end) throw new Error('protobuf: truncated'); const b = u8[p++]; key += (b & 0x7f) * Math.pow(2, s); s += 7; if (!(b & 0x80)) break; if (s > 63) throw new Error('protobuf: bad varint'); }
			const field = Math.floor(key / 8), wire = key & 7; let v;
			if (wire === 0) { let x = 0, sh = 0; for (;;) { if (p >= end) throw new Error('protobuf: truncated'); const b = u8[p++]; x += (b & 0x7f) * Math.pow(2, sh); sh += 7; if (!(b & 0x80)) break; if (sh > 63) break; } v = x; }
			else if (wire === 1) { v = u8.subarray(p, p + 8); p += 8; } else if (wire === 5) { v = u8.subarray(p, p + 4); p += 4; }
			else if (wire === 2) { let l = 0, sh = 0; for (;;) { if (p >= end) throw new Error('protobuf: truncated'); const b = u8[p++]; l += (b & 0x7f) * Math.pow(2, sh); sh += 7; if (!(b & 0x80)) break; if (sh > 35) throw new Error('protobuf: bad length'); } if (p + l > end) throw new Error('protobuf: field runs past the end'); v = u8.subarray(p, p + l); p += l; }
			else throw new Error('protobuf: unsupported wire type ' + wire);
			cb(field, wire, v);
		}
	}
	const ONNX_DOMAINS = /^(?:|ai\.onnx|ai\.onnx\.ml|ai\.onnx\.training|ai\.onnx\.preview\.training|com\.microsoft(?:\.[\w.]+)?|org\.pytorch\.aten|pkg\.onnxscript[\w.]*|pkg\.torch[\w.]*|com\.ms\.internal\.nhwc)$/;
	F.register({
		id: 'onnx', label: 'ONNX model', priority: 12, hint: 'Graph operators, custom domains and external data paths',
		match: (c) => c.ext === 'onnx',
		async analyze(c) {
			const cat = 'Model'; const u8 = c.u8; const str = (b) => td().decode(b); const findings = [], rows = []; const info = { producer: '', pver: '', ir: '', opsets: [], props: [] }; const ops = {}; const domains = new Set(); const external = []; let nodes = 0, inits = 0, params = 0, graphs = 0;
			const tensor = (b) => { let loc = 0; const ext = {}; let dims = []; inits++; pb(b, 0, b.length, (f, w, v) => { if (f === 1) { if (w === 2) { let q = 0; while (q < v.length) { let x = 0, s = 0; for (;;) { const bt = v[q++]; x += (bt & 0x7f) * Math.pow(2, s); s += 7; if (!(bt & 0x80)) break; } dims.push(x); } } else dims.push(v); } else if (f === 14) loc = v; else if (f === 13) { let k = '', val = ''; pb(v, 0, v.length, (ff, ww, vv) => { if (ff === 1) k = str(vv); if (ff === 2) val = str(vv); }); ext[k] = val; } }); if (dims.length) params += dims.reduce((a, b) => a * b, 1); if (loc === 1 || ext.location) external.push(ext.location || '(unspecified)'); };
			const graph = (b, depth) => {
				if (depth > 6) return; graphs++;
				pb(b, 0, b.length, (f, w, v) => {
					if (f === 1) { nodes++; let op = '', dom = ''; pb(v, 0, v.length, (ff, ww, vv) => { if (ff === 4) op = str(vv); else if (ff === 7) dom = str(vv); else if (ff === 5) pb(vv, 0, vv.length, (a, aw, av) => { if (a === 6 && aw === 2) graph(av, depth + 1); else if (a === 11 && aw === 2) graph(av, depth + 1); else if (a === 5 && aw === 2) tensor(av); }); }); ops[(dom ? dom + '::' : '') + op] = (ops[(dom ? dom + '::' : '') + op] || 0) + 1; domains.add(dom); }
					else if (f === 5) tensor(v);
				});
			};
			pb(u8, 0, u8.length, (f, w, v) => {
				if (f === 1 && w === 0) info.ir = v; else if (f === 2) info.producer = str(v); else if (f === 3) info.pver = str(v);
				else if (f === 7) graph(v, 0);
				else if (f === 8) { let d = '', ver = 0; pb(v, 0, v.length, (ff, ww, vv) => { if (ff === 1) d = str(vv); if (ff === 2) ver = vv; }); info.opsets.push(`${d || 'ai.onnx'} ${ver}`); domains.add(d); }
				else if (f === 14) { let k = '', val = ''; pb(v, 0, v.length, (ff, ww, vv) => { if (ff === 1) k = str(vv); if (ff === 2) val = str(vv); }); info.props.push([k, val]); }
			});
			rows.push(row('Producer', `${info.producer} ${info.pver}`.trim() || 'unknown')); rows.push(row('IR version', info.ir)); rows.push(row('Operator sets', info.opsets.join(', ') || 'none')); rows.push(row('Graph nodes', nodes)); rows.push(row('Initializers', inits)); rows.push(row('Parameters (in-file dims)', params >= 1e6 ? (params / 1e6).toFixed(1) + ' M' : params));
			const custom = [...domains].filter(d => !ONNX_DOMAINS.test(d)); if (custom.length) findings.push(mk('Medium', cat, `Custom operator domain${custom.length > 1 ? 's' : ''}: ${custom.slice(0, 3).join(', ')}`, 'Operators outside the standard sets need a native library registered at load time. If your runtime is configured to load one for this model, that library runs code.', custom.slice(0, 3).map(d => ev('ONNX graph', 'domain', d))));
			const trav = external.filter(l => /(?:^|[\\/])\.\.(?:[\\/]|$)|^[\\/]|^[A-Za-z]:/.test(l)); if (trav.length) findings.push(mk('High', cat, 'External tensor data path escapes the model folder', 'ONNX can store weights in a separate file named in the model. Paths with .. or absolute paths made some versions read arbitrary files (CVE-2022-25882 class).', trav.slice(0, 3).map(l => ev('ONNX external_data', 'location', l))));
			else if (external.length) findings.push(mk('Info', cat, `Weights stored in ${uniq(external).length} external file${uniq(external).length > 1 ? 's' : ''}`, 'Keep those files next to the model and inspect them too.', uniq(external).slice(0, 3).map(l => ev('ONNX external_data', 'location', l))));
			const ps = info.props.map(([k, v]) => `${k}=${v}`).join('\n'); findings.push(...secretScan(ps, 'the model metadata', cat)); if (SHELL.test(ps)) findings.push(mk('High', cat, 'Metadata contains a shell command', '', [ev('ONNX metadata_props', 'value', clip(SHELL.exec(ps)[0], 120))])); feedEndpoints(ps + '\n' + info.producer, c.name);
			if (!findings.length) findings.push(mk('Info', cat, 'Standard operators only, no external data paths', 'ONNX graphs are data, not code: loading a model with standard operators does not execute anything from the file.', []));
			const top = Object.entries(ops).sort((a, b) => b[1] - a[1]); return { type: 'onnx', family: 'AI', format: 'ONNX model', mime: 'application/octet-stream', rows, tags: custom.length ? ['custom ops'] : [], lists: [{ title: 'Operators', items: top.slice(0, 40).map(([k, v]) => `${k} ×${v}`) }, { title: 'Metadata', items: info.props.slice(0, 30).map(([k, v]) => `${k} = ${clip(v, 120)}`) }].filter(l => l.items.length), findings };
		}
	});

	// =====================================================================
	// Firmware images: .bin / .img / .fw
	// =====================================================================
	const FW_SIGS = [['gzip stream', [0x1f, 0x8b, 0x08, 0x00]], ['gzip stream', [0x1f, 0x8b, 0x08, 0x08]], ['bzip2 stream', [0x31, 0x41, 0x59, 0x26, 0x53, 0x59]], ['xz stream', [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]], ['Zstandard', [0x28, 0xb5, 0x2f, 0xfd]], ['7-Zip', [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]],
		['SquashFS', bytes('hsqs')], ['SquashFS (BE)', bytes('sqsh')], ['UBI image', bytes('UBI#')], ['UBIFS node', [0x31, 0x18, 0x10, 0x06]], ['U-Boot uImage', [0x27, 0x05, 0x19, 0x56]], ['Device tree', [0xd0, 0x0d, 0xfe, 0xed]], ['Android boot image', bytes('ANDROID!')], ['ELF binary', [0x7f, 0x45, 0x4c, 0x46]],
		['CPIO archive', bytes('070701')], ['CramFS', [0x45, 0x3d, 0xcd, 0x28]], ['Cabinet', bytes('MSCF')], ['ZIP entry', [0x50, 0x4b, 0x03, 0x04]], ['SQLite database', bytes('SQLite format 3\0')], ['TRX header', bytes('HDR0')], ['Windows program', bytes('This program cannot be run')], ['PEM block', bytes('-----BEGIN ')]].filter(s => s[1].length);
	F.register({
		id: 'firmware', label: 'firmware image', priority: 80, hint: 'Embedded filesystems, credentials, services and entropy',
		match: (c) => /^(?:bin|img|fw|rom|trx|chk)$/.test(c.ext) && !c.isZip,
		async analyze(c) {
			const cat = 'Firmware'; const u8 = c.u8; const findings = [], rows = [row('Size', human(u8.length)), row('Entropy', entropy(u8) + ' bits/byte')]; const first = F.util.identify(u8); if (first) rows.push(row('Starts with', first));
			const BLK = Math.max(65536, Math.ceil(u8.length / 64)); const prof = []; for (let o = 0; o < u8.length; o += BLK) prof.push(entropy(u8.subarray(o, Math.min(u8.length, o + BLK)))); const high = prof.filter(e => e >= 7.5).length;
			rows.push(row('High-entropy blocks', `${high} of ${prof.length}`)); const hits = []; const scanEnd = Math.min(u8.length, 256 * 1024 * 1024); const view = u8.subarray(0, scanEnd);
			for (const [label, sig] of FW_SIGS) { let at = indexOfBytes(view, sig), n = 0; while (at >= 0 && n < 8) { if (!(label === 'ELF binary' && ![1, 2].includes(view[at + 4]))) { hits.push({ label, at }); n++; } at = indexOfBytes(view, sig, at + 1); } }
			hits.sort((a, b) => a.at - b.at); const fs = hits.filter(h => /SquashFS|UBI|CramFS|CPIO|TRX/.test(h.label)); if (fs.length) findings.push(mk('Info', cat, `Embedded filesystem${fs.length > 1 ? 's' : ''}: ${uniq(fs.map(h => h.label)).join(', ')}`, 'These can be unpacked with binwalk or unsquashfs to inspect the root filesystem. ByteSift does not expand them.', fs.slice(0, 3).map(h => ev('firmware', `offset ${h.at}`, h.label))));
			const pe = hits.filter(h => h.label === 'Windows program'); if (pe.length) findings.push(mk('Medium', cat, 'Windows executable embedded in the image', 'Firmware for embedded Linux/RTOS devices does not normally carry Windows programs; vendors ship updater tools this way, but so do droppers.', pe.slice(0, 3).map(h => ev('firmware', `offset ${h.at}`, 'DOS stub text'))));
			const text = latin1(u8, 0, Math.min(u8.length, 64 * 1024 * 1024)); findings.push(...secretScan(text, 'the image', cat));
			const shadow = /(?:^|\n)([a-z_][a-z0-9_-]{0,30}):(\$(?:1|5|6|y|2[aby])\$[^:\s]{6,}):\d*:/g; const sh = []; let m; while ((m = shadow.exec(text)) && sh.length < 3) sh.push(m[1]); if (sh.length) findings.push(mk('High', cat, `Password hashes embedded in the image (${sh.join(', ')})`, 'A shadow-style line ships credentials that are identical on every unit; crackable offline.', sh.map(u => ev('firmware strings', 'shadow entry', u + ':$…'))));
			if (/(?:^|\n)(?:root|admin):[^:\n]{0,2}:0:0:/.test(text) && /(?:^|\n)(?:root|admin)::0:0:/.test(text)) findings.push(mk('High', cat, 'Account with an empty password in /etc/passwd', '', [ev('firmware strings', 'passwd entry', 'root::0:0:')]));
			const svc = uniq((text.match(/\b(?:telnetd|dropbear|tftpd|miniupnpd|upnpd|busybox|lighttpd|boa|uhttpd|mosquitto|vsftpd)\b/g) || [])).slice(0, 10); if (svc.length) rows.push(row('Services mentioned', svc.join(', ')));
			const ver = (re, label) => { const x = re.exec(text); if (x) rows.push(row(label, x[1])); return x; }; const lk = ver(/Linux version (\d+\.\d+(?:\.\d+)?)/, 'Linux kernel'); ver(/BusyBox v(\d+\.\d+(?:\.\d+)?)/, 'BusyBox'); const ossl = ver(/OpenSSL (\d\.\d\.\d[a-z]?)/, 'OpenSSL'); ver(/U-Boot (\d{4}\.\d{2}[\w.-]*)/, 'U-Boot');
			if (lk && parseFloat(lk[1]) < 4.4) findings.push(mk('Low', cat, `Old Linux kernel ${lk[1]}`, 'Kernels this old no longer receive security fixes.', [ev('firmware strings', 'Linux version', lk[1])])); if (ossl && /^(?:0\.9|1\.0)/.test(ossl[1])) findings.push(mk('Low', cat, `End-of-life OpenSSL ${ossl[1]}`, '', [ev('firmware strings', 'OpenSSL', ossl[1])]));
			if (/\btelnetd\b/.test(text)) findings.push(mk('Low', cat, 'Telnet daemon present', 'Telnet sends credentials in clear text and is a common remote-access hole on devices.', [ev('firmware strings', 'service', 'telnetd')]));
			if (entropy(u8) >= 7.6 && !fs.length && high / Math.max(1, prof.length) > 0.8) findings.push(mk('Medium', cat, 'Image is encrypted or compressed throughout', 'Nearly every block has maximum entropy and no known filesystem header was found, so its contents could not be examined.', [ev('firmware', 'entropy', String(entropy(u8)))]));
			feedEndpoints(text.slice(0, 16 * 1024 * 1024), c.name); if (u8.length > scanEnd) findings.push(mk('Info', cat, `Only the first ${human(scanEnd)} were scanned`, '', []));
			if (!findings.length) findings.push(mk('Info', cat, 'No credentials, keys or unusual embedded programs found', 'Checked strings, signatures and entropy. Filesystems inside were not unpacked.', []));
			return { type: 'firmware', family: 'Firmware', format: `Firmware image (.${c.ext})`, mime: 'application/octet-stream', rows, tags: uniq(fs.map(h => h.label)), lists: [{ title: 'Embedded signatures', items: hits.slice(0, 40).map(h => `0x${h.at.toString(16)}  ${h.label}`) }].filter(l => l.items.length), findings };
		}
	});

	// =====================================================================
	// MSI
	// =====================================================================
	const B64 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._';
	const msiName = (s) => { let o = ''; for (const ch of s) { const c = ch.charCodeAt(0); if (c >= 0x3800 && c < 0x4800) { const v = c - 0x3800; o += B64[v & 0x3f] + B64[(v >> 6) & 0x3f]; } else if (c >= 0x4800 && c < 0x4840) o += B64[c - 0x4800]; else if (c === 0x4840) o += '$'; else o += ch; } return o; };
	F.register({
		id: 'msi', label: 'Windows Installer', priority: 12, hint: 'Tables, custom actions, embedded binaries and signature',
		match: (c) => c.ext === 'msi' || c.ext === 'msp' || c.ext === 'mst',
		async analyze(c) {
			const D = window.ByteSiftDoc; if (!(D && D.parseCfb)) return null; const cat = 'Binary'; const cfb = D.parseCfb(c.u8); if (!cfb) return { type: 'msi', family: 'Desktop', format: 'Windows Installer (unreadable)', rows: [row('Size', human(c.u8.length))], tags: [], lists: [], findings: [mk('Medium', cat, 'Installer container could not be parsed', 'The OLE2 structure is damaged or truncated.', [])] };
			const findings = [], rows = [row('Size', human(c.u8.length))]; const streams = cfb.entries.filter(e => e.type === 2).map(e => ({ e, name: msiName(e.name), raw: e.name }));
			const tables = streams.filter(s => s.raw.charCodeAt(0) === 0x4840).map(s => s.name.slice(1)); const has = (t) => tables.includes(t);
			rows.push(row('Streams', streams.length)); rows.push(row('Tables', tables.length));
			if (D.parseSummary) { const si = cfb.find(/^\x05SummaryInformation$/); if (si) { const m = D.parseSummary(cfb.read(si)) || {}; for (const [k, v] of Object.entries(m)) if (v) rows.push(row(S(k, 30), clip(String(v), 140))); } }
			const bins = streams.filter(s => /^Binary\./.test(s.name)); let exeBins = [], scriptBins = [];
			for (const b of bins.slice(0, 60)) { const u = cfb.read(b.e); if (!u) continue; if (u[0] === 0x4d && u[1] === 0x5a) exeBins.push(b.name); else if (F.util.looksText(u) && /\b(?:WScript|CreateObject|Function |Sub |var |ActiveXObject)\b/.test(latin1(u, 0, 4096))) scriptBins.push(b.name); }
			if (has('CustomAction')) findings.push(mk(scriptBins.length ? 'High' : 'Medium', cat, `Custom actions run code during install${scriptBins.length ? ' (script)' : ''}`, 'Custom actions can run DLLs, programs or scripts, and an elevated install runs them as SYSTEM. Normal for many installers, but it is where malicious ones hide their work.', [ev('MSI tables', 'CustomAction', `${bins.length} binary stream${bins.length === 1 ? '' : 's'}`)]));
			if (scriptBins.length) findings.push(mk('High', cat, `Embedded script in the Binary table: ${scriptBins[0]}`, 'VBScript or JScript stored in the installer runs through the Windows Script Host during setup.', scriptBins.slice(0, 3).map(n => ev('MSI Binary table', n, 'script text'))));
			if (exeBins.length) findings.push(mk('Medium', cat, `${exeBins.length} embedded executable${exeBins.length > 1 ? 's' : ''} in the Binary table`, 'Installers normally carry DLLs for their custom actions; the files themselves are worth a separate scan.', exeBins.slice(0, 3).map(n => ev('MSI Binary table', n, 'MZ header'))));
			const sp = streams.find(s => s.name === '_StringData'); const strs = sp ? latin1(cfb.read(sp.e) || new Uint8Array(0)) : ''; const hitCmd = /\b(?:powershell(?:\.exe)?|cmd\.exe\s*\/c|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|Invoke-Expression|DownloadString|WScript\.Shell)\b/i.exec(strs);
			if (hitCmd) findings.push(mk('Medium', cat, `Installer strings reference ${hitCmd[0]}`, 'Command interpreters and download helpers in the string pool usually belong to a custom action.', [ev('MSI _StringData', 'string', clip(strs.slice(Math.max(0, hitCmd.index - 40), hitCmd.index + 100), 140))]));
			const cabs = streams.filter(s => /\.cab$/i.test(s.name) || (() => { const u = cfb.read(s.e); return u && u[0] === 0x4d && u[1] === 0x53 && u[2] === 0x43 && u[3] === 0x46; })()); if (cabs.length) rows.push(row('Embedded cabinets', `${cabs.length} (not expanded)`));
			const sig = streams.find(s => s.raw === '\x05DigitalSignature'); if (sig) { const der = cfb.read(sig.e); const names = []; for (let i = 0; der && i + 8 < der.length && names.length < 6; i++) if (der[i] === 0x06 && der[i + 1] === 3 && der[i + 2] === 0x55 && der[i + 3] === 4 && (der[i + 4] === 3 || der[i + 4] === 10)) { const v = F.util.tlv(der, i + 5); if (v && v.vEnd - v.vStart < 200) { const s2 = F.util.derStr(der, v).trim(); if (s2 && !names.includes(s2)) names.push(s2); } } rows.push(row('Signed by', names.join('; ') || 'unreadable')); findings.push(mk('Info', cat, 'Installer carries a digital signature', 'The certificate chain and the file digest were not validated here.', [])); } else findings.push(mk('Low', cat, 'Installer is not digitally signed', 'Windows shows an "unknown publisher" warning for unsigned installers.', []));
			feedEndpoints(strs, c.name); findings.push(...secretScan(strs, 'the installer strings', cat));
			return { type: 'msi', family: 'Desktop', format: 'Windows Installer package (.msi)', mime: 'application/x-msi', rows, tags: has('CustomAction') ? ['custom actions'] : [], lists: [{ title: 'Tables', items: tables.slice(0, 80) }, { title: 'Binary streams', items: bins.map(b => b.name) }].filter(l => l.items.length), findings };
		}
	});

	// =====================================================================
	// 7z / RAR: identified from the headers, not unpacked
	// =====================================================================
	F.register({
		id: '7z', label: '7-Zip archive', priority: 12, hint: 'Signature header',
		match: (c) => c.u8[0] === 0x37 && c.u8[1] === 0x7a && c.u8[2] === 0xbc && c.u8[3] === 0xaf && c.u8[4] === 0x27 && c.u8[5] === 0x1c,
		async analyze(c) {
			const cat = 'Archive'; const dv = new DataView(c.u8.buffer, c.u8.byteOffset, c.u8.byteLength); const findings = [], rows = [row('Size', human(c.u8.length)), row('Format version', `${c.u8[6]}.${c.u8[7]}`)];
			const off = Number(dv.getBigUint64(12, true)), size = Number(dv.getBigUint64(20, true)); rows.push(row('Header at', `byte ${32 + off}, ${size} bytes`));
			if (32 + off + size > c.u8.length) findings.push(mk('Medium', cat, 'The archive is truncated', 'The end header lies beyond the end of the file: an incomplete download or a damaged file.', [ev('7z start header', 'next header', `${32 + off + size} > ${c.u8.length}`)]));
			else { const hdr = c.u8.subarray(32 + off, 32 + off + size); if (hdr[0] === 0x17) rows.push(row('Header', 'compressed' )); if (indexOfBytes(hdr, [0x06, 0xf1, 0x07, 0x01]) >= 0) findings.push(mk('Low', cat, 'Password-protected with encrypted file names', 'The header is AES-encrypted, so even the file list is hidden; the contents cannot be inspected.', [ev('7z header', 'coder', 'AES-256 + SHA-256')])); }
			findings.push(mk('Info', cat, '7-Zip archives are not unpacked in the browser', 'The contents use LZMA, which needs a decoder ByteSift does not bundle. Extract it in an isolated environment and scan the files; the SHA-256 identifies this exact archive.', []));
			return { type: '7z', family: 'Archive', format: '7-Zip archive', mime: 'application/x-7z-compressed', rows, tags: ['not unpacked'], lists: [], findings };
		}
	});
	F.register({
		id: 'rar', label: 'RAR archive', priority: 12, hint: 'Archive header',
		match: (c) => c.u8[0] === 0x52 && c.u8[1] === 0x61 && c.u8[2] === 0x72 && c.u8[3] === 0x21 && c.u8[4] === 0x1a && c.u8[5] === 0x07,
		async analyze(c) {
			const cat = 'Archive'; const v5 = c.u8[6] === 1 && c.u8[7] === 0; const findings = [], rows = [row('Size', human(c.u8.length)), row('Format', v5 ? 'RAR 5' : 'RAR 4 and earlier')]; let encHdr = false, multi = false;
			if (!v5) { const type = c.u8[9], flags = c.u8[10] | (c.u8[11] << 8); if (type === 0x73) { encHdr = (flags & 0x0080) !== 0; multi = (flags & 0x0001) !== 0; if (flags & 0x0008) rows.push(row('Solid', 'yes')); } }
			else { let p = 12; const vint = () => { let v = 0, s = 0; for (;;) { const b = c.u8[p++]; v += (b & 0x7f) * Math.pow(2, s); s += 7; if (!(b & 0x80) || s > 35) break; } return v; }; vint(); const t = vint(); encHdr = t === 4; }
			if (encHdr) findings.push(mk('Low', cat, 'Password-protected with encrypted file names', 'Even the file list is hidden, so the contents cannot be inspected.', [ev('RAR header', 'header encryption', 'on')])); if (multi) rows.push(row('Volume', 'part of a multi-volume set'));
			findings.push(mk('Info', cat, 'RAR archives are not unpacked in the browser', 'The format is proprietary; extract it in an isolated environment and scan the files. The SHA-256 identifies this exact archive.', []));
			return { type: 'rar', family: 'Archive', format: v5 ? 'RAR 5 archive' : 'RAR archive', mime: 'application/vnd.rar', rows, tags: ['not unpacked'], lists: [], findings };
		}
	});
})();
