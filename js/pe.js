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
 * ByteSift — Windows PE auditor (.exe, .dll, .sys, .scr, .ocx, .cpl ...). Fully client side, nothing is executed.
 *
 * PE headers are fixed-offset structs, so a DataView is enough:
 *   DOS header -> PE signature -> COFF header -> optional header -> data directories -> section table
 *
 * What is extracted:
 *   identity     machine, subsystem, EXE / DLL / driver / .NET, compile timestamp, hardening flags (ASLR, DEP, CFG)
 *   imports      DLLs and functions (import table + delay imports) grouped into behaviour classes, plus the imphash
 *   sections     name, sizes, Shannon entropy, permissions; packer names; RWX sections; entry point placement
 *   provenance   PDB path (often leaks the build user), version-info company, Rich header hash
 *   signature    Authenticode certificate names AND a check that the file still matches the digest inside the signature
 *   leftovers    overlay (bytes after the last section), PE images embedded inside the file
 *
 * Observations, not verdicts: legitimate software imports "dangerous" APIs too. The certificate chain is NOT validated
 * (no trust store, no revocation), so a signature here means "was signed by something", never "is trusted".
 *
 * Classic script, loaded after audit.js. Exposes window.ByteSiftPe { analyzeFile, sanitize, forReport, renderCard, ... }.
 */
(function () {
	'use strict';

	const LIM = { ENTROPY_SAMPLE: 16 * 1024 * 1024, STRINGS_SCAN: 48 * 1024 * 1024, STRINGS_OUT: 4 * 1024 * 1024, HASH_MAX: 768 * 1024 * 1024, IMPORT_DLLS: 400, IMPORT_FUNCS: 4000, EXPORTS: 4000, EMBED_SCAN: 256 * 1024 * 1024 };
	const S = (v, n) => (typeof v === 'string' ? v : v == null ? '' : String(v)).slice(0, n);
	const A = (v, n) => (Array.isArray(v) ? v.slice(0, n) : []);
	const N = (v) => (Number.isFinite(v) && v >= 0 ? Math.min(v, Number.MAX_SAFE_INTEGER) : 0);
	const hex = (u8) => Array.from(u8, b => b.toString(16).padStart(2, '0')).join('');
	const clip = (s, n = 160) => String(s).trim().replace(/\s+/g, ' ').slice(0, n);
	const ev = (source, path, value) => ({ source: S(source, 160), path: S(path, 100), value: S(value, 160) });
	const mk = (sev, title, detail, evidence) => ({ sev, cat: 'Binary', title: S(title, 200), detail: S(detail || '', 400), evidence: A(evidence, 3) });
	const ensure = () => { if (!state.audit) state.audit = window.newAuditState(); return state.audit; };
	const human = (n) => { const u = ['B', 'KB', 'MB', 'GB']; let i = 0, v = n; while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; } return `${v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)} ${u[i]}`; };

	const LIMITATIONS = [
		'Static analysis of the file layout only: nothing was executed, unpacked or emulated.',
		'The Authenticode certificate chain is not validated (no trust store, no revocation check). Only the file-against-signature digest is compared.',
		'Packed or encrypted programs hide their real imports and code; for those the findings describe the wrapper.',
		'"No indicators found" does not mean the file is safe.'
	];

	const MACHINE = { 0x14c: 'x86', 0x8664: 'x64', 0x1c0: 'ARM', 0x1c4: 'ARMv7', 0xaa64: 'ARM64', 0x200: 'IA-64', 0x5064: 'RISC-V 64', 0x6232: 'LoongArch32', 0x6264: 'LoongArch64', 0xebc: 'EFI bytecode' };
	const SUBSYSTEM = { 1: 'Native (driver)', 2: 'Windows GUI', 3: 'Windows console', 5: 'OS/2 console', 7: 'POSIX console', 9: 'Windows CE', 10: 'EFI application', 11: 'EFI boot driver', 12: 'EFI runtime driver', 14: 'Xbox', 16: 'Windows boot app' };
	const PACKER_SECTIONS = /^(?:\.?upx[0-9!]?|\.themida|themida|\.vmp\d|\.aspack|\.adata|\.petite|\.nsp\d|\.mpress\d|\.enigma\d|\.boom|\.perplex|\.pec\d?|\.yp|\.rmnet|\.winlice|\.packed|\.shrink\d|\.svkp|\.tsuarch|\.tsustub|\.vmp)$/i;
	const CLAIMED_VENDORS = /\b(microsoft|google|adobe|intel|nvidia|apple|oracle|mozilla|cisco|dell|vmware|amd|realtek|samsung|zoom|dropbox)\b/i;
	const BAD_PDB = /(?:trojan|payload|stealer|ransom|keylog|backdoor|crypter|botnet|rootkit|exploit|mimikatz|meterpreter|shellcode)/i;

	// Import classes: a function in a class is evidence the program can do that, not that it does it.
	const API_GROUPS = [
		['Process injection', 'High', /^(?:VirtualAllocEx|WriteProcessMemory|CreateRemoteThread(?:Ex)?|NtCreateThreadEx|RtlCreateUserThread|QueueUserAPC|NtQueueApcThread|SetThreadContext|NtSetContextThread|NtMapViewOfSection|NtUnmapViewOfSection|ZwUnmapViewOfSection|NtWriteVirtualMemory|NtAllocateVirtualMemory|OpenProcess|ResumeThread|NtResumeThread)$/, 3],
		['Downloads from the network', 'Low', /^(?:URLDownloadToFile[AW]?|URLOpenBlockingStream[AW]?|InternetOpenUrl[AW]?|InternetReadFile|InternetOpen[AW]?|WinHttpOpen|WinHttpSendRequest|HttpSendRequest[AW]?|HttpOpenRequest[AW]?|WSAStartup|InternetConnect[AW]?)$/, 1],
		['Starts programs', 'Low', /^(?:ShellExecute(?:Ex)?[AW]?|WinExec|CreateProcess(?:AsUser|WithLogon|WithToken)?[AW]?|NtCreateUserProcess)$/, 1],
		['Persistence (registry, services, hooks)', 'Low', /^(?:RegSetValueEx[AW]?|RegCreateKeyEx[AW]?|CreateService[AW]?|StartService[AW]?|ChangeServiceConfig[AW]?|SetWindowsHookEx[AW]?|SHSetValue[AW]?|NetUserAdd|NetLocalGroupAddMembers)$/, 1],
		['Encryption APIs', 'Low', /^(?:CryptEncrypt|CryptAcquireContext[AW]?|CryptGenKey|CryptImportKey|CryptDeriveKey|BCryptEncrypt|BCryptGenerateSymmetricKey|BCryptImportKey|CryptProtectData)$/, 1],
		['Anti-debugging / anti-analysis', 'Low', /^(?:IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess|ZwQueryInformationProcess|OutputDebugString[AW]?|NtSetInformationThread|GetTickCount64?|QueryPerformanceCounter)$/, 2],
		['Keyboard, clipboard and screen capture', 'Low', /^(?:GetAsyncKeyState|GetKeyboardState|GetKeyState|GetClipboardData|SetClipboardViewer|GetForegroundWindow|BitBlt|GetDC|GetWindowDC)$/, 3],
		['Privilege changes', 'Low', /^(?:AdjustTokenPrivileges|LookupPrivilegeValue[AW]?|ImpersonateLoggedOnUser|DuplicateTokenEx|NtAdjustPrivilegesToken)$/, 1],
		['Resolves APIs at runtime', 'Info', /^(?:LoadLibrary(?:Ex)?[AW]?|GetProcAddress|LdrLoadDll|LdrGetProcedureAddress)$/, 2]
	];

	// =====================================================================
	// Parsing
	// =====================================================================
	function parsePe(u8) {
		const len = u8.length; const dv = new DataView(u8.buffer, u8.byteOffset, len);
		if (len < 0x40 || dv.getUint16(0, true) !== 0x5a4d) return null;
		const lfanew = dv.getUint32(0x3c, true);
		if (lfanew < 0x40 || lfanew + 24 > len || dv.getUint32(lfanew, true) !== 0x00004550) return null;
		const P = { lfanew, errors: [] };
		const co = lfanew + 4;
		P.machine = dv.getUint16(co, true); P.nSections = dv.getUint16(co + 2, true); P.timestamp = dv.getUint32(co + 4, true);
		const sizeOpt = dv.getUint16(co + 16, true); P.characteristics = dv.getUint16(co + 18, true);
		const oo = co + 20; P.optOff = oo;
		if (oo + 2 > len) return null;
		P.magic = dv.getUint16(oo, true);
		if (P.magic !== 0x10b && P.magic !== 0x20b) return null;
		P.pe32plus = P.magic === 0x20b;
		if (oo + (P.pe32plus ? 112 : 96) > len) return null;
		P.linker = `${u8[oo + 2]}.${u8[oo + 3]}`;
		P.entryRva = dv.getUint32(oo + 16, true);
		P.imageBase = P.pe32plus ? Number(dv.getBigUint64(oo + 24, true)) : dv.getUint32(oo + 28, true);
		P.sectionAlign = dv.getUint32(oo + 32, true); P.fileAlign = dv.getUint32(oo + 36, true);
		P.sizeOfImage = dv.getUint32(oo + 56, true); P.sizeOfHeaders = dv.getUint32(oo + 60, true);
		P.checksumOff = oo + 64; P.checksum = dv.getUint32(oo + 64, true);
		P.subsystem = dv.getUint16(oo + 68, true); P.dllChars = dv.getUint16(oo + 70, true);
		const ndirOff = oo + (P.pe32plus ? 108 : 92); const nDirs = Math.min(dv.getUint32(ndirOff, true), 16);
		P.dirOff = ndirOff + 4; P.dirs = [];
		for (let i = 0; i < nDirs && P.dirOff + i * 8 + 8 <= len; i++) P.dirs.push({ rva: dv.getUint32(P.dirOff + i * 8, true), size: dv.getUint32(P.dirOff + i * 8 + 4, true) });
		const so = oo + sizeOpt; P.sections = [];
		for (let i = 0; i < Math.min(P.nSections, 96); i++) {
			const o = so + i * 40; if (o + 40 > len) { P.errors.push('section table runs past the end of the file'); break; }
			let name = ''; for (let k = 0; k < 8 && u8[o + k]; k++) name += String.fromCharCode(u8[o + k]);
			P.sections.push({ name, vsize: dv.getUint32(o + 8, true), va: dv.getUint32(o + 12, true), rsize: dv.getUint32(o + 16, true), rptr: dv.getUint32(o + 20, true), flags: dv.getUint32(o + 36, true) });
		}
		P.u8 = u8; P.dv = dv; P.len = len;
		return P;
	}
	const rvaToOff = (P, rva) => {
		if (rva < P.sizeOfHeaders && rva < P.len) return rva;
		for (const s of P.sections) { const span = Math.max(s.vsize, s.rsize); if (rva >= s.va && rva < s.va + span) { const o = s.rptr + (rva - s.va); return o < P.len ? o : -1; } }
		return -1;
	};
	const cstr = (P, off, max = 256) => { if (off < 0) return ''; let s = ''; for (let i = off; i < P.len && i < off + max && P.u8[i]; i++) s += String.fromCharCode(P.u8[i]); return s; };
	const rd32 = (P, off) => (off >= 0 && off + 4 <= P.len ? P.dv.getUint32(off, true) : 0);

	function parseImports(P) {
		const out = []; let total = 0;
		const thunks = (rvaInt, rvaIat, delayVa) => {
			const funcs = []; let r = rvaInt || rvaIat; if (!r) return funcs; const step = P.pe32plus ? 8 : 4;
			let off = rvaToOff(P, delayVa ? r - P.imageBase : r); if (off < 0) return funcs;
			for (let i = 0; i < LIM.IMPORT_FUNCS && off + step <= P.len; i++, off += step) {
				let ord = false, v;
				if (P.pe32plus) { const lo = P.dv.getUint32(off, true), hi = P.dv.getUint32(off + 4, true); if (!lo && !hi) break; ord = (hi & 0x80000000) !== 0; v = ord ? lo & 0xffff : lo; if (!ord && hi) break; }
				else { v = P.dv.getUint32(off, true); if (!v) break; ord = (v & 0x80000000) !== 0; if (ord) v &= 0xffff; }
				if (ord) funcs.push(`ord${v}`); else { const no = rvaToOff(P, delayVa ? v - P.imageBase : v); funcs.push(no >= 0 ? cstr(P, no + 2, 200) : '?'); }
			}
			return funcs;
		};
		const dir = P.dirs[1];
		if (dir && dir.rva) {
			let off = rvaToOff(P, dir.rva);
			for (let i = 0; off >= 0 && off + 20 <= P.len && i < LIM.IMPORT_DLLS; i++, off += 20) {
				const oft = rd32(P, off), name = rd32(P, off + 12), ft = rd32(P, off + 16);
				if (!oft && !name && !ft) break;
				const dll = cstr(P, rvaToOff(P, name), 128); if (!dll) continue;
				const funcs = thunks(oft, ft, false); total += funcs.length; out.push({ dll, funcs, delay: false });
			}
		}
		const dd = P.dirs[13];
		if (dd && dd.rva) {
			let off = rvaToOff(P, dd.rva);
			for (let i = 0; off >= 0 && off + 32 <= P.len && i < 100; i++, off += 32) {
				const attrs = rd32(P, off), name = rd32(P, off + 4), int = rd32(P, off + 16); if (!name) break;
				const rel = (attrs & 1) !== 0; const dll = cstr(P, rvaToOff(P, rel ? name : name - P.imageBase), 128); if (!dll) continue;
				const funcs = thunks(rel ? int : int, 0, !rel); total += funcs.length; out.push({ dll, funcs, delay: true });
			}
		}
		return { list: out, total };
	}

	function parseExports(P) {
		const d = P.dirs[0]; if (!d || !d.rva) return { names: [], count: 0, dllName: '' };
		const off = rvaToOff(P, d.rva); if (off < 0 || off + 40 > P.len) return { names: [], count: 0, dllName: '' };
		const nNames = Math.min(rd32(P, off + 24), LIM.EXPORTS), namesOff = rvaToOff(P, rd32(P, off + 32));
		const names = []; for (let i = 0; i < nNames && namesOff >= 0; i++) { const n = cstr(P, rvaToOff(P, rd32(P, namesOff + i * 4)), 128); if (n) names.push(n); }
		return { names, count: rd32(P, off + 20), dllName: cstr(P, rvaToOff(P, rd32(P, off + 12)), 128) };
	}

	function parseDebug(P) {
		const d = P.dirs[6]; const out = { pdb: '', age: 0, guid: '', stamp: 0 };
		if (!d || !d.rva) return out;
		let off = rvaToOff(P, d.rva);
		for (let i = 0; off >= 0 && off + 28 <= P.len && i < Math.floor(d.size / 28) && i < 16; i++, off += 28) {
			if (rd32(P, off + 12) !== 2) continue; const raw = rd32(P, off + 24);
			if (raw && raw + 24 < P.len && rd32(P, raw) === 0x53445352) { out.stamp = rd32(P, off + 4); out.guid = hex(P.u8.subarray(raw + 4, raw + 20)); out.age = rd32(P, raw + 20); out.pdb = cstr(P, raw + 24, 260); break; }
		}
		return out;
	}

	const entropyOf = (u8) => {
		if (!u8.length) return 0; const step = u8.length > LIM.ENTROPY_SAMPLE ? Math.ceil(u8.length / LIM.ENTROPY_SAMPLE) : 1;
		const c = new Uint32Array(256); let n = 0; for (let i = 0; i < u8.length; i += step) { c[u8[i]]++; n++; }
		let e = 0; for (let i = 0; i < 256; i++) if (c[i]) { const p = c[i] / n; e -= p * Math.log2(p); } return Math.round(e * 100) / 100;
	};

	// UTF-16LE value of a VS_VERSIONINFO string such as "CompanyName"
	function versionString(u8, key) {
		const pat = new Uint8Array(key.length * 2 + 2); for (let i = 0; i < key.length; i++) pat[i * 2] = key.charCodeAt(i);
		const at = indexOfBytes(u8, pat); if (at < 0) return '';
		let p = at + pat.length; p = (p + 3) & ~3; let s = '';
		for (let i = 0; i < 260 && p + 1 < u8.length; i++, p += 2) { const c = u8[p] | (u8[p + 1] << 8); if (!c) break; s += String.fromCharCode(c); }
		return s.trim();
	}
	function indexOfBytes(u8, pat, from = 0) {
		const first = pat[0]; let i = u8.indexOf(first, from);
		outer: while (i >= 0 && i + pat.length <= u8.length) { for (let k = 1; k < pat.length; k++) if (u8[i + k] !== pat[k]) { i = u8.indexOf(first, i + 1); continue outer; } return i; }
		return -1;
	}

	// =====================================================================
	// Authenticode: certificate names + does the file still match the digest the signature carries?
	// =====================================================================
	const DIGESTS = [
		{ name: 'SHA-256', alg: 'SHA-256', oid: [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01], len: 32 },
		{ name: 'SHA-384', alg: 'SHA-384', oid: [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02], len: 48 },
		{ name: 'SHA-512', alg: 'SHA-512', oid: [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03], len: 64 },
		{ name: 'SHA-1', alg: 'SHA-1', oid: [0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a], len: 20 }
	];
	function certNames(der) {
		const out = []; const seen = new Set();
		for (let i = 0; i + 8 < der.length && out.length < 12; i++) {
			if (der[i] !== 0x06 || der[i + 1] !== 0x03 || der[i + 2] !== 0x55 || der[i + 3] !== 0x04 || (der[i + 4] !== 0x03 && der[i + 4] !== 0x0a)) continue;
			const tag = der[i + 5]; let l = der[i + 6], p = i + 7; if (l & 0x80) { const nb = l & 0x7f; if (nb < 1 || nb > 2) continue; l = 0; for (let k = 0; k < nb; k++) l = (l << 8) | der[p++]; }
			if (![0x0c, 0x13, 0x14, 0x16, 0x1e].includes(tag) || l < 1 || l > 200 || p + l > der.length) continue;
			let s = ''; if (tag === 0x1e) { for (let k = 0; k + 1 < l; k += 2) s += String.fromCharCode((der[p + k] << 8) | der[p + k + 1]); } else s = new TextDecoder(tag === 0x0c ? 'utf-8' : 'latin1').decode(der.subarray(p, p + l));
			s = s.trim(); if (s && !seen.has(s)) { seen.add(s); out.push(s); }
		}
		return out;
	}
	async function authenticode(P) {
		const d = P.dirs[4]; const r = { present: false, size: 0, names: [], digest: '', match: null, anomaly: '' };
		if (!d || !d.rva || !d.size) return r;
		r.present = true; r.size = d.size;
		const off = d.rva; // for the security directory this is a FILE offset
		if (off + 8 > P.len || off + d.size > P.len) { r.anomaly = 'The certificate table points outside the file.'; return r; }
		const wl = rd32(P, off), type = P.dv.getUint16(off + 6, true);
		if (type !== 2 || wl < 16 || wl > d.size + 8) { r.anomaly = 'The certificate table is not a PKCS#7 signature.'; return r; }
		const der = P.u8.subarray(off + 8, off + Math.min(wl, d.size));
		r.names = certNames(der);
		for (const dg of DIGESTS) {
			const pat = new Uint8Array([...dg.oid, 0x05, 0x00, 0x04, dg.len]); const at = indexOfBytes(der, pat);
			if (at < 0 || at + pat.length + dg.len > der.length) continue;
			r.digest = dg.name; const want = hex(der.subarray(at + pat.length, at + pat.length + dg.len));
			if (P.len > LIM.HASH_MAX) break;
			// Authenticode hash: the file without the checksum field, the certificate-directory entry and the certificate table.
			const cut = [[P.checksumOff, P.checksumOff + 4], [P.dirOff + 4 * 8, P.dirOff + 4 * 8 + 8], [off, off + d.size]].sort((a, b) => a[0] - b[0]);
			const parts = []; let pos = 0; for (const [a, b] of cut) { if (a > pos) parts.push(P.u8.subarray(pos, a)); pos = Math.max(pos, b); } if (pos < P.len) parts.push(P.u8.subarray(pos));
			const buf = new Uint8Array(parts.reduce((n, x) => n + x.length, 0)); let o = 0; for (const x of parts) { buf.set(x, o); o += x.length; }
			const got = hex(new Uint8Array(await crypto.subtle.digest(dg.alg, buf)));
			r.match = got === want; r.wanted = want.slice(0, 16); r.computed = got.slice(0, 16); break;
		}
		return r;
	}

	// =====================================================================
	// Analysis
	// =====================================================================
	async function analyze(P, fileName) {
		const F = []; const u8 = P.u8;
		const dotnet = !!(P.dirs[14] && P.dirs[14].rva);
		const isDll = (P.characteristics & 0x2000) !== 0;
		const ext = (fileName.split('.').pop() || '').toLowerCase();
		const isDriver = P.subsystem === 1 || ext === 'sys';
		const type = dotnet ? (isDll ? '.NET library' : '.NET program') : isDriver ? 'Driver' : isDll ? 'DLL' : 'Executable';
		const p = {
			kind: 'pe', type, machine: MACHINE[P.machine] || `0x${P.machine.toString(16)}`, bits: P.pe32plus ? 64 : 32, subsystem: SUBSYSTEM[P.subsystem] || String(P.subsystem), linker: P.linker,
			timestamp: P.timestamp ? new Date(P.timestamp * 1000).toISOString() : '', entryRva: P.entryRva, entrySection: '', imageBase: P.imageBase, sizeOfImage: P.sizeOfImage, fileSize: P.len,
			flags: { aslr: !!(P.dllChars & 0x40), dep: !!(P.dllChars & 0x100), cfg: !!(P.dllChars & 0x4000), highEntropyVa: !!(P.dllChars & 0x20), dotnet },
			sections: [], imports: [], importCount: 0, imphash: '', exports: [], exportCount: 0, exportName: '', pdb: '', pdbGuid: '', sig: { present: false, size: 0, names: [], digest: '', match: null },
			overlay: { offset: 0, size: 0, entropy: 0 }, embedded: [], version: {}, richHash: '', apiGroups: [], findings: F
		};
		if (P.errors.length) F.push(mk('Low', 'Malformed PE structure', P.errors.join('; '), [ev('PE header', 'section table', P.errors[0])]));

		// ---- sections
		let maxRaw = 0; let highEnt = [], rwx = [], packerNames = [];
		for (const s of P.sections) {
			const raw = s.rptr < P.len ? u8.subarray(s.rptr, Math.min(P.len, s.rptr + s.rsize)) : new Uint8Array(0);
			const ent = entropyOf(raw); const perm = (s.flags & 0x40000000 ? 'R' : '-') + (s.flags & 0x80000000 ? 'W' : '-') + (s.flags & 0x20000000 ? 'X' : '-');
			p.sections.push({ name: S(s.name, 16), vsize: s.vsize, rsize: s.rsize, entropy: ent, perm });
			if (s.rptr + s.rsize > maxRaw && s.rsize) maxRaw = s.rptr + s.rsize;
			if (ent >= 7.2 && raw.length >= 4096 && (s.flags & 0x20000000 || raw.length > 65536)) highEnt.push(s);
			if (perm === '-WX' || perm === 'RWX') rwx.push(s);
			if (PACKER_SECTIONS.test(s.name)) packerNames.push(s.name);
			if (P.entryRva >= s.va && P.entryRva < s.va + Math.max(s.vsize, s.rsize)) p.entrySection = s.name;
			if (/[^\x20-\x7e]/.test(s.name)) F.push(mk('Low', 'Section with a non-printable name', '', [ev('PE section table', 'name', JSON.stringify(s.name))]));
		}
		if (packerNames.length) F.push(mk('Medium', `Packer or protector section names: ${[...new Set(packerNames)].slice(0, 4).join(', ')}`, 'The program is wrapped by a packer (UPX, Themida, VMProtect ...). Real code and imports are hidden until it runs; legitimate software uses packers too.', packerNames.slice(0, 3).map(n => ev('PE section table', n, 'packer name'))));
		if (highEnt.length) F.push(mk('Medium', `${highEnt.length} high-entropy section${highEnt.length > 1 ? 's' : ''} (likely compressed or encrypted)`, 'Entropy above 7.2 bits per byte in code or large data usually means packed or encrypted content.', highEnt.slice(0, 3).map(s => ev('PE section table', s.name, `entropy ${p.sections.find(x => x.name === s.name).entropy}, ${human(s.rsize)}`))));
		if (rwx.length) F.push(mk('Medium', `${rwx.length} section${rwx.length > 1 ? 's' : ''} both writable and executable`, 'Code that rewrites itself is typical of packers and shellcode loaders; compilers do not emit it.', rwx.slice(0, 3).map(s => ev('PE section table', s.name, p.sections.find(x => x.name === s.name).perm))));
		const entrySec = P.sections.find(s => P.entryRva >= s.va && P.entryRva < s.va + Math.max(s.vsize, s.rsize));
		if (P.entryRva && !dotnet && !(isDll && !P.entryRva)) {
			if (!entrySec) F.push(mk('Medium', 'Entry point is outside every section', 'Execution starts in memory that the file does not map.', [ev('PE header', 'AddressOfEntryPoint', '0x' + P.entryRva.toString(16))]));
			else if (!(entrySec.flags & 0x20000000)) F.push(mk('Medium', 'Entry point is in a non-executable section', '', [ev('PE header', 'AddressOfEntryPoint', `${entrySec.name} @ 0x${P.entryRva.toString(16)}`)]));
			else if (P.sections.length > 2 && entrySec === P.sections[P.sections.length - 1] && !/^\.?(?:text|code)$/i.test(entrySec.name)) F.push(mk('Low', 'Entry point is in the last section', 'Packers and file infectors often move the entry point to a section they appended.', [ev('PE header', 'AddressOfEntryPoint', `${entrySec.name} @ 0x${P.entryRva.toString(16)}`)]));
		}
		const stub = P.sections.filter(s => s.rsize === 0 && s.vsize > 0x10000 && (s.flags & 0x80000000));
		if (stub.length && packerNames.length === 0) F.push(mk('Low', 'Large writable section with no data on disk', 'A section that is empty in the file but huge in memory is where an unpacker writes the real program.', stub.slice(0, 2).map(s => ev('PE section table', s.name, `virtual ${human(s.vsize)}, raw 0`))));

		// ---- imports
		const imp = parseImports(P); p.importCount = imp.total;
		p.imports = imp.list.slice(0, 60).map(i => ({ dll: S(i.dll, 64), count: i.funcs.length, delay: i.delay, funcs: A(i.funcs, 30).map(f => S(f, 80)) }));
		p.importsFlat = imp.list.flatMap(i => i.funcs.map(f => `${i.dll.toLowerCase()}!${f}`)).slice(0, 800);
		if (imp.list.length) {
			const parts = []; for (const i of imp.list.filter(x => !x.delay)) { const lib = i.dll.toLowerCase().replace(/\.(?:ocx|sys|dll)$/, ''); for (const f of i.funcs) parts.push(`${lib}.${f.toLowerCase()}`); }
			if (parts.length && typeof md5HexAsync === 'function') { try { const b = new TextEncoder().encode(parts.join(',')); p.imphash = await md5HexAsync(b.buffer.slice(b.byteOffset, b.byteOffset + b.length)); } catch (_) { /* no md5 */ } }
		}
		const allFuncs = imp.list.flatMap(i => i.funcs.map(f => ({ dll: i.dll, f })));
		for (const [group, sev, re, min] of API_GROUPS) {
			const hit = allFuncs.filter(x => re.test(x.f)); const names = [...new Set(hit.map(x => x.f))];
			if (!names.length) continue; p.apiGroups.push({ group, funcs: names.slice(0, 12) });
			if (names.length >= min && sev !== 'Info') F.push(mk(group === 'Process injection' && names.length >= 3 ? 'High' : sev === 'High' ? 'Medium' : sev, `Import table suggests: ${group.toLowerCase()}`, group === 'Process injection' ? 'These APIs together let a program write code into another process and run it, the core of process injection. Debuggers, AV and some installers import them too.' : 'The program can do this; the import alone does not show that it does.', names.slice(0, 3).map(n => ev('PE import table', hit.find(x => x.f === n).dll, n))));
		}
		const groupNames = p.apiGroups.map(g => g.group);
		if (groupNames.includes('Downloads from the network') && groupNames.includes('Starts programs')) F.push(mk('Medium', 'Downloader pattern: imports network and program-start functions', 'A program that can fetch data and start processes is the shape of a dropper. Installers and updaters look the same.', [ev('PE import table', 'groups', 'network + process start')]));
		if (!dotnet && imp.total <= 6 && P.sections.length && !isDriver) F.push(mk('Medium', `Almost empty import table (${imp.total} function${imp.total === 1 ? '' : 's'})`, 'Real programs import dozens of Windows functions. Packed or shellcode-style loaders import a handful and resolve the rest by hand.', imp.list.slice(0, 3).map(i => ev('PE import table', i.dll, i.funcs.slice(0, 3).join(', ') || 'none'))));

		// ---- exports, debug, version, rich, .NET
		const ex = parseExports(P); p.exports = ex.names.slice(0, 60).map(n => S(n, 80)); p.exportCount = ex.names.length; p.exportName = S(ex.dllName, 80);
		const dbg = parseDebug(P); p.pdb = S(dbg.pdb, 260); p.pdbGuid = dbg.guid;
		if (dbg.pdb) {
			const um = dbg.pdb.match(/^[A-Za-z]:\\Users\\([^\\]+)\\/i);
			if (um && !/^(?:public|default|administrator)$/i.test(um[1])) F.push(mk('Low', `Build path reveals a user name: ${um[1]}`, 'The debug path baked into the file shows where it was built, which helps attribution.', [ev('PE debug directory', 'PDB path', dbg.pdb)]));
			if (BAD_PDB.test(dbg.pdb)) F.push(mk('Medium', 'PDB path contains a malware-style word', 'Developers of hostile tools rarely rename their project folders.', [ev('PE debug directory', 'PDB path', dbg.pdb)]));
		}
		if (P.timestamp) { const now = Date.now() / 1000; if (P.timestamp > now + 86400) F.push(mk('Low', 'Compile timestamp is in the future', 'Timestamps are easy to forge; this one cannot be real.', [ev('COFF header', 'TimeDateStamp', p.timestamp)])); else if (P.timestamp < 788918400) F.push(mk('Low', 'Compile timestamp predates 1995', '', [ev('COFF header', 'TimeDateStamp', p.timestamp)])); }
		const ver = {}; for (const [k, n] of [['company', 'CompanyName'], ['product', 'ProductName'], ['description', 'FileDescription'], ['original', 'OriginalFilename'], ['fileVersion', 'FileVersion']]) ver[k] = S(versionString(u8, n), 120);
		p.version = ver;
		const rich = u8.indexOf(0x52, 0x40); // 'R' of "Rich"
		for (let i = rich; i >= 0 && i < P.lfanew; i = u8.indexOf(0x52, i + 1)) {
			if (u8[i + 1] === 0x69 && u8[i + 2] === 0x63 && u8[i + 3] === 0x68) {
				const key = P.dv.getUint32(i + 4, true); let s = i - 4, ok = false; while (s >= 0x80 - 0x40 && s >= 0x40) { if ((P.dv.getUint32(s, true) ^ key) >>> 0 === 0x536e6144) { ok = true; break; } s -= 4; }
				if (ok) { const dec = new Uint8Array(i - s); for (let k = 0; k < dec.length; k += 4) { const v = (P.dv.getUint32(s + k, true) ^ key) >>> 0; new DataView(dec.buffer).setUint32(k, v, true); } p.richHash = hex(new Uint8Array(await crypto.subtle.digest('SHA-256', dec))).slice(0, 32); }
				break;
			}
		}
		if (dotnet) { try { const cr = rvaToOff(P, P.dirs[14].rva); const md = rvaToOff(P, rd32(P, cr + 8)); if (md >= 0 && rd32(P, md) === 0x424a5342) { const vl = rd32(P, md + 12); p.flags.clr = cstr(P, md + 16, Math.min(vl, 40)); } } catch (_) { /* no CLR header */ } }

		// ---- hardening flags
		if (!dotnet && !isDriver) { const miss = []; if (!p.flags.aslr) miss.push('ASLR'); if (!p.flags.dep) miss.push('DEP'); if (miss.length) F.push(mk('Low', `Built without ${miss.join(' and ')}`, 'Modern toolchains enable these by default; their absence suggests an old build or deliberate removal.', [ev('PE optional header', 'DllCharacteristics', '0x' + P.dllChars.toString(16))])); }

		// ---- signature
		p.sig = await authenticode(P);
		if (p.sig.present) {
			if (p.sig.anomaly) F.push(mk('Medium', 'Authenticode table is damaged', p.sig.anomaly, [ev('PE security directory', 'size', p.sig.size)]));
			else if (p.sig.match === false) F.push(mk('High', 'File does not match its own digital signature', `The ${p.sig.digest} digest stored in the signature differs from the file's. The file was modified after signing (or the layout is unusual); the signature does not vouch for these bytes.`, [ev('PE security directory', p.sig.digest, `signed ${p.sig.wanted}…, file ${p.sig.computed}…`)]));
			else if (p.sig.match === true) F.push(mk('Info', `Signature digest matches the file (${p.sig.digest})`, `Signed by or chained through: ${p.sig.names.slice(0, 4).join('; ') || 'names not readable'}. The certificate chain was not validated.`, [ev('PE security directory', 'names', p.sig.names.slice(0, 3).join('; '))]));
			else F.push(mk('Info', 'Carries an Authenticode signature', `Signature digest could not be compared. Names: ${p.sig.names.slice(0, 4).join('; ') || 'not readable'}.`, []));
		} else if (ver.company && CLAIMED_VENDORS.test(ver.company)) F.push(mk('Medium', `Claims to be from ${clip(ver.company, 60)} but has no digital signature`, 'Software from large vendors is signed. Impersonation of their version info is a common disguise.', [ev('PE version info', 'CompanyName', ver.company)]));

		// ---- overlay, embedded images
		const sigStart = p.sig.present && !p.sig.anomaly ? P.dirs[4].rva : P.len; const overlayEnd = Math.min(P.len, sigStart);
		if (overlayEnd > maxRaw && maxRaw) {
			const ov = u8.subarray(maxRaw, overlayEnd); p.overlay = { offset: maxRaw, size: ov.length, entropy: entropyOf(ov) };
			if (ov.length > 65536 && p.overlay.entropy >= 7.2) F.push(mk('Medium', `${human(ov.length)} of high-entropy data appended after the last section`, 'An encrypted or compressed blob after the program is how many droppers carry their payload (installers also do this).', [ev('PE overlay', `offset ${maxRaw}`, `entropy ${p.overlay.entropy}`)]));
			else if (ov.length > 0) F.push(mk('Info', `${human(ov.length)} overlay after the last section`, '', [ev('PE overlay', `offset ${maxRaw}`, `entropy ${p.overlay.entropy}`)]));
		}
		if (P.len <= LIM.EMBED_SCAN) {
			let at = u8.indexOf(0x4d, 2); let guard = 0;
			while (at >= 0 && guard++ < 200000 && p.embedded.length < 8) {
				if (u8[at + 1] === 0x5a && at + 0x40 < P.len) { const lf = P.dv.getUint32(at + 0x3c, true); if (lf >= 0x40 && lf < 0x400 && at + lf + 4 <= P.len && P.dv.getUint32(at + lf, true) === 0x4550) p.embedded.push(at); }
				at = u8.indexOf(0x4d, at + 1);
			}
			if (p.embedded.length) F.push(mk('Medium', `${p.embedded.length} PE image${p.embedded.length > 1 ? 's' : ''} embedded inside the file`, 'A second executable in the data is a dropped or injected payload; installers and self-extractors carry them too.', p.embedded.slice(0, 3).map(o => ev('PE file', `offset ${o}`, 'MZ header with a valid PE signature'))));
		}

		// ---- strings -> endpoints tab
		if (typeof scanTextChunkForEndpoints === 'function') {
			let budget = LIM.STRINGS_OUT; const lim = Math.min(P.len, LIM.STRINGS_SCAN); const asc = new TextDecoder('latin1'), u16 = new TextDecoder('utf-16le');
			for (let o = 0; o < lim && budget > 0; o += 4 * 1024 * 1024) {
				const chunk = u8.subarray(o, Math.min(lim, o + 4 * 1024 * 1024));
				const a = (asc.decode(chunk).match(/[\x20-\x7e]{8,}/g) || []).join('\n'); const w = (u16.decode(chunk.subarray(0, chunk.length & ~1)).match(/[\x20-\x7e]{8,}/g) || []).join('\n');
				const t = (a + '\n' + w).slice(0, budget); budget -= t.length; scanTextChunkForEndpoints(t, 'PE strings');
			}
		}
		p.format = `Windows PE · ${p.machine} · ${p.type}`;
		F.unshift(mk('Info', `${p.type}, ${p.machine}, ${p.subsystem}`, `${p.sections.length} sections, ${imp.total} imported functions${p.imphash ? ', imphash ' + p.imphash : ''}${ver.company ? '. Company: ' + ver.company : ''}.`, []));
		return p;
	}

	// =====================================================================
	// Entry point (called from js.js after the file is in memory)
	// =====================================================================
	async function analyzeFile(file, buffer, ext) {
		const head = new Uint8Array(buffer, 0, Math.min(2, buffer.byteLength));
		if (head[0] !== 0x4d || head[1] !== 0x5a) return false;
		const P = parsePe(new Uint8Array(buffer)); if (!P) return false;       // MZ without a PE header: DOS or corrupt, left to the generic scanner
		updateProgress('Reading Windows executable...', 'Headers, imports, sections and signature', 40);
		const p = await analyze(P, file.name);
		const au = ensure(); au.pe = p; au.empty = false;
		state.detectedFormat = p.format; state.mimeType = 'application/vnd.microsoft.portable-executable'; state.appIdentifier = p.version.original || file.name;
		state.artifact = { type: 'pe', name: file.name, version: p.version.fileVersion || undefined };
		if (!state.scannedFiles.length) state.scannedFiles.push(file.name);
		return true;
	}

	// =====================================================================
	// Report round trip + UI
	// =====================================================================
	function sanitize(d) {
		if (!d || typeof d !== 'object') return null;
		const f = d.flags || {}; const sg = d.sig || {}; const ov = d.overlay || {}; const v = d.version || {};
		const h = (x, n) => (typeof x === 'string' && /^[0-9a-f]+$/.test(x) ? x.slice(0, n) : '');
		return {
			kind: 'pe', format: S(d.format, 100), type: S(d.type, 30), machine: S(d.machine, 20), bits: d.bits === 64 ? 64 : 32, subsystem: S(d.subsystem, 40), linker: S(d.linker, 12), timestamp: S(d.timestamp, 40), entryRva: N(d.entryRva), entrySection: S(d.entrySection, 16),
			imageBase: N(d.imageBase), sizeOfImage: N(d.sizeOfImage), fileSize: N(d.fileSize),
			flags: { aslr: !!f.aslr, dep: !!f.dep, cfg: !!f.cfg, highEntropyVa: !!f.highEntropyVa, dotnet: !!f.dotnet, clr: S(f.clr, 20) },
			sections: A(d.sections, 96).filter(s => s && typeof s.name === 'string').map(s => ({ name: S(s.name, 16), vsize: N(s.vsize), rsize: N(s.rsize), entropy: Math.min(8, N(s.entropy)), perm: /^[R-][W-][X-]$/.test(s.perm) ? s.perm : '---' })),
			imports: A(d.imports, 60).filter(i => i && i.dll).map(i => ({ dll: S(i.dll, 64), count: N(i.count), delay: !!i.delay, funcs: A(i.funcs, 30).map(x => S(x, 80)) })),
			importsFlat: A(d.importsFlat, 800).map(x => S(x, 140)), importCount: N(d.importCount), imphash: h(d.imphash, 32),
			exports: A(d.exports, 60).map(x => S(x, 80)), exportCount: N(d.exportCount), exportName: S(d.exportName, 80), pdb: S(d.pdb, 260), pdbGuid: h(d.pdbGuid, 32), richHash: h(d.richHash, 32),
			sig: { present: !!sg.present, size: N(sg.size), names: A(sg.names, 8).map(x => S(x, 120)), digest: S(sg.digest, 10), match: sg.match === true ? true : sg.match === false ? false : null },
			overlay: { offset: N(ov.offset), size: N(ov.size), entropy: Math.min(8, N(ov.entropy)) }, embedded: A(d.embedded, 8).map(N),
			version: { company: S(v.company, 120), product: S(v.product, 120), description: S(v.description, 120), original: S(v.original, 120), fileVersion: S(v.fileVersion, 60) },
			apiGroups: A(d.apiGroups, 12).filter(g => g && g.group).map(g => ({ group: S(g.group, 60), funcs: A(g.funcs, 12).map(x => S(x, 60)) })), findings: []
		};
	}
	function forReport(d) { const c = JSON.parse(JSON.stringify(d)); delete c.findings; return c; }

	function renderCard(d, h) {
		const { esc, card, chip, SEV } = h; const v = d.version || {};
		const row = (l, x, mono) => (x !== '' && x != null ? `<div class="flex flex-wrap gap-x-3 text-xs"><span class="w-28 shrink-0 text-slate-500">${esc(l)}</span><span class="text-slate-200 break-all ${mono ? 'font-mono' : ''}">${esc(x)}</span></div>` : '');
		const sec = d.sections.length ? `<div class="mt-3"><div class="text-xs text-slate-500 mb-1">Sections</div><div class="space-y-1">${d.sections.map(s => `<div class="flex items-center gap-2 text-xs"><span class="w-20 shrink-0 font-mono text-slate-200">${esc(s.name || '(none)')}</span><span class="w-10 shrink-0 font-mono text-slate-500">${esc(s.perm)}</span><div class="flex-1 h-1.5 rounded bg-slate-800 overflow-hidden"><div class="h-full ${s.entropy >= 7.2 ? 'bg-rose-500/80' : 'bg-cyan-500/70'}" style="width:${Math.round((s.entropy / 8) * 100)}%"></div></div><span class="w-28 shrink-0 text-right text-slate-400">H ${s.entropy.toFixed(2)} · ${esc(human(s.rsize))}</span></div>`).join('')}</div></div>` : '';
		const imps = d.imports.length ? `<details class="mt-3"><summary class="text-xs text-slate-400 cursor-pointer">${d.importCount} imported functions from ${d.imports.length} DLLs</summary><div class="mt-2 space-y-1 max-h-72 overflow-auto">${d.imports.map(i => `<div class="text-[11px]"><span class="font-mono text-slate-300">${esc(i.dll)}${i.delay ? ' (delay)' : ''}</span> <span class="text-slate-500">${i.count}</span><div class="font-mono text-slate-500 break-all">${esc(i.funcs.slice(0, 12).join(', '))}${i.count > 12 ? ', …' : ''}</div></div>`).join('')}</div></details>` : '';
		const groups = d.apiGroups.length ? `<div class="mt-3 flex flex-wrap gap-1.5">${d.apiGroups.map(g => chip(g.group)).join('')}</div>` : '';
		const sig = d.sig.present ? `${d.sig.digest || 'signed'}${d.sig.match === true ? ' · matches file' : d.sig.match === false ? ' · DOES NOT match file' : ''}${d.sig.names.length ? ' · ' + d.sig.names.slice(0, 3).join('; ') : ''}` : 'not signed';
		const fl = []; fl.push(chip('ASLR ' + (d.flags.aslr ? 'on' : 'off'), d.flags.aslr ? undefined : SEV.Low)); fl.push(chip('DEP ' + (d.flags.dep ? 'on' : 'off'), d.flags.dep ? undefined : SEV.Low)); if (d.flags.cfg) fl.push(chip('CFG'));
		const body = `<div class="space-y-1.5">${row('Format', d.format)}${row('Subsystem', d.subsystem)}${row('Compiled', d.timestamp)}${row('Company', v.company)}${row('Product', v.product)}${row('Description', v.description)}${row('Original name', v.original)}${row('Version', v.fileVersion)}${row('Signature', sig)}${row('PDB path', d.pdb, true)}${row('Imphash', d.imphash, true)}${row('Rich header', d.richHash, true)}${row('Entry point', d.entrySection ? `${d.entrySection} (RVA 0x${d.entryRva.toString(16)})` : d.entryRva ? 'RVA 0x' + d.entryRva.toString(16) : '')}${row('Overlay', d.overlay.size ? `${human(d.overlay.size)} at ${d.overlay.offset}, entropy ${d.overlay.entropy.toFixed(2)}` : '')}${row('Exports', d.exportCount ? `${d.exportCount}${d.exports.length ? ': ' + d.exports.slice(0, 8).join(', ') + (d.exportCount > 8 ? ', …' : '') : ''}` : '')}</div><div class="mt-3 flex flex-wrap gap-1.5">${fl.join('')}</div>${groups}${sec}${imps}<p class="mt-3 text-[11px] text-slate-500">Static analysis only. The certificate chain is not validated, and packed programs hide their real imports.</p>`;
		return card('Windows executable (PE)', body, esc(d.type));
	}

	window.ByteSiftPe = { analyzeFile, sanitize, forReport, renderCard, parsePe, analyze, LIMITATIONS };
})();