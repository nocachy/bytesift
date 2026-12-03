/*
 * ByteSift — static security audit (Android), 100% client side.
 *
 *   1. Signing certificate   v1 (META-INF/*.RSA|DSA|EC, PKCS#7) + APK Signing Block v2 / v3 / v3.1 -> X.509
 *   2. Manifest audit        exported components, deep links, debuggable / allowBackup / cleartext flags
 *   3. Network security cfg  cleartext rules, user-CA trust, pins (res/xml/*.xml, binary AXML)
 *   4. Trackers & SDKs       package-prefix fingerprints read from the DEX type table
 *   5. Native libs           ABIs, frameworks (Flutter / RN / Unity…), packers, suspicious strings in .so
 *   6. Crypto indicators     nsec / npub / lnurl / BOLT11 / bc1 (bech32 checksum validated)
 *
 * IMPORTANT: this reads certificate *identity*. It does NOT cryptographically verify APK signatures.
 *
 * Classic script, loaded after js.js (uses its globals: state, escapeHtml, escapeJs, updateProgress,
 * scanBinaryInChunks, addSecretFinding). Hooks called from js.js are guarded with typeof checks.
 */
(function () {
	'use strict';

	const MAX_FINDINGS = 80;
	const MAX_SO_BYTES = 32 * 1024 * 1024;       // skip single libs larger than this
	const MAX_SO_TOTAL = 96 * 1024 * 1024;       // total bytes of .so scanned per package
	const MAX_SO_COUNT = 40;
	const SKIP_SO = /^(libflutter|libc\+\+_shared|libhermes|libjsc|libreactnativejni|libfbjni|libunity|libmonosgen-2\.0|libmonodroid|libmono|libgodot_android|libmain|libil2cpp|libUE4|libcocos2d\w*|libNativeScript)\.so$/i;

	const hex = (u8) => Array.from(u8, b => b.toString(16).padStart(2, '0')).join('');
	const colon = (h) => (h.toUpperCase().match(/.{2}/g) || []).join(':');
	const S = (v, max) => (typeof v === 'string' ? v : v == null ? '' : String(v)).slice(0, max);
	const A = (v, n) => (Array.isArray(v) ? v.slice(0, n) : []);
	const u64 = (dv, o) => dv.getUint32(o, true) + dv.getUint32(o + 4, true) * 4294967296;

	function newAuditState() {
		return {
			empty: true,
			fromReport: false,
			signing: { schemes: [], certs: [], apksChecked: 0, apksSigned: 0, lineage: false, perApk: [] },
			manifest: null,
			pkg: null,
			doc: null,
			gguf: null,
			pe: null,
			file: null,
			components: [],
			counts: {},
			deepLinks: [],
			networkSecurity: null,
			trackers: [],
			native: { abis: [], libs: [], frameworks: [], packers: [], indicators: [] },
			crypto: [],
			findings: [],
			_packages: new Set(),
			_requested: new Set()
		};
	}
	const ensure = () => { if (!state.audit) state.audit = newAuditState(); return state.audit; };

	// =====================================================================
	// 1. DER / PKCS#7 / X.509
	// =====================================================================
	function derRead(b, off, limit) {
		if (off + 2 > limit) throw new Error('DER: truncated');
		const tag = b[off];
		let len = b[off + 1], p = off + 2, indef = false;
		if (len & 0x80) {
			const n = len & 0x7f;
			if (n === 0) indef = true;
			else {
				if (n > 4 || p + n > limit) throw new Error('DER: bad length');
				len = 0;
				for (let i = 0; i < n; i++) len = len * 256 + b[p++];
			}
		}
		let end, next;
		if (indef) {
			let q = p;
			for (;;) {
				if (q + 2 > limit) throw new Error('DER: unterminated');
				if (b[q] === 0 && b[q + 1] === 0) break;
				q = derRead(b, q, limit).next;
			}
			end = q; next = q + 2;
		} else {
			end = p + len; next = end;
			if (end > limit) throw new Error('DER: length exceeds buffer');
		}
		return { tag, hdr: off, start: p, end, next };
	}
	function derChildren(b, t) {
		const out = [];
		let p = t.start;
		while (p < t.end && out.length < 10000) { const c = derRead(b, p, t.end); out.push(c); p = c.next; }
		return out;
	}
	function oidOf(b, t) {
		const bytes = b.subarray(t.start, t.end);
		if (!bytes.length) return '';
		const parts = [Math.floor(bytes[0] / 40), bytes[0] % 40];
		let v = 0;
		for (let i = 1; i < bytes.length; i++) {
			v = v * 128 + (bytes[i] & 0x7f);
			if (!(bytes[i] & 0x80)) { parts.push(v); v = 0; }
		}
		return parts.join('.');
	}
	function derString(b, t) {
		const bytes = b.subarray(t.start, t.end);
		if (t.tag === 0x0c) return new TextDecoder('utf-8').decode(bytes);
		if (t.tag === 0x1e) { let s = ''; for (let i = 0; i + 1 < bytes.length; i += 2) s += String.fromCharCode((bytes[i] << 8) | bytes[i + 1]); return s; }
		let s = ''; for (const c of bytes) s += String.fromCharCode(c); return s;
	}
	function derTime(b, t) {
		const s = derString(b, t);
		let m;
		if (t.tag === 0x17 && (m = s.match(/^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?Z$/))) {
			const yy = parseInt(m[1], 10);
			return `${yy >= 50 ? 1900 + yy : 2000 + yy}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6] || '00'}Z`;
		}
		if (t.tag === 0x18 && (m = s.match(/^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?/))) return `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6] || '00'}Z`;
		return '';
	}
	const OID_DN = { '2.5.4.3': 'CN', '2.5.4.6': 'C', '2.5.4.7': 'L', '2.5.4.8': 'ST', '2.5.4.10': 'O', '2.5.4.11': 'OU', '2.5.4.5': 'SERIALNUMBER', '1.2.840.113549.1.9.1': 'E', '0.9.2342.19200300.100.1.25': 'DC', '2.5.4.9': 'STREET', '2.5.4.12': 'T' };
	const OID_SIG = {
		'1.2.840.113549.1.1.4': 'MD5withRSA', '1.2.840.113549.1.1.5': 'SHA1withRSA', '1.2.840.113549.1.1.14': 'SHA224withRSA', '1.2.840.113549.1.1.11': 'SHA256withRSA',
		'1.2.840.113549.1.1.12': 'SHA384withRSA', '1.2.840.113549.1.1.13': 'SHA512withRSA', '1.2.840.113549.1.1.10': 'RSASSA-PSS',
		'1.2.840.10045.4.1': 'SHA1withECDSA', '1.2.840.10045.4.3.1': 'SHA224withECDSA', '1.2.840.10045.4.3.2': 'SHA256withECDSA', '1.2.840.10045.4.3.3': 'SHA384withECDSA', '1.2.840.10045.4.3.4': 'SHA512withECDSA',
		'1.2.840.10040.4.3': 'SHA1withDSA', '2.16.840.1.101.3.4.3.1': 'SHA224withDSA', '2.16.840.1.101.3.4.3.2': 'SHA256withDSA', '1.3.101.112': 'Ed25519'
	};
	const OID_CURVE = { '1.2.840.10045.3.1.7': 'P-256', '1.3.132.0.34': 'P-384', '1.3.132.0.35': 'P-521' };

	function parseName(b, t) {
		const parts = [];
		for (const set of derChildren(b, t)) for (const atv of derChildren(b, set)) {
			const kv = derChildren(b, atv);
			if (kv.length < 2) continue;
			const oid = oidOf(b, kv[0]);
			parts.push({ key: OID_DN[oid] || oid, value: derString(b, kv[1]) });
		}
		return parts;
	}
	const dnString = (parts) => parts.slice().reverse().map(p => `${p.key}=${p.value}`).join(', ');
	const dnGet = (parts, k) => { const p = parts.find(x => x.key === k); return p ? p.value : ''; };

	function bitLength(u8) {          // of an unsigned big-endian integer
		let i = 0; while (i < u8.length && u8[i] === 0) i++;
		if (i === u8.length) return 0;
		return (u8.length - i - 1) * 8 + (32 - Math.clz32(u8[i]));
	}

	function parseCertificate(der) {
		const c = derRead(der, 0, der.length);
		const [tbs, sigAlgT] = derChildren(der, c);
		const k = derChildren(der, tbs);
		let i = 0;
		if (k[0].tag === 0xa0) i++;
		const serial = k[i++]; i++;                     // skip inner sigAlg
		const issuer = k[i++], validity = k[i++], subject = k[i++], spki = k[i++];
		const v = derChildren(der, validity);
		const sp = derChildren(der, spki);
		const algKids = derChildren(der, sp[0]);
		const keyOid = oidOf(der, algKids[0]);
		let keyAlg = keyOid, keyBits = 0;
		if (keyOid === '1.2.840.113549.1.1.1') {
			keyAlg = 'RSA';
			try {
				const bits = der.subarray(sp[1].start + 1, sp[1].end);
				const rsa = derChildren(bits, derRead(bits, 0, bits.length));
				keyBits = bitLength(bits.subarray(rsa[0].start, rsa[0].end));
			} catch (_) {}
		} else if (keyOid === '1.2.840.10045.2.1') {
			keyAlg = 'EC';
			const curve = algKids[1] ? OID_CURVE[oidOf(der, algKids[1])] : '';
			keyBits = curve === 'P-256' ? 256 : curve === 'P-384' ? 384 : curve === 'P-521' ? 521 : 0;
			if (curve) keyAlg = 'EC ' + curve;
		} else if (keyOid === '1.2.840.10040.4.1') {
			keyAlg = 'DSA';
			try { const dsa = derChildren(der, algKids[1]); keyBits = bitLength(der.subarray(dsa[0].start, dsa[0].end)); } catch (_) {}
		} else if (keyOid === '1.3.101.112') { keyAlg = 'Ed25519'; keyBits = 256; }
		const subj = parseName(der, subject), iss = parseName(der, issuer);
		const sigOid = oidOf(der, derChildren(der, sigAlgT)[0]);
		return {
			subject: dnString(subj), issuer: dnString(iss), subjectParts: subj,
			serial: hex(der.subarray(serial.start, serial.end)).replace(/^(00)+(?=.)/, ''),
			notBefore: derTime(der, v[0]), notAfter: derTime(der, v[1]),
			sigAlg: OID_SIG[sigOid] || sigOid, keyAlg, keyBits,
			selfSigned: hex(der.subarray(issuer.hdr, issuer.next)) === hex(der.subarray(subject.hdr, subject.next)),
			_issuerDer: der.subarray(issuer.hdr, issuer.next), _serialDer: der.subarray(serial.start, serial.end)
		};
	}

	async function digestHex(alg, u8) {
		const buf = await crypto.subtle.digest(alg, u8);
		return hex(new Uint8Array(buf));
	}

	async function describeCert(der) {
		const c = parseCertificate(der);
		const parts = c.subjectParts;
		const cn = dnGet(parts, 'CN'), o = dnGet(parts, 'O');
		const now = Date.now();
		return {
			sha256: await digestHex('SHA-256', der),
			sha1: await digestHex('SHA-1', der),
			subject: c.subject, issuer: c.issuer, serial: c.serial,
			notBefore: c.notBefore, notAfter: c.notAfter,
			sigAlg: c.sigAlg, keyAlg: c.keyAlg, keyBits: c.keyBits,
			selfSigned: c.selfSigned,
			debug: /^Android Debug$/i.test(cn) || (o === 'Android' && /^Android Debug/i.test(cn)),
			placeholder: parts.length > 0 && parts.filter(p => /^(CN|OU|O|L|ST|C)$/.test(p.key)).every(p => /^(Unknown|)$/i.test(p.value)),
			expired: !!c.notAfter && Date.parse(c.notAfter) < now,
			notYetValid: !!c.notBefore && Date.parse(c.notBefore) > now
		};
	}

	// PKCS#7 SignedData -> [leaf, ...chain] as DER slices. Leaf = cert matching SignerInfo issuer+serial.
	function pkcs7Certs(buf) {
		const b = ArrayBuffer.isView(buf) ? new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength) : new Uint8Array(buf);
		const root = derRead(b, 0, b.length);
		const ci = derChildren(b, root);
		const sd = derChildren(b, ci[1])[0];
		const kids = derChildren(b, sd);
		const certsT = kids.find(k => k.tag === 0xa0);
		if (!certsT) return [];
		const ders = derChildren(b, certsT).filter(k => k.tag === 0x30).map(k => b.subarray(k.hdr, k.next));
		let leafIdx = 0;
		try {
			const signerInfos = kids[kids.length - 1];                 // SET OF SignerInfo
			const si = derChildren(b, derChildren(b, signerInfos)[0]);
			const ias = derChildren(b, si[1]);                         // issuerAndSerialNumber
			const wantIssuer = hex(b.subarray(ias[0].hdr, ias[0].next));
			const wantSerial = hex(b.subarray(ias[1].start, ias[1].end));
			const idx = ders.findIndex(d => { const c = parseCertificate(d); return hex(c._issuerDer) === wantIssuer && hex(c._serialDer) === wantSerial; });
			if (idx > 0) leafIdx = idx;
		} catch (_) {}
		const leaf = ders[leafIdx];
		return [leaf, ...ders.filter((_, i) => i !== leafIdx)];
	}

	// =====================================================================
	// 1b. APK Signing Block (v2 / v3 / v3.1)
	// =====================================================================
	const SIG_BLOCK_IDS = { 0x7109871a: 'v2', 0xf05368c0: 'v3', 0x1b93ad61: 'v3.1' };

	function findCentralDirectoryOffset(b, dv) {
		const lo = Math.max(0, b.length - 22 - 65535);
		for (let i = b.length - 22; i >= lo; i--) {
			if (b[i] === 0x50 && b[i + 1] === 0x4b && b[i + 2] === 5 && b[i + 3] === 6) {
				let cd = dv.getUint32(i + 16, true);
				if (cd === 0xffffffff && i >= 20 && dv.getUint32(i - 20, true) === 0x07064b50) {   // ZIP64
					const z64 = u64(dv, i - 20 + 8);
					if (z64 + 56 <= b.length && dv.getUint32(z64, true) === 0x06064b50) cd = u64(dv, z64 + 48);
				}
				return cd;
			}
		}
		return -1;
	}

	function readSigners(dv, b, vs, ve, isV3) {
		const certs = [];
		let lineage = false;
		let p = vs;
		if (p + 4 > ve) return { certs, lineage };
		const sigsEnd = Math.min(p + 4 + dv.getUint32(p, true), ve);
		p += 4;
		while (p + 4 <= sigsEnd) {
			const sLen = dv.getUint32(p, true); p += 4;
			const sEnd = p + sLen;
			if (sEnd > sigsEnd) break;
			let q = p;
			const sdLen = dv.getUint32(q, true); q += 4;
			const sdEnd = q + sdLen;
			if (sdEnd > sEnd) break;
			q += 4 + dv.getUint32(q, true);                          // skip digests
			if (q + 4 > sdEnd) break;
			const certsEnd = q + 4 + dv.getUint32(q, true); q += 4;
			let first = true;
			while (q + 4 <= certsEnd && certsEnd <= sdEnd) {
				const cl = dv.getUint32(q, true); q += 4;
				if (q + cl > certsEnd) break;
				certs.push({ der: b.subarray(q, q + cl), leaf: first });
				first = false; q += cl;
			}
			q = certsEnd;
			if (isV3 && q + 12 <= sdEnd) {
				q += 8;                                              // min/max SDK
				const aEnd = Math.min(q + 4 + dv.getUint32(q, true), sdEnd); q += 4;
				while (q + 8 <= aEnd) {
					const al = dv.getUint32(q, true);
					if (dv.getUint32(q + 4, true) === 0x3ba06f8c) lineage = true;
					q += 4 + al;
				}
			}
			p = sEnd;
		}
		return { certs, lineage };
	}

	function parseApkSigningBlock(arrayBuffer) {
		const out = { present: false, schemes: [], certs: [], lineage: false, ids: [] };
		try {
			const buf = ArrayBuffer.isView(arrayBuffer) ? arrayBuffer.buffer.slice(arrayBuffer.byteOffset, arrayBuffer.byteOffset + arrayBuffer.byteLength) : arrayBuffer;
			const b = new Uint8Array(buf), dv = new DataView(buf);
			const cd = findCentralDirectoryOffset(b, dv);
			if (cd < 32 || cd > b.length) return out;
			const magic = String.fromCharCode(...b.subarray(cd - 16, cd));
			if (magic !== 'APK Sig Block 42') return out;
			const size = u64(dv, cd - 24);
			const blockStart = cd - size - 8;
			if (blockStart < 0 || u64(dv, blockStart) !== size) return out;
			out.present = true;
			let p = blockStart + 8;
			const end = cd - 24;
			while (p + 12 <= end) {
				const len = u64(dv, p), id = dv.getUint32(p + 8, true);
				const ve = p + 8 + len;
				if (len < 4 || ve > end) break;
				out.ids.push('0x' + id.toString(16));
				const scheme = SIG_BLOCK_IDS[id];
				if (scheme) {
					out.schemes.push(scheme);
					const r = readSigners(dv, b, p + 12, ve, scheme !== 'v2');
					r.certs.forEach(c => out.certs.push({ scheme, der: c.der, leaf: c.leaf }));
					if (r.lineage) out.lineage = true;
				}
				p = ve;
			}
		} catch (_) { /* malformed block: report what we have */ }
		return out;
	}

	async function auditSigning(zip, entries, label, rawBuf) {
		const au = ensure(), sg = au.signing;
		sg.apksChecked++;
		const seen = new Set();
		const leafs = [];
		let signed = false;

		const addCert = async (der, scheme, leaf, sourceName) => {
			let info;
			try { info = await describeCert(der); } catch (e) { return; }
			let rec = sg.certs.find(c => c.sha256 === info.sha256);
			if (!rec) { rec = { ...info, leaf: false, schemes: [], sources: [] }; sg.certs.push(rec); }
			if (leaf) rec.leaf = true;
			if (!rec.schemes.includes(scheme)) rec.schemes.push(scheme);
			if (sourceName && !rec.sources.includes(sourceName)) rec.sources.push(sourceName);
			if (leaf) leafs.push({ scheme, sha256: info.sha256 });
		};

		// v1 (JAR) signatures
		const v1 = entries.filter(e => /^META-INF\/[^/]+\.(RSA|DSA|EC)$/i.test(e));
		for (const name of v1) {
			try {
				const data = await zip.file(name).async('uint8array');
				const chain = pkcs7Certs(data);
				for (let i = 0; i < chain.length; i++) await addCert(chain[i], 'v1', i === 0, label ? `${label} → ${name}` : name);
				if (chain.length) { signed = true; seen.add('v1'); }
			} catch (e) { console.warn('v1 signature parse failed', name, e); }
		}

		// v2 / v3 / v3.1 (APK Signing Block)
		if (rawBuf) {
			const blk = parseApkSigningBlock(rawBuf);
			for (const c of blk.certs) { await addCert(c.der, c.scheme, c.leaf, label || ''); }
			blk.schemes.forEach(s => seen.add(s));
			if (blk.schemes.length) signed = true;
			if (blk.lineage) sg.lineage = true;
		}

		seen.forEach(s => { if (!sg.schemes.includes(s)) sg.schemes.push(s); });
		if (signed) sg.apksSigned++;
		sg.perApk.push({ label: label || '(root)', schemes: [...seen], leafs });
		au.empty = false;
	}

	// =====================================================================
	// 2. Binary XML (AXML) tree decoder
	// =====================================================================
	const RES_NAMES = {
		0x01010003: 'name', 0x01010010: 'exported', 0x0101000f: 'debuggable', 0x01010280: 'allowBackup', 0x010104ec: 'usesCleartextTraffic',
		0x01010527: 'networkSecurityConfig', 0x01010006: 'permission', 0x01010007: 'readPermission', 0x01010008: 'writePermission',
		0x01010018: 'authorities', 0x0101001b: 'grantUriPermissions', 0x0101000e: 'enabled', 0x01010027: 'scheme', 0x01010028: 'host',
		0x01010029: 'port', 0x0101002a: 'path', 0x0101002b: 'pathPrefix', 0x0101002c: 'pathPattern', 0x01010026: 'mimeType',
		0x010104ee: 'autoVerify', 0x0101020c: 'minSdkVersion', 0x01010270: 'targetSdkVersion', 0x0101021b: 'versionCode',
		0x0101021c: 'versionName', 0x01010272: 'testOnly', 0x01010202: 'targetActivity'
	};

	function readPool(dv, b, pos) {
		const hdr = dv.getUint16(pos + 2, true), n = dv.getUint32(pos + 8, true);
		const flags = dv.getUint32(pos + 16, true), sStart = dv.getUint32(pos + 20, true);
		const utf8 = (flags & 0x100) !== 0;
		const out = new Array(Math.min(n, 500000)).fill('');
		for (let i = 0; i < out.length; i++) {
			try {
				let p = pos + sStart + dv.getUint32(pos + hdr + i * 4, true);
				if (utf8) {
					if (b[p] & 0x80) p += 2; else p += 1;                 // utf16 length
					let l = b[p++]; if (l & 0x80) l = ((l & 0x7f) << 8) | b[p++];
					out[i] = new TextDecoder('utf-8').decode(b.subarray(p, p + l));
				} else {
					let l = dv.getUint16(p, true); p += 2;
					if (l & 0x8000) { l = ((l & 0x7fff) << 16) | dv.getUint16(p, true); p += 2; }
					let s = ''; for (let k = 0; k < l; k++) s += String.fromCharCode(dv.getUint16(p + k * 2, true));
					out[i] = s;
				}
			} catch (_) { out[i] = ''; }
		}
		return out;
	}

	function parseAXMLTree(arrayBuffer) {
		const buf = ArrayBuffer.isView(arrayBuffer) ? arrayBuffer.buffer.slice(arrayBuffer.byteOffset, arrayBuffer.byteOffset + arrayBuffer.byteLength) : arrayBuffer;
		const b = new Uint8Array(buf), dv = new DataView(buf);
		if (b.length < 16 || dv.getUint16(0, true) !== 0x0003) throw new Error('Not a binary XML file');
		const fileEnd = Math.min(dv.getUint32(4, true), b.length);
		let pos = dv.getUint16(2, true);
		let strings = [], resIds = [];
		const stack = [];
		let root = null, elements = 0;
		const str = (i) => (i >= 0 && i < strings.length ? strings[i] : '');

		while (pos + 8 <= fileEnd) {
			const type = dv.getUint16(pos, true), hdr = dv.getUint16(pos + 2, true), size = dv.getUint32(pos + 4, true);
			if (size < 8 || pos + size > fileEnd) break;
			if (type === 0x0001) strings = readPool(dv, b, pos);
			else if (type === 0x0180) { for (let i = 0; i < (size - hdr) / 4; i++) resIds.push(dv.getUint32(pos + hdr + i * 4, true)); }
			else if (type === 0x0102) {
				if (++elements > 200000) throw new Error('XML too large');
				const nameIdx = dv.getInt32(pos + 20, true);
				const aStart = dv.getUint16(pos + 24, true), aSize = dv.getUint16(pos + 26, true), aCount = dv.getUint16(pos + 28, true);
				const el = { tag: str(nameIdx), attrs: {}, children: [], text: '' };
				for (let i = 0; i < aCount; i++) {
					const a = pos + 16 + aStart + i * aSize;
					if (a + 20 > pos + size) break;
					const nIdx = dv.getInt32(a + 4, true), raw = dv.getInt32(a + 8, true), dtype = b[a + 15], data = dv.getUint32(a + 16, true);
					let name = str(nIdx);
					if (!name && resIds[nIdx] && RES_NAMES[resIds[nIdx]]) name = RES_NAMES[resIds[nIdx]];
					if (!name) continue;
					let val;
					if (raw >= 0) val = str(raw);
					else if (dtype === 0x12) val = data !== 0;
					else if (dtype === 0x03) val = str(data);
					else if (dtype === 0x10 || dtype === 0x11) val = data | 0;
					else if (dtype === 0x01 || dtype === 0x02) val = { ref: '@0x' + data.toString(16) };
					else val = data;
					if (typeof val === 'string' && /^(true|false)$/.test(val) && dtype === 0x12) val = val === 'true';
					el.attrs[name] = val;
				}
				if (stack.length) stack[stack.length - 1].children.push(el); else if (!root) root = el;
				stack.push(el);
			}
			else if (type === 0x0103) stack.pop();
			else if (type === 0x0104 && stack.length) stack[stack.length - 1].text += str(dv.getInt32(pos + 16, true));
			pos += size;
		}
		if (!root) throw new Error('Empty XML');
		return root;
	}

	// attribute helpers: true/false, null (unresolvable @ref), undefined (absent)
	function aBool(el, k) {
		const v = el.attrs[k];
		if (v === undefined) return undefined;
		if (typeof v === 'boolean') return v;
		if (typeof v === 'number') return v !== 0;
		if (typeof v === 'string') return /^(true|1)$/i.test(v) ? true : /^(false|0)$/i.test(v) ? false : null;
		return null;
	}
	const aStr = (el, k) => { const v = el.attrs[k]; return typeof v === 'string' ? v : (v && v.ref) ? v.ref : ''; };
	const aNum = (el, k) => { const v = el.attrs[k]; return typeof v === 'number' ? v : (typeof v === 'string' && /^\d+$/.test(v)) ? parseInt(v, 10) : null; };
	const kids = (el, tag) => el.children.filter(c => c.tag === tag);

	// =====================================================================
	// 2b. Manifest audit
	// =====================================================================
	function auditManifestTree(root, label) {
		if (root.tag !== 'manifest') return;
		const au = ensure();
		au.empty = false;
		const pkg = aStr(root, 'package');
		const app = kids(root, 'application')[0] || { attrs: {}, children: [] };
		// Permissions the app actually REQUESTS (<uses-permission>), as opposed to strings that merely appear in the manifest
		// (e.g. android:permission="…" guards on its own services, which are permissions callers must hold).
		for (const tag of ['uses-permission', 'uses-permission-sdk-23', 'uses-permission-sdk-m']) for (const el of kids(root, tag)) { const n = aStr(el, 'name'); if (n) au._requested.add(n); }
		const sdk = kids(root, 'uses-sdk')[0];
		const first = !au.manifest;
		const minSdk = sdk ? aNum(sdk, 'minSdkVersion') : null;
		const targetSdk = sdk ? (aNum(sdk, 'targetSdkVersion') ?? minSdk) : null;

		if (first) {
			au.manifest = {
				package: pkg, versionName: aStr(root, 'versionName'), versionCode: aNum(root, 'versionCode'),
				minSdk, targetSdk,
				debuggable: aBool(app, 'debuggable'), allowBackup: aBool(app, 'allowBackup'),
				usesCleartextTraffic: aBool(app, 'usesCleartextTraffic'), testOnly: aBool(app, 'testOnly'),
				networkSecurityConfig: app.attrs.networkSecurityConfig ? aStr(app, 'networkSecurityConfig') : '',
				source: label || 'AndroidManifest.xml'
			};
		}
		const m = au.manifest;
		const effTarget = m.targetSdk;

		const resolveName = (n) => {
			if (!n) return '';
			if (n.startsWith('.')) return (m.package || pkg) + n;
			if (!n.includes('.')) return (m.package || pkg) + '.' + n;
			return n;
		};

		for (const tag of ['activity', 'activity-alias', 'service', 'receiver', 'provider']) {
			for (const el of kids(app, tag)) {
				if (aBool(el, 'enabled') === false) continue;
				const name = resolveName(aStr(el, 'name'));
				if (!name || au.components.some(c => c.type === tag && c.name === name)) continue;
				const filters = kids(el, 'intent-filter').map(f => ({
					actions: kids(f, 'action').map(x => aStr(x, 'name')),
					categories: kids(f, 'category').map(x => aStr(x, 'name')),
					autoVerify: aBool(f, 'autoVerify') === true,
					data: kids(f, 'data').map(d => ({
						scheme: aStr(d, 'scheme'), host: aStr(d, 'host'), port: aStr(d, 'port'),
						path: aStr(d, 'path'), pathPrefix: aStr(d, 'pathPrefix'), pathPattern: aStr(d, 'pathPattern'),
						pathAdvancedPattern: aStr(d, 'pathAdvancedPattern'), pathSuffix: aStr(d, 'pathSuffix')
					}))
				}));
				const explicit = aBool(el, 'exported');
				let exported;
				if (explicit === true) exported = true;
				else if (explicit === false) exported = false;
				else if (explicit === null) exported = null;                    // @resource: unknown
				else exported = tag === 'provider' ? (effTarget != null && effTarget < 17) : filters.length > 0;
				const permission = aStr(el, 'permission'), rp = aStr(el, 'readPermission'), wp = aStr(el, 'writePermission');
				const guarded = tag === 'provider' ? !!(permission || (rp && wp)) : !!permission;
				const launcher = filters.some(f => f.actions.includes('android.intent.action.MAIN') && f.categories.includes('android.intent.category.LAUNCHER'));
				au.components.push({
					type: tag, name, exported, explicit: explicit === undefined ? 'unset' : explicit,
					permission: permission || rp || wp, guarded, launcher,
					grantUriPermissions: aBool(el, 'grantUriPermissions') === true,
					authorities: aStr(el, 'authorities'), hasFilter: filters.length > 0
				});
				au.counts[tag] = (au.counts[tag] || 0) + 1;

				if ((tag === 'activity' || tag === 'activity-alias') && exported !== false) {
					for (const f of filters) {
						if (!f.actions.includes('android.intent.action.VIEW') || !f.categories.includes('android.intent.category.BROWSABLE')) continue;
						const schemes = [...new Set(f.data.map(d => d.scheme).filter(Boolean))];
						const hosts = [...new Set(f.data.map(d => d.host).filter(Boolean))];
						const ports = [...new Set(f.data.map(d => d.port).filter(Boolean))];
						const paths = [...new Set(f.data.flatMap(d => [d.path, d.pathPrefix && d.pathPrefix + '*', d.pathPattern, d.pathAdvancedPattern, d.pathSuffix && '*' + d.pathSuffix]).filter(Boolean))];
						let n = 0;
						for (const s of schemes) for (const h of (hosts.length ? hosts : [''])) for (const p of (paths.length ? paths : [''])) {
							if (n++ >= 12) break;
							const url = `${s}://${h}${ports.length === 1 && h ? ':' + ports[0] : ''}${p}`;
							const web = s === 'http' || s === 'https';
							const kind = web ? (f.autoVerify ? 'app-link' : 'web-link') : 'custom-scheme';
							if (!au.deepLinks.some(d => d.url === url && d.component === name))
								au.deepLinks.push({ url, kind, component: name, oauth: /oauth|callback|redirect|auth|login|token|sso|signin/i.test(url + ' ' + name) });
						}
					}
				}
			}
		}
	}

	// =====================================================================
	// 3. network_security_config
	// =====================================================================
	function parseNetworkSecurityConfig(root, path) {
		if (root.tag !== 'network-security-config') return null;
		const anchors = (el) => kids(el, 'trust-anchors').flatMap(t => kids(t, 'certificates').map(c => aStr(c, 'src')));
		const out = { path, base: null, domains: [], debugUserCA: false };
		const base = kids(root, 'base-config')[0];
		if (base) out.base = { cleartext: aBool(base, 'cleartextTrafficPermitted'), anchors: anchors(base) };
		const walk = (dc, inherited) => {
			const entry = {
				domains: kids(dc, 'domain').map(d => ({ name: S(d.text.trim(), 255), sub: aBool(d, 'includeSubdomains') === true })),
				cleartext: aBool(dc, 'cleartextTrafficPermitted'), anchors: anchors(dc),
				pins: kids(dc, 'pin-set').flatMap(ps => kids(ps, 'pin').map(p => S(p.text.trim(), 80))),
				pinExpiration: (kids(dc, 'pin-set')[0] && aStr(kids(dc, 'pin-set')[0], 'expiration')) || ''
			};
			out.domains.push(entry);
			kids(dc, 'domain-config').forEach(n => walk(n, entry));
		};
		kids(root, 'domain-config').forEach(d => walk(d));
		const dbg = kids(root, 'debug-overrides')[0];
		if (dbg) out.debugUserCA = anchors(dbg).includes('user');
		return out;
	}

	async function auditNetworkSecurity(zip, entries) {
		const au = ensure();
		const cands = entries.filter(e => /^(res\/xml|r\/[^/]+)\/[^/]+\.xml$/i.test(e)).slice(0, 400);
		for (const name of cands) {
			try {
				const buf = await zip.file(name).async('uint8array');
				if (buf.length < 16 || buf.length > 262144 || buf[0] !== 3 || buf[1] !== 0) continue;
				const nsc = parseNetworkSecurityConfig(parseAXMLTree(buf), name);
				if (nsc) { au.networkSecurity = nsc; au.empty = false; return; }
			} catch (_) { /* not XML we understand */ }
		}
	}

	// =====================================================================
	// 4. Trackers & SDKs (DEX type table)
	// =====================================================================
	const T = (id, name, cat, ...prefixes) => ({ id, name, cat, prefixes });
	const TRACKERS = [
		// Analytics
		T('firebase-analytics', 'Firebase Analytics', 'Analytics', 'com.google.firebase.analytics', 'com.google.android.gms.measurement'),
		T('google-analytics', 'Google Analytics', 'Analytics', 'com.google.android.gms.analytics', 'com.google.analytics'),
		T('gtm', 'Google Tag Manager', 'Analytics', 'com.google.android.gms.tagmanager', 'com.google.tagmanager'),
		T('amplitude', 'Amplitude', 'Analytics', 'com.amplitude'), T('mixpanel', 'Mixpanel', 'Analytics', 'com.mixpanel'),
		T('segment', 'Segment', 'Analytics', 'com.segment.analytics'), T('flurry', 'Flurry', 'Analytics', 'com.flurry'),
		T('heap', 'Heap', 'Analytics', 'com.heapanalytics'), T('matomo', 'Matomo', 'Analytics', 'org.matomo.sdk', 'org.piwik.sdk'),
		T('posthog', 'PostHog', 'Analytics', 'com.posthog'), T('countly', 'Countly', 'Analytics', 'ly.count.android'),
		T('yandex-metrica', 'Yandex Metrica', 'Analytics', 'com.yandex.metrica'), T('mytracker', 'MyTracker', 'Analytics', 'com.my.tracker'),
		T('umeng', 'Umeng', 'Analytics', 'com.umeng'), T('baidu-mobstat', 'Baidu Mobstat', 'Analytics', 'com.baidu.mobstat'),
		T('tencent-mta', 'Tencent MTA', 'Analytics', 'com.tencent.stat'), T('datadog', 'Datadog', 'Analytics', 'com.datadog'),
		T('newrelic', 'New Relic', 'Analytics', 'com.newrelic'), T('appdynamics', 'AppDynamics', 'Analytics', 'com.appdynamics'),
		T('dynatrace', 'Dynatrace', 'Analytics', 'com.dynatrace'), T('uxcam', 'UXCam', 'Analytics', 'com.uxcam'),
		T('smartlook', 'Smartlook', 'Analytics', 'com.smartlook'), T('fullstory', 'FullStory', 'Analytics', 'com.fullstory'),
		T('contentsquare', 'Contentsquare', 'Analytics', 'com.contentsquare', 'com.clicktale'),
		// Crash reporting
		T('crashlytics', 'Firebase Crashlytics', 'Crash reporting', 'com.google.firebase.crashlytics', 'com.crashlytics.android', 'io.fabric'),
		T('sentry', 'Sentry', 'Crash reporting', 'io.sentry'), T('bugsnag', 'Bugsnag', 'Crash reporting', 'com.bugsnag'),
		T('acra', 'ACRA', 'Crash reporting', 'org.acra'), T('bugly', 'Tencent Bugly', 'Crash reporting', 'com.tencent.bugly'),
		T('appcenter', 'Visual Studio App Center', 'Crash reporting', 'com.microsoft.appcenter'), T('instabug', 'Instabug', 'Crash reporting', 'com.instabug'),
		// Attribution
		T('appsflyer', 'AppsFlyer', 'Attribution', 'com.appsflyer'), T('adjust', 'Adjust', 'Attribution', 'com.adjust.sdk'),
		T('branch', 'Branch', 'Attribution', 'io.branch'), T('kochava', 'Kochava', 'Attribution', 'com.kochava'),
		T('singular', 'Singular', 'Attribution', 'com.singular.sdk'), T('tenjin', 'Tenjin', 'Attribution', 'com.tenjin'),
		T('airbridge', 'Airbridge', 'Attribution', 'io.airbridge'),
		// Advertising
		T('admob', 'Google AdMob / Ads', 'Advertising', 'com.google.android.gms.ads', 'com.google.ads'),
		T('fb-audience', 'Facebook Audience Network', 'Advertising', 'com.facebook.ads'), T('applovin', 'AppLovin', 'Advertising', 'com.applovin'),
		T('unity-ads', 'Unity Ads', 'Advertising', 'com.unity3d.ads', 'com.unity3d.services'), T('ironsource', 'ironSource', 'Advertising', 'com.ironsource'),
		T('vungle', 'Vungle / Liftoff', 'Advertising', 'com.vungle'), T('chartboost', 'Chartboost', 'Advertising', 'com.chartboost'),
		T('inmobi', 'InMobi', 'Advertising', 'com.inmobi'), T('mopub', 'MoPub', 'Advertising', 'com.mopub'),
		T('tapjoy', 'Tapjoy', 'Advertising', 'com.tapjoy'), T('adcolony', 'AdColony', 'Advertising', 'com.adcolony'),
		T('mintegral', 'Mintegral', 'Advertising', 'com.mbridge', 'com.mintegral'), T('pangle', 'Pangle / TikTok Ads', 'Advertising', 'com.bytedance.sdk.openadsdk', 'com.pangle'),
		T('startapp', 'Start.io', 'Advertising', 'com.startapp'), T('fyber', 'Fyber', 'Advertising', 'com.fyber'),
		T('smaato', 'Smaato', 'Advertising', 'com.smaato'), T('criteo', 'Criteo', 'Advertising', 'com.criteo'),
		T('yandex-ads', 'Yandex Mobile Ads', 'Advertising', 'com.yandex.mobile.ads'), T('mytarget', 'myTarget', 'Advertising', 'com.my.target'),
		T('amazon-ads', 'Amazon Ads', 'Advertising', 'com.amazon.device.ads'), T('pubmatic', 'PubMatic', 'Advertising', 'com.pubmatic'),
		// Push / engagement
		T('fcm', 'Firebase Cloud Messaging', 'Push / engagement', 'com.google.firebase.messaging'), T('onesignal', 'OneSignal', 'Push / engagement', 'com.onesignal'),
		T('braze', 'Braze', 'Push / engagement', 'com.braze', 'com.appboy'), T('clevertap', 'CleverTap', 'Push / engagement', 'com.clevertap'),
		T('airship', 'Airship', 'Push / engagement', 'com.urbanairship'), T('leanplum', 'Leanplum', 'Push / engagement', 'com.leanplum'),
		T('moengage', 'MoEngage', 'Push / engagement', 'com.moengage'), T('webengage', 'WebEngage', 'Push / engagement', 'com.webengage'),
		T('iterable', 'Iterable', 'Push / engagement', 'com.iterable'), T('intercom', 'Intercom', 'Push / engagement', 'io.intercom'),
		T('jpush', 'JPush / Jiguang', 'Push / engagement', 'cn.jpush', 'cn.jiguang'), T('getui', 'Getui', 'Push / engagement', 'com.igexin'),
		T('pushwoosh', 'Pushwoosh', 'Push / engagement', 'com.pushwoosh'), T('hms', 'Huawei Mobile Services', 'Push / engagement', 'com.huawei.hms'),
		T('xiaomi-push', 'Xiaomi Push', 'Push / engagement', 'com.xiaomi.push'),
		// Payments
		T('stripe', 'Stripe', 'Payments', 'com.stripe'), T('paypal', 'PayPal', 'Payments', 'com.paypal'),
		T('braintree', 'Braintree', 'Payments', 'com.braintreepayments'), T('razorpay', 'Razorpay', 'Payments', 'com.razorpay'),
		T('adyen', 'Adyen', 'Payments', 'com.adyen'), T('square', 'Square', 'Payments', 'com.squareup.sdk', 'com.squareup.cardreader'),
		T('play-billing', 'Google Play Billing', 'Payments', 'com.android.billingclient'), T('gpay', 'Google Pay / Wallet', 'Payments', 'com.google.android.gms.wallet'),
		T('revenuecat', 'RevenueCat', 'Payments', 'com.revenuecat'),
		// Social / login
		T('fb-sdk', 'Facebook SDK', 'Social / login', 'com.facebook.appevents', 'com.facebook.login', 'com.facebook.share', 'com.facebook.internal'),
		T('wechat', 'WeChat SDK', 'Social / login', 'com.tencent.mm.opensdk'), T('line', 'LINE SDK', 'Social / login', 'com.linecorp.linesdk'),
		T('kakao', 'Kakao SDK', 'Social / login', 'com.kakao.sdk'), T('twitter', 'Twitter SDK', 'Social / login', 'com.twitter.sdk'),
		// Crypto / P2P / privacy
		T('tor', 'Tor / NetCipher', 'Crypto / P2P / privacy', 'org.torproject', 'info.guardianproject.netcipher'),
		T('webrtc', 'WebRTC', 'Crypto / P2P / privacy', 'org.webrtc'),
		T('bitcoinj', 'bitcoinj (Bitcoin)', 'Crypto / P2P / privacy', 'org.bitcoinj'), T('acinq', 'ACINQ (Lightning / Phoenix)', 'Crypto / P2P / privacy', 'fr.acinq'),
		T('ldk', 'LDK (Lightning)', 'Crypto / P2P / privacy', 'org.lightningdevkit'), T('breez', 'Breez SDK (Lightning)', 'Crypto / P2P / privacy', 'breez_sdk', 'com.breez'),
		T('web3j', 'web3j (Ethereum)', 'Crypto / P2P / privacy', 'org.web3j'), T('trustwallet', 'Trust Wallet Core', 'Crypto / P2P / privacy', 'wallet.core.jni', 'com.trustwallet'),
		T('solana', 'Solana SDK', 'Crypto / P2P / privacy', 'com.solana', 'com.solanamobile'), T('walletconnect', 'WalletConnect', 'Crypto / P2P / privacy', 'com.walletconnect'),
		T('rust-nostr', 'Nostr (rust-nostr)', 'Crypto / P2P / privacy', 'rust.nostr'), T('quartz', 'Nostr (Quartz / Amethyst)', 'Crypto / P2P / privacy', 'com.vitorpamplona.quartz')
	];
	const TRACKER_PREFIX = new Map();
	TRACKERS.forEach(t => t.prefixes.forEach(p => TRACKER_PREFIX.set(p, t)));
	const TRACKER_MAX_DEPTH = Math.max(...[...TRACKER_PREFIX.keys()].map(p => p.split('.').length));

	// Reads class-descriptor packages from the DEX type table (no full string scan needed).
	function extractDexPackages(arrayBuffer) {
		const buf = ArrayBuffer.isView(arrayBuffer) ? arrayBuffer.buffer.slice(arrayBuffer.byteOffset, arrayBuffer.byteOffset + arrayBuffer.byteLength) : arrayBuffer;
		const b = new Uint8Array(buf);
		if (b.length < 0x70 || b[0] !== 0x64 || b[1] !== 0x65 || b[2] !== 0x78 || b[3] !== 0x0a) return null;
		const dv = new DataView(buf);
		const strN = dv.getUint32(0x38, true), strOff = dv.getUint32(0x3c, true), typeN = dv.getUint32(0x40, true), typeOff = dv.getUint32(0x44, true);
		if (strOff + strN * 4 > b.length || typeOff + typeN * 4 > b.length) return null;
		const pk = new Set();
		for (let t = 0; t < typeN; t++) {
			const sIdx = dv.getUint32(typeOff + t * 4, true);
			if (sIdx >= strN) continue;
			let p = dv.getUint32(strOff + sIdx * 4, true);
			if (p >= b.length) continue;
			while (p < b.length && (b[p] & 0x80)) p++;                       // skip ULEB128 utf16 length
			p++;
			if (b[p] !== 0x4c) continue;                                      // 'L'
			let q = p + 1, s = '';
			while (q < b.length && b[q] !== 0 && q - p < 300) s += String.fromCharCode(b[q++]);
			if (s.charCodeAt(s.length - 1) !== 0x3b) continue;                // ';'
			const i = s.lastIndexOf('/');
			if (i > 0) pk.add(s.slice(0, i).replace(/\//g, '.'));
		}
		return pk;
	}

	function matchTrackers(packages) {
		const hits = new Map();
		for (const pkg of packages) {
			const seg = pkg.split('.');
			for (let d = 1; d <= Math.min(seg.length, TRACKER_MAX_DEPTH); d++) {
				const t = TRACKER_PREFIX.get(seg.slice(0, d).join('.'));
				if (t) { hits.set(t.id, (hits.get(t.id) || 0) + 1); break; }
			}
		}
		return [...hits.entries()].map(([id, n]) => { const t = TRACKERS.find(x => x.id === id); return { name: t.name, cat: t.cat, classes: n }; })
			.sort((a, b) => a.cat.localeCompare(b.cat) || a.name.localeCompare(b.name));
	}

	function auditCollectDex(buffer) {
		const pk = extractDexPackages(buffer);
		if (!pk) return;
		const au = ensure();
		au.empty = false;
		pk.forEach(p => au._packages.add(p));
	}

	// =====================================================================
	// 5. Native libraries, frameworks, packers
	// =====================================================================
	const FRAMEWORKS = [
		{ name: 'Flutter', test: /(^|\/)libflutter\.so$/i, note: 'Dart code is AOT-compiled into libapp.so; URLs and logic are in the native lib, not classes.dex.' },
		{ name: 'React Native', test: /(libreactnativejni|libhermes|libjsc)\.so$|(^|\/)index\.android\.bundle$/i, note: 'App logic lives in a JavaScript / Hermes bytecode bundle (assets/index.android.bundle).' },
		{ name: 'Unity', test: /(^|\/)(libunity|libil2cpp)\.so$|Assembly-CSharp\.dll$/i, note: 'Game logic is in IL2CPP (libil2cpp.so + global-metadata.dat) or Mono assemblies.' },
		{ name: 'Xamarin / .NET MAUI', test: /(libmonodroid|libmonosgen-2\.0|libxamarin-app)\.so$|(^|\/)assemblies\/[^/]+\.dll$/i, note: 'App logic is in managed .NET assemblies (assemblies/*.dll), not classes.dex.' },
		{ name: 'Cordova / Capacitor / Ionic', test: /^assets\/(www|public)\/(index\.html|cordova\.js)$/i, note: 'App logic is a web app in assets/www; endpoints live in JavaScript files.' },
		{ name: 'Godot', test: /libgodot_android\.so$/i, note: 'Game logic is in a .pck / GDScript bundle.' },
		{ name: 'Cocos2d', test: /libcocos2d\w*\.so$/i, note: 'Game logic is in bundled JS / Lua / native code.' },
		{ name: 'NativeScript', test: /libNativeScript\.so$/i, note: 'App logic is bundled JavaScript.' }
	];
	const PACKERS = [
		{ name: 'Qihoo 360 Jiagu', test: /libjiagu[\w-]*\.so$/i },
		{ name: 'Tencent Legu / Protect', test: /(libshella|libshellx|libtosprotection)[\w.-]*\.so$/i },
		{ name: 'Bangcle / SecNeo', test: /(libDexHelper[\w-]*|libsecexe|libsecmain|libegis)\.so$/i },
		{ name: 'Ijiami', test: /(libexec|libexecmain)\.so$/i },
		{ name: 'Baidu Protect', test: /libbaiduprotect\.so$/i },
		{ name: 'NetEase Yidun', test: /libnesec\.so$/i },
		{ name: 'DexProtector', test: /^assets\/dp\.(arm|x86)[\w.-]*\.dat$/i },
		{ name: 'nProtect AppGuard', test: /libAppGuard[\w-]*\.so$/i },
		{ name: 'APKProtect', test: /libapkprotect\.so$/i }
	];
	const SO_INDICATORS = [
		['ptrace (anti-debug / injection primitive)', /\bptrace\b/], ['/system/bin/sh (shell exec)', /\/system\/bin\/sh\b/],
		['su binary paths (root check or abuse)', /\/(?:system\/(?:x?bin)|sbin|su\/bin)\/su\b/], ['Magisk', /\bmagisk\b/i],
		['Frida (hook detection)', /\bfrida(?:-server|-agent|-gadget)?\b/i], ['Xposed / LSPosed', /\b(?:xposed|lsposed)\b/i],
		['Cydia Substrate', /\bsubstrate\b/i], ['LD_PRELOAD', /\bLD_PRELOAD\b/], ['/proc/self/maps|mem (memory introspection)', /\/proc\/self\/(?:maps|mem)\b/]
	];

	async function auditNativeLibs(zip, entries, label) {
		const au = ensure(), nat = au.native;
		const libs = entries.filter(e => /^lib\/[^/]+\/[^/]+\.so$/i.test(e));
		libs.forEach(e => {
			const [, abi, file] = e.match(/^lib\/([^/]+)\/([^/]+)$/i);
			if (!nat.abis.includes(abi)) nat.abis.push(abi);
			if (nat.libs.length < 400 && !nat.libs.some(l => l.abi === abi && l.name === file)) nat.libs.push({ abi, name: file });
		});
		for (const e of entries) {
			for (const f of FRAMEWORKS) if (f.test.test(e) && !nat.frameworks.some(x => x.name === f.name)) nat.frameworks.push({ name: f.name, note: f.note, evidence: e.split('/').pop() });
			for (const p of PACKERS) if (p.test.test(e) && !nat.packers.some(x => x.name === p.name)) nat.packers.push({ name: p.name, evidence: e.split('/').pop() });
		}
		if (libs.length || nat.frameworks.length || nat.packers.length) au.empty = false;

		// scan the primary ABI only (arm64 preferred) — same code, avoids 3-4x duplicate work
		const pref = ['arm64-v8a', 'armeabi-v7a', 'x86_64', 'x86'].find(a => libs.some(l => l.startsWith(`lib/${a}/`)));
		const targets = libs.filter(l => pref && l.startsWith(`lib/${pref}/`) && !SKIP_SO.test(l.split('/').pop())).slice(0, MAX_SO_COUNT);
		let total = 0;
		for (let i = 0; i < targets.length; i++) {
			const name = targets[i];
			try {
				if (typeof updateProgress === 'function') updateProgress('Scanning native libraries…', `${name.split('/').pop()} (${i + 1}/${targets.length})`, 90);
				const buf = await zip.file(name).async('arraybuffer');
				if (buf.byteLength > MAX_SO_BYTES || total + buf.byteLength > MAX_SO_TOTAL) continue;
				total += buf.byteLength;
				const lbl = (label ? label + ' → ' : '') + name;
				if (typeof state !== 'undefined' && state.scannedFiles) state.scannedFiles.push(lbl);
				if (typeof scanBinaryInChunks === 'function') await scanBinaryInChunks(buf, lbl, false);
				const hits = new Set();
				const td = new TextDecoder('latin1');
				const SLICE = 8 * 1024 * 1024;
				for (let off = 0; off < buf.byteLength; off += SLICE) {
					const text = td.decode(new Uint8Array(buf, off, Math.min(SLICE + 64, buf.byteLength - off)));
					for (const [label2, re] of SO_INDICATORS) if (!hits.has(label2) && re.test(text)) hits.add(label2);
				}
				if (hits.size) nat.indicators.push({ lib: name.split('/').pop(), hits: [...hits] });
			} catch (e) { console.warn('native scan failed', name, e); }
			await new Promise(r => setTimeout(r, 0));
		}
	}

	// =====================================================================
	// 6. Crypto / Nostr / Lightning / Bitcoin indicators
	// =====================================================================
	const B32 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
	function bech32Check(s) {
		s = s.toLowerCase();
		const pos = s.lastIndexOf('1');
		if (pos < 1 || pos + 7 > s.length) return false;
		const data = [];
		for (const ch of s.slice(pos + 1)) { const i = B32.indexOf(ch); if (i < 0) return false; data.push(i); }
		const hrp = s.slice(0, pos);
		const vals = [...hrp].map(c => c.charCodeAt(0) >> 5).concat([0], [...hrp].map(c => c.charCodeAt(0) & 31), data);
		const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
		let chk = 1;
		for (const v of vals) { const top = chk >>> 25; chk = ((chk & 0x1ffffff) << 5) ^ v; for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= GEN[i]; }
		return chk === 1 || chk === 0x2bc830a3;                                // bech32 / bech32m
	}
	const CRYPTO_RE = [
		['nsec', /\bnsec1[02-9ac-hj-np-z]{58}\b/g], ['npub', /\bnpub1[02-9ac-hj-np-z]{58}\b/g],
		['lnurl', /\blnurl1[02-9ac-hj-np-z]{20,1500}\b/gi], ['bolt11', /\bln(?:bc|tb)\d*[munp]?1[02-9ac-hj-np-z]{100,}\b/g],
		['bitcoin', /\bbc1[02-9ac-hj-np-z]{25,87}\b/g]
	];
	function auditScanText(text, source) {
		if (!text || text.length < 20 || !/(?:nsec1|npub1|lnurl1|ln(?:bc|tb)|bc1)/i.test(text)) return;
		const au = ensure();
		for (const [kind, re] of CRYPTO_RE) {
			re.lastIndex = 0;
			let m, n = 0;
			while ((m = re.exec(text)) && n++ < 25) {
				const v = m[0];
				if (!bech32Check(v)) continue;
				if (au.crypto.length >= 60 || au.crypto.some(c => c.kind === kind && c.full === v)) continue;
				au.empty = false;
				const shown = kind === 'nsec' ? v.slice(0, 8) + '…[redacted]' : v.length > 96 ? v.slice(0, 48) + '…' + v.slice(-12) : v;
				au.crypto.push({ kind, value: shown, full: kind === 'nsec' ? '' : v, source: S(source, 200) });
				if (kind === 'nsec' && typeof addSecretFinding === 'function') addSecretFinding('High', 'Nostr private key (nsec)', v, source);
			}
		}
	}

	// =====================================================================
	// Per-package driver (called from js.js analyzeStandardApkArchive) + hooks
	// =====================================================================
	async function auditAndroidPackage(zip, entries, label, rawBuf) {
		const au = ensure();
		try { await auditSigning(zip, entries, label, rawBuf); } catch (e) { console.warn('signing audit failed', e); }
		try {
			const mf = zip.file('AndroidManifest.xml');
			if (mf) auditManifestTree(parseAXMLTree(await mf.async('uint8array')), label);
		} catch (e) { console.warn('manifest audit failed', e); }
		try { if (!au.networkSecurity) await auditNetworkSecurity(zip, entries); } catch (e) { console.warn('NSC audit failed', e); }
		try { await auditNativeLibs(zip, entries, label); } catch (e) { console.warn('native audit failed', e); }
	}
	function auditStandaloneManifest(buffer) {
		try { auditManifestTree(parseAXMLTree(buffer), 'AndroidManifest.xml'); } catch (e) { console.warn(e); }
	}

	// =====================================================================
	// Findings
	// =====================================================================
	function buildFindings(au) {
		const F = [];
		const add = (sev, cat, title, detail) => F.push({ sev, cat, title, detail: S(detail || '', 400) });
		const sg = au.signing, m = au.manifest;
		const leaf = sg.certs.filter(c => c.leaf);
		const list = (arr, n = 6) => arr.slice(0, n).join(', ') + (arr.length > n ? ` … (+${arr.length - n})` : '');
		if (au.pkg && Array.isArray(au.pkg.findings)) au.pkg.findings.forEach(f => F.push({ sev: f.sev, cat: f.cat || 'Package', title: f.title, detail: f.detail || '', evidence: f.evidence || [] }));
		if (au.doc && Array.isArray(au.doc.findings)) au.doc.findings.forEach(f => F.push({ sev: f.sev, cat: f.cat || 'Document', title: f.title, detail: f.detail || '', evidence: f.evidence || [] }));
		if (au.gguf && Array.isArray(au.gguf.findings)) au.gguf.findings.forEach(f => F.push({ sev: f.sev, cat: f.cat || 'Model', title: f.title, detail: f.detail || '', evidence: f.evidence || [] }));
		if (au.pe && Array.isArray(au.pe.findings)) au.pe.findings.forEach(f => F.push({ sev: f.sev, cat: f.cat || 'Binary', title: f.title, detail: f.detail || '', evidence: f.evidence || [] }));
		if (au.file && Array.isArray(au.file.findings)) au.file.findings.forEach(f => F.push({ sev: f.sev, cat: f.cat || 'Other', title: f.title, detail: f.detail || '', evidence: f.evidence || [] }));

		// --- signing
		if (sg.apksChecked > 0 && sg.apksSigned === 0) add('High', 'Signing', 'Package is not signed', 'No META-INF signature files and no APK Signing Block were found. Android will refuse to install it.');
		for (const c of leaf) {
			if (c.debug) add('High', 'Signing', 'Signed with the Android debug certificate', `Subject: ${c.subject}. Debug-signed builds are not release builds; they should never be distributed as the official app.`);
			if (c.placeholder) add('Medium', 'Signing', 'Signing certificate has a placeholder identity', `Subject: ${c.subject}. Default keytool values (CN=Unknown …) give no information about the author.`);
			if (/^RSA$/.test(c.keyAlg) && c.keyBits && c.keyBits < 2048) add('Medium', 'Signing', `Weak RSA signing key (${c.keyBits} bits)`, 'Keys under 2048 bits are considered breakable.');
			if (/^MD5/i.test(c.sigAlg)) add('High', 'Signing', 'Certificate uses an MD5 signature algorithm', c.sigAlg);
			else if (/^SHA1/i.test(c.sigAlg)) add('Medium', 'Signing', 'Certificate uses a SHA-1 signature algorithm', c.sigAlg);
			if (c.expired) add('Low', 'Signing', 'Signing certificate has expired', `Expired ${c.notAfter}. Android does not enforce this for installed APKs, but Google Play requires validity beyond 2033.`);
			if (c.notYetValid) add('Low', 'Signing', 'Signing certificate is not yet valid', `Valid from ${c.notBefore}.`);
		}
		if (sg.apksSigned > 0 && sg.schemes.includes('v1') && !sg.schemes.some(s => s !== 'v1')) {
			add('Medium', 'Signing', 'Only the legacy v1 (JAR) signature scheme is present', 'v1-only APKs can be modified without breaking the signature on Android 5.0–8.0 (Janus, CVE-2017-13156). Modern builds also carry v2/v3.');
		}
		const bySch = {};
		sg.certs.filter(c => c.leaf).forEach(c => c.schemes.forEach(s => { (bySch[s] = bySch[s] || new Set()).add(c.sha256); }));
		const schKeys = Object.keys(bySch);
		if (schKeys.length > 1) {
			const ref = [...bySch[schKeys[0]]].sort().join();
			if (schKeys.some(k => [...bySch[k]].sort().join() !== ref)) {
				add(sg.lineage ? 'Info' : 'High', 'Signing', sg.lineage ? 'Signing key rotation detected' : 'Signature schemes disagree on the signing certificate',
					sg.lineage ? 'The v3 signature carries a proof-of-rotation lineage, so v1/v2 and v3 may legitimately use different certificates.' : `Different certificates were found under ${schKeys.join(' / ')}. This is a sign of re-signing or tampering.`);
			}
		}
		const apkLeafs = sg.perApk.map(a => a.leafs.map(l => l.sha256).sort().join()).filter(Boolean);
		if (new Set(apkLeafs).size > 1 && !sg.lineage) add('High', 'Signing', 'Split APKs are signed by different certificates', 'All parts of a split package must share one signer; Android will refuse to install a mix.');
		if (leaf.length && !leaf.some(c => c.debug)) add('Info', 'Signing', `Signing certificate SHA-256 ${colon(leaf[0].sha256).slice(0, 23)}…`, `Schemes: ${sg.schemes.join(', ') || 'none'}. Compare this fingerprint across versions to confirm the same developer signed an update.`);

		// --- manifest
		if (m) {
			if (m.debuggable === true) add('High', 'Manifest', 'android:debuggable="true"', 'Anyone with adb (or a malicious app via run-as on some builds) can attach a debugger and read app memory and private storage.');
			if (m.testOnly === true) add('Medium', 'Manifest', 'android:testOnly="true"', 'Test-only builds cannot be installed from a store and often contain debug behaviour.');
			if (m.allowBackup === true) add('Medium', 'Manifest', 'android:allowBackup="true"', 'App data can be extracted with adb backup on devices that allow it.');
			else if (m.allowBackup === undefined) add('Low', 'Manifest', 'allowBackup not set (defaults to enabled)', 'Set android:allowBackup="false" or provide data-extraction rules if the app stores sensitive data.');
			if (m.usesCleartextTraffic === true) add('Medium', 'Network', 'usesCleartextTraffic="true"', 'The app opts into plain http:// traffic globally.');
			if (m.targetSdk != null && m.targetSdk < 24) add('Medium', 'Manifest', `Targets an old SDK (${m.targetSdk})`, 'Apps targeting SDK < 24 trust user-installed CAs by default (MITM-able) and allow cleartext traffic.');
			else if (m.targetSdk != null && m.targetSdk < 28) add('Low', 'Manifest', `Targets an old SDK (${m.targetSdk})`, 'Apps targeting SDK < 28 allow cleartext http:// traffic by default.');
		}
		const exp = au.components.filter(c => c.exported === true && !c.guarded && !c.launcher);
		const group = (type) => exp.filter(c => c.type === type);
		const shortN = (c) => c.name.replace(/^.*\./, '');
		const prov = group('provider'), svc = group('service'), rcv = group('receiver'), act = group('activity').concat(group('activity-alias'));
		if (prov.length) add('High', 'Components', `${prov.length} exported content provider${prov.length > 1 ? 's' : ''} without a permission`, `Other apps can query them: ${list(prov.map(shortN))}.`);
		if (svc.length) add('Medium', 'Components', `${svc.length} exported service${svc.length > 1 ? 's' : ''} without a permission`, `Other apps can bind to or start them: ${list(svc.map(shortN))}.`);
		if (rcv.length) add('Medium', 'Components', `${rcv.length} exported broadcast receiver${rcv.length > 1 ? 's' : ''} without a permission`, `Other apps can send them intents: ${list(rcv.map(shortN))}.`);
		if (act.length) add('Low', 'Components', `${act.length} exported activit${act.length > 1 ? 'ies' : 'y'} (besides the launcher)`, `Reachable from any app: ${list(act.map(shortN))}.`);
		if (au.components.some(c => c.exported === null)) add('Info', 'Components', 'Some android:exported values are resource references', 'They cannot be resolved without resources.arsc and were not counted.');
		const grant = au.components.filter(c => c.type === 'provider' && c.exported === true && c.grantUriPermissions);
		if (grant.length) add('Medium', 'Components', 'Exported provider with grantUriPermissions="true"', list(grant.map(c => c.name)));

		// --- deep links
		const custom = au.deepLinks.filter(d => d.kind === 'custom-scheme');
		const oauth = custom.filter(d => d.oauth);
		const web = au.deepLinks.filter(d => d.kind === 'web-link');
		if (oauth.length) add('Medium', 'Deep links', `${oauth.length} OAuth-style redirect on a custom URL scheme`, `Any installed app can register the same scheme and intercept the callback/token: ${list(oauth.map(d => d.url), 4)}.`);
		if (custom.length - oauth.length > 0) add('Low', 'Deep links', `${custom.length - oauth.length} custom URL scheme${custom.length - oauth.length > 1 ? 's' : ''}`, `Custom schemes are not unique to one app: ${list(custom.filter(d => !d.oauth).map(d => d.url), 4)}.`);
		if (web.length) add('Low', 'Deep links', `${web.length} web link${web.length > 1 ? 's' : ''} without autoVerify`, 'Without verified App Links the system may show a chooser; another app can claim the same host.');

		// --- network security config
		const nsc = au.networkSecurity;
		if (nsc) {
			if (nsc.base && nsc.base.cleartext === true) add('High', 'Network', 'Cleartext (http://) allowed for all domains', `${nsc.path}: <base-config cleartextTrafficPermitted="true">.`);
			if (nsc.base && nsc.base.anchors.includes('user')) add('High', 'Network', 'Trusts user-installed CA certificates', 'A user (or malware) can install a CA and intercept TLS traffic of this app.');
			const clearDomains = nsc.domains.filter(d => d.cleartext === true).flatMap(d => d.domains.map(x => x.name));
			if (clearDomains.length) add('Medium', 'Network', `Cleartext allowed for ${clearDomains.length} domain${clearDomains.length > 1 ? 's' : ''}`, list(clearDomains));
			const userDomains = nsc.domains.filter(d => d.anchors.includes('user')).flatMap(d => d.domains.map(x => x.name));
			if (userDomains.length) add('Medium', 'Network', 'User CA trusted for specific domains', list(userDomains));
			if (nsc.debugUserCA) add('Info', 'Network', 'debug-overrides trusts user CAs', 'Only applies to debuggable builds.');
			const pinned = nsc.domains.filter(d => d.pins.length);
			if (pinned.length) add('Info', 'Network', `Certificate pinning configured for ${pinned.flatMap(d => d.domains).length} domain(s)`, `${pinned.reduce((n, d) => n + d.pins.length, 0)} pin(s).`);
			const expired = pinned.filter(d => d.pinExpiration && Date.parse(d.pinExpiration) < Date.now());
			if (expired.length) add('Low', 'Network', 'Pin-set expiration date has passed', 'Expired pin-sets are ignored, so pinning is no longer enforced.');
		} else if (m && m.networkSecurityConfig) {
			add('Info', 'Network', 'A network security config is referenced but was not found', `${m.networkSecurityConfig} could not be located (resource names may be obfuscated).`);
		}

		// --- native / packers
		for (const p of au.native.packers) add('Medium', 'Native', `Commercial packer / protector: ${p.name}`, `Evidence: ${p.evidence}. The real code is usually encrypted or loaded at runtime, so static results understate what the app does.`);
		for (const f of au.native.frameworks) add('Info', 'Native', `Built with ${f.name}`, f.note);
		for (const i of au.native.indicators) add('Low', 'Native', `${i.lib}: ${i.hits.length} sensitive string${i.hits.length > 1 ? 's' : ''}`, i.hits.join('; '));

		// --- trackers
		if (au.trackers.length) {
			const by = {}; au.trackers.forEach(t => { by[t.cat] = (by[t.cat] || 0) + 1; });
			add('Info', 'Trackers', `${au.trackers.length} tracker / SDK package${au.trackers.length > 1 ? 's' : ''} detected`, Object.entries(by).map(([k, v]) => `${k}: ${v}`).join(' · '));
		}

		// --- crypto
		const k = (x) => au.crypto.filter(c => c.kind === x);
		if (k('nsec').length) add('High', 'Crypto', `${k('nsec').length} Nostr private key${k('nsec').length > 1 ? 's' : ''} (nsec) embedded`, 'A private key shipped inside an app is public. Treat the key as compromised.');
		if (k('npub').length) add('Info', 'Crypto', `${k('npub').length} embedded Nostr public key${k('npub').length > 1 ? 's' : ''} (npub)`, k('npub').slice(0, 2).map(c => c.value.slice(0, 20) + '…').join(', '));
		const ln = k('lnurl').length + k('bolt11').length;
		if (ln) add('Info', 'Crypto', `${ln} embedded Lightning identifier${ln > 1 ? 's' : ''} (LNURL / BOLT11)`, 'Hard-coded payment destinations or invoices.');
		if (k('bitcoin').length) add('Info', 'Crypto', `${k('bitcoin').length} embedded Bitcoin address${k('bitcoin').length > 1 ? 'es' : ''} (bc1…)`, k('bitcoin').slice(0, 2).map(c => c.value).join(', '));

		const order = { High: 0, Medium: 1, Low: 2, Info: 3 };
		return F.sort((a, b) => order[a.sev] - order[b.sev]).slice(0, MAX_FINDINGS);
	}

	function finalizeAudit() {
		if (typeof state === 'undefined') return;
		const au = ensure();
		// Replace the string-pool guess with the real <uses-permission> list (keeps the existing risk classification).
		if (!au.fromReport && au.manifest && typeof addPermission === 'function' && state._permMap) {
			const old = new Map(state.permissions.map(p => [p.name, p]));
			state.permissions = []; state._permMap = new Map();
			for (const name of au._requested) {
				const prev = old.get(name);
				if (prev) { state.permissions.push(prev); state._permMap.set(name, prev); }
				else addPermission(name, name.startsWith('android.permission.') ? 'Android System Permission' : 'Custom App Permission', 'Declared in AndroidManifest.xml', 'AndroidManifest.xml');
			}
		}
		if (!au.fromReport) {
			au.trackers = matchTrackers(au._packages);
			if (au.trackers.length) au.empty = false;
			au.findings = buildFindings(au);
			au.components.sort((a, b) => (b.exported === true) - (a.exported === true) || a.type.localeCompare(b.type) || a.name.localeCompare(b.name));
		}
		const badge = document.getElementById('badge-audit');
		if (badge) {
			const n = au.findings.filter(f => f.sev !== 'Info').length;
			badge.textContent = n;
			badge.className = 'px-2 py-0.5 text-xs rounded-full ' + (au.findings.some(f => f.sev === 'High') ? 'bg-rose-500/20 text-rose-300' : n ? 'bg-amber-500/20 text-amber-300' : 'bg-cyan-500/20 text-cyan-300');
		}
	}

	// =====================================================================
	// UI
	// =====================================================================
	const esc = (s) => (typeof escapeHtml === 'function' ? escapeHtml(String(s)) : String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])));
	const SEV = {
		High: 'bg-rose-500/15 text-rose-300 border-rose-500/40', Medium: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
		Low: 'bg-sky-500/15 text-sky-300 border-sky-500/40', Info: 'bg-slate-700/40 text-slate-300 border-slate-600'
	};
	const pill = (sev) => `<span class="shrink-0 px-2 py-0.5 rounded-md border text-[11px] font-semibold ${SEV[sev] || SEV.Info}">${esc(sev)}</span>`;
	const chip = (t, cls = 'bg-slate-800 text-slate-300 border-slate-700') => `<span class="px-2 py-0.5 rounded-md border text-xs ${cls}">${esc(t)}</span>`;
	const card = (title, body, right = '') => `<section class="bg-slate-900 border border-slate-800 rounded-xl shadow overflow-hidden"><header class="px-4 py-3 border-b border-slate-800 flex items-center justify-between gap-3"><h3 class="text-sm font-semibold text-white">${esc(title)}</h3><span class="text-xs text-slate-400">${right}</span></header><div class="p-4">${body}</div></section>`;
	const copyBtn = (v) => `<button type="button" data-copy="${esc(v)}" class="audit-copy ml-2 text-xs text-slate-400 hover:text-cyan-400">Copy</button>`;
	const fmtDate = (iso) => (iso ? iso.slice(0, 10) : '—');

	function renderAuditTab() {
		const panel = document.getElementById('panel-audit');
		if (!panel) return;
		const au = state.audit;
		const q = (state.searchQuery || '').toLowerCase();
		const match = (...parts) => !q || parts.join(' ').toLowerCase().includes(q);
		const label = document.getElementById('visibleCountLabel');

		if (!au || au.empty) {
			panel.innerHTML = card('Security audit', `<p class="text-sm text-slate-400 py-6 text-center">No audit data for this file type. The audit covers Android packages (.apk / .xapk / .apks: signing certificate, manifest, network security config, SDKs, native libraries) npm / PyPI packages (.tgz, .whl, sdist), Office documents, GGUF language models, and Windows executables.</p>`);
			if (label) label.textContent = '0 findings';
			return;
		}
		const parts = [];

		// findings
		const fs = au.findings.filter(f => match(f.sev, f.cat, f.title, f.detail));
		parts.push(card('Findings', fs.length ? `<ul class="space-y-2">${fs.map(f => `<li class="flex gap-3 items-start">${pill(f.sev)}<div class="min-w-0"><div class="text-sm text-slate-100"><span class="text-slate-500 text-xs mr-2">${esc(f.cat)}</span>${esc(f.title)}</div>${f.detail ? `<div class="text-xs text-slate-400 mt-0.5 break-words">${esc(f.detail)}</div>` : ''}${(f.evidence || []).slice(0, 3).map(e => `<div class="text-[11px] font-mono text-slate-500 mt-0.5 break-all"><span class="text-slate-400">${esc(e.source)}${e.path ? ' · ' + esc(e.path) : ''}</span> ${e.value ? esc(e.value) : ''}</div>`).join('')}</div></li>`).join('')}</ul>` : '<p class="text-sm text-slate-500">No findings.</p>', `${fs.length} of ${au.findings.length}`));

		// package (npm / PyPI)
		if (au.pkg && window.ByteSiftPkg) parts.push(window.ByteSiftPkg.renderCard(au.pkg, { esc, card, chip, SEV }));
		if (au.doc && window.ByteSiftDoc) parts.push(window.ByteSiftDoc.renderCard(au.doc, { esc, card, chip, SEV }));
		if (au.gguf && window.ByteSiftGguf) parts.push(window.ByteSiftGguf.renderCard(au.gguf, { esc, card, chip, SEV }));
		if (au.pe && window.ByteSiftPe) parts.push(window.ByteSiftPe.renderCard(au.pe, { esc, card, chip, SEV }));
		if (au.file && window.ByteSiftFormats) parts.push(window.ByteSiftFormats.renderCard(au.file, { esc, card, chip, SEV }));

		// signing
		const sg = au.signing;
		if (sg.certs.length || sg.apksChecked) {
			const schemes = ['v1', 'v2', 'v3', 'v3.1'].map(s => chip(s, sg.schemes.includes(s) ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30' : 'bg-slate-900 text-slate-600 border-slate-800')).join(' ');
			const certs = sg.certs.filter(c => match(c.subject, c.issuer, c.sha256, c.sha1)).map(c => `
				<div class="rounded-lg border ${c.debug ? 'border-rose-500/40' : 'border-slate-800'} bg-slate-950/60 p-3 space-y-1 text-xs">
					<div class="flex flex-wrap items-center gap-2"><span class="font-semibold text-slate-100">${esc(c.leaf ? 'Signer certificate' : 'Chain certificate')}</span>${c.debug ? chip('debug certificate', SEV.High) : ''}${c.selfSigned ? chip('self-signed') : ''}${c.expired ? chip('expired', SEV.Low) : ''}${(c.schemes || []).map(s => chip(s)).join('')}</div>
					<div><span class="text-slate-500 w-20 inline-block">Subject</span><span class="text-slate-200 font-mono break-all">${esc(c.subject)}</span></div>
					<div><span class="text-slate-500 w-20 inline-block">Issuer</span><span class="text-slate-200 font-mono break-all">${esc(c.issuer)}</span></div>
					<div><span class="text-slate-500 w-20 inline-block">Valid</span><span class="text-slate-200 font-mono">${esc(fmtDate(c.notBefore))} → ${esc(fmtDate(c.notAfter))}</span></div>
					<div><span class="text-slate-500 w-20 inline-block">Algorithm</span><span class="text-slate-200 font-mono">${esc(c.sigAlg)} · ${esc(c.keyAlg)}${c.keyBits ? ' ' + c.keyBits + ' bit' : ''}</span></div>
					<div><span class="text-slate-500 w-20 inline-block">SHA-256</span><span class="text-slate-200 font-mono break-all">${esc(colon(c.sha256))}</span>${copyBtn(colon(c.sha256))}</div>
					<div><span class="text-slate-500 w-20 inline-block">SHA-1</span><span class="text-slate-200 font-mono break-all">${esc(colon(c.sha1))}</span>${copyBtn(colon(c.sha1))}</div>
				</div>`).join('');
			parts.push(card('Signing certificate', `<div class="flex flex-wrap items-center gap-2 mb-3"><span class="text-xs text-slate-400">Signature schemes found:</span>${schemes}</div><div class="space-y-3">${certs || '<p class="text-sm text-slate-500">No certificate found.</p>'}</div><p class="mt-3 text-[11px] text-slate-500">Certificate identity is read from the package; the signature itself is not cryptographically verified in the browser.</p>`, `${sg.certs.filter(c => c.leaf).length} signer`));
		}

		// manifest
		const m = au.manifest;
		if (m) {
			const flag = (v, bad) => v === undefined ? chip('not set') : v === null ? chip('@resource') : chip(String(v), v === bad ? SEV.Medium : 'bg-slate-800 text-slate-300 border-slate-700');
			parts.push(card('Manifest flags', `<div class="grid sm:grid-cols-2 gap-x-6 gap-y-1.5 text-xs">
				<div><span class="text-slate-500 w-32 inline-block">Package</span><span class="font-mono text-slate-200">${esc(m.package || '—')}</span></div>
				<div><span class="text-slate-500 w-32 inline-block">Version</span><span class="font-mono text-slate-200">${esc(m.versionName || '—')} (${esc(m.versionCode ?? '—')})</span></div>
				<div><span class="text-slate-500 w-32 inline-block">minSdk / targetSdk</span><span class="font-mono text-slate-200">${esc(m.minSdk ?? '—')} / ${esc(m.targetSdk ?? '—')}</span></div>
				<div><span class="text-slate-500 w-32 inline-block">debuggable</span>${flag(m.debuggable, true)}</div>
				<div><span class="text-slate-500 w-32 inline-block">allowBackup</span>${flag(m.allowBackup, true)}</div>
				<div><span class="text-slate-500 w-32 inline-block">usesCleartextTraffic</span>${flag(m.usesCleartextTraffic, true)}</div>
				<div><span class="text-slate-500 w-32 inline-block">testOnly</span>${flag(m.testOnly, true)}</div>
			</div>`));
		}

		// components
		const comps = au.components.filter(c => c.exported === true || c.exported === null).filter(c => match(c.type, c.name, c.permission));
		if (au.components.length) {
			const counts = Object.entries(au.counts || {}).map(([k, v]) => `${v} ${k}`).join(' · ');
			const rows = comps.slice(0, 500).map(c => `<tr class="hover:bg-slate-800/40"><td class="py-2 px-3 text-xs text-slate-400">${esc(c.type)}</td><td class="py-2 px-3 font-mono text-xs text-slate-200 break-all">${esc(c.name)}</td><td class="py-2 px-3 text-xs">${c.exported === null ? chip('unknown', SEV.Info) : c.launcher ? chip('launcher', SEV.Info) : c.guarded ? chip('permission: ' + (c.permission || '').replace(/^.*\./, ''), 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30') : chip('no permission', c.type === 'provider' ? SEV.High : c.type === 'activity' || c.type === 'activity-alias' ? SEV.Low : SEV.Medium)}</td><td class="py-2 px-3 text-xs text-slate-500">${c.explicit === 'unset' ? 'implicit (intent-filter)' : 'explicit'}</td></tr>`).join('');
			parts.push(card('Exported components', comps.length ? `<div class="overflow-x-auto max-h-[420px]"><table class="w-full text-left"><thead class="text-[11px] uppercase text-slate-500"><tr><th class="py-2 px-3">Type</th><th class="py-2 px-3">Class</th><th class="py-2 px-3">Guard</th><th class="py-2 px-3">Exported</th></tr></thead><tbody class="divide-y divide-slate-800/60">${rows}</tbody></table></div>` : '<p class="text-sm text-slate-500">No exported components.</p>', esc(counts)));
		}

		// deep links
		const dl = au.deepLinks.filter(d => match(d.url, d.kind, d.component));
		if (au.deepLinks.length) {
			const kindChip = (d) => d.kind === 'app-link' ? chip('App Link (autoVerify)', 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30') : d.kind === 'web-link' ? chip('web link', SEV.Low) : chip(d.oauth ? 'custom scheme · OAuth-like' : 'custom scheme', d.oauth ? SEV.Medium : SEV.Low);
			parts.push(card('Deep links', dl.length ? `<div class="overflow-x-auto max-h-[360px]"><table class="w-full text-left"><tbody class="divide-y divide-slate-800/60">${dl.slice(0, 300).map(d => `<tr class="hover:bg-slate-800/40"><td class="py-2 px-3 font-mono text-xs text-slate-200 break-all">${esc(d.url)}</td><td class="py-2 px-3">${kindChip(d)}</td><td class="py-2 px-3 font-mono text-[11px] text-slate-500 break-all">${esc(d.component.replace(/^.*\./, ''))}</td></tr>`).join('')}</tbody></table></div>` : '<p class="text-sm text-slate-500">No matches.</p>', `${au.deepLinks.length} link${au.deepLinks.length === 1 ? '' : 's'}`));
		}

		// network security
		const nsc = au.networkSecurity;
		if (nsc || (m && m.networkSecurityConfig)) {
			let body;
			if (!nsc) body = `<p class="text-sm text-slate-400">Referenced as <code class="font-mono">${esc(m.networkSecurityConfig)}</code> but the XML could not be located.</p>`;
			else {
				const yn = (v) => v === undefined ? 'default' : v === null ? '@resource' : String(v);
				body = `<div class="text-xs space-y-1.5"><div><span class="text-slate-500 w-40 inline-block">File</span><span class="font-mono text-slate-200">${esc(nsc.path)}</span></div>
					<div><span class="text-slate-500 w-40 inline-block">base: cleartext</span>${chip(yn(nsc.base ? nsc.base.cleartext : undefined), nsc.base && nsc.base.cleartext === true ? SEV.High : undefined)}</div>
					<div><span class="text-slate-500 w-40 inline-block">base: trust anchors</span>${(nsc.base && nsc.base.anchors.length ? nsc.base.anchors : ['default (system)']).map(a => chip(a, a === 'user' ? SEV.High : undefined)).join(' ')}</div>
					<div><span class="text-slate-500 w-40 inline-block">debug-overrides user CA</span>${chip(String(nsc.debugUserCA))}</div></div>
					${nsc.domains.length ? `<div class="overflow-x-auto mt-3"><table class="w-full text-left text-xs"><thead class="text-[11px] uppercase text-slate-500"><tr><th class="py-2 px-3">Domains</th><th class="py-2 px-3">Cleartext</th><th class="py-2 px-3">Trust</th><th class="py-2 px-3">Pins</th></tr></thead><tbody class="divide-y divide-slate-800/60">${nsc.domains.map(d => `<tr><td class="py-2 px-3 font-mono text-slate-200 break-all">${esc(d.domains.map(x => x.name + (x.sub ? ' (+sub)' : '')).join(', ') || '—')}</td><td class="py-2 px-3">${chip(yn(d.cleartext), d.cleartext === true ? SEV.Medium : undefined)}</td><td class="py-2 px-3">${esc(d.anchors.join(', ') || 'default')}</td><td class="py-2 px-3 font-mono text-slate-400 break-all">${d.pins.length ? esc(d.pins.length + ' pin(s)' + (d.pinExpiration ? ', expires ' + d.pinExpiration : '')) : '—'}</td></tr>`).join('')}</tbody></table></div>` : ''}`;
			}
			parts.push(card('Network security config', body));
		}

		// trackers
		if (au.trackers.length || (!au.fromReport && au._packages && au._packages.size)) {
			const groups = {};
			au.trackers.filter(t => match(t.name, t.cat)).forEach(t => { (groups[t.cat] = groups[t.cat] || []).push(t); });
			const body = au.trackers.length ? Object.entries(groups).map(([cat, ts]) => `<div class="mb-3"><div class="text-xs text-slate-500 mb-1.5">${esc(cat)}</div><div class="flex flex-wrap gap-1.5">${ts.map(t => chip(t.name + (t.classes ? ` · ${t.classes}` : ''), cat === 'Advertising' ? SEV.Medium : cat === 'Analytics' || cat === 'Attribution' ? SEV.Low : undefined)).join('')}</div></div>`).join('') : '<p class="text-sm text-slate-500">No known tracker / SDK packages found.</p>';
			parts.push(card('Trackers & SDKs', body + '<p class="text-[11px] text-slate-500">Detected from package names in classes.dex. Code obfuscated by R8/ProGuard may hide SDKs.</p>', `${au.trackers.length} detected`));
		}

		// native
		const nat = au.native;
		if (nat.abis.length || nat.frameworks.length || nat.packers.length) {
			const body = `${nat.abis.length ? `<div class="mb-3 flex flex-wrap items-center gap-1.5"><span class="text-xs text-slate-500 mr-1">ABIs</span>${nat.abis.map(a => chip(a)).join('')}</div>` : ''}
				${nat.frameworks.map(f => `<div class="mb-2 text-xs"><span class="font-semibold text-slate-200">${esc(f.name)}</span> <span class="text-slate-400">— ${esc(f.note)}</span></div>`).join('')}
				${nat.packers.map(p => `<div class="mb-2 text-xs">${chip('packer', SEV.Medium)} <span class="font-semibold text-slate-200">${esc(p.name)}</span> <span class="text-slate-500 font-mono">${esc(p.evidence)}</span></div>`).join('')}
				${nat.indicators.map(i => `<div class="mb-2 text-xs"><span class="font-mono text-slate-300">${esc(i.lib)}</span> <span class="text-slate-400">— ${esc(i.hits.join('; '))}</span></div>`).join('')}
				${nat.libs.length ? `<details class="mt-2"><summary class="text-xs text-slate-400 cursor-pointer">${nat.libs.length} native librar${nat.libs.length === 1 ? 'y' : 'ies'}</summary><div class="mt-2 flex flex-wrap gap-1.5">${[...new Set(nat.libs.map(l => l.name))].slice(0, 200).map(n => chip(n)).join('')}</div></details>` : ''}`;
			parts.push(card('Native libraries & frameworks', body));
		}

		// crypto
		if (au.crypto.length) {
			parts.push(card('Nostr / Lightning / Bitcoin indicators', `<div class="overflow-x-auto"><table class="w-full text-left"><tbody class="divide-y divide-slate-800/60">${au.crypto.filter(c => match(c.kind, c.value)).map(c => `<tr><td class="py-2 px-3 text-xs">${chip(c.kind, c.kind === 'nsec' ? SEV.High : undefined)}</td><td class="py-2 px-3 font-mono text-xs text-slate-200 break-all">${esc(c.value)}</td><td class="py-2 px-3 font-mono text-[11px] text-slate-500 break-all">${esc(c.source)}</td></tr>`).join('')}</tbody></table></div>`, `${au.crypto.length}`));
		}

		panel.innerHTML = parts.join('');
		if (label) label.textContent = `${fs.length} finding${fs.length === 1 ? '' : 's'}`;
	}

	document.addEventListener('click', (e) => {
		const btn = e.target.closest && e.target.closest('.audit-copy');
		if (!btn) return;
		const v = btn.getAttribute('data-copy') || '';
		(navigator.clipboard ? navigator.clipboard.writeText(v) : Promise.reject()).then(() => { btn.textContent = 'Copied'; setTimeout(() => (btn.textContent = 'Copy'), 1500); })
			.catch(() => { if (typeof copyToClipboard === 'function') copyToClipboard(v, 'Copied.'); });
	});

	// =====================================================================
	// Published-report (Nostr) round trip
	// =====================================================================
	function buildAuditReport() {
		const au = state.audit;
		if (!au || au.empty) return null;
		const sg = au.signing;
		return {
			v: 1,
			signing: {
				schemes: sg.schemes.slice(0, 6), lineage: !!sg.lineage, signed: sg.apksSigned > 0, checked: sg.apksChecked,
				certs: sg.certs.slice(0, 8).map(c => ({ sha256: c.sha256, sha1: c.sha1, subject: S(c.subject, 300), issuer: S(c.issuer, 300), serial: S(c.serial, 80), notBefore: c.notBefore, notAfter: c.notAfter, sigAlg: c.sigAlg, keyAlg: c.keyAlg, keyBits: c.keyBits, selfSigned: !!c.selfSigned, debug: !!c.debug, placeholder: !!c.placeholder, leaf: !!c.leaf, schemes: (c.schemes || []).slice(0, 5) }))
			},
			manifest: au.manifest ? { package: au.manifest.package, versionName: au.manifest.versionName, versionCode: au.manifest.versionCode, minSdk: au.manifest.minSdk, targetSdk: au.manifest.targetSdk, debuggable: au.manifest.debuggable ?? null, allowBackup: au.manifest.allowBackup ?? null, usesCleartextTraffic: au.manifest.usesCleartextTraffic ?? null, testOnly: au.manifest.testOnly ?? null, networkSecurityConfig: au.manifest.networkSecurityConfig } : null,
			counts: au.counts,
			components: au.components.filter(c => c.exported !== false).slice(0, 200).map(c => ({ t: c.type, n: c.name, x: c.exported, g: c.guarded, p: S(c.permission, 120), l: c.launcher, e: c.explicit === 'unset' ? 0 : 1 })),
			deepLinks: au.deepLinks.slice(0, 100).map(d => ({ u: d.url, k: d.kind, c: d.component, o: d.oauth })),
			networkSecurity: au.networkSecurity,
			trackers: au.trackers.slice(0, 120),
			native: { abis: au.native.abis.slice(0, 8), frameworks: au.native.frameworks, packers: au.native.packers, indicators: au.native.indicators.slice(0, 20), libs: au.native.libs.slice(0, 120) },
			crypto: au.crypto.slice(0, 40).map(c => ({ kind: c.kind, value: c.value, source: c.source })),
			findings: au.findings.slice(0, MAX_FINDINGS).map(f => (f.evidence && f.evidence.length ? { ...f, evidence: f.evidence.slice(0, 3).map(e => ({ source: S(e.source, 160), path: S(e.path, 100), value: S(e.value, 160) })) } : { sev: f.sev, cat: f.cat, title: f.title, detail: f.detail })),
			pkg: (au.pkg && window.ByteSiftPkg) ? window.ByteSiftPkg.forReport(au.pkg) : undefined,
			doc: (au.doc && window.ByteSiftDoc) ? window.ByteSiftDoc.forReport(au.doc) : undefined,
			gguf: (au.gguf && window.ByteSiftGguf) ? window.ByteSiftGguf.forReport(au.gguf) : undefined,
			pe: (au.pe && window.ByteSiftPe) ? window.ByteSiftPe.forReport(au.pe) : undefined,
			file: (au.file && window.ByteSiftFormats) ? window.ByteSiftFormats.forReport(au.file) : undefined
		};
	}

	// Rebuilds a safe internal audit state from untrusted JSON (a report fetched from relays).
	function auditFromReport(r) {
		const au = newAuditState();
		if (!r || typeof r !== 'object') return au;
		au.fromReport = true;
		au.empty = false;
		const sev = (x) => (['High', 'Medium', 'Low', 'Info'].includes(x) ? x : 'Info');
		const sg = r.signing || {};
		au.signing = {
			schemes: A(sg.schemes, 6).map(x => S(x, 8)), lineage: !!sg.lineage, apksSigned: sg.signed ? 1 : 0, apksChecked: Number(sg.checked) || 0, perApk: [],
			certs: A(sg.certs, 8).filter(c => c && /^[0-9a-f]{64}$/.test(c.sha256 || '')).map(c => ({
				sha256: c.sha256, sha1: /^[0-9a-f]{40}$/.test(c.sha1 || '') ? c.sha1 : '0'.repeat(40), subject: S(c.subject, 300), issuer: S(c.issuer, 300), serial: S(c.serial, 80),
				notBefore: S(c.notBefore, 25), notAfter: S(c.notAfter, 25), sigAlg: S(c.sigAlg, 40), keyAlg: S(c.keyAlg, 30), keyBits: Number(c.keyBits) || 0,
				selfSigned: !!c.selfSigned, debug: !!c.debug, placeholder: !!c.placeholder, leaf: !!c.leaf, schemes: A(c.schemes, 5).map(x => S(x, 8)), sources: [],
				expired: !!c.notAfter && Date.parse(c.notAfter) < Date.now(), notYetValid: false
			}))
		};
		const m = r.manifest;
		if (m && typeof m === 'object') {
			const tri = (v) => (v === true ? true : v === false ? false : undefined);
			au.manifest = { package: S(m.package, 200), versionName: S(m.versionName, 80), versionCode: Number.isFinite(m.versionCode) ? m.versionCode : null, minSdk: Number.isFinite(m.minSdk) ? m.minSdk : null, targetSdk: Number.isFinite(m.targetSdk) ? m.targetSdk : null, debuggable: tri(m.debuggable), allowBackup: tri(m.allowBackup), usesCleartextTraffic: tri(m.usesCleartextTraffic), testOnly: tri(m.testOnly), networkSecurityConfig: S(m.networkSecurityConfig, 200) };
		}
		au.components = A(r.components, 200).filter(c => c && c.n).map(c => ({ type: S(c.t, 20), name: S(c.n, 300), exported: c.x === true ? true : c.x === null ? null : false, explicit: c.e ? true : 'unset', permission: S(c.p, 120), guarded: !!c.g, launcher: !!c.l, grantUriPermissions: false, authorities: '', hasFilter: !c.e }));
		au.counts = {};
		if (r.counts && typeof r.counts === 'object') Object.entries(r.counts).slice(0, 8).forEach(([k, v]) => { au.counts[S(k, 20)] = Number(v) || 0; });
		au.deepLinks = A(r.deepLinks, 100).filter(d => d && d.u).map(d => ({ url: S(d.u, 400), kind: ['app-link', 'web-link', 'custom-scheme'].includes(d.k) ? d.k : 'custom-scheme', component: S(d.c, 300), oauth: !!d.o }));
		const n = r.networkSecurity;
		if (n && typeof n === 'object') {
			const anchors = (a) => A(a, 8).map(x => S(x, 60));
			au.networkSecurity = {
				path: S(n.path, 200), debugUserCA: !!n.debugUserCA,
				base: n.base ? { cleartext: n.base.cleartext === true ? true : n.base.cleartext === false ? false : undefined, anchors: anchors(n.base.anchors) } : null,
				domains: A(n.domains, 100).map(d => ({ domains: A(d && d.domains, 50).map(x => ({ name: S(x && x.name, 255), sub: !!(x && x.sub) })), cleartext: d && d.cleartext === true ? true : d && d.cleartext === false ? false : undefined, anchors: anchors(d && d.anchors), pins: A(d && d.pins, 20).map(x => S(x, 80)), pinExpiration: S(d && d.pinExpiration, 30) }))
			};
		}
		au.trackers = A(r.trackers, 120).filter(t => t && t.name).map(t => ({ name: S(t.name, 80), cat: S(t.cat, 40), classes: Number(t.classes) || 0 }));
		const nt = r.native || {};
		au.native = {
			abis: A(nt.abis, 8).map(x => S(x, 20)), libs: A(nt.libs, 120).map(l => ({ abi: S(l && l.abi, 20), name: S(l && l.name, 100) })),
			frameworks: A(nt.frameworks, 10).map(f => ({ name: S(f && f.name, 60), note: S(f && f.note, 300), evidence: S(f && f.evidence, 100) })),
			packers: A(nt.packers, 10).map(p => ({ name: S(p && p.name, 60), evidence: S(p && p.evidence, 100) })),
			indicators: A(nt.indicators, 20).map(i => ({ lib: S(i && i.lib, 100), hits: A(i && i.hits, 10).map(x => S(x, 80)) }))
		};
		au.crypto = A(r.crypto, 40).filter(c => c && c.value).map(c => ({ kind: ['nsec', 'npub', 'lnurl', 'bolt11', 'bitcoin'].includes(c.kind) ? c.kind : 'npub', value: S(c.value, 200), full: '', source: S(c.source, 200) }));
		au.findings = A(r.findings, MAX_FINDINGS).filter(f => f && f.title).map(f => ({ sev: sev(f.sev), cat: S(f.cat, 30), title: S(f.title, 200), detail: S(f.detail, 400), evidence: A(f.evidence, 3).filter(e => e && typeof e === 'object').map(e => ({ source: S(e.source, 160), path: S(e.path, 100), value: S(e.value, 160) })) }));
		if (r.pkg && window.ByteSiftPkg) au.pkg = window.ByteSiftPkg.sanitize(r.pkg);
		if (r.doc && window.ByteSiftDoc) au.doc = window.ByteSiftDoc.sanitize(r.doc);
		if (r.gguf && window.ByteSiftGguf) au.gguf = window.ByteSiftGguf.sanitize(r.gguf);
		if (r.pe && window.ByteSiftPe) au.pe = window.ByteSiftPe.sanitize(r.pe);
		if (r.file && window.ByteSiftFormats) au.file = window.ByteSiftFormats.sanitize(r.file);
		return au;
	}

	// =====================================================================
	// Exports
	// =====================================================================
	window.newAuditState = newAuditState;
	window.auditAndroidPackage = auditAndroidPackage;
	window.auditStandaloneManifest = auditStandaloneManifest;
	window.auditCollectDex = auditCollectDex;
	window.auditScanText = auditScanText;
	window.finalizeAudit = finalizeAudit;
	window.renderAuditTab = renderAuditTab;
	window.buildAuditReport = buildAuditReport;
	window.ByteSiftAudit = {
		fromReport: auditFromReport, parseAXMLTree, parseApkSigningBlock, pkcs7Certs, describeCert, parseCertificate,
		extractDexPackages, matchTrackers, bech32Check, parseNetworkSecurityConfig, auditManifestTree, buildFindings,
		TRACKERS, ensure, newAuditState
	};
})();
