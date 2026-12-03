/*
 * ByteSift — analyzers: PDF, RTF, CSV, JSON / JSONL, SQLite, Parquet, certificates / keys / signatures (PEM, DER, PFX, PGP).
 * Registered into window.ByteSiftFormats (fmt-core.js). Observations, not verdicts.
 */
(function () {
	'use strict';
	const F = window.ByteSiftFormats; if (!F) return;
	const { S, A, hex, clip, human, ev, mk, latin1, td, inflate, entropy, indexOfBytes, secretScan, feedEndpoints, URL_RE, HIDDEN, tlv, kids, oidStr, derStr, derTime, sha } = F.util;
	const EXEC_NAME = /\.(?:exe|scr|bat|cmd|com|js|jse|vbs|vbe|wsf|ps1|jar|msi|lnk|hta|dll|cpl|reg)\b/i;
	const row = (k, v) => ({ k, v: String(v) });
	const uniq = (a) => [...new Set(a)];

	// =====================================================================
	// PDF
	// =====================================================================
	const PDF_WATCH = ['JavaScript', 'JS', 'OpenAction', 'AA', 'Launch', 'EmbeddedFile', 'URI', 'SubmitForm', 'GoToR', 'GoToE', 'RichMedia', 'XFA', 'AcroForm', 'Encrypt', 'ObjStm', 'ImportData'];
	F.register({
		id: 'pdf', label: 'PDF', priority: 10, hint: 'Objects, streams, JavaScript, actions and embedded files',
		match: (c) => c.ext === 'pdf' || indexOfBytes(c.u8.subarray(0, 1024), F.util.bytes('%PDF-')) >= 0,
		async analyze(c) {
			const u8 = c.u8; const cat = 'Document'; const raw = latin1(u8, 0, Math.min(u8.length, 64 * 1024 * 1024));
			const cnt = {}; const obf = new Set(); const urls = []; const embedded = []; const jsHits = [];
			const countNames = (text) => {
				const re = /\/([A-Za-z0-9_.#+-]{1,40})/g; let m;
				while ((m = re.exec(text))) { let n = m[1]; if (n.indexOf('#') >= 0) { const d = n.replace(/#([0-9a-fA-F]{2})/g, (x, h) => String.fromCharCode(parseInt(h, 16))); if (d !== n && PDF_WATCH.includes(d)) obf.add(d); n = d; } if (PDF_WATCH.includes(n)) cnt[n] = (cnt[n] || 0) + 1; }
			};
			const scanText = (text, where) => {
				const uri = /\/URI\s*\(([^)]{1,300})\)/g; let m; while ((m = uri.exec(text)) && urls.length < 80) urls.push(m[1]);
				const emb = /\/(?:UF|F)\s*\(([^)]{1,120}\.[A-Za-z0-9]{2,5})\)/g; while ((m = emb.exec(text)) && embedded.length < 40) embedded.push(m[1]);
				const js = /\b(?:eval|unescape|String\.fromCharCode|app\.launchURL|util\.printf|Collab\.collectEmailInfo|getAnnots|media\.newPlayer|this\.exportDataObject|exportDataObject|spell\.customDictionaryOpen)\b/g;
				while ((m = js.exec(text)) && jsHits.length < 10) jsHits.push(`${m[0]} (${where})`);
			};
			countNames(raw); scanText(raw, 'file');
			// Flate-compressed streams hide object streams and JavaScript: expand them (bounded).
			let decoded = 0, streams = 0, failed = 0, budget = 64 * 1024 * 1024;
			for (let p = raw.indexOf('stream'); p >= 0 && streams < 3000 && budget > 0; p = raw.indexOf('stream', p + 6)) {
				if (raw.charCodeAt(p - 3) === 100 && raw.startsWith('endstream', p - 3)) continue;
				const lead = raw.slice(Math.max(0, p - 1500), p); const di = lead.lastIndexOf('<<'); const dict = di >= 0 ? lead.slice(di) : '';
				if (!/\/FlateDecode|\/Fl\b/.test(dict) || /\/Subtype\s*\/Image|\/FontFile|\/Type\s*\/XRef/.test(dict)) continue;
				let s = p + 6; if (raw[s] === '\r') s++; if (raw[s] === '\n') s++; const e = raw.indexOf('endstream', s); if (e < 0) break;
				streams++;
				try { let out = null, last = null; for (const cut of [0, 1, 2]) { if (cut && !(u8[e - cut] === 10 || u8[e - cut] === 13)) break; try { out = await inflate(u8.subarray(s, e - cut), 16 * 1024 * 1024); break; } catch (er) { last = er; } } if (!out) throw last; budget -= out.length; decoded++; const t = latin1(out, 0, Math.min(out.length, 4 * 1024 * 1024)); countNames(t); scanText(t, 'stream'); }
				catch (_) { failed++; }
			}
			const rows = [], findings = [];
			const ver = /%PDF-(\d\.\d)/.exec(raw.slice(0, 1024)); rows.push(row('Version', ver ? ver[1] : 'unknown'));
			rows.push(row('Pages (approx.)', (raw.match(/\/Type\s*\/Page\b(?!s)/g) || []).length));
			const info = (k) => { const m = new RegExp('/' + k + '\\s*\\(([^)]{1,120})\\)').exec(raw); return m ? m[1] : ''; };
			for (const k of ['Title', 'Author', 'Creator', 'Producer']) { const v = info(k); if (v) rows.push(row(k, clip(v, 120))); }
			rows.push(row('Streams expanded', `${decoded}${failed ? ` (${failed} unreadable)` : ''}`));
			const auto = (cnt.OpenAction || 0) + (cnt.AA || 0) > 0; const hasJs = (cnt.JavaScript || 0) + (cnt.JS || 0) > 0;
			if (hasJs && auto) findings.push(mk('High', cat, 'JavaScript that runs when the PDF opens', 'The file carries JavaScript and an automatic action (OpenAction / additional actions). Most PDF exploits and phishing tricks start this way.', [ev('PDF objects', '/JavaScript + /OpenAction', `${(cnt.JavaScript || 0) + (cnt.JS || 0)} script refs, ${(cnt.OpenAction || 0) + (cnt.AA || 0)} auto actions`)]));
			else if (hasJs) findings.push(mk('Medium', cat, 'Contains JavaScript', 'PDF JavaScript is rarely needed outside interactive forms.', [ev('PDF objects', '/JavaScript', String((cnt.JavaScript || 0) + (cnt.JS || 0)))]));
			if (jsHits.length) findings.push(mk('Medium', cat, 'JavaScript uses exploit-style functions', 'eval, unescape and similar calls are how scripts hide their payload.', jsHits.slice(0, 3).map(h => ev('PDF JavaScript', 'call', h))));
			if (cnt.Launch) findings.push(mk('High', cat, 'Launch action: can start a program', 'A /Launch action asks the reader to run a file or command.', [ev('PDF objects', '/Launch', String(cnt.Launch))]));
			if (cnt.EmbeddedFile) { const exe = embedded.filter(n => EXEC_NAME.test(n)); findings.push(exe.length ? mk('High', cat, `Embedded executable or script: ${clip(exe[0], 60)}`, 'The PDF carries a runnable file the reader may be tricked into opening.', exe.slice(0, 3).map(n => ev('PDF attachments', 'name', n))) : mk('Medium', cat, `${cnt.EmbeddedFile} embedded file${cnt.EmbeddedFile > 1 ? 's' : ''}`, 'Attachments can be anything; check what they are before opening them.', embedded.slice(0, 3).map(n => ev('PDF attachments', 'name', n)))); }
			if (cnt.XFA) findings.push(mk('Medium', cat, 'XFA form (XML Forms Architecture)', 'XFA has a long exploit history and is unsupported by most readers.', [ev('PDF objects', '/XFA', String(cnt.XFA))]));
			if (cnt.RichMedia) findings.push(mk('Medium', cat, 'Rich media (Flash / 3D) content', 'Legacy embedded players were a frequent exploit target.', [ev('PDF objects', '/RichMedia', String(cnt.RichMedia))]));
			const unc = urls.filter(u => /^(?:\\\\|file:)/i.test(u)); if (unc.length || (cnt.GoToR && /\/GoToR[\s\S]{0,200}\(\\\\\\\\/.test(raw))) findings.push(mk('High', cat, 'Link to a network share or local file', 'Opening it makes Windows contact the remote host, which can leak the user\'s NTLM hash.', unc.slice(0, 3).map(u => ev('PDF actions', 'URI', u))));
			else if (cnt.GoToR || cnt.GoToE) findings.push(mk('Medium', cat, 'Action that opens another document', 'Remote or embedded go-to actions can load content from elsewhere.', [ev('PDF objects', '/GoToR /GoToE', String((cnt.GoToR || 0) + (cnt.GoToE || 0)))]));
			if (cnt.SubmitForm) findings.push(mk('Low', cat, 'Form can submit data to a server', '', [ev('PDF objects', '/SubmitForm', String(cnt.SubmitForm))]));
			if (obf.size) findings.push(mk('Medium', cat, 'Obfuscated PDF keywords', `Names written with #xx escapes (${[...obf].slice(0, 4).join(', ')}) hide their meaning from simple scanners. Normal producers do not do this.`, [...obf].slice(0, 3).map(n => ev('PDF names', 'decoded', '/' + n))));
			if (cnt.Encrypt) findings.push(mk('Low', cat, 'Encrypted PDF', 'Streams are encrypted, so scripts and attachments inside them could not be read.', [ev('PDF trailer', '/Encrypt', 'present')]));
			const eofs = (raw.match(/%%EOF/g) || []).length; const lastEof = raw.lastIndexOf('%%EOF'); const tail = lastEof >= 0 ? raw.length - (lastEof + 5) : 0;
			if (eofs > 1) rows.push(row('Revisions', `${eofs} (incremental updates)`));
			if (lastEof >= 0 && tail > 1024) findings.push(mk('Medium', cat, `${human(tail)} of data after the last %%EOF`, 'Readers ignore bytes after the end marker, so a payload can ride there unnoticed.', [ev('PDF structure', 'after %%EOF', `${tail} bytes`)]));
			const hdr = raw.indexOf('%PDF-'); if (hdr > 0) findings.push(mk('Low', cat, `${hdr} bytes before the PDF header`, 'Leading junk is tolerated by readers and is used to confuse file-type checks.', [ev('PDF structure', 'header offset', String(hdr))]));
			uniq(urls).length && feedEndpoints(uniq(urls).join('\n'), c.name);
			findings.push(...secretScan(raw.slice(0, 8 * 1024 * 1024), 'the PDF', cat));
			if (!findings.some(f => f.sev !== 'Info') && !hasJs && !cnt.Launch && !cnt.EmbeddedFile) findings.push(mk('Info', cat, 'No active content found', 'No JavaScript, launch actions or attachments were seen in the objects and expanded streams.', []));
			const lists = [{ title: 'Links', items: uniq(urls).slice(0, 40) }, { title: 'Attachments', items: uniq(embedded) }].filter(l => l.items.length);
			return { type: 'pdf', family: 'Document', format: `PDF ${ver ? ver[1] : ''}`.trim(), mime: 'application/pdf', rows, tags: PDF_WATCH.filter(k => cnt[k]).map(k => '/' + k), lists, findings };
		}
	});

	// =====================================================================
	// RTF
	// =====================================================================
	const hexDecode = (s) => { const clean = s.replace(/[^0-9a-fA-F]/g, ''); const out = new Uint8Array(clean.length >> 1); for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16); return out; };
	F.register({
		id: 'rtf', label: 'RTF', priority: 10, hint: 'Embedded objects, templates, fields and exploit patterns',
		match: (c) => c.ext === 'rtf' || (c.u8[0] === 0x7b && c.u8[1] === 0x5c && c.u8[2] === 0x72 && c.u8[3] === 0x74),
		async analyze(c) {
			const u8 = c.u8; const cat = 'Document'; const t = latin1(u8, 0, Math.min(u8.length, 64 * 1024 * 1024)); const findings = [], rows = [];
			const properHeader = /^\s*\{\\rtf/.test(t);
			if (!properHeader && /^\{\\rt/.test(t)) findings.push(mk('Medium', cat, 'Truncated RTF header', 'Word still opens files that start with {\\rt, while many scanners stop recognising them as RTF.', [ev('RTF header', 'first bytes', clip(t.slice(0, 12)))]));
			const n = (re) => (t.match(re) || []).length;
			const objdata = n(/\\objdata/g), upd = n(/\\objupdate/g), link = n(/\\objautlink|\\objlink/g), ocx = n(/\\objocx/g), bin = n(/\\bin\d/g);
			const classes = [...t.matchAll(/\\objclass\s+([^\\{}\s]+)/g)].map(m => m[1]).slice(0, 20);
			rows.push(row('Embedded objects', objdata)); rows.push(row('Object classes', classes.join(', ') || 'none'));
			let depth = 0, maxDepth = 0; for (let i = 0; i < t.length && maxDepth < 1000; i++) { const ch = t.charCodeAt(i); if (ch === 123) { depth++; if (depth > maxDepth) maxDepth = depth; } else if (ch === 125) depth--; }
			rows.push(row('Max group nesting', maxDepth));
			let eq = null, execName = null, junk = 0, packager = false, ole = 0;
			const od = /\\objdata([^}]*)\}/g; let m, seen = 0;
			while ((m = od.exec(t)) && seen++ < 40) {
				const body = m[1]; const hexChars = (body.match(/[0-9a-fA-F]/g) || []).length; if (body.length > 2000 && hexChars / body.length < 0.8) junk++;
				const dec = hexDecode(body.slice(0, 8 * 1024 * 1024)); const lat = latin1(dec, 0, Math.min(dec.length, 4 * 1024 * 1024));
				if (dec[0] === 0x01 && dec[1] === 0x05) { const cn = /^\x01\x05\0\0[\s\S]{4}[\s\S]{4}([\s\S]{1,80}?)\0/.exec(lat); if (cn && /^Package$/i.test(cn[1].trim())) packager = true; }
				if (dec[0] === 0xd0 && dec[1] === 0xcf) ole++;
				if (/Equation\.[23]|E\0q\0u\0a\0t\0i\0o\0n\0 \0N\0a\0t\0i\0v\0e/.test(lat) || indexOfBytes(dec, F.util.bytes('Equation Native')) >= 0) eq = eq || 'Equation Native';
				const en = /([\w .()-]{1,80}\.(?:exe|scr|bat|cmd|js|vbs|ps1|dll|lnk|hta|jar|msi))/i.exec(lat); if (en) execName = execName || en[1];
			}
			if (classes.some(x => /^Equation\.[23]$/i.test(x)) || eq) findings.push(mk('High', cat, 'Embeds an Equation Editor object', 'The old Equation Editor is the target of CVE-2017-11882 and related exploits, which RTF files have delivered since 2017.', [ev('RTF objdata', 'class', classes.find(x => /^Equation/i.test(x)) || 'Equation Native')]));
			if (packager || classes.some(x => /^Package$/i.test(x))) findings.push(mk('Medium', cat, 'Embeds a Packager object', 'Packager carries an arbitrary file that Word can run when the user double-clicks it.', [ev('RTF objdata', 'class', 'Package')]));
			if (execName) findings.push(mk('High', cat, `Embedded executable or script: ${clip(execName, 60)}`, '', [ev('RTF objdata', 'file name', execName)]));
			const odd = classes.filter(x => /htmlfile|ShockwaveFlash|Word\.(?:Document|Basic)|Excel\.Sheet|ScriptControl|Shell\./i.test(x)); if (odd.length) findings.push(mk('Medium', cat, `Embeds an OLE object of class ${clip(odd[0], 50)}`, 'These classes can load or run code.', odd.slice(0, 3).map(x => ev('RTF objdata', 'class', x))));
			if (upd) findings.push(mk(link ? 'High' : 'Medium', cat, 'Forces embedded or linked objects to update on open', '\\objupdate makes Word load the object without asking, the trick behind several RTF exploits.', [ev('RTF control word', '\\objupdate', String(upd))]));
			const tpl = [...t.matchAll(/\\\*\\template\s+([^}]{1,300})\}/g)].map(x => x[1].trim()); const remote = tpl.filter(x => /^(?:https?:|\\\\|file:|ftp:)/i.test(x));
			if (remote.length) findings.push(mk('High', cat, 'Remote template injection', 'The document pulls a template from a remote location when opened, a way to deliver macros or exploits after the fact.', remote.slice(0, 3).map(x => ev('RTF \\template', 'target', x))));
			const fields = [...t.matchAll(/\b(?:INCLUDEPICTURE|INCLUDETEXT|HYPERLINK|LINK|DDEAUTO|DDE)\b[^}]{0,300}/gi)].map(x => clip(x[0], 200));
			const dde = fields.filter(x => /^DDE/i.test(x)); if (dde.length) findings.push(mk('High', cat, 'DDE field: the document can launch a program', '', dde.slice(0, 3).map(x => ev('RTF field', 'DDE', x))));
			const unc = fields.filter(x => /\\\\\\\\[\w.-]+\\\\|file:/i.test(x)); if (unc.length) findings.push(mk('High', cat, 'Field that loads from a network share', 'Opening the file makes Windows contact the remote host (NTLM hash leak).', unc.slice(0, 3).map(x => ev('RTF field', 'target', x))));
			if (junk) findings.push(mk('Medium', cat, 'Object data padded with non-hex characters', 'Valid RTF tolerates junk inside objdata; payloads use that to defeat pattern matching.', [ev('RTF objdata', 'junk objects', String(junk))]));
			if (maxDepth > 200) findings.push(mk('Low', cat, `Very deep group nesting (${maxDepth})`, 'Extreme nesting is used to exhaust or confuse parsers.', [ev('RTF structure', 'depth', String(maxDepth))]));
			if (bin > 0) rows.push(row('Binary \\bin blocks', bin)); if (ole) rows.push(row('OLE objects inside objdata', ole));
			feedEndpoints(t.slice(0, 8 * 1024 * 1024), c.name); findings.push(...secretScan(t.slice(0, 8 * 1024 * 1024), 'the document', cat));
			if (!findings.length) findings.push(mk('Info', cat, 'No embedded objects, templates or fields of concern', '', []));
			return { type: 'rtf', family: 'Document', format: 'Rich Text Format (.rtf)', mime: 'application/rtf', rows, tags: classes.slice(0, 8), lists: [{ title: 'Fields', items: uniq(fields).slice(0, 30) }].filter(l => l.items.length), findings };
		}
	});

	// =====================================================================
	// CSV
	// =====================================================================
	const luhn = (d) => { let s = 0, alt = false; for (let i = d.length - 1; i >= 0; i--) { let n = d.charCodeAt(i) - 48; if (alt) { n *= 2; if (n > 9) n -= 9; } s += n; alt = !alt; } return s % 10 === 0; };
	F.register({
		id: 'csv', label: 'CSV', priority: 20, hint: 'Rows, columns, formula injection and sensitive data',
		match: (c) => (c.ext === 'csv' || c.ext === 'tsv') && F.util.looksText(c.u8),
		async analyze(c) {
			const cat = 'Data'; const u8 = c.u8; const text = td().decode(u8.subarray(0, Math.min(u8.length, 32 * 1024 * 1024))); const findings = [], rows = [];
			const first = text.split(/\r?\n/, 1)[0].replace(/^\uFEFF/, '');
			const delim = [',', ';', '\t', '|'].map(d => [d, first.split(d).length]).sort((a, b) => b[1] - a[1])[0][0];
			const cols = first.split(delim).map(x => x.replace(/^["']|["']$/g, '').trim()); let nl = 0; for (let i = 0; i < u8.length; i++) if (u8[i] === 10) nl++;
			rows.push(row('Rows (lines)', Math.max(0, nl - 1) + (u8[u8.length - 1] === 10 ? 0 : 1))); rows.push(row('Columns', cols.length)); rows.push(row('Delimiter', delim === '\t' ? 'tab' : delim)); rows.push(row('Encoding', u8[0] === 0xef && u8[1] === 0xbb && u8[2] === 0xbf ? 'UTF-8 with BOM' : 'UTF-8 / ASCII'));
			const sens = cols.filter(x => /pass(?:word)?|secret|token|api.?key|ssn|social.?sec|credit|card.?n|cvv|iban/i.test(x));
			if (sens.length) findings.push(mk('Medium', cat, `Sensitive-looking columns: ${sens.slice(0, 4).join(', ')}`, 'A data file with credentials or identity numbers should not be shared casually.', sens.slice(0, 3).map(x => ev('CSV header', 'column', x))));
			const high = /(?:^|[,;\t|"'\n])\s*["']?[=+\-@]\s*(?:cmd|powershell|mshta|msexcel|dde|shell|exec)\b[^\n]{0,80}|(?:^|[,;\t|"'\n])\s*["']?[=+\-@][^,;\t\n]{0,60}\|[^,;\t\n]{0,40}!/gi;
			const med = /(?:^|[,;\t|"'\n])\s*["']?[=+@]\s*(?:HYPERLINK|WEBSERVICE|IMPORTXML|IMPORTDATA|IMPORTHTML|IMPORTFEED|IMAGE)\s*\([^\n]{0,120}/gi;
			let mh = high.exec(text); if (mh) findings.push(mk('High', cat, 'CSV / formula injection that can run a command', 'A cell that starts with = + - or @ is executed as a formula by Excel and LibreOffice. DDE-style cells launch programs once the user clicks through a prompt.', [ev('CSV cell', 'formula', clip(mh[0], 140))]));
			let mm = med.exec(text); if (mm) findings.push(mk('Medium', cat, 'Formula cells that call out to the network', 'HYPERLINK, WEBSERVICE and IMPORT* functions send data to a remote server when the sheet is opened or clicked.', [ev('CSV cell', 'formula', clip(mm[0], 140))]));
			const head = text.slice(0, 16 * 1024 * 1024);
			const emails = (head.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) || []).length; const ssn = (head.match(/\b\d{3}-\d{2}-\d{4}\b/g) || []).length;
			const cards = (head.match(/\b(?:\d[ -]?){13,19}\b/g) || []).filter(x => { const d = x.replace(/\D/g, ''); return d.length >= 13 && d.length <= 19 && luhn(d); }).length;
			if (cards) findings.push(mk('Medium', cat, `${cards} possible payment card number${cards > 1 ? 's' : ''}`, 'Numbers that pass the Luhn check; some may be ordinary IDs.', [ev('CSV content', 'matches', String(cards))]));
			if (ssn) findings.push(mk('Medium', cat, `${ssn} value${ssn > 1 ? 's' : ''} shaped like US Social Security numbers`, '', [ev('CSV content', 'matches', String(ssn))]));
			if (emails) findings.push(mk('Info', cat, `${emails} email address${emails > 1 ? 'es' : ''}`, 'Personal data: handle under your privacy rules.', [ev('CSV content', 'matches', String(emails))]));
			findings.push(...secretScan(head, 'the file', cat)); feedEndpoints(head, c.name);
			if (HIDDEN.test(head)) findings.push(mk('Low', cat, 'Invisible Unicode characters in the data', '', [ev('CSV content', 'chars', 'zero-width or bidi control')]));
			return { type: 'csv', family: 'Data', format: c.ext === 'tsv' ? 'Tab-separated values' : 'Comma-separated values', mime: 'text/csv', rows, tags: [], lists: [{ title: 'Columns', items: cols.slice(0, 60) }], findings };
		}
	});

	// =====================================================================
	// JSON / JSONL
	// =====================================================================
	const SSTI = /__[a-z][a-z_]*__|\|\s*attr\s*\(/i;
	F.register({
		id: 'json', label: 'JSON', priority: 20, hint: 'Structure, install hooks, remote-code settings and secrets',
		match: (c) => /^(?:json|jsonl|ndjson)$/.test(c.ext) && F.util.looksText(c.u8),
		async analyze(c) {
			const cat = 'Data'; const text = td().decode(c.u8.subarray(0, Math.min(c.u8.length, 64 * 1024 * 1024))).replace(/^\uFEFF/, ''); const findings = [], rows = [], tags = [];
			const lines = c.ext === 'json' ? null : text.split(/\r?\n/).filter(l => l.trim()); let docs = [], bad = 0;
			if (lines) { for (const l of lines.slice(0, 200000)) { try { docs.push(JSON.parse(l)); } catch (_) { bad++; } } rows.push(row('Records', lines.length)); if (bad) findings.push(mk('Medium', cat, `${bad} line${bad > 1 ? 's' : ''} are not valid JSON`, 'A JSON Lines file should hold one JSON value per line.', [ev('JSONL', 'invalid lines', String(bad))])); }
			else { try { docs = [JSON.parse(text)]; } catch (e) { findings.push(mk('Medium', cat, 'Not valid JSON', clip(e.message, 200), [ev('JSON', 'parse', clip(e.message, 120))])); } }
			const depthOf = (v, d = 1) => { if (d > 400) return d; if (v && typeof v === 'object') { let m = d; for (const k of Object.keys(v)) { m = Math.max(m, depthOf(v[k], d + 1)); if (m > 400) return m; } return m; } return d; };
			let depth = 0, protoKeys = new Set(); const walk = (v, d) => { if (d > 60 || !v || typeof v !== 'object') return; for (const k of Object.keys(v)) { if (k === '__proto__' || k === 'constructor' || k === 'prototype') protoKeys.add(k); walk(v[k], d + 1); } };
			for (const d of docs.slice(0, 2000)) { depth = Math.max(depth, depthOf(d)); walk(d, 0); }
			const top = docs[0]; if (top && typeof top === 'object') { const keys = Object.keys(top); rows.push(row(Array.isArray(top) ? 'Items' : 'Top-level keys', Array.isArray(top) ? top.length : keys.length)); if (!Array.isArray(top)) tags.push(...keys.slice(0, 8)); }
			rows.push(row('Max nesting depth', depth));
			if (depth > 200) findings.push(mk('Low', cat, `Extremely deep nesting (${depth} levels)`, 'Deep nesting is used to crash recursive parsers.', [ev('JSON', 'depth', String(depth))]));
			if (protoKeys.size) findings.push(mk('Low', cat, `Keys that can pollute object prototypes: ${[...protoKeys].join(', ')}`, 'When merged naively by JavaScript code these keys change every object in the program (prototype pollution).', [...protoKeys].slice(0, 3).map(k => ev('JSON', 'key', k))));
			const o = top && !Array.isArray(top) ? top : null;
			if (o && o.scripts && typeof o.scripts === 'object') { const hooks = Object.keys(o.scripts).filter(k => /^(?:pre|post)?install$|^prepare$|^prepublish/.test(k)); if (hooks.length) findings.push(mk('Medium', cat, `package.json install hooks: ${hooks.join(', ')}`, 'npm runs these scripts automatically when the package is installed.', hooks.slice(0, 3).map(k => ev('package.json', 'scripts.' + k, clip(String(o.scripts[k]), 120))))); }
			if (o && o.auto_map && typeof o.auto_map === 'object') findings.push(mk('Medium', cat, 'Model config points at custom Python code (auto_map)', 'Loading it with trust_remote_code=True downloads and runs that code. Review the referenced files first.', Object.entries(o.auto_map).slice(0, 3).map(([k, v]) => ev('config.json', 'auto_map.' + k, clip(String(v), 100)))));
			if (o && typeof o.chat_template === 'string') { if (SSTI.test(o.chat_template)) findings.push(mk('High', cat, 'Chat template contains Jinja injection patterns', 'Dunder attribute chains are how template injection reaches the interpreter.', [ev('tokenizer_config.json', 'chat_template', clip(o.chat_template.match(SSTI)[0], 80))])); if (HIDDEN.test(o.chat_template)) findings.push(mk('Medium', cat, 'Chat template contains invisible Unicode characters', '', [ev('tokenizer_config.json', 'chat_template', 'zero-width or bidi control')])); }
			findings.push(...secretScan(text.slice(0, 16 * 1024 * 1024), 'the file', cat)); feedEndpoints(text.slice(0, 16 * 1024 * 1024), c.name);
			if (!findings.length) findings.push(mk('Info', cat, 'Valid JSON with no indicators of concern', '', []));
			return { type: c.ext === 'json' ? 'json' : 'jsonl', family: 'Data', format: c.ext === 'json' ? 'JSON document' : 'JSON Lines', mime: 'application/json', rows, tags, lists: [], findings };
		}
	});

	// =====================================================================
	// SQLite
	// =====================================================================
	const SQLITE_APPS = { 0x0f055111: 'Fossil', 0x47504b47: 'GeoPackage', 0x47503130: 'GeoPackage 1.0', 0x41433130: 'Applied Cartography', 0x4d504258: 'MBTiles' };
	function sqliteMaster(u8, ps, reserved) {
		const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength); const out = []; const U = ps - reserved; const seen = new Set();
		const varint = (b, p) => { let v = 0n; for (let i = 0; i < 9; i++) { const c = b[p + i]; if (i === 8) { v = (v << 8n) | BigInt(c); return [v, 9]; } v = (v << 7n) | BigInt(c & 0x7f); if (!(c & 0x80)) return [v, i + 1]; } return [v, 9]; };
		const record = (b, p, len) => {
			let q = p; const [hs, hl] = varint(b, q); const hend = p + Number(hs); q += hl; const types = []; while (q < hend && q < p + len) { const [t, l] = varint(b, q); types.push(Number(t)); q += l; }
			let v = hend; const vals = [];
			for (const t of types) {
				if (t === 0) vals.push(null); else if (t >= 1 && t <= 6) { const n = [0, 1, 2, 3, 4, 6, 8][t]; let x = 0; for (let i = 0; i < n; i++) x = x * 256 + b[v + i]; vals.push(x); v += n; }
				else if (t === 7) { vals.push(0); v += 8; } else if (t === 8) vals.push(0); else if (t === 9) vals.push(1);
				else if (t >= 12) { const n = t % 2 === 0 ? (t - 12) / 2 : (t - 13) / 2; vals.push(t % 2 === 0 ? '' : td().decode(b.subarray(v, Math.min(v + n, p + len)))); v += n; } else vals.push(null);
			}
			return vals;
		};
		const walk = (pn, depth) => {
			if (depth > 8 || seen.has(pn) || seen.size > 4000 || pn < 1 || pn * ps > u8.length) return; seen.add(pn);
			const base = (pn - 1) * ps; const h = base + (pn === 1 ? 100 : 0); const type = u8[h]; const n = dv.getUint16(h + 3);
			if (type === 0x0d) {
				for (let i = 0; i < n; i++) {
					let p = base + dv.getUint16(h + 8 + i * 2); const [pl, l1] = varint(u8, p); p += l1; const [, l2] = varint(u8, p); p += l2; const P = Number(pl);
					const X = U - 35; const M = Math.floor(((U - 12) * 32) / 255) - 23; const local = P <= X ? P : (() => { const K = M + ((P - M) % (U - 4)); return K <= X ? K : M; })();
					const r = record(u8, p, Math.min(local, P)); if (r.length >= 5) out.push({ type: r[0], name: r[1], tbl: r[2], root: r[3], sql: r[4] || '' });
				}
			} else if (type === 0x05) { const right = dv.getUint32(h + 8); for (let i = 0; i < n; i++) walk(dv.getUint32(base + dv.getUint16(h + 12 + i * 2)), depth + 1); walk(right, depth + 1); }
		};
		walk(1, 0); return out;
	}
	F.register({
		id: 'sqlite', label: 'SQLite database', priority: 10, hint: 'Header, schema, triggers and recoverable deleted data',
		match: (c) => latin1(c.u8, 0, 16) === 'SQLite format 3\0',
		async analyze(c) {
			const u8 = c.u8; const cat = 'Data'; const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength); const findings = [], rows = [], tags = [];
			let ps = dv.getUint16(16); if (ps === 1) ps = 65536; const reserved = u8[20]; const pages = dv.getUint32(28), free = dv.getUint32(36), enc = dv.getUint32(56), uv = dv.getUint32(60), appId = dv.getUint32(68), wal = u8[18] === 2;
			if (ps < 512 || (ps & (ps - 1))) throw new Error('invalid page size in the SQLite header');
			rows.push(row('Page size', ps)); rows.push(row('Pages', pages)); rows.push(row('Text encoding', ['', 'UTF-8', 'UTF-16le', 'UTF-16be'][enc] || String(enc))); if (uv) rows.push(row('user_version', uv)); if (appId) rows.push(row('application_id', SQLITE_APPS[appId] || '0x' + appId.toString(16)));
			const master = sqliteMaster(u8, ps, reserved);
			const tables = master.filter(m => m.type === 'table'), trig = master.filter(m => m.type === 'trigger'), views = master.filter(m => m.type === 'view'), virt = tables.filter(t => /^\s*create\s+virtual\s+table/i.test(t.sql));
			rows.push(row('Tables', tables.length)); rows.push(row('Triggers', trig.length)); rows.push(row('Views', views.length));
			if (wal) { rows.push(row('Journal mode', 'WAL')); findings.push(mk('Info', cat, 'WAL mode database', 'Recent changes can live in a separate -wal file that is not part of this one.', [])); }
			if (trig.length) findings.push(mk('Low', cat, `${trig.length} trigger${trig.length > 1 ? 's' : ''} in the schema`, 'Triggers run SQL automatically on writes. A database from an untrusted source can use them to alter other data in your application.', trig.slice(0, 3).map(t => ev('sqlite_master', t.name, clip(t.sql, 120)))));
			const mods = uniq(virt.map(t => (/using\s+([A-Za-z0-9_]+)/i.exec(t.sql) || [])[1]).filter(Boolean)); const odd = mods.filter(m => !/^(?:fts[345]?(?:aux)?|rtree(?:_i32)?|geopoly|dbstat|csv|json_each|json_tree)$/i.test(m));
			if (odd.length) findings.push(mk('Medium', cat, `Virtual tables backed by unusual modules: ${odd.slice(0, 4).join(', ')}`, 'A virtual table needs its module loaded; unknown ones are an oddity worth checking.', odd.slice(0, 3).map(m => ev('sqlite_master', 'module', m))));
			if (pages && free > 16 && free / pages > 0.25) findings.push(mk('Low', cat, `${Math.round((free / pages) * 100)}% of pages are unused`, 'Deleted rows often remain readable in free pages until the file is vacuumed (privacy and forensics).', [ev('SQLite header', 'freelist pages', `${free} of ${pages}`)]));
			if (pages && pages * ps !== u8.length && dv.getUint32(24) === dv.getUint32(92)) findings.push(mk('Low', cat, 'File size does not match the page count in the header', 'A truncated copy or appended data.', [ev('SQLite header', 'expected / actual bytes', `${pages * ps} / ${u8.length}`)]));
			const names = new Set(tables.map(t => t.name)); const kind = names.has('moz_places') ? 'Firefox profile data' : names.has('urls') && names.has('visits') ? 'Chromium history' : names.has('logins') ? 'Browser saved logins' : names.has('cookies') || names.has('moz_cookies') ? 'Browser cookies' : names.has('ZWAMESSAGE') || names.has('messages') && names.has('chat') ? 'Chat database' : '';
			if (kind) { tags.push(kind); findings.push(mk('Medium', cat, `Looks like ${kind.toLowerCase()}`, 'Browser and messaging databases hold personal data and sometimes session secrets.', [ev('sqlite_master', 'tables', [...names].slice(0, 5).join(', '))])); }
			findings.push(...secretScan(latin1(u8, 0, Math.min(u8.length, 32 * 1024 * 1024)), 'the database', cat)); feedEndpoints(latin1(u8, 0, Math.min(u8.length, 16 * 1024 * 1024)), c.name);
			return { type: 'sqlite', family: 'Data', format: `SQLite 3 database${SQLITE_APPS[appId] ? ' · ' + SQLITE_APPS[appId] : ''}`, mime: 'application/vnd.sqlite3', rows, tags, lists: [{ title: 'Tables', items: tables.map(t => t.name) }, { title: 'Triggers', items: trig.map(t => t.name) }].filter(l => l.items.length), findings };
		}
	});

	// =====================================================================
	// Parquet (Thrift compact footer)
	// =====================================================================
	function thriftRead(u8, p, end) {
		const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength); let depthGuard = 0;
		const varint = () => { let v = 0, s = 0; for (;;) { if (p >= end) throw new Error('thrift: end of data'); const b = u8[p++]; v += (b & 0x7f) * Math.pow(2, s); s += 7; if (!(b & 0x80)) break; if (s > 63) throw new Error('thrift: varint too long'); } return v; };
		const zig = () => { const v = varint(); return v % 2 === 0 ? v / 2 : -(v + 1) / 2; };
		const value = (t, d) => {
			if (d > 24) throw new Error('thrift: nesting too deep');
			switch (t) {
				case 1: return true; case 2: return false; case 3: return u8[p++];
				case 4: case 5: case 6: return zig();
				case 7: { const v = dv.getFloat64(p, true); p += 8; return v; }
				case 8: { const n = varint(); if (p + n > end) throw new Error('thrift: string runs past the end'); const b = u8.subarray(p, p + n); p += n; return b; }
				case 9: case 10: { const h = u8[p++]; let n = h >> 4; const et = h & 0xf; if (n === 15) n = varint(); if (n > 1e6) throw new Error('thrift: list too long'); const a = []; for (let i = 0; i < n; i++) a.push(et === 1 || et === 2 ? (u8[p++] === 1) : value(et, d + 1)); return a; }
				case 11: { const n = varint(); if (!n) return []; const kv = u8[p++]; const a = []; for (let i = 0; i < n; i++) a.push([value(kv >> 4, d + 1), value(kv & 0xf, d + 1)]); return a; }
				case 12: return struct(d + 1);
			}
			throw new Error('thrift: unknown type ' + t);
		};
		const struct = (d) => { const o = {}; let last = 0; for (;;) { if (p >= end) throw new Error('thrift: struct runs past the end'); const b = u8[p++]; if (b === 0) return o; const t = b & 0xf; const delta = b >> 4; const id = delta ? last + delta : zig(); last = id; o[id] = value(t, d); } };
		return struct(0);
	}
	F.register({
		id: 'parquet', label: 'Parquet', priority: 10, hint: 'Footer metadata, schema and row groups',
		match: (c) => latin1(c.u8, 0, 4) === 'PAR1' || latin1(c.u8, 0, 4) === 'PARE' || (c.ext === 'parquet'),
		async analyze(c) {
			const u8 = c.u8; const cat = 'Data'; const findings = [], rows = []; const n = u8.length;
			const tailMagic = latin1(u8, n - 4, n); if (latin1(u8, 0, 4) !== 'PAR1' && latin1(u8, 0, 4) !== 'PARE') findings.push(mk('Medium', cat, 'Missing the Parquet signature at the start', '', []));
			if (tailMagic === 'PARE') { findings.push(mk('Info', cat, 'Encrypted Parquet footer', 'The footer is encrypted, so the schema could not be read.', [])); return { type: 'parquet', family: 'Data', format: 'Parquet (encrypted footer)', rows: [row('Size', human(n))], tags: [], lists: [], findings }; }
			if (tailMagic !== 'PAR1') { findings.push(mk('Medium', cat, 'File does not end with the Parquet signature', 'Truncated download or damaged file.', [ev('Parquet footer', 'last 4 bytes', JSON.stringify(tailMagic))])); return { type: 'parquet', family: 'Data', format: 'Parquet (damaged)', rows: [row('Size', human(n))], tags: [], lists: [], findings }; }
			const flen = new DataView(u8.buffer, u8.byteOffset, n).getUint32(n - 8, true);
			if (flen === 0 || flen > n - 12) { findings.push(mk('High', cat, 'Footer length points outside the file', 'A footer size larger than the file is the pattern behind several Parquet reader memory bugs.', [ev('Parquet footer', 'length', `${flen} in a ${n}-byte file`)])); return { type: 'parquet', family: 'Data', format: 'Parquet (malformed)', rows: [row('Size', human(n))], tags: [], lists: [], findings }; }
			const meta = thriftRead(u8, n - 8 - flen, n - 8); const dec = (b) => (b instanceof Uint8Array ? td().decode(b) : String(b));
			const schema = A(meta[2], 5000); const leaves = schema.slice(1).filter(e => e && !e[5]).map(e => dec(e[4]));
			const rg = A(meta[4], 100000); const codecs = new Set(); for (const g of rg.slice(0, 200)) for (const col of A(g[1], 500)) { const cm = col && col[3]; if (cm && cm[4] !== undefined) codecs.add(['UNCOMPRESSED', 'SNAPPY', 'GZIP', 'LZO', 'BROTLI', 'LZ4', 'ZSTD', 'LZ4_RAW'][cm[4]] || String(cm[4])); }
			rows.push(row('Rows', meta[3] ?? '?')); rows.push(row('Row groups', rg.length)); rows.push(row('Columns', leaves.length)); rows.push(row('Format version', meta[1] ?? '?')); if (meta[6]) rows.push(row('Created by', clip(dec(meta[6]), 120))); if (codecs.size) rows.push(row('Compression', [...codecs].join(', ')));
			const kv = A(meta[5], 200).filter(Array.isArray ? (x) => x && x[1] : () => true).map(e => [dec(e[1]), e[2] ? dec(e[2]) : '']);
			const kvText = kv.map(([k, v]) => `${k}=${v}`).join('\n'); feedEndpoints(kvText, c.name); findings.push(...secretScan(kvText, 'the metadata', cat));
			if (kv.some(([k]) => k === 'ARROW:schema')) rows.push(row('Arrow schema', 'embedded'));
			if (kv.some(([k, v]) => HIDDEN.test(v))) findings.push(mk('Low', cat, 'Invisible Unicode in the key-value metadata', '', []));
			if (!findings.length) findings.push(mk('Info', cat, `${leaves.length} columns, ${meta[3] ?? '?'} rows`, 'Footer parsed without anomalies. Column data was not read.', []));
			return { type: 'parquet', family: 'Data', format: 'Apache Parquet', rows, tags: [...codecs], lists: [{ title: 'Columns', items: leaves.slice(0, 60) }, { title: 'Key-value metadata', items: kv.slice(0, 30).map(([k, v]) => `${k} = ${clip(v, 120)}`) }].filter(l => l.items.length), findings };
		}
	});

	// =====================================================================
	// Certificates, keys, signatures
	// =====================================================================
	const SIG_ALG = { '1.2.840.113549.1.1.4': ['md5WithRSA', 'weak'], '1.2.840.113549.1.1.5': ['sha1WithRSA', 'weak'], '1.2.840.113549.1.1.11': ['sha256WithRSA'], '1.2.840.113549.1.1.12': ['sha384WithRSA'], '1.2.840.113549.1.1.13': ['sha512WithRSA'], '1.2.840.113549.1.1.10': ['RSASSA-PSS'], '1.2.840.10045.4.1': ['ecdsa-sha1', 'weak'], '1.2.840.10045.4.3.2': ['ecdsa-sha256'], '1.2.840.10045.4.3.3': ['ecdsa-sha384'], '1.2.840.10045.4.3.4': ['ecdsa-sha512'], '1.3.101.112': ['Ed25519'], '1.3.101.113': ['Ed448'] };
	const RDN = { '2.5.4.3': 'CN', '2.5.4.10': 'O', '2.5.4.11': 'OU', '2.5.4.6': 'C', '2.5.4.7': 'L', '2.5.4.8': 'ST', '1.2.840.113549.1.9.1': 'E' };
	const CURVES = { '1.2.840.10045.3.1.7': 'P-256', '1.3.132.0.34': 'P-384', '1.3.132.0.35': 'P-521', '1.3.132.0.10': 'secp256k1' };
	function parseX509(u8) {
		const cert = tlv(u8, 0); if (!cert || cert.tag !== 0x30) return null; const [tbs] = kids(u8, cert); if (!tbs || tbs.tag !== 0x30) return null;
		let k = kids(u8, tbs); let i = 0; if (k[0] && k[0].tag === 0xa0) i = 1; const serial = k[i++], sigAlgIn = k[i++], issuer = k[i++], validity = k[i++], subject = k[i++], spki = k[i++]; if (!serial || !spki) return null;
		const name = (n) => kids(u8, n).map(set => kids(u8, set).map(seq => { const [o, v] = kids(u8, seq); return `${RDN[oidStr(u8, o)] || oidStr(u8, o)}=${derStr(u8, v)}`; }).join('+')).join(', ');
		const [nb, na] = kids(u8, validity); const [kalg, kbits] = kids(u8, spki); const [ko, kp] = kids(u8, kalg); const keyOid = oidStr(u8, ko);
		let key = keyOid === '1.2.840.113549.1.1.1' ? 'RSA' : keyOid === '1.2.840.10045.2.1' ? 'EC' : keyOid === '1.3.101.112' ? 'Ed25519' : keyOid; let bits = 0;
		if (key === 'RSA') { const bs = u8.subarray(kbits.vStart + 1, kbits.vEnd); const r = tlv(bs, 0); if (r) { const [mod] = kids(bs, r); if (mod) { let l = mod.vEnd - mod.vStart; if (bs[mod.vStart] === 0) l--; bits = l * 8; } } }
		else if (key === 'EC' && kp) key = 'EC ' + (CURVES[oidStr(u8, kp)] || oidStr(u8, kp));
		const sans = []; const ext = k.find(x => x.tag === 0xa3); let ca = false;
		if (ext) for (const e of kids(u8, kids(u8, ext)[0] || ext)) { const [eo, ...rest] = kids(u8, e); const id = oidStr(u8, eo); const val = rest[rest.length - 1]; if (!val) continue; const inner = tlv(u8, val.vStart, val.vEnd);
			if (id === '2.5.29.17' && inner) for (const g of kids(u8, inner)) if (g.tag === 0x82) sans.push(latin1(u8, g.vStart, g.vEnd)); else if (g.tag === 0x87 && g.vEnd - g.vStart === 4) sans.push(Array.from(u8.subarray(g.vStart, g.vEnd)).join('.'));
			if (id === '2.5.29.19' && inner) { const b = kids(u8, inner)[0]; if (b && b.tag === 0x01 && u8[b.vStart] !== 0) ca = true; } }
		return { subject: name(subject), issuer: name(issuer), serial: hex(u8.subarray(serial.vStart, serial.vEnd)), notBefore: derTime(u8, nb), notAfter: derTime(u8, na), sig: SIG_ALG[oidStr(u8, kids(u8, sigAlgIn)[0])] || [oidStr(u8, kids(u8, sigAlgIn)[0])], key, bits, sans, ca, self: hex(u8.subarray(issuer.start, issuer.end)) === hex(u8.subarray(subject.start, subject.end)), der: u8.subarray(cert.start, cert.end) };
	}
	const b64 = (s) => { const bin = atob(s.replace(/[^A-Za-z0-9+/=]/g, '')); const o = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) o[i] = bin.charCodeAt(i); return o; };
	async function certRows(x, rows, findings, cat, label) {
		const now = Date.now(); const fp = await sha('SHA-256', x.der);
		rows.push(row(label + 'Subject', x.subject || '(empty)')); rows.push(row(label + 'Issuer', x.self ? 'self-signed' : x.issuer)); rows.push(row(label + 'Valid', `${x.notBefore ? x.notBefore.toISOString().slice(0, 10) : '?'} to ${x.notAfter ? x.notAfter.toISOString().slice(0, 10) : '?'}`));
		rows.push(row(label + 'Key', x.key + (x.bits ? ` ${x.bits}-bit` : ''))); rows.push(row(label + 'Signature', x.sig[0])); if (x.sans.length) rows.push(row(label + 'Names (SAN)', x.sans.slice(0, 8).join(', '))); rows.push(row(label + 'SHA-256', fp));
		if (x.notAfter && x.notAfter.getTime() < now) findings.push(mk('Medium', cat, `Certificate expired on ${x.notAfter.toISOString().slice(0, 10)}`, 'Clients reject expired certificates.', [ev('X.509', 'notAfter', x.notAfter.toISOString())]));
		if (x.notBefore && x.notBefore.getTime() > now) findings.push(mk('Low', cat, `Certificate is not valid until ${x.notBefore.toISOString().slice(0, 10)}`, '', [ev('X.509', 'notBefore', x.notBefore.toISOString())]));
		if (x.sig[1] === 'weak') findings.push(mk('Medium', cat, `Weak signature algorithm (${x.sig[0]})`, 'MD5 and SHA-1 signatures can be forged and are rejected by modern clients.', [ev('X.509', 'signatureAlgorithm', x.sig[0])]));
		if (x.key === 'RSA' && x.bits && x.bits < 2048) findings.push(mk(x.bits < 1024 ? 'High' : 'Medium', cat, `Short RSA key (${x.bits} bits)`, 'Keys below 2048 bits are considered breakable or deprecated.', [ev('X.509', 'public key', `RSA ${x.bits}`)]));
		if (x.self) findings.push(mk('Info', cat, 'Self-signed certificate', 'No authority vouches for it; clients only trust it if told to.', []));
		if (x.ca) findings.push(mk('Info', cat, 'Certificate authority (CA:TRUE)', 'It can issue other certificates; installing it as trusted lets it vouch for any site.', []));
	}
	function pgpPackets(u8) {
		const out = []; let p = 0;
		while (p < u8.length && out.length < 10) {
			const b = u8[p]; if (!(b & 0x80)) break; let tag, len, hdr;
			if (b & 0x40) { tag = b & 0x3f; const l = u8[p + 1]; if (l < 192) { len = l; hdr = 2; } else if (l < 224) { len = ((l - 192) << 8) + u8[p + 2] + 192; hdr = 3; } else if (l === 255) { len = new DataView(u8.buffer, u8.byteOffset).getUint32(p + 2); hdr = 6; } else break; }
			else { tag = (b >> 2) & 0xf; const lt = b & 3; if (lt === 0) { len = u8[p + 1]; hdr = 2; } else if (lt === 1) { len = (u8[p + 1] << 8) | u8[p + 2]; hdr = 3; } else if (lt === 2) { len = new DataView(u8.buffer, u8.byteOffset).getUint32(p + 1); hdr = 5; } else break; }
			out.push({ tag, start: p + hdr, len }); p += hdr + len;
		}
		return out;
	}
	const PGP_TAGS = { 2: 'signature', 5: 'SECRET key', 6: 'public key', 7: 'SECRET subkey', 14: 'public subkey', 13: 'user id', 11: 'literal data', 8: 'compressed data', 18: 'encrypted data' };
	F.register({
		id: 'cert', label: 'certificate / key', priority: 15, hint: 'Certificates, keys and signatures',
		match: (c) => /^(?:pem|crt|cer|der|key|pfx|p12|p7b|p7s|sig|asc|gpg|pgp)$/.test(c.ext) || latin1(c.u8, 0, 40).includes('-----BEGIN'),
		async analyze(c) {
			const u8 = c.u8; const cat = 'Security'; const rows = [], findings = [], tags = []; const head = latin1(u8, 0, Math.min(u8.length, 4 * 1024 * 1024));
			rows.push(row('Size', human(u8.length)));
			if (head.includes('-----BEGIN')) {
				const blocks = [...head.matchAll(/-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g)]; let certs = 0;
				for (const b of blocks.slice(0, 40)) {
					const label = b[1]; tags.push(label);
					if (/PRIVATE KEY/.test(label)) {
						const encrypted = /^ENCRYPTED/.test(label) || /Proc-Type:\s*4,ENCRYPTED/.test(b[2]); let enc2 = encrypted;
						if (label === 'OPENSSH PRIVATE KEY') { try { const d = b64(b[2]); const s = latin1(d, 0, 40); const m = /^openssh-key-v1\0\0\0\0(.)([\s\S]{1,20})/.exec(s); enc2 = !(m && s.indexOf('none') >= 0 && s.indexOf('none') < 30); } catch (_) { /* keep */ } }
						findings.push(enc2 ? mk('Info', cat, `${label} (password-protected)`, 'The key is encrypted with a passphrase.', [ev('PEM', 'block', label)]) : mk('High', cat, `Contains an unencrypted ${label.toLowerCase()}`, 'Anyone who gets this file can act as the key owner. If it is real, treat it as compromised and replace it.', [ev('PEM', 'block', label)]));
					} else if (/^(?:TRUSTED |X509 )?CERTIFICATE$/.test(label) && certs < 4) { try { const x = parseX509(b64(b[2])); if (x) { await certRows(x, rows, findings, cat, certs ? `#${certs + 1} ` : ''); certs++; } else findings.push(mk('Low', cat, 'Certificate block could not be parsed', '', [])); } catch (e) { findings.push(mk('Low', cat, 'Certificate block could not be decoded', clip(e.message, 100), [])); } }
					else if (/PGP PRIVATE/.test(label)) findings.push(mk('High', cat, 'Contains a PGP private key block', 'Anyone who gets this file can sign and decrypt as the key owner.', [ev('PEM', 'block', label)]));
				}
				if (!blocks.length) findings.push(mk('Low', cat, 'BEGIN marker without a complete block', 'The armor is truncated or damaged.', []));
				rows.push(row('PEM blocks', blocks.length));
				const fmtName = blocks.length ? uniq(blocks.map(b => b[1])).slice(0, 3).join(', ') : 'PEM';
				return { type: 'pem', family: 'Security', format: `PEM · ${fmtName}`, rows, tags: uniq(tags), lists: [], findings: findings.length ? findings : [mk('Info', cat, 'PEM data', '', [])] };
			}
			if (u8[0] === 0x30) {
				const x = (() => { try { return parseX509(u8); } catch (_) { return null; } })();
				if (x) { await certRows(x, rows, findings, cat, ''); return { type: 'x509', family: 'Security', format: 'X.509 certificate (DER)', rows, tags: [x.key], lists: [], findings }; }
				const top = tlv(u8, 0); const ks = top ? kids(u8, top) : [];
				if (ks[0] && ks[0].tag === 0x02 && u8[ks[0].vStart] === 3 && ks[1] && ks[1].tag === 0x30) { findings.push(mk('Low', cat, 'PKCS#12 bundle: typically holds a private key', 'Whoever has this file and its password can act as the certificate owner. The contents are encrypted and were not opened.', [ev('PKCS#12', 'structure', 'version 3')])); return { type: 'pkcs12', family: 'Security', format: 'PKCS#12 bundle (.pfx / .p12)', rows, tags: ['password-protected'], lists: [], findings }; }
				if (ks[0] && ks[0].tag === 0x06 && oidStr(u8, ks[0]) === '1.2.840.113549.1.7.2') {
					const names = []; for (let i = 0; i + 8 < u8.length && names.length < 12; i++) if (u8[i] === 0x06 && u8[i + 1] === 3 && u8[i + 2] === 0x55 && u8[i + 3] === 4 && (u8[i + 4] === 3 || u8[i + 4] === 10)) { const v = tlv(u8, i + 5); if (v && v.vEnd - v.vStart < 200) { const s = derStr(u8, v).trim(); if (s && !names.includes(s)) names.push(s); } }
					rows.push(row('Names in the signature', names.join('; ') || 'none readable')); findings.push(mk('Info', cat, 'PKCS#7 signed data', 'The signature and certificate chain were not validated.', [])); return { type: 'pkcs7', family: 'Security', format: 'PKCS#7 / CMS signature', rows, tags: [], lists: [], findings };
				}
				findings.push(mk('Info', cat, 'ASN.1 DER data', 'A DER structure that is not a certificate, PKCS#12 or PKCS#7 file.', [])); return { type: 'der', family: 'Security', format: 'ASN.1 DER data', rows, tags: [], lists: [], findings };
			}
			if (u8[0] & 0x80) {
				const pk = pgpPackets(u8); if (pk.length) {
					for (const p of pk.slice(0, 6)) rows.push(row('PGP packet', `${PGP_TAGS[p.tag] || 'tag ' + p.tag} (${p.len} bytes)`));
					if (pk.some(p => p.tag === 5 || p.tag === 7)) findings.push(mk('High', cat, 'Contains a PGP secret key', 'Anyone who gets this file can sign and decrypt as the key owner unless it is passphrase-protected.', [ev('OpenPGP', 'packet', 'secret key')]));
					const sg = pk.find(p => p.tag === 2); if (sg && u8[sg.start] === 4) { const hl = (u8[sg.start + 4] << 8) | u8[sg.start + 5]; let q = sg.start + 6; const end = q + hl; const algo = { 1: 'RSA', 17: 'DSA', 19: 'ECDSA', 22: 'EdDSA' }[u8[sg.start + 2]] || String(u8[sg.start + 2]); rows.push(row('Signature', `${algo}, hash ${({ 2: 'SHA-1', 8: 'SHA-256', 9: 'SHA-384', 10: 'SHA-512' })[u8[sg.start + 3]] || u8[sg.start + 3]}`));
						const sub = (a, b) => { while (a < b) { let l = u8[a++]; if (l >= 192 && l < 255) l = ((l - 192) << 8) + u8[a++] + 192; else if (l === 255) { l = new DataView(u8.buffer, u8.byteOffset).getUint32(a); a += 4; } const t = u8[a] & 0x7f; if (t === 2) rows.push(row('Created', new Date(new DataView(u8.buffer, u8.byteOffset).getUint32(a + 1) * 1000).toISOString().slice(0, 10))); if (t === 16) rows.push(row('Issuer key id', hex(u8.subarray(a + 1, a + 9)))); if (t === 33) rows.push(row('Issuer fingerprint', hex(u8.subarray(a + 2, a + l)))); a += l; } };
						try { sub(q, end); const ul = (u8[end] << 8) | u8[end + 1]; sub(end + 2, end + 2 + ul); } catch (_) { /* subpackets damaged */ } }
					if (!findings.length) findings.push(mk('Info', cat, 'OpenPGP data', 'No public key is available here, so signatures were not verified.', []));
					return { type: 'pgp', family: 'Security', format: 'OpenPGP binary', rows, tags: [], lists: [], findings };
				}
			}
			if (/^untrusted comment:/.test(head)) { findings.push(mk('Info', cat, 'minisign signature', 'Not verified: no public key is available here.', [])); return { type: 'minisign', family: 'Security', format: 'minisign signature', rows, tags: [], lists: [], findings }; }
			findings.push(mk('Info', cat, 'Signature or key data in an unrecognised format', 'It was not PEM, DER, PGP or minisign. Nothing was verified.', [ev('file', 'entropy', String(entropy(u8)))]));
			return { type: 'sig', family: 'Security', format: `Signature / key data (.${c.ext || 'bin'})`, rows, tags: [], lists: [], findings };
		}
	});
})();
