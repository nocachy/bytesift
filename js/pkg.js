/*
 * ByteSift — package auditor (npm tarballs, PyPI wheels, PyPI sdists). Fully client side, static only.
 *
 * NOTHING IS EVER EXECUTED: install scripts, setup.py and package code are read as text and flagged, not run.
 * Every finding carries evidence ({source, path, value}) so another analyst can reproduce it by opening the same file.
 *
 *   npm .tgz      package.json (install-time hooks, deps, non-registry sources, bin), referenced script files,
 *                 code indicators, native binaries, archive path traversal, SHA-512 SRI integrity string
 *   PyPI .whl     METADATA, entry points, RECORD hash VERIFICATION (tamper check), .pth auto-exec, native extensions
 *   PyPI sdist    PKG-INFO, setup.py (cmdclass / network / exec), pyproject build backend
 *
 * Classic script, loaded after audit.js. Uses globals from js.js: state, JSZip, scanTextChunkForEndpoints, updateProgress.
 * Exposes window.analyzePackageFile (called from js.js) and window.ByteSiftPkg.
 */
(function () {
	'use strict';

	const LIM = { TAR_BYTES: 256 * 1024 * 1024, READ: 1024 * 1024, SCAN_TOTAL: 48 * 1024 * 1024, RECORD_FILES: 400, RECORD_BYTES: 256 * 1024 * 1024 };
	const S = (v, n) => (typeof v === 'string' ? v : v == null ? '' : String(v)).slice(0, n);
	const A = (v, n) => (Array.isArray(v) ? v.slice(0, n) : []);
	const td = new TextDecoder('utf-8');
	const yieldUI = () => new Promise(r => setTimeout(r, 0));

	const LIMITATIONS = [
		'Static analysis only: install scripts, setup.py and package code were read, never executed.',
		'Transitive dependencies were not resolved; only what the archive itself declares was inspected.',
		'The typosquat check compares against a small built-in list of popular package names.',
		'Obfuscated or encrypted payloads can hide behaviour from these checks.',
		'"No indicators found" does not mean the package is safe.'
	];

	// =====================================================================
	// gzip + tar
	// =====================================================================
	const isGzip = (u8) => u8.length > 2 && u8[0] === 0x1f && u8[1] === 0x8b;

	async function gunzip(buffer) {
		if (typeof DecompressionStream === 'undefined') throw new Error('This browser cannot decompress .tgz files (DecompressionStream is missing). Use a current Chrome, Edge, Firefox or Safari.');
		const reader = new Blob([buffer]).stream().pipeThrough(new DecompressionStream('gzip')).getReader();
		const chunks = []; let total = 0;
		for (;;) {
			const { done, value } = await reader.read();
			if (done) break;
			total += value.length;
			if (total > LIM.TAR_BYTES) { await reader.cancel(); throw new Error('The archive expands to more than 256 MB, which is too large to analyze in the browser.'); }
			chunks.push(value);
		}
		const out = new Uint8Array(total); let o = 0;
		for (const c of chunks) { out.set(c, o); o += c.length; }
		return out;
	}

	function parseTar(b) {
		const out = [];
		const cstr = (o, n) => { let e = o; const end = Math.min(o + n, b.length); while (e < end && b[e] !== 0) e++; return td.decode(b.subarray(o, e)); };
		const oct = (o, n) => { const s = cstr(o, n).trim(); return s ? parseInt(s, 8) || 0 : 0; };
		let off = 0, longName = null, pax = {};
		while (off + 512 <= b.length) {
			if (b[off] === 0 && cstr(off, 100) === '') break;                        // end-of-archive block
			let name = cstr(off, 100);
			const size = oct(off + 124, 12);
			const type = b[off + 156] === 0 ? '0' : String.fromCharCode(b[off + 156]);
			if (cstr(off + 257, 5) === 'ustar') { const prefix = cstr(off + 345, 155); if (prefix) name = prefix + '/' + name; }
			const dataOff = off + 512;
			const truncated = dataOff + size > b.length;
			if (type === 'x' || type === 'g') {
				if (type === 'x') {
					pax = {};
					let p = dataOff; const end = Math.min(dataOff + size, b.length);
					while (p < end) {
						let sp = p; while (sp < end && b[sp] !== 0x20) sp++;
						const len = parseInt(td.decode(b.subarray(p, sp)), 10);
						if (!len || p + len > end) break;
						const rec = td.decode(b.subarray(sp + 1, p + len - 1)); const eq = rec.indexOf('=');
						if (eq > 0) pax[rec.slice(0, eq)] = rec.slice(eq + 1);
						p += len;
					}
				}
			} else if (type === 'L') longName = cstr(dataOff, Math.min(size, 4096));
			else {
				const n = (pax.path || longName || name).replace(/^\.\//, '');
				out.push({ name: n, type, size, off: dataOff, link: (type === '1' || type === '2') ? cstr(off + 157, 100) : '', truncated });
				longName = null; pax = {};
			}
			if (truncated) break;
			off = dataOff + Math.ceil(size / 512) * 512;
			if (out.length > 200000) break;
		}
		return out;
	}

	// =====================================================================
	// Static indicators
	// =====================================================================
	const NET_RE = /\b(?:https?\.(?:get|request)|fetch\s*\(|axios|XMLHttpRequest|net\.(?:connect|Socket)|dns\.(?:lookup|resolve)|got\s*\(|urllib|urlopen|requests\.(?:get|post)|socket\.socket|http\.client)/;
	// Secrets stores that tooling has no reason to read: keys, cloud credentials, wallets, browser data.
	const CRED_RE = /(?:\.ssh\/|\bid_rsa\b|\.aws\/credentials|\.git-credentials|\.docker\/config\.json|wallet\.dat|Login Data|\.kube\/config)/;
	// Package-manager config that legitimate tooling (pip, npm, vite, twine…) reads on purpose: reported, but never High.
	const PM_CONFIG_RE = /(?:\.npmrc\b|\.pypirc\b)/;
	const DOWNLOAD_EXEC_RE = /(?:curl|wget)\s[^\n|;]{0,200}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|node|python3?)\b|powershell(?:\.exe)?[^\n]{0,120}(?:-enc\w*|\s-e\s|\biex\b|downloadstring|invoke-expression)|certutil[^\n]{0,80}-urlcache|bitsadmin[^\n]{0,80}\/transfer/i;
	const JS_EXEC_RE = /\b(?:execSync|execFileSync|spawnSync)\s*\(|require\(\s*['"](?:node:)?child_process['"]\s*\)|from\s+['"](?:node:)?child_process['"]/;
	const JS_EVAL_RE = /(?<![.\w])eval\s*\(|new\s+Function\s*\(/;
	const PY_EXEC_RE = /\b(?:os\.system|os\.popen|subprocess\.(?:run|call|Popen|check_output|check_call)|commands\.getoutput)\s*\(/;
	const PY_EVAL_RE = /(?<![.\w])(?:exec|eval)\s*\(/;
	// Environment exfiltration = the whole environment flowing into a network send (usual first step of stealing CI / developer secrets).
	// STRONG: explicit serialisation or a request body. WEAK: a plain copy / enumeration (normal when building a child env),
	// which only counts when a send call is right next to it.
	const ENV_STRONG_JS = /JSON\.stringify\(\s*process\.env\s*\)|\b(?:body|data|json|form)\s*:\s*(?:JSON\.stringify\(\s*)?process\.env\b/;
	const ENV_WEAK_JS = /Object\.(?:entries|keys|values|assign)\(\s*process\.env\s*\)|\.\.\.process\.env\b|\bprocess\.env\s*\)\s*\.(?:end|send)\b/;
	const ENV_STRONG_PY = /json\.dumps\(\s*(?:dict\()?os\.environ\b|\b(?:data|json)\s*=\s*(?:dict\()?os\.environ\b/;
	const ENV_WEAK_PY = /\bdict\(os\.environ\)|\bos\.environ\.copy\(\)/;
	const SEND_NEAR_RE = /\.(?:end|send|post|put|request)\s*\(|\bfetch\s*\(|\baxios\b|\bgot\s*\(|\burlopen\s*\(|\brequests\.(?:post|put)\s*\(|\bsocket\.send(?:all)?\s*\(/;
	const JS_DECODE_RE = /\batob\s*\(|Buffer\.from\([^)]{0,200}['"](?:base64|hex)['"]/;
	const PY_DECODE_RE = /\b(?:b64decode|zlib\.decompress|codecs\.decode|bytes\.fromhex|marshal\.loads)\b/;
	const DECODE_SINK_JS = /(?<![.\w])eval\s*\(|new\s+Function\s*\(|\bvm\.(?:runIn\w+|Script)\b|\b(?:execSync|execFileSync|spawnSync|spawn|execFile)\s*\(/;
	const DECODE_SINK_PY = /(?<![.\w])(?:exec|eval)\s*\(|\bsubprocess\.\w+\s*\(|\bos\.system\s*\(/;

	const clip = (s, n = 180) => s.trim().replace(/\s+/g, ' ').slice(0, n);
	const ev = (source, path, value) => ({ source: S(source, 200), path: S(path, 120), value: S(value, 200) });

	// Returns [{id, sev, title, line, snippet}] for one source file. `install` raises severity for code that runs at install time.
	function scanCode(text, file, lang, install) {
		const hits = [];
		const lines = text.split(/\r?\n/);
		const push = (id, sev, title, i) => hits.push({ id, sev, title, file, line: i + 1, snippet: clip(lines[i] || '') });
		const sevUp = (s) => (install && s === 'Low' ? 'Medium' : s);
		const execRe = lang === 'py' ? PY_EXEC_RE : JS_EXEC_RE, evalRe = lang === 'py' ? PY_EVAL_RE : JS_EVAL_RE;
		const hasNet = NET_RE.test(text);
		let credLine = -1, pmLine = -1, obf = 0, firstObf = -1;
		for (let i = 0; i < lines.length && i < 60000; i++) {
			const ln = lines[i].length > 20000 ? lines[i].slice(0, 20000) : lines[i];
			if (DOWNLOAD_EXEC_RE.test(ln)) push('download-exec', 'High', 'Downloads and executes code', i);
			else {
				if (execRe.test(ln)) push('process-exec', sevUp('Low'), 'Runs shell commands / child processes', i);
				if (evalRe.test(ln)) push('dynamic-eval', sevUp('Low'), lang === 'py' ? 'Evaluates dynamic code (exec / eval)' : 'Evaluates dynamic code (eval / Function)', i);
			}
			if (credLine < 0 && CRED_RE.test(ln)) credLine = i;
			else if (pmLine < 0 && PM_CONFIG_RE.test(ln)) pmLine = i;
			if (lang === 'js') { const m = ln.match(/_0x[0-9a-f]{4,6}/g); if (m) { obf += m.length; if (firstObf < 0) firstObf = i; } }
		}
		// environment dump flowing to the network
		if (hasNet) {
			const strong = lang === 'py' ? ENV_STRONG_PY : ENV_STRONG_JS, weak = lang === 'py' ? ENV_WEAK_PY : ENV_WEAK_JS;
			let ei = lines.findIndex(l => strong.test(l));
			if (ei < 0) {
				// weak pattern: look for a send call within ~250 characters (never "N lines": minified bundles are one huge line)
				for (let i = 0; i < lines.length && ei < 0; i++) {
					const m = weak.exec(lines[i]); if (!m) continue;
					let ctx = lines[i].slice(Math.max(0, m.index - 250), m.index + 250);
					if (lines[i].length < 400) ctx = lines.slice(Math.max(0, i - 2), i + 3).filter(l => l.length < 400).join('\n');
					if (SEND_NEAR_RE.test(ctx)) ei = i;
				}
			}
			if (ei >= 0) push('env-exfil', 'High', 'Sends the whole environment over the network', ei);
		}
		if (credLine >= 0) push('credential-files', hasNet ? 'High' : 'Medium', hasNet ? 'Reads credential files and has network access' : 'References credential files', credLine);
		else if (pmLine >= 0 && hasNet) push('pm-config', 'Low', 'Reads package-manager config (.npmrc / .pypirc)', pmLine);
		if (obf >= 20) push('obfuscation', 'Medium', 'Obfuscated identifiers (_0x…)', firstObf);
		// decode -> execute within a short window
		const decodeRe = lang === 'py' ? PY_DECODE_RE : JS_DECODE_RE, sinkRe = lang === 'py' ? DECODE_SINK_PY : DECODE_SINK_JS;
		const g = new RegExp(decodeRe.source, 'g'); let m, n = 0;
		while ((m = g.exec(text)) && n++ < 200) {
			if (sinkRe.test(text.slice(Math.max(0, m.index - 200), m.index + 400))) {
				const line = text.slice(0, m.index).split('\n').length - 1;
				push('decoded-exec', 'High', 'Decodes data and executes it', Math.min(line, lines.length - 1));
				break;
			}
		}
		return hits;
	}

	// =====================================================================
	// Typosquat indicator (small curated list; labelled as an indicator, never a verdict)
	// =====================================================================
	const POPULAR_NPM = 'react react-dom lodash express axios chalk commander debug request moment async underscore bluebird uuid webpack typescript eslint jquery vue next tslib rxjs yargs minimist mkdirp glob semver fs-extra colors body-parser cors dotenv jsonwebtoken mongoose mysql redis socket.io ws node-fetch cross-env nodemon prettier jest mocha core-js inquirer ora rimraf through2 readable-stream qs cheerio passport bcrypt sequelize puppeteer electron left-pad event-stream isarray inherits safe-buffer string_decoder util-deprecate classnames prop-types styled-components angular redux zod vite rollup esbuild babel-loader nuxt svelte tailwindcss postcss autoprefixer husky sharp'.split(' ');
	const POPULAR_PYPI = 'requests numpy pandas urllib3 boto3 botocore setuptools pip six django flask pyyaml cryptography pillow scipy matplotlib sqlalchemy jinja2 click certifi idna chardet attrs pytest beautifulsoup4 lxml selenium tensorflow torch scikit-learn colorama python-dateutil pytz packaging wheel tqdm psycopg2 redis aiohttp paramiko openpyxl pydantic fastapi httpx rich black mypy jsonschema protobuf grpcio google-auth typing-extensions charset-normalizer markupsafe werkzeug pyjwt pycparser cffi rsa pyasn1 docutils pygments toml tomli yarl multidict zipp importlib-metadata'.split(' ');
	const norm = (n, eco) => (eco === 'pypi' ? n.toLowerCase().replace(/[-_.]+/g, '-') : n.toLowerCase());
	const squash = (n) => n.replace(/[-_.]/g, '');
	function within1(a, b) {                                              // Damerau-style distance <= 1
		if (a === b) return false;
		if (Math.abs(a.length - b.length) > 1) return false;
		if (a.length === b.length) {
			let i = 0; while (i < a.length && a[i] === b[i]) i++;
			if (a.slice(i + 1) === b.slice(i + 1)) return true;                                    // substitution
			return a[i] === b[i + 1] && a[i + 1] === b[i] && a.slice(i + 2) === b.slice(i + 2);  // transposition
		}
		const [s, l] = a.length < b.length ? [a, b] : [b, a];
		let i = 0; while (i < s.length && s[i] === l[i]) i++;
		return s.slice(i) === l.slice(i + 1);                                                      // insertion / deletion
	}
	const KNOWN_OK = new Set('color colour colors-cli debug-js request-promise requests-toolbelt requests-oauthlib requests-file requests-mock pyyaml-env-tag ruamel-yaml python-dotenv django-environ pytest-cov pytest-mock typing-extension'.split(' '));
	function typosquatOf(name, eco) {
		if (/^@/.test(name)) return null;                                  // scoped names: not comparable with this list
		const n = norm(name, eco), list = eco === 'pypi' ? POPULAR_PYPI : POPULAR_NPM;
		if (list.includes(n) || KNOWN_OK.has(n)) return null;              // it IS the popular package (or a well-known legitimate neighbour)
		for (const p of list) {
			if (p.length < 5) continue;
			if (squash(n) === squash(p) || within1(n, p)) return p;
		}
		return null;
	}

	// =====================================================================
	// helpers
	// =====================================================================
	const mkFinding = (sev, title, detail, evidence) => ({ sev, cat: 'Package', title: S(title, 200), detail: S(detail || '', 400), evidence: A(evidence, 4) });
	const b64 = (u8) => { let s = ''; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000)); return btoa(s); };
	const b64url = (u8) => b64(u8).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
	const CODE_EXT = { js: 'js', cjs: 'js', mjs: 'js', jsx: 'js', ts: 'js', sh: 'js', bash: 'js', bat: 'js', cmd: 'js', ps1: 'js', py: 'py' };
	const NATIVE_RE = /\.(?:node|so(?:\.\d+)*|dll|dylib|exe|pyd|wasm|a|o)$/i;
	const extOf = (p) => { const m = p.toLowerCase().match(/\.([a-z0-9]+)$/); return m ? m[1] : ''; };
	const purlEncode = (s) => s.replace(/^@/, '%40');

	function addScanned(text, label) {
		if (typeof scanTextChunkForEndpoints === 'function') scanTextChunkForEndpoints(text, label);      // endpoints + secrets + backend services
		if (typeof state !== 'undefined' && state.scannedFiles && state.scannedFiles.length < 5000) state.scannedFiles.push(label);
	}

	// Aggregate raw code hits into findings (one per rule, count + up to 3 evidence rows).
	function hitsToFindings(allHits, F) {
		const byRule = new Map();
		for (const h of allHits) { const k = h.id + '|' + h.sev; if (!byRule.has(k)) byRule.set(k, { h0: h, items: [] }); byRule.get(k).items.push(h); }
		for (const { h0, items } of byRule.values()) {
			const files = [...new Set(items.map(i => i.file))];
			F.push(mkFinding(h0.sev, `${h0.title} (${items.length} place${items.length > 1 ? 's' : ''} in ${files.length} file${files.length > 1 ? 's' : ''})`,
				h0.id === 'process-exec' || h0.id === 'dynamic-eval' ? 'Common in build tools; review whether it is expected for this package.' : '',
				items.slice(0, 3).map(i => ev(i.file, 'line ' + i.line, i.snippet))));
		}
	}

	// =====================================================================
	// npm
	// =====================================================================
	const INSTALL_HOOKS = ['preinstall', 'install', 'postinstall'];
	const LIFECYCLE = [...INSTALL_HOOKS, 'prepare', 'prepublish', 'prepublishOnly', 'prepack', 'postpack', 'dependencies'];
	const NON_REGISTRY = /^(?:git\+|git:|github:|gitlab:|bitbucket:|https?:|file:|ssh:|link:|[\w.-]+\/[\w.-]+(?:#.*)?$)/i;

	async function analyzeNpm(entries, bytes, file, buffer) {
		const F = [], pkg = { eco: 'npm', kind: 'npm-tarball', scripts: [], deps: { runtime: 0, dev: 0, optional: 0, peer: 0, list: [] }, bins: [], entryPoints: [], natives: [], files: { count: 0, bytes: 0 }, notable: [], record: null };
		const files = entries.filter(e => e.type === '0' || e.type === '7');
		const pj = files.find(e => /^[^/]+\/package\.json$/.test(e.name));
		const root = pj.name.replace(/package\.json$/, '');
		let meta;
		try { meta = JSON.parse(td.decode(bytes.subarray(pj.off, pj.off + Math.min(pj.size, LIM.READ)))); } catch (e) { throw new Error('package.json inside the tarball is not valid JSON.'); }
		const name = S(meta.name, 214), version = S(meta.version, 64);
		Object.assign(pkg, {
			name, version, purl: `pkg:npm/${purlEncode(name)}@${version}`, description: S(meta.description, 240), license: S(typeof meta.license === 'object' && meta.license ? meta.license.type : meta.license, 80),
			homepage: S(meta.homepage, 200), repository: S(typeof meta.repository === 'object' && meta.repository ? meta.repository.url : meta.repository, 200),
			author: S(typeof meta.author === 'object' && meta.author ? meta.author.name : meta.author, 120)
		});
		pkg.files.count = files.length; pkg.files.bytes = files.reduce((n, f) => n + f.size, 0);
		pkg.integrity = 'sha512-' + b64(new Uint8Array(await crypto.subtle.digest('SHA-512', buffer)));

		// --- archive hygiene
		const slip = entries.filter(e => /(?:^|\/)\.\.(?:\/|$)/.test(e.name) || /^\//.test(e.name));
		if (slip.length) F.push(mkFinding('High', 'Archive entries escape the package directory (path traversal)', 'Extracting this tarball with a naive extractor could overwrite files outside the target folder.', slip.slice(0, 3).map(e => ev('tar entry', 'name', e.name))));
		const links = entries.filter(e => e.type === '1' || e.type === '2');
		if (links.length) F.push(mkFinding('Medium', `${links.length} symbolic / hard link${links.length > 1 ? 's' : ''} in the archive`, 'npm tarballs normally contain only regular files.', links.slice(0, 3).map(e => ev('tar entry', e.name, '→ ' + e.link))));
		if (entries.some(e => e.truncated)) F.push(mkFinding('Medium', 'The tarball is truncated or corrupt', 'An entry claims more data than the archive contains.', []));
		const rootDirs = new Set(entries.map(e => e.name.split('/')[0]));
		if (rootDirs.size > 1) F.push(mkFinding('Low', 'Entries outside the single top-level package/ folder', [...rootDirs].slice(0, 5).join(', '), []));

		// --- lifecycle scripts
		const scripts = (meta.scripts && typeof meta.scripts === 'object') ? meta.scripts : {};
		const readFile = (rel) => { const clean = rel.replace(/^\.\//, ''); const e = files.find(f => f.name === root + clean); return e ? { e, text: td.decode(bytes.subarray(e.off, e.off + Math.min(e.size, LIM.READ))) } : null; };
		const referenced = new Set();
		const allHits = [];
		for (const hook of LIFECYCLE) {
			if (typeof scripts[hook] !== 'string') continue;
			const cmd = scripts[hook];
			const install = INSTALL_HOOKS.includes(hook);
			pkg.scripts.push({ hook, command: S(cmd, 300), install });
			const evid = [ev('package.json', `scripts.${hook}`, cmd)];
			let sev = install ? 'Medium' : 'Low', why = install ? 'Runs automatically when the package is installed.' : 'Runs on publish / on git installs, not on a normal registry install.';
			if (DOWNLOAD_EXEC_RE.test(cmd)) { sev = 'High'; why = 'The command downloads and executes remote code.'; }
			// follow the files the command runs
			const tokens = [...cmd.matchAll(/(?:^|[\s;&|(])(?:node|sh|bash|zsh|python3?|ruby|perl|ts-node)?\s*((?:\.\/)?[\w@.\/-]+\.(?:js|cjs|mjs|sh|py|ts|bat|cmd|ps1))\b/g)].map(m => m[1]);
			for (const m of cmd.matchAll(/require\(\s*['"](\.{1,2}\/[^'"]+)['"]\s*\)/g)) tokens.push(m[1], m[1] + '.js', m[1] + '/index.js');
			for (const t of [...new Set(tokens)].slice(0, 6)) {
				const r = readFile(t);
				if (!r) continue;
				referenced.add(root + t.replace(/^\.\//, ''));
				const lang = CODE_EXT[extOf(t)] === 'py' ? 'py' : 'js';
				const hits = scanCode(r.text, root.length ? r.e.name.slice(root.length) : r.e.name, lang, install);
				const high = hits.filter(h => h.sev === 'High');
				if (install && NET_RE.test(r.text) && sev !== 'High') { why = 'Runs on install and the script performs network requests.'; evid.push(ev(r.e.name.slice(root.length), 'network access', 'uses ' + (r.text.match(NET_RE) || [''])[0])); }
				if (high.length) { sev = install ? 'High' : sev; high.slice(0, 2).forEach(h => evid.push(ev(h.file, 'line ' + h.line, h.snippet))); why = high[0].title + ' in a file run by this hook.'; }
				else hits.slice(0, 1).forEach(h => evid.push(ev(h.file, 'line ' + h.line, h.snippet)));
				allHits.push(...hits);
			}
			F.push(mkFinding(sev, `${install ? 'Install-time' : 'Lifecycle'} script: ${hook}`, why, evid));
		}
		if (files.some(f => f.name === root + 'binding.gyp') && !INSTALL_HOOKS.some(h => typeof scripts[h] === 'string')) F.push(mkFinding('Medium', 'Builds native code on install (binding.gyp)', 'npm runs node-gyp rebuild implicitly when binding.gyp is present and no install script is declared.', [ev('binding.gyp', 'file', 'present')]));

		// --- dependencies
		const depMaps = [['dependencies', 'run', 'runtime'], ['devDependencies', 'dev', 'dev'], ['optionalDependencies', 'opt', 'optional'], ['peerDependencies', 'peer', 'peer']];
		const nonReg = [], loose = [];
		for (const [key, t, ctr] of depMaps) {
			const m = meta[key]; if (!m || typeof m !== 'object') continue;
			for (const [dn, spec] of Object.entries(m)) {
				pkg.deps[ctr]++;
				if (pkg.deps.list.length < 400) pkg.deps.list.push({ n: S(dn, 120), v: S(String(spec), 120), t });
				if (t === 'run' || t === 'opt') {
					if (NON_REGISTRY.test(String(spec))) nonReg.push(ev('package.json', `${key}.${dn}`, spec));
					else if (/^(?:\*|latest|)$/.test(String(spec).trim())) loose.push(ev('package.json', `${key}.${dn}`, spec || '(empty)'));
				}
			}
		}
		if (nonReg.length) F.push(mkFinding('Medium', `${nonReg.length} dependenc${nonReg.length > 1 ? 'ies' : 'y'} from a non-registry source`, 'git / URL / file dependencies bypass registry integrity records and can change without a version bump.', nonReg.slice(0, 3)));
		if (loose.length) F.push(mkFinding('Low', `${loose.length} unpinned dependenc${loose.length > 1 ? 'ies' : 'y'} ("*" / "latest")`, 'Whatever version is newest at install time is used.', loose.slice(0, 3)));
		const depTypos = [...Object.keys(meta.dependencies || {})].map(d => [d, typosquatOf(d, 'npm')]).filter(x => x[1]);
		if (depTypos.length) F.push(mkFinding('Low', `Dependency name very close to a popular package`, 'A one-character difference from a well-known name is a typosquat pattern, but is also common for legitimate packages. Verify it is intended.', depTypos.slice(0, 3).map(([d, p]) => ev('package.json', `dependencies.${d}`, `close to "${p}"`))));
		const ts = typosquatOf(name, 'npm');
		if (ts) F.push(mkFinding(INSTALL_HOOKS.some(h => typeof scripts[h] === 'string') ? 'Medium' : 'Low', `Package name is very close to the popular package "${ts}"`, 'This is an indicator, not proof: legitimate packages can have similar names.', [ev('package.json', 'name', name)]));
		if (!pkg.repository) F.push(mkFinding('Info', 'No repository declared', 'Without a source repository the code cannot be compared with its published source.', []));
		if (!pkg.license) F.push(mkFinding('Info', 'No license declared', '', []));

		// --- bin / main
		const bin = meta.bin; if (typeof bin === 'string') pkg.bins.push(name); else if (bin && typeof bin === 'object') pkg.bins.push(...Object.keys(bin).slice(0, 20));

		// --- files: natives, notable, code scan
		const nat = [], hidden = [];
		let scanned = 0, budget = LIM.SCAN_TOTAL;
		for (const f of files) {
			const rel = f.name.slice(root.length);
			if (NATIVE_RE.test(rel)) nat.push(f);
			if (/(?:^|\/)\.(?:env|npmrc|pypirc|git-credentials)(?:\.|$)/.test(rel) || /(?:^|\/)id_(?:rsa|dsa|ecdsa|ed25519)$|\.pem$|\.p12$|\.pfx$|\.keystore$/.test(rel)) hidden.push(f);
		}
		pkg.natives = nat.slice(0, 40).map(f => ({ path: S(f.name.slice(root.length), 200), size: f.size }));
		if (nat.length) F.push(mkFinding(nat.some(f => /\.(?:exe|dll)$/i.test(f.name)) ? 'Medium' : 'Low', `Ships ${nat.length} prebuilt native binar${nat.length > 1 ? 'ies' : 'y'}`, 'Binary files cannot be reviewed as source. Check they match the project\'s published build.', nat.slice(0, 3).map(f => ev(f.name.slice(root.length), 'size', f.size + ' bytes'))));
		if (hidden.length) { pkg.notable.push(...hidden.slice(0, 20).map(f => ({ path: f.name.slice(root.length), why: 'credential / key file' }))); F.push(mkFinding('High', `${hidden.length} credential or key file${hidden.length > 1 ? 's' : ''} inside the package`, 'Published packages should never contain .env, .npmrc or private keys.', hidden.slice(0, 3).map(f => ev(f.name.slice(root.length), 'file', f.size + ' bytes')))); }

		const codeFiles = files.filter(f => CODE_EXT[extOf(f.name)] && !/\.d\.[cm]?ts$/.test(f.name) && f.size > 0 && f.size < 4 * LIM.READ).sort((a, b) => a.size - b.size);
		for (let i = 0; i < codeFiles.length; i++) {
			const f = codeFiles[i], rel = f.name.slice(root.length);
			if (budget <= 0) break;
			const slice = bytes.subarray(f.off, f.off + Math.min(f.size, LIM.READ)); budget -= slice.length;
			const text = td.decode(slice); scanned++;
			if (!referenced.has(f.name)) allHits.push(...scanCode(text, rel, CODE_EXT[extOf(f.name)] === 'py' ? 'py' : 'js', false));
			addScanned(text, rel);
			if (i % 40 === 39) await yieldUI();
		}
		// package.json itself (URLs in metadata)
		addScanned(td.decode(bytes.subarray(pj.off, pj.off + Math.min(pj.size, LIM.READ))), 'package.json');
		const seen = new Set(); const dedup = allHits.filter(h => { const k = h.id + h.file + h.line; if (seen.has(k)) return false; seen.add(k); return true; });
		hitsToFindings(dedup, F);
		if (scanned < codeFiles.length) F.push(mkFinding('Info', `Scanned ${scanned} of ${codeFiles.length} code files`, 'The scan budget was reached; remaining files were not read.', []));
		pkg.findings = F;
		return pkg;
	}

	// =====================================================================
	// PyPI
	// =====================================================================
	function parseRfc822(text) {
		const out = {}; const multi = {};
		let key = null;
		for (const line of text.split(/\r?\n/)) {
			if (line === '') break;                                          // headers end at the first blank line
			if (/^\s/.test(line) && key) { out[key] += ' ' + line.trim(); continue; }
			const i = line.indexOf(':'); if (i < 1) continue;
			key = line.slice(0, i).trim(); const v = line.slice(i + 1).trim();
			(multi[key] = multi[key] || []).push(v); out[key] = out[key] === undefined ? v : out[key];
		}
		return { first: out, all: multi };
	}
	function parseCsvLine(line) {
		const out = []; let cur = '', q = false;
		for (let i = 0; i < line.length; i++) {
			const c = line[i];
			if (q) { if (c === '"') { if (line[i + 1] === '"') { cur += '"'; i++; } else q = false; } else cur += c; }
			else if (c === '"') q = true; else if (c === ',') { out.push(cur); cur = ''; } else cur += c;
		}
		out.push(cur); return out;
	}
	function pyMeta(pkg, md, eco) {
		const f = md.first, all = md.all;
		pkg.name = S(f.Name, 214); pkg.version = S(f.Version, 64);
		pkg.purl = `pkg:pypi/${norm(pkg.name, 'pypi')}@${pkg.version}`;
		pkg.description = S(f.Summary, 240); pkg.license = S(f['License-Expression'] || (f.License && f.License.length < 120 ? f.License : '') || (all.Classifier || []).find(c => /^License ::/.test(c)) || '', 100);
		pkg.homepage = S(f['Home-page'] || '', 200); pkg.author = S(f.Author || f['Author-email'] || '', 120);
		pkg.repository = S((all['Project-URL'] || []).find(u => /source|repo|github|code/i.test(u)) || '', 200);
		for (const r of A(all['Requires-Dist'], 500)) {
			const extra = /extra\s*==/.test(r);
			pkg.deps[extra ? 'optional' : 'runtime']++;
			if (pkg.deps.list.length < 400) pkg.deps.list.push({ n: S(r.split(/[\s;(<>=!~\[@]/)[0], 120), v: S(r, 120), t: extra ? 'opt' : 'run' });
		}
	}
	function pyDepFindings(pkg, F, md) {
		const direct = A(md.all['Requires-Dist'], 500).filter(r => /\s@\s*(?:https?|git\+|file):/.test(r));
		if (direct.length) F.push(mkFinding('Medium', `${direct.length} dependenc${direct.length > 1 ? 'ies' : 'y'} pinned to a direct URL`, 'Direct URL requirements bypass the index and its hashes.', direct.slice(0, 3).map(r => ev('METADATA', 'Requires-Dist', r))));
		const typos = A(md.all['Requires-Dist'], 500).filter(r => !/extra\s*==/.test(r)).map(r => r.split(/[\s;(<>=!~\[@]/)[0]).map(d => [d, typosquatOf(d, 'pypi')]).filter(x => x[1]);
		if (typos.length) F.push(mkFinding('Low', 'Dependency name very close to a popular package', 'A one-character difference from a well-known name is a typosquat pattern, but is also common for legitimate packages. Verify it is intended.', typos.slice(0, 3).map(([d, p]) => ev('METADATA', 'Requires-Dist', `${d} (close to "${p}")`))));
		const ts = typosquatOf(pkg.name, 'pypi');
		if (ts) F.push(mkFinding('Low', `Package name is very close to the popular package "${ts}"`, 'This is an indicator, not proof: legitimate packages can have similar names.', [ev('METADATA', 'Name', pkg.name)]));
		if (!pkg.license) F.push(mkFinding('Info', 'No license declared', '', []));
	}

	async function analyzeWheel(file, buffer) {
		const zip = await JSZip.loadAsync(buffer);
		const names = Object.keys(zip.files).filter(k => !zip.files[k].dir);
		const di = names.find(n => /^[^/]+\.dist-info\/METADATA$/.test(n));
		if (!di) throw new Error('No *.dist-info/METADATA found: this is not a valid wheel.');
		const distInfo = di.replace(/METADATA$/, '');
		const F = [], pkg = { eco: 'pypi', kind: 'pypi-wheel', scripts: [], deps: { runtime: 0, dev: 0, optional: 0, peer: 0, list: [] }, bins: [], entryPoints: [], natives: [], files: { count: names.length, bytes: 0 }, notable: [], record: null };
		const md = parseRfc822(await zip.file(di).async('string'));
		pyMeta(pkg, md);
		pkg.integrity = '';

		// filename vs metadata
		const fm = file.name.match(/^([^-]+)-([^-]+)(?:-\d[^-]*)?-[^-]+-[^-]+-[^-]+\.whl$/);
		if (fm && (norm(fm[1], 'pypi') !== norm(pkg.name, 'pypi') || fm[2].replace(/_/g, '-') !== pkg.version.replace(/_/g, '-'))) F.push(mkFinding('Medium', 'File name disagrees with the wheel metadata', 'A renamed or re-packed wheel may not be what its name claims.', [ev(file.name, 'file name', `${fm[1]} ${fm[2]}`), ev('METADATA', 'Name / Version', `${pkg.name} ${pkg.version}`)]));

		// --- RECORD: verify every listed hash (a real, reproducible tamper check)
		const recName = distInfo + 'RECORD';
		if (!zip.file(recName)) F.push(mkFinding('Medium', 'Wheel has no RECORD file', 'RECORD lists the hash of every installed file; without it integrity cannot be checked.', []));
		else {
			const rows = (await zip.file(recName).async('string')).split(/\r?\n/).filter(Boolean).map(parseCsvLine);
			const listed = new Map(rows.map(r => [r[0], r]));
			const mism = [], missing = []; let verified = 0, bytesDone = 0;
			const toCheck = rows.filter(r => r[1] && /^sha256=/.test(r[1]) && r[0] !== recName).slice(0, LIM.RECORD_FILES);
			for (let i = 0; i < toCheck.length; i++) {
				const [p, h] = toCheck[i];
				const zf = zip.file(p);
				if (!zf) { missing.push(p); continue; }
				if (bytesDone > LIM.RECORD_BYTES) break;
				const data = await zf.async('uint8array'); bytesDone += data.length;
				const got = b64url(new Uint8Array(await crypto.subtle.digest('SHA-256', data)));
				if (got !== h.slice(7)) mism.push(ev(p, 'sha256', `RECORD ${h.slice(7, 23)}… ≠ file ${got.slice(0, 16)}…`)); else verified++;
				if (i % 20 === 19) await yieldUI();
			}
			const unlisted = names.filter(n => !listed.has(n) && !/\.dist-info\/(?:RECORD|RECORD\.jws|RECORD\.p7s)$/.test(n));
			pkg.record = { verified, mismatched: mism.length, missing: missing.length, unlisted: unlisted.length, total: toCheck.length };
			if (mism.length) F.push(mkFinding('High', `${mism.length} file${mism.length > 1 ? 's' : ''} do not match the hashes in RECORD`, 'These files were modified after the wheel was built, or RECORD was edited. The wheel is not what its builder produced.', mism.slice(0, 4)));
			if (unlisted.length) F.push(mkFinding('Medium', `${unlisted.length} file${unlisted.length > 1 ? 's' : ''} in the wheel are not listed in RECORD`, 'Extra files were added after the wheel was built.', unlisted.slice(0, 4).map(n => ev(n, 'RECORD', 'not listed'))));
			if (missing.length) F.push(mkFinding('Low', `${missing.length} file${missing.length > 1 ? 's' : ''} listed in RECORD are missing`, '', missing.slice(0, 3).map(n => ev(n, 'RECORD', 'listed but absent'))));
		}

		// --- entry points, .pth, natives
		const epName = distInfo + 'entry_points.txt';
		if (zip.file(epName)) {
			const ep = await zip.file(epName).async('string'); let sec = '';
			for (const line of ep.split(/\r?\n/)) { const s = line.match(/^\[(.+)\]$/); if (s) { sec = s[1]; continue; } const m = line.match(/^([^=#;\s][^=]*)=\s*(.+)$/); if (m && /^(?:console|gui)_scripts$/.test(sec) && pkg.entryPoints.length < 20) pkg.entryPoints.push(S(`${m[1].trim()} → ${m[2].trim()}`, 160)); }
		}
		const pth = names.filter(n => /\.pth$/i.test(n));
		for (const p of pth) {
			const t = await zip.file(p).async('string');
			const imp = t.split(/\r?\n/).filter(l => /^\s*import\s/.test(l));
			if (imp.length) {
				pkg.notable.push({ path: p, why: 'code in .pth' });
				const risky = imp.some(l => /\b(?:exec|eval|compile|marshal|zlib|b64decode|base64|subprocess|os\.system|popen|urlopen|urllib|socket|requests|ctypes)\b/.test(l));
				F.push(mkFinding(risky ? 'High' : 'Medium', risky ? '.pth file runs suspicious code on every Python start' : '.pth file executes code on every Python start', 'Lines beginning with "import" in a .pth file run whenever the interpreter starts, a known persistence technique. ' + (risky ? 'This one decodes, evaluates, spawns processes or opens network connections.' : 'Some legitimate packages (e.g. setuptools) use it for import hooks; review the line.'), imp.slice(0, 2).map(l => ev(p, 'import line', clip(l)))));
			}
		}
		const nat = names.filter(n => NATIVE_RE.test(n));
		pkg.natives = nat.slice(0, 40).map(n => ({ path: S(n, 200), size: (zip.files[n]._data && zip.files[n]._data.uncompressedSize) || 0 }));
		if (nat.length) F.push(mkFinding('Low', `Ships ${nat.length} native extension${nat.length > 1 ? 's' : ''}`, 'Compiled code cannot be reviewed as source.', nat.slice(0, 3).map(n => ev(n, 'file', 'native binary'))));

		// --- code scan
		const allHits = [];
		const pys = names.filter(n => /\.py$/.test(n));
		let budget = LIM.SCAN_TOTAL;
		for (let i = 0; i < pys.length && budget > 0; i++) {
			const t = (await zip.file(pys[i]).async('string')); budget -= t.length;
			allHits.push(...scanCode(t.slice(0, LIM.READ), pys[i], 'py', false));
			addScanned(t.slice(0, LIM.READ), pys[i]);
			if (i % 40 === 39) await yieldUI();
		}
		addScanned(await zip.file(di).async('string'), 'METADATA');
		hitsToFindings(allHits, F);
		pyDepFindings(pkg, F, md);
		pkg.findings = F;
		return pkg;
	}

	async function analyzeSdist(entries, bytes) {
		const F = [], pkg = { eco: 'pypi', kind: 'pypi-sdist', scripts: [], deps: { runtime: 0, dev: 0, optional: 0, peer: 0, list: [] }, bins: [], entryPoints: [], natives: [], files: { count: 0, bytes: 0 }, notable: [], record: null };
		const files = entries.filter(e => e.type === '0' || e.type === '7');
		const read = (e, max = LIM.READ) => td.decode(bytes.subarray(e.off, e.off + Math.min(e.size, max)));
		const pi = files.find(e => /^[^/]+\/PKG-INFO$/.test(e.name));
		const root = pi.name.replace(/PKG-INFO$/, '');
		const md = parseRfc822(read(pi)); pyMeta(pkg, md);
		pkg.files.count = files.length; pkg.files.bytes = files.reduce((n, f) => n + f.size, 0);
		const slip = entries.filter(e => /(?:^|\/)\.\.(?:\/|$)/.test(e.name) || /^\//.test(e.name));
		if (slip.length) F.push(mkFinding('High', 'Archive entries escape the package directory (path traversal)', '', slip.slice(0, 3).map(e => ev('tar entry', 'name', e.name))));
		const allHits = [];
		const setup = files.find(e => e.name === root + 'setup.py');
		if (setup) {
			const t = read(setup); addScanned(t, 'setup.py');
			const hits = scanCode(t, 'setup.py', 'py', true); allHits.push(...hits);
			const lines = t.split(/\r?\n/);
			const cm = lines.findIndex(l => /\bcmdclass\s*=/.test(l)) ;
			if (cm >= 0 && /\b(?:install|develop|egg_info|build_py|build_ext|sdist)\b/.test(t)) F.push(mkFinding('Medium', 'setup.py overrides install-time commands (cmdclass)', 'Custom command classes run arbitrary Python when the package is installed from source.', [ev('setup.py', 'line ' + (cm + 1), clip(lines[cm]))]));
			if (NET_RE.test(t)) { const li = lines.findIndex(l => NET_RE.test(l)); F.push(mkFinding(hits.some(h => h.sev === 'High') ? 'High' : 'Medium', 'setup.py performs network access', 'Building or installing should not need to contact remote hosts.', [ev('setup.py', 'line ' + (li + 1), clip(lines[li]))])); }
			pkg.scripts.push({ hook: 'setup.py', command: 'executed by pip when installing from source', install: true });
			F.push(mkFinding('Low', 'Installing from this sdist runs setup.py', 'Source distributions execute build code on the installing machine; prefer wheels where available.', [ev('setup.py', 'file', t.length + ' chars')]));
		}
		const pp = files.find(e => e.name === root + 'pyproject.toml');
		if (pp) {
			const t = read(pp); addScanned(t, 'pyproject.toml');
			const bb = t.match(/build-backend\s*=\s*["']([^"']+)["']/), bp = /backend-path\s*=/.test(t);
			if (bp) F.push(mkFinding('Medium', 'Uses an in-tree build backend (backend-path)', 'The build backend is code shipped inside this package and runs at install.', [ev('pyproject.toml', 'backend-path', clip((t.match(/backend-path[^\n]*/) || [''])[0]))]));
			if (bb) pkg.scripts.push({ hook: 'build-backend', command: bb[1], install: true });
		}
		let budget = LIM.SCAN_TOTAL;
		for (const f of files.filter(f => /\.py$/.test(f.name) && f !== setup && f.size < 4 * LIM.READ)) {
			if (budget <= 0) break; const t = read(f); budget -= t.length;
			allHits.push(...scanCode(t, f.name.slice(root.length), 'py', false)); addScanned(t, f.name.slice(root.length));
		}
		const nat = files.filter(f => NATIVE_RE.test(f.name));
		pkg.natives = nat.slice(0, 40).map(f => ({ path: S(f.name.slice(root.length), 200), size: f.size }));
		if (nat.length) F.push(mkFinding('Low', `Contains ${nat.length} prebuilt binary file${nat.length > 1 ? 's' : ''} in a source distribution`, 'Source distributions normally ship source, not binaries.', nat.slice(0, 3).map(f => ev(f.name.slice(root.length), 'size', f.size + ' bytes'))));
		addScanned(read(pi), 'PKG-INFO');
		hitsToFindings(allHits, F);
		pyDepFindings(pkg, F, md);
		pkg.findings = F;
		return pkg;
	}

	// =====================================================================
	// Entry point called from js.js
	// =====================================================================
	async function analyzePackageFile(file, buffer, ext) {
		const head = new Uint8Array(buffer, 0, Math.min(4, buffer.byteLength));
		let pkg = null, format = '', mime = '', type = '';

		if (ext === 'whl') {
			updateProgress('Reading wheel...', 'Parsing METADATA and verifying RECORD hashes', 40);
			pkg = await analyzeWheel(file, buffer); format = 'Python wheel (.whl)'; mime = 'application/zip'; type = 'pypi-wheel';
		} else if (isGzip(head) || ext === 'tar') {
			updateProgress('Decompressing...', 'Reading tar archive', 25);
			const bytes = isGzip(head) ? await gunzip(buffer) : new Uint8Array(buffer);
			const entries = parseTar(bytes);
			const files = entries.filter(e => e.type === '0' || e.type === '7');
			if (files.some(e => /^[^/]+\/package\.json$/.test(e.name))) {
				updateProgress('Auditing npm package...', 'Install scripts, dependencies, code indicators', 55);
				pkg = await analyzeNpm(entries, bytes, file, buffer); format = 'npm package tarball (.tgz)'; mime = 'application/gzip'; type = 'npm-tarball';
			} else if (files.some(e => /^[^/]+\/PKG-INFO$/.test(e.name))) {
				updateProgress('Auditing Python sdist...', 'setup.py, pyproject.toml, code indicators', 55);
				pkg = await analyzeSdist(entries, bytes); format = 'Python source distribution (.tar.gz)'; mime = 'application/gzip'; type = 'pypi-sdist';
			} else return false;   // not npm / sdist: the format registry (crate, gem, container image, tar ...) gets a turn
		} else return false;

		const au = ensure();
		au.pkg = pkg; au.empty = false;
		state.detectedFormat = format;
		state.mimeType = mime || state.mimeType;
		state.appIdentifier = `${pkg.name}@${pkg.version}`;
		state.artifact = { type, ecosystem: pkg.eco, name: pkg.name, version: pkg.version, purl: pkg.purl };
		if (!state.scannedFiles.length) state.scannedFiles.push(file.name);
		return true;
	}
	const ensure = () => { if (!state.audit) state.audit = window.newAuditState(); return state.audit; };

	// =====================================================================
	// Report round trip + UI
	// =====================================================================
	function sanitize(p) {
		if (!p || typeof p !== 'object') return null;
		const eco = p.eco === 'pypi' ? 'pypi' : 'npm';
		const d = p.deps && typeof p.deps === 'object' ? p.deps : {};
		const n = (v) => (Number.isFinite(v) && v >= 0 ? Math.min(v, 1e7) : 0);
		return {
			eco, kind: ['npm-tarball', 'pypi-wheel', 'pypi-sdist'].includes(p.kind) ? p.kind : (eco === 'npm' ? 'npm-tarball' : 'pypi-wheel'),
			name: S(p.name, 214), version: S(p.version, 64), purl: S(p.purl, 300), description: S(p.description, 240), license: S(p.license, 100),
			homepage: S(p.homepage, 200), repository: S(p.repository, 200), author: S(p.author, 120), integrity: /^sha512-[A-Za-z0-9+/=]{20,100}$/.test(p.integrity || '') ? p.integrity : '',
			scripts: A(p.scripts, 14).filter(s => s && s.hook).map(s => ({ hook: S(s.hook, 40), command: S(s.command, 300), install: !!s.install })),
			deps: { runtime: n(d.runtime), dev: n(d.dev), optional: n(d.optional), peer: n(d.peer), list: A(d.list, 150).filter(x => x && x.n).map(x => ({ n: S(x.n, 120), v: S(x.v, 120), t: ['run', 'dev', 'opt', 'peer'].includes(x.t) ? x.t : 'run' })) },
			bins: A(p.bins, 20).map(x => S(x, 80)), entryPoints: A(p.entryPoints, 20).map(x => S(x, 160)),
			natives: A(p.natives, 40).filter(x => x && x.path).map(x => ({ path: S(x.path, 200), size: n(x.size) })),
			files: { count: n(p.files && p.files.count), bytes: n(p.files && p.files.bytes) },
			notable: A(p.notable, 30).filter(x => x && x.path).map(x => ({ path: S(x.path, 200), why: S(x.why, 60) })),
			record: p.record && typeof p.record === 'object' ? { verified: n(p.record.verified), mismatched: n(p.record.mismatched), missing: n(p.record.missing), unlisted: n(p.record.unlisted), total: n(p.record.total) } : null,
			findings: []
		};
	}
	// What goes into the published report (findings travel in audit.findings, not here).
	function forReport(p) {
		const c = JSON.parse(JSON.stringify(p)); delete c.findings;
		c.deps.list = c.deps.list.slice(0, 150); c.natives = c.natives.slice(0, 40); c.notable = c.notable.slice(0, 30);
		return c;
	}

	function renderCard(p, h) {
		const { esc, card, chip, SEV } = h;
		const row = (l, v, mono) => v ? `<div class="flex flex-wrap gap-x-3 text-xs"><span class="w-28 shrink-0 text-slate-500">${esc(l)}</span><span class="text-slate-200 break-all ${mono ? 'font-mono' : ''}">${esc(v)}</span></div>` : '';
		const eco = p.eco === 'npm' ? 'npm' : 'PyPI';
		const hooks = p.scripts.length ? `<div class="mt-3"><div class="text-xs text-slate-500 mb-1">${p.eco === 'npm' ? 'Lifecycle scripts' : 'Build / install hooks'}</div>${p.scripts.map(s => `<div class="text-xs font-mono break-all py-0.5">${chip(s.install ? 'runs on install' : 'dev / publish', s.install ? SEV.Medium : undefined)} <span class="text-slate-400">${esc(s.hook)}</span> <span class="text-slate-200">${esc(s.command)}</span></div>`).join('')}</div>` : '<div class="mt-3 text-xs text-slate-500">No install-time scripts declared.</div>';
		const deps = p.deps.list.length ? `<details class="mt-3"><summary class="text-xs text-slate-400 cursor-pointer">${p.deps.runtime} runtime · ${p.deps.dev} dev · ${p.deps.optional} optional · ${p.deps.peer} peer dependencies</summary><div class="mt-2 flex flex-wrap gap-1.5">${p.deps.list.slice(0, 150).map(d => chip(`${d.n} ${d.v}`.slice(0, 80), d.t === 'run' ? undefined : 'bg-slate-900 text-slate-500 border-slate-800')).join('')}</div></details>` : '';
		const rec = p.record ? `<div class="mt-3 text-xs">${chip(`RECORD: ${p.record.verified} of ${p.record.total} hashes verified`, p.record.mismatched ? SEV.High : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30')}${p.record.mismatched ? ' ' + chip(`${p.record.mismatched} mismatched`, SEV.High) : ''}${p.record.unlisted ? ' ' + chip(`${p.record.unlisted} unlisted`, SEV.Medium) : ''}</div>` : '';
		const nat = p.natives.length ? `<details class="mt-3"><summary class="text-xs text-slate-400 cursor-pointer">${p.natives.length} native binar${p.natives.length === 1 ? 'y' : 'ies'}</summary><div class="mt-2 flex flex-wrap gap-1.5">${p.natives.map(n => chip(n.path)).join('')}</div></details>` : '';
		const body = `<div class="space-y-1.5">${row('Name', `${p.name} ${p.version}`)}${row('Ecosystem', eco)}${row('Package URL', p.purl, true)}${row('Integrity', p.integrity, true)}${row('License', p.license)}${row('Repository', p.repository)}${row('Author', p.author)}${row('Description', p.description)}${row('Files', `${p.files.count.toLocaleString()} files · ${(p.files.bytes / 1024).toFixed(0)} KB unpacked`)}${p.bins.length ? row('Executables', p.bins.join(', ')) : ''}${p.entryPoints.length ? row('Entry points', p.entryPoints.join(' · ')) : ''}</div>${hooks}${rec}${deps}${nat}<p class="mt-3 text-[11px] text-slate-500">Nothing was executed. Install scripts and package code were read as text only.</p>`;
		return card(`${eco} package`, body, esc(p.kind));
	}

	// Package reports open straight on the audit tab.
	window.addEventListener('bytesift:report-ready', () => {
		try {
			if (!(typeof state !== 'undefined' && state.audit && state.audit.pkg)) return;
			const btn = document.querySelector('.tab-btn[data-tab="audit"]');
			if (btn) btn.click();
		} catch (_) {}
	});

	window.analyzePackageFile = analyzePackageFile;
	window.ByteSiftPkg = { analyzePackageFile, sanitize, forReport, renderCard, parseTar, gunzip, scanCode, typosquatOf, parseRfc822, LIMITATIONS, analyzeNpm, analyzeWheel, analyzeSdist };
})();
