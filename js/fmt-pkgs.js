/*
 * ByteSift — analyzers: Java archives (.jar .war .ear), NuGet (.nupkg), Rust crates (.crate), RubyGems (.gem),
 * container images (docker save / OCI layout), torrents (.torrent), and plain tar / gzip archives.
 * Registered into window.ByteSiftFormats (fmt-core.js). Nothing is executed; archives are read in memory.
 */
(function () {
	'use strict';
	const F = window.ByteSiftFormats; if (!F) return;
	const { S, A, hex, clip, human, ev, mk, latin1, td, openTar, gunzip, isGzip, parseTar, tarFile, isTar, secretScan, feedEndpoints, HIDDEN, sha, kids, tlv, derStr, entropy } = F.util;
	const row = (k, v) => ({ k, v: String(v) });
	const uniq = (a) => [...new Set(a)];
	const EXEC_NAME = /\.(?:exe|scr|bat|cmd|com|js|jse|vbs|vbe|wsf|ps1|jar|msi|lnk|hta|dll|cpl|sh|apk)$/i;
	const ver = (s) => String(s).split(/[.-]/).map(x => parseInt(x, 10) || 0);
	const cmpVer = (a, b) => { for (let i = 0; i < Math.max(a.length, b.length); i++) { const d = (a[i] || 0) - (b[i] || 0); if (d) return d; } return 0; };

	// Known-vulnerable library versions. Names come from jar file names and Maven pom.properties.
	const VULN_LIBS = [
		['log4j-core', (v) => v[0] === 2 && cmpVer(v, [2, 17, 1]) < 0, 'Apache Log4j 2 before 2.17.1 (Log4Shell CVE-2021-44228 and follow-ups)', 'High'],
		['spring-beans', (v) => (v[0] === 5 && v[1] === 3 && v[2] <= 17) || (v[0] === 5 && v[1] === 2 && v[2] <= 19), 'Spring Framework 5.3.0 to 5.3.17 / 5.2.0 to 5.2.19 (Spring4Shell CVE-2022-22965)', 'Medium'],
		['commons-text', (v) => v[0] === 1 && v[1] >= 5 && v[1] <= 9, 'Apache Commons Text 1.5 to 1.9 (Text4Shell CVE-2022-42889)', 'Medium'],
		['commons-collections', (v) => (v[0] === 3 && cmpVer(v, [3, 2, 2]) < 0) || (v[0] === 4 && v[1] === 0), 'Apache Commons Collections with deserialization gadget chains (CVE-2015-7501)', 'Medium'],
		['fastjson', (v) => v[0] === 1 && cmpVer(v, [1, 2, 83]) < 0, 'Alibaba Fastjson before 1.2.83 (repeated remote-code-execution fixes)', 'Medium'],
		['xstream', (v) => v[0] === 1 && cmpVer(v, [1, 4, 20]) < 0, 'XStream before 1.4.20 (multiple remote-code-execution CVEs)', 'Medium']
	];
	function libFindings(libs, cat, where) {
		const out = [];
		for (const [name, pred, title, sev] of VULN_LIBS) { const hit = libs.find(l => l.name === name && pred(ver(l.version))); if (hit) out.push(mk(sev, cat, `Known-vulnerable library: ${name} ${hit.version}`, `${title}. Fixes were also back-ported to some older release lines, so check the vendor advisory.`, [ev(where, hit.source, `${name}-${hit.version}`)])); }
		return out;
	}
	const libFromName = (n) => { const m = /([A-Za-z][A-Za-z0-9_.-]*?)-(\d+(?:\.\d+){1,3}(?:[.-][A-Za-z0-9]+)?)\.jar$/.exec(n.split('/').pop()); return m ? { name: m[1].toLowerCase(), version: m[2], source: n.split('/').pop() } : null; };

	const textEntry = async (zip, n, max = 1024 * 1024) => { const f = zip.file(n); if (!f) return ''; const d = f._data; if (d && d.uncompressedSize > 64 * 1024 * 1024) return ''; const u = await f.async('uint8array'); return td().decode(u.subarray(0, max)); };
	const certNamesFrom = (der) => { const out = []; for (let i = 0; i + 8 < der.length && out.length < 8; i++) if (der[i] === 0x06 && der[i + 1] === 3 && der[i + 2] === 0x55 && der[i + 3] === 4 && (der[i + 4] === 3 || der[i + 4] === 10)) { const v = tlv(der, i + 5); if (v && v.vEnd - v.vStart < 200) { const s = derStr(der, v).trim(); if (s && !out.includes(s)) out.push(s); } } return out; };

	// =====================================================================
	// Java: .jar / .war / .ear
	// =====================================================================
	function classStrings(u8) {
		const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength); if (u8.length < 10 || dv.getUint32(0) !== 0xcafebabe) return null;
		const major = dv.getUint16(6); const n = dv.getUint16(8); const out = []; let p = 10;
		for (let i = 1; i < n && p < u8.length; i++) {
			const t = u8[p++];
			if (t === 1) { const l = dv.getUint16(p); p += 2; if (out.length < 4000) out.push(latin1(u8, p, p + l)); p += l; }
			else if (t === 3 || t === 4 || t === 9 || t === 10 || t === 11 || t === 12 || t === 17 || t === 18) p += 4;
			else if (t === 5 || t === 6) { p += 8; i++; } else if (t === 7 || t === 8 || t === 16 || t === 19 || t === 20) p += 2; else if (t === 15) p += 3; else return { major, strings: out };
		}
		return { major, strings: out };
	}
	F.register({
		id: 'java', label: 'Java archive', priority: 15, strict: false, hint: 'Manifest, signatures, class constant pools and bundled libraries',
		match: (c) => c.isZip && /^(?:jar|war|ear)$/.test(c.ext),
		async analyze(c) {
			const cat = 'Package'; const zip = await JSZip.loadAsync(c.buffer); const names = Object.keys(zip.files).filter(k => !zip.files[k].dir); const findings = [], rows = [], tags = [];
			const man = await textEntry(zip, 'META-INF/MANIFEST.MF'); const mf = {}; for (const l of man.replace(/\r?\n /g, '').split(/\r?\n/)) { const m = /^([A-Za-z0-9-]+):\s*(.*)$/.exec(l); if (m && !(m[1] in mf)) mf[m[1]] = m[2]; }
			const isWar = c.ext === 'war' || names.some(n => n === 'WEB-INF/web.xml'); const kind = isWar ? 'WAR' : c.ext === 'ear' ? 'EAR' : 'JAR';
			for (const k of ['Main-Class', 'Implementation-Title', 'Implementation-Version', 'Implementation-Vendor', 'Created-By', 'Multi-Release', 'Automatic-Module-Name', 'Bundle-SymbolicName']) if (mf[k]) rows.push(row(k, clip(mf[k], 120)));
			const classes = names.filter(n => n.endsWith('.class')); rows.push(row('Class files', classes.length)); rows.push(row('Entries', names.length));
			const agent = ['Premain-Class', 'Agent-Class', 'Launcher-Agent-Class'].filter(k => mf[k]);
			if (agent.length) findings.push(mk('Medium', cat, `Java agent (${agent.join(', ')})`, 'An agent can rewrite classes in any program it attaches to, which is how some malware and monitoring tools hook an application.', agent.map(k => ev('MANIFEST.MF', k, mf[k]))));
			const sigs = names.filter(n => /^META-INF\/[^/]+\.(?:RSA|DSA|EC)$/i.test(n)); if (sigs.length) { const der = await zip.file(sigs[0]).async('uint8array'); const nm = certNamesFrom(der); rows.push(row('Signed by', nm.join('; ') || 'unreadable')); findings.push(mk('Info', cat, 'JAR is signed', `Signer names: ${nm.slice(0, 3).join('; ') || 'not readable'}. Signatures were not verified here.`, [])); }
			// constant pools
			const cap = { exec: [], loader: [], net: [], jndi: [], deser: [], unsafe: [], native: [], script: [], b64: [], reflect: [] }; let maxMajor = 0, shortNames = 0; const urls = []; let scanned = 0;
			for (const n of classes.slice(0, 4000)) {
				const f = zip.file(n); if (f._data && f._data.uncompressedSize > 8 * 1024 * 1024) continue; const cs = classStrings(await f.async('uint8array')); if (!cs) continue; scanned++; maxMajor = Math.max(maxMajor, cs.major);
				const s = new Set(cs.strings); const has = (x) => s.has(x); const short = n.replace(/\.class$/, '').split('/').pop(); if (short.length <= 2) shortNames++;
				if ((has('java/lang/Runtime') && has('exec')) || has('java/lang/ProcessBuilder')) cap.exec.push(n);
				if (has('defineClass') || has('java/net/URLClassLoader')) cap.loader.push(n);
				if (has('java/net/Socket') || has('java/net/URL') || has('java/net/HttpURLConnection') || has('java/net/ServerSocket')) cap.net.push(n);
				if (has('javax/naming/InitialContext') || has('javax/naming/Context')) cap.jndi.push(n);
				if (has('java/io/ObjectInputStream') && has('readObject')) cap.deser.push(n);
				if (has('sun/misc/Unsafe')) cap.unsafe.push(n); if (has('loadLibrary') || (has('java/lang/System') && has('load'))) cap.native.push(n);
				if (has('javax/script/ScriptEngineManager')) cap.script.push(n); if (has('java/util/Base64') || has('sun/misc/BASE64Decoder')) cap.b64.push(n); if (has('java/lang/reflect/Method') && has('invoke')) cap.reflect.push(n);
				for (const x of cs.strings) { if (/^(?:https?|ftp|ldap|ldaps|rmi|wss?):\/\/[^\s]{4,}/.test(x) && urls.length < 200) urls.push(x); }
			}
			rows.push(row('Classes scanned', scanned)); if (maxMajor) rows.push(row('Highest class version', `${maxMajor} (Java ${maxMajor - 44})`));
			const ex = (arr) => arr.slice(0, 3).map(n => ev('class constant pool', n, 'uses this API'));
			if (cap.exec.length && (cap.net.length || cap.b64.length)) findings.push(mk('Medium', cat, 'Starts external processes and uses the network or Base64', 'Runtime.exec or ProcessBuilder together with network or Base64 code is the shape of a dropper. Build tools and launchers look similar.', ex(cap.exec)));
			else if (cap.exec.length) findings.push(mk('Low', cat, `Starts external processes (${cap.exec.length} classes)`, 'Runtime.exec / ProcessBuilder appear in the class files.', ex(cap.exec)));
			if (cap.loader.length && cap.net.length) findings.push(mk('Medium', cat, 'Loads classes dynamically and uses the network', 'Downloading and defining classes at run time lets the program change after delivery.', ex(cap.loader)));
			const jurl = urls.filter(u => /^(?:ldap|ldaps|rmi):/.test(u)); if (cap.jndi.length && jurl.length) findings.push(mk('Medium', cat, 'JNDI lookups with ldap:// or rmi:// strings', 'JNDI plus remote directory URLs is the mechanism behind Log4Shell-style attacks.', jurl.slice(0, 3).map(u => ev('class constant pool', 'string', u))));
			if (cap.deser.length) findings.push(mk('Low', cat, `Java deserialization (ObjectInputStream.readObject) in ${cap.deser.length} classes`, 'Deserializing untrusted data is a classic remote-code-execution route when gadget libraries are on the classpath.', ex(cap.deser)));
			if (cap.native.length) findings.push(mk('Low', cat, 'Loads native libraries', '', ex(cap.native))); if (cap.unsafe.length) findings.push(mk('Low', cat, 'Uses sun.misc.Unsafe', 'Raw memory access that bypasses the JVM\'s safety checks.', ex(cap.unsafe))); if (cap.script.length) findings.push(mk('Low', cat, 'Embeds a scripting engine', 'javax.script can run JavaScript or other code from strings.', ex(cap.script)));
			if (classes.length > 20 && shortNames / Math.max(1, scanned) > 0.7) findings.push(mk('Low', cat, 'Obfuscated class names', 'Most classes are named with one or two letters, typical of ProGuard-style obfuscation. Legitimate commercial software does this too.', [ev('class names', 'short names', `${shortNames} of ${scanned}`)]));
			// bundled libraries
			const libs = []; for (const n of names) { const l = /\.jar$/.test(n) ? libFromName(n) : null; if (l) libs.push(l); if (/META-INF\/maven\/[^/]+\/[^/]+\/pom\.properties$/.test(n)) { const t = await textEntry(zip, n, 4096); const a = /artifactId=(.+)/.exec(t), v = /version=(.+)/.exec(t); if (a && v) libs.push({ name: a[1].trim().toLowerCase(), version: v[1].trim(), source: n }); } }
			findings.push(...libFindings(libs, cat, `${kind} libraries`)); if (names.some(n => /org\/apache\/logging\/log4j\/core\/lookup\/JndiLookup\.class$/.test(n)) && !libs.some(l => l.name === 'log4j-core')) findings.push(mk('Medium', cat, 'Contains Log4j\'s JndiLookup class', 'A repackaged Log4j can hide inside a fat JAR. Check its version.', [ev('archive entries', 'class', 'JndiLookup.class')]));
			const nested = names.filter(n => /\.jar$/i.test(n)); if (nested.length) rows.push(row('Nested JARs', nested.length));
			const nat = names.filter(n => /\.(?:dll|so|dylib|exe|jnilib)$/i.test(n)); if (nat.length) findings.push(mk('Medium', cat, `${nat.length} native binar${nat.length > 1 ? 'ies' : 'y'} bundled`, 'Native code runs outside the JVM sandbox.', nat.slice(0, 3).map(n => ev('archive entries', 'file', n))));
			// WAR / text
			if (isWar) { rows.push(row('Web descriptor', names.includes('WEB-INF/web.xml') ? 'WEB-INF/web.xml' : 'none')); const jsp = names.filter(n => /\.(?:jsp|jspx|jspf)$/i.test(n)).slice(0, 400); for (const n of jsp) { const t = await textEntry(zip, n, 512 * 1024); if (/Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder|getParameter\([^)]*\)[\s\S]{0,300}(?:exec|eval|defineClass)|ClassLoader[\s\S]{0,80}defineClass/.test(t)) { findings.push(mk('High', cat, `JSP web-shell pattern: ${n.split('/').pop()}`, 'The page reads request parameters and runs commands or loads code from them.', [ev('JSP', n, 'exec / defineClass driven by request data')])); break; } } }
			let textBudget = 8 * 1024 * 1024; const textNames = names.filter(n => /\.(?:properties|xml|json|ya?ml|txt|cfg|conf|ini|env|sh|bat)$/i.test(n)).slice(0, 300); let textAll = '';
			for (const n of textNames) { if (textBudget <= 0) break; const t = await textEntry(zip, n, 512 * 1024); textBudget -= t.length; textAll += `\n# ${n}\n${t}`; }
			findings.push(...secretScan(textAll, 'the archive\'s text files', cat)); feedEndpoints(textAll + '\n' + urls.join('\n'), c.name); if (!findings.length) findings.push(mk('Info', cat, 'No indicators of concern in the manifest or class files', '', []));
			if (mf['Main-Class']) tags.push('runnable'); if (sigs.length) tags.push('signed'); if (isWar) tags.push('web app');
			return { type: kind.toLowerCase(), family: 'Package', format: `Java ${kind === 'WAR' ? 'web archive' : kind === 'EAR' ? 'enterprise archive' : 'archive'} (.${kind.toLowerCase()})`, mime: 'application/java-archive', rows, tags, lists: [{ title: 'Libraries', items: uniq(libs.map(l => `${l.name} ${l.version}`)).slice(0, 80) }].filter(l => l.items.length), findings, name: mf['Implementation-Title'] || undefined, version: mf['Implementation-Version'] || undefined };
		}
	});

	// =====================================================================
	// NuGet
	// =====================================================================
	const PS_DL = /Invoke-WebRequest|Invoke-RestMethod|DownloadString|DownloadFile|Net\.WebClient|Start-BitsTransfer|\bcurl\b|\bwget\b|\biwr\b/i;
	const PS_EXEC = /Invoke-Expression|\biex\b|Start-Process|Reflection\.Assembly\]::Load|FromBase64String|-EncodedCommand|\s-enc\s|cmd\.exe|powershell\.exe|Add-MpPreference|Set-MpPreference/i;
	F.register({
		id: 'nupkg', label: 'NuGet package', priority: 15, hint: 'Nuspec, install scripts, MSBuild targets and signature',
		match: (c) => c.isZip && /^(?:nupkg|snupkg)$/.test(c.ext),
		async analyze(c) {
			const cat = 'Package'; const zip = await JSZip.loadAsync(c.buffer); const names = Object.keys(zip.files).filter(k => !zip.files[k].dir); const findings = [], rows = [], tags = [];
			const nuspecName = names.find(n => /^[^/]+\.nuspec$/i.test(n)); const spec = nuspecName ? await textEntry(zip, nuspecName) : '';
			const tag = (t) => { const m = new RegExp('<' + t + '[^>]*>([\\s\\S]*?)</' + t + '>', 'i').exec(spec); return m ? m[1].trim() : ''; };
			const id = tag('id'), version = tag('version'); for (const [k, t] of [['Id', 'id'], ['Version', 'version'], ['Authors', 'authors'], ['Owners', 'owners'], ['Project URL', 'projectUrl'], ['License', 'license'], ['License URL', 'licenseUrl']]) { const v = tag(t); if (v) rows.push(row(k, clip(v, 160))); }
			const repo = /<repository[^>]*\burl="([^"]+)"/i.exec(spec); if (repo) rows.push(row('Repository', repo[1]));
			const deps = [...spec.matchAll(/<dependency\b[^>]*\bid="([^"]+)"(?:[^>]*\bversion="([^"]*)")?/gi)].map(m => `${m[1]}${m[2] ? ' ' + m[2] : ''}`); rows.push(row('Dependencies', deps.length)); rows.push(row('Entries', names.length));
			if (!nuspecName) findings.push(mk('Medium', cat, 'No .nuspec in the package', 'A NuGet package without its manifest is malformed.', []));
			const scripts = names.filter(n => /^tools\/(?:init|install|uninstall)\.ps1$/i.test(n));
			for (const n of scripts) { const t = await textEntry(zip, n); const dl = PS_DL.test(t), ex = PS_EXEC.test(t); findings.push(dl && ex ? mk('High', cat, `${n} downloads and runs code`, 'This PowerShell script is executed by Visual Studio when the package is installed or the solution is opened, and it fetches and launches something.', [ev(n, 'pattern', clip((PS_DL.exec(t) || [''])[0] + ' + ' + (PS_EXEC.exec(t) || [''])[0], 100))]) : mk('Medium', cat, `Package runs a PowerShell script on install: ${n}`, 'Legacy install scripts execute with the user\'s rights inside Visual Studio.', [ev(n, 'script', clip(t, 100))])); }
			for (const n of names.filter(x => /^(?:build|buildTransitive|buildMultiTargeting)\/[^/]+\.(?:props|targets)$/i.test(x)).slice(0, 40)) { const t = await textEntry(zip, n); const inline = /CodeTaskFactory|RoslynCodeTaskFactory/i.test(t), exec = /<Exec\b[^>]*Command\s*=/i.test(t), dl = /<DownloadFile\b|WebClient|Invoke-WebRequest|curl |wget /i.test(t);
				if (inline || exec) findings.push(mk(dl ? 'High' : 'Medium', cat, `MSBuild ${inline ? 'inline task' : 'Exec command'} in ${n.split('/').pop()}${dl ? ' that downloads' : ''}`, 'MSBuild imports build/*.targets automatically, so this runs on every build of any project that references the package.', [ev(n, inline ? 'inline task' : '<Exec>', clip((/<Exec\b[^>]*Command\s*=\s*"([^"]*)"/i.exec(t) || [''])[1] || t, 120))])); }
			const sig = names.find(n => /\.signature\.p7s$/i.test(n)); if (sig) { const nm = certNamesFrom(await zip.file(sig).async('uint8array')); rows.push(row('Signed by', nm.join('; ') || 'unreadable')); findings.push(mk('Info', cat, 'Package is signed', `Names: ${nm.slice(0, 3).join('; ') || 'not readable'}. The signature was not validated here.`, [])); tags.push('signed'); } else findings.push(mk('Low', cat, 'Package is not signed', 'nuget.org requires an author or repository signature on newer packages.', []));
			const dlls = names.filter(n => /\.dll$/i.test(n)); rows.push(row('Assemblies', dlls.length)); const nat = names.filter(n => /\.(?:exe|so|dylib|msi|bat|cmd|vbs)$/i.test(n)); if (nat.length) findings.push(mk('Medium', cat, `${nat.length} executable file${nat.length > 1 ? 's' : ''} bundled`, '', nat.slice(0, 3).map(n => ev('archive entries', 'file', n))));
			if (/<requireLicenseAcceptance>\s*true/i.test(spec)) tags.push('requires licence acceptance');
			feedEndpoints(spec, nuspecName || c.name); findings.push(...secretScan(spec, 'the nuspec', cat)); if (!findings.some(f => f.sev !== 'Info' && f.sev !== 'Low')) findings.push(mk('Info', cat, 'No install scripts or build hooks of concern', '', []));
			return { type: 'nupkg', family: 'Package', format: 'NuGet package (.nupkg)', mime: 'application/zip', rows, tags, lists: [{ title: 'Dependencies', items: deps.slice(0, 80) }].filter(l => l.items.length), findings, name: id || undefined, version: version || undefined };
		}
	});

	// =====================================================================
	// Tar-based: crate, gem, container images, generic tar / gzip
	// =====================================================================
	const tarOf = async (c) => (c._tar || (c._tar = await openTar(c.u8)));
	const txt = (t, e, max = 1024 * 1024) => td().decode(tarFile(t.bytes, e).subarray(0, max));
	const findEntry = (t, re) => t.entries.find(e => re.test(e.name));

	F.register({
		id: 'crate', label: 'Rust crate', priority: 16, hint: 'Cargo.toml, build script and source patterns',
		match: (c) => c.ext === 'crate' || ((c.isGzip || isTar(c.u8)) && c.ext !== 'gem' && !/^(?:docker|oci)$/.test(c.ext)),
		async analyze(c) {
			const t = await tarOf(c); const cargo = findEntry(t, /^[^/]+\/Cargo\.toml$/); if (!cargo) return null; const cat = 'Package'; const findings = [], rows = [], tags = [];
			const toml = txt(t, cargo); const pkgSec = /\[package\]([\s\S]*?)(?:\n\[|$)/.exec(toml); const g = (k) => { const m = new RegExp('^' + k + '\\s*=\\s*"([^"]*)"', 'm').exec(pkgSec ? pkgSec[1] : ''); return m ? m[1] : ''; };
			const name = g('name'), version = g('version'); for (const [k, v] of [['Name', name], ['Version', version], ['Edition', g('edition')], ['License', g('license')], ['Repository', g('repository')], ['Description', clip(g('description'), 160)]]) if (v) rows.push(row(k, v));
			const depSecs = [...toml.matchAll(/^\[(?:dev-|build-)?dependencies(?:\.([^\]]+))?\]([\s\S]*?)(?=^\[|$(?![\s\S]))/gm)]; const deps = []; for (const s of depSecs) { if (s[1]) deps.push(s[1]); else for (const l of s[2].split('\n')) { const m = /^([A-Za-z0-9_-]+)\s*=/.exec(l); if (m) deps.push(m[1]); } }
			rows.push(row('Dependencies', uniq(deps).length)); rows.push(row('Files', t.entries.length));
			const gitDeps = [...toml.matchAll(/^[^#\n]*\b(git|path)\s*=\s*"([^"]+)"/gm)].filter(m => m[1] === 'git'); if (gitDeps.length) findings.push(mk('Low', cat, `${gitDeps.length} dependenc${gitDeps.length > 1 ? 'ies' : 'y'} fetched from git`, 'Git dependencies bypass crates.io\'s immutability: the code can change under the same revision name if it is a branch.', gitDeps.slice(0, 3).map(m => ev('Cargo.toml', 'git', m[2]))));
			const procMacro = /^\[lib\][\s\S]*?proc-macro\s*=\s*true/m.test(toml); if (procMacro) { tags.push('proc-macro'); findings.push(mk('Medium', cat, 'Procedural macro crate', 'Proc macros run arbitrary code inside the compiler on your machine whenever a project that depends on them is built.', [ev('Cargo.toml', '[lib]', 'proc-macro = true')])); }
			const build = findEntry(t, /^[^/]+\/build\.rs$/); const srcs = t.entries.filter(e => /\.rs$/.test(e.name) && e.size < 512 * 1024).slice(0, 300);
			let all = '', buildText = ''; for (const e of srcs) { const s = txt(t, e); all += s + '\n'; if (e === build) buildText = s; }
			if (build) { tags.push('build script'); const NET = /\b(?:reqwest|ureq|hyper|isahc|attohttpc|TcpStream|UdpSocket|curl)\b|https?:\/\//, PROC = /std::process::Command|Command::new/, ENV = /env::var(?:_os)?\(\s*"[A-Z_]*(?:TOKEN|SECRET|PASSWORD|API_?KEY|CARGO_REGISTRY_TOKEN|AWS_[A-Z_]+)"/, B64 = /base64|from_utf8\(.*decode/i;
				findings.push(NET.test(buildText) && PROC.test(buildText) ? mk('High', cat, 'build.rs uses the network and starts processes', 'A build script runs automatically during compilation. Fetching data and launching commands there is how malicious crates execute code.', [ev('build.rs', 'pattern', clip((NET.exec(buildText) || [''])[0] + ' + ' + (PROC.exec(buildText) || [''])[0], 100))]) : NET.test(buildText) ? mk('Medium', cat, 'build.rs touches the network', 'Build scripts are expected to be offline and reproducible.', [ev('build.rs', 'pattern', clip((NET.exec(buildText) || [''])[0], 100))]) : mk('Low', cat, 'Has a build script (build.rs)', 'It runs on your machine at compile time with your privileges.', []));
				if (ENV.test(buildText)) findings.push(mk('High', cat, 'build.rs reads credential-looking environment variables', 'A build script that reads tokens or cloud keys can exfiltrate them.', [ev('build.rs', 'env', clip(ENV.exec(buildText)[0], 100))])); if (B64.test(buildText)) findings.push(mk('Medium', cat, 'build.rs decodes Base64 data', 'Encoded payloads in build scripts hide what they do.', [ev('build.rs', 'pattern', 'base64')])); }
			const bin = t.entries.filter(e => /\.(?:so|dll|dylib|exe|a|o|lib|bin)$/i.test(e.name)); if (bin.length) findings.push(mk('Medium', cat, `${bin.length} prebuilt binary file${bin.length > 1 ? 's' : ''} in the crate`, 'Crates are source packages; compiled files cannot be reviewed.', bin.slice(0, 3).map(e => ev('crate files', e.name, human(e.size)))));
			const vcs = findEntry(t, /\.cargo_vcs_info\.json$/); if (vcs) { const m = /"sha1"\s*:\s*"([0-9a-f]{40})"/.exec(txt(t, vcs)); if (m) rows.push(row('Source commit', m[1].slice(0, 12))); }
			findings.push(...secretScan(all.slice(0, 8 * 1024 * 1024), 'the source', cat)); feedEndpoints(all.slice(0, 4 * 1024 * 1024), c.name); if (!findings.length) findings.push(mk('Info', cat, 'No build script, proc macro or network code of concern', '', []));
			return { type: 'crate', family: 'Package', format: 'Rust crate (.crate)', mime: 'application/gzip', rows, tags, lists: [{ title: 'Dependencies', items: uniq(deps).slice(0, 80) }].filter(l => l.items.length), findings, name: name || undefined, version: version || undefined };
		}
	});

	F.register({
		id: 'gem', label: 'RubyGem', priority: 16, hint: 'Gem metadata, checksums and extension build scripts',
		match: (c) => c.ext === 'gem' || (isTar(c.u8) && latin1(c.u8, 0, 12) === 'metadata.gz\0'),
		async analyze(c) {
			const cat = 'Package'; const raw = isGzip(c.u8) ? await gunzip(c.u8) : c.u8; const outer = { bytes: raw, entries: parseTar(raw).filter(e => e.type === '0' || e.type === '7' || e.type === '\0') };
			const meta = outer.entries.find(e => e.name === 'metadata.gz'), data = outer.entries.find(e => e.name === 'data.tar.gz'), sums = outer.entries.find(e => /^checksums\.yaml(?:\.gz)?$/.test(e.name)); if (!meta || !data) return null;
			const findings = [], rows = [], tags = []; const yaml = td().decode(await gunzip(tarFile(raw, meta), 16 * 1024 * 1024)); const y = (k) => { const m = new RegExp('^' + k + ':\\s*(.+)$', 'm').exec(yaml); return m ? m[1].replace(/^["']|["']$/g, '').trim() : ''; };
			const name = y('name'); const vm = /^version:[\s\S]*?^\s+version:\s*(\S+)/m.exec(yaml); const version = vm ? vm[1] : '';
			const list = (k) => { const m = new RegExp('^' + k + ':\\s*\\n((?:- .*\\n?)+)', 'm').exec(yaml); return m ? m[1].split('\n').filter(Boolean).map(l => l.replace(/^- /, '').replace(/^["']|["']$/g, '')) : []; };
			for (const [k, v] of [['Name', name], ['Version', version], ['Platform', y('platform')], ['Homepage', y('homepage')], ['Licenses', list('licenses').join(', ')], ['Authors', list('authors').join(', ')]]) if (v) rows.push(row(k, clip(v, 160)));
			const execs = list('executables'), exts = list('extensions'); rows.push(row('Runtime dependencies', (yaml.match(/!ruby\/object:Gem::Dependency/g) || []).length)); if (execs.length) rows.push(row('Executables', execs.join(', ')));
			// checksums.yaml pins SHA256 / SHA512 of metadata.gz and data.tar.gz: the RubyGems equivalent of a wheel's RECORD
			if (sums) { let sy = tarFile(raw, sums); if (isGzip(sy)) sy = await gunzip(sy, 4 * 1024 * 1024); const st = td().decode(sy); let bad = [], checked = 0;
				for (const alg of ['SHA256', 'SHA512']) { const blk = new RegExp('^' + alg + ':\\s*\\n((?:\\s+.*\\n?)+)', 'm').exec(st); if (!blk) continue; for (const [, file, want] of blk[1].matchAll(/^\s+([\w.]+):\s*([0-9a-f]+)/gm)) { const ent = file === 'metadata.gz' ? meta : file === 'data.tar.gz' ? data : null; if (!ent) continue; const got = await sha(alg === 'SHA256' ? 'SHA-256' : 'SHA-512', tarFile(raw, ent)); checked++; if (got !== want) bad.push(`${file} (${alg})`); } }
				if (bad.length) findings.push(mk('High', cat, 'Gem contents do not match checksums.yaml', 'The files were changed after the checksums were written: the package was tampered with or rebuilt.', bad.slice(0, 3).map(b => ev('checksums.yaml', 'mismatch', b)))); else if (checked) findings.push(mk('Info', cat, `${checked} checksum${checked > 1 ? 's' : ''} in checksums.yaml match`, 'This only shows the archive is internally consistent; the checksums travel inside the same file.', [])); }
			else findings.push(mk('Low', cat, 'No checksums.yaml', 'Gems built by modern RubyGems carry SHA-256 / SHA-512 checksums of their parts.', []));
			// data.tar.gz
			const d = parseTar(await gunzip(tarFile(raw, data), 256 * 1024 * 1024)).filter(e => e.type === '0' || e.type === '7' || e.type === '\0'); const dBytes = await gunzip(tarFile(raw, data), 256 * 1024 * 1024); rows.push(row('Files', d.length));
			const RB_EXEC = /\b(?:system|exec|spawn|IO\.popen|Open3)\b|`[^`\n]+`|%x[\[{(]/, RB_NET = /Net::HTTP|open-uri|URI\.open|TCPSocket|Socket\.|curl|wget|download/i, RB_EVAL = /\beval\(|instance_eval|class_eval|Base64\.decode|Marshal\.load|YAML\.load\b/;
			const hooks = d.filter(e => /(?:^|\/)extconf\.rb$|(?:^|\/)Rakefile$|(?:^|\/)mkrf_conf\.rb$/.test(e.name)); let allText = '';
			for (const e of d.filter(x => /\.(?:rb|gemspec|sh|yml|yaml|json|txt|md)$|(?:^|\/)bin\//.test(x.name) && x.size < 512 * 1024).slice(0, 400)) allText += td().decode(tarFile(dBytes, e)) + '\n';
			if (exts.length || hooks.length) { let worst = null; for (const e of hooks) { const s = td().decode(tarFile(dBytes, e)); const ex = RB_EXEC.test(s), nt = RB_NET.test(s), ev2 = RB_EVAL.test(s); if ((ex && nt) || (ex && ev2)) { worst = { e, s, why: (ex ? 'runs commands' : '') + (nt ? ' + network' : '') + (ev2 ? ' + eval/decode' : '') }; break; } }
				findings.push(worst ? mk('High', cat, `${worst.e.name} runs commands during installation (${worst.why.trim()})`, 'Native extension scripts execute when the gem is installed, before any of its code is required.', [ev(worst.e.name, 'pattern', clip((RB_EXEC.exec(worst.s) || [''])[0], 100))]) : mk('Medium', cat, `Native extension build runs on install (${(exts[0] || hooks[0].name)})`, 'extconf.rb / Rakefile execute with your privileges during gem install.', [ev('metadata', 'extensions', exts.slice(0, 2).join(', ') || hooks[0].name)])); tags.push('native extension'); }
			const pim = /^post_install_message:\s*(.+)$/m.exec(yaml); if (pim && /https?:\/\//.test(pim[1])) findings.push(mk('Low', cat, 'Post-install message contains a link', '', [ev('metadata', 'post_install_message', clip(pim[1], 120))]));
			const bin = d.filter(e => /\.(?:so|dll|dylib|bundle|exe|o|a)$/i.test(e.name)); if (bin.length) findings.push(mk('Medium', cat, `${bin.length} prebuilt binary file${bin.length > 1 ? 's' : ''}`, 'Compiled files cannot be reviewed as source.', bin.slice(0, 3).map(e => ev('gem files', e.name, human(e.size)))));
			findings.push(...secretScan((allText + '\n' + yaml).slice(0, 8 * 1024 * 1024), 'the gem', cat)); feedEndpoints(yaml + '\n' + allText.slice(0, 2 * 1024 * 1024), c.name); if (!findings.some(f => f.sev !== 'Info')) findings.push(mk('Info', cat, 'No native extension, install hook or tampering found', '', []));
			return { type: 'gem', family: 'Package', format: 'RubyGem (.gem)', mime: 'application/x-tar', rows, tags, lists: [{ title: 'Executables', items: execs }, { title: 'Extensions', items: exts }].filter(l => l.items.length), findings, name: name || undefined, version: version || undefined };
		}
	});

	const SENSITIVE_FILE = /(?:^|\/)(?:\.ssh\/id_[a-z0-9]+|id_(?:rsa|dsa|ecdsa|ed25519)|\.aws\/credentials|\.docker\/config\.json|\.kube\/config|\.npmrc|\.pypirc|\.netrc|\.env(?:\.[a-z]+)?|\.git-credentials|[^/]+\.(?:pem|key|p12|pfx|jks|keystore)|\.git\/config)$/i;
	F.register({
		id: 'container', label: 'container image', priority: 14, hint: 'Image config, layers, secrets and privileged files',
		match: (c) => /^(?:docker|oci)$/.test(c.ext) || ((c.isGzip || isTar(c.u8))),
		async analyze(c) {
			const t = await tarOf(c); const cat = 'Container'; const by = (n) => t.entries.find(e => e.name.replace(/^\.\//, '') === n);
			const man = by('manifest.json'), idx = by('index.json'), lay = by('oci-layout'); if (!man && !(idx && lay)) return null;
			const findings = [], rows = [], tags = []; let cfgEntry = null, layerEntries = [], repoTags = [];
			const blob = (d) => by('blobs/' + String(d).replace(':', '/'));
			if (man) { const m = JSON.parse(txt(t, man)); const im = Array.isArray(m) ? m[0] : null; if (!im) throw new Error('manifest.json holds no image'); cfgEntry = by(im.Config); layerEntries = A(im.Layers, 200).map(l => by(l)); repoTags = A(im.RepoTags, 20); rows.push(row('Layout', 'docker save')); if (m.length > 1) rows.push(row('Images in file', m.length)); }
			else { const ix = JSON.parse(txt(t, idx)); let md = A(ix.manifests, 20)[0]; if (md && /index|list/.test(md.mediaType || '')) { const nested = JSON.parse(txt(t, blob(md.digest))); md = A(nested.manifests, 20).find(x => x.platform && x.platform.os === 'linux') || A(nested.manifests, 20)[0]; } const mf = JSON.parse(txt(t, blob(md.digest))); cfgEntry = blob(mf.config.digest); layerEntries = A(mf.layers, 200).map(l => blob(l.digest)); rows.push(row('Layout', 'OCI image layout')); }
			const cfg = cfgEntry ? JSON.parse(txt(t, cfgEntry, 8 * 1024 * 1024)) : {}; const cc = cfg.config || {};
			if (repoTags.length) rows.push(row('Tags', repoTags.join(', '))); rows.push(row('Platform', `${cfg.os || '?'}/${cfg.architecture || '?'}`)); if (cfg.created) rows.push(row('Created', String(cfg.created).slice(0, 19))); rows.push(row('Layers', layerEntries.length));
			rows.push(row('User', cc.User || '(root)')); if (cc.Entrypoint) rows.push(row('Entrypoint', clip(cc.Entrypoint.join(' '), 160))); if (cc.Cmd) rows.push(row('Cmd', clip(cc.Cmd.join(' '), 160))); const ports = Object.keys(cc.ExposedPorts || {}); if (ports.length) rows.push(row('Exposed ports', ports.join(', ')));
			if (!cc.User || cc.User === 'root' || cc.User === '0') findings.push(mk('Low', cat, 'Image runs as root', 'No USER is set, so the container process runs as root; a breakout or a mounted volume then runs with full rights.', [ev('image config', 'User', cc.User || '(empty)')]));
			const env = A(cc.Env, 400); findings.push(...secretScan(env.join('\n'), 'the image environment', cat));
			const envSecret = env.filter(e => /^[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY)[A-Z0-9_]*=.{4,}/i.test(e)); if (envSecret.length) findings.push(mk('Medium', cat, `Secret-looking environment variable${envSecret.length > 1 ? 's' : ''}: ${envSecret.slice(0, 3).map(e => e.split('=')[0]).join(', ')}`, 'Environment variables baked into an image are readable by anyone who pulls it.', envSecret.slice(0, 3).map(e => ev('image config', 'Env', e.split('=')[0] + '=' + F.util.redact(e.split('=').slice(1).join('=')))))); 
			const hist = A(cfg.history, 400).map(h => h.created_by || '').filter(Boolean); const hits = (re) => hist.filter(h => re.test(h));
			const pipeSh = hits(/(?:curl|wget)[^|;&\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b/i); if (pipeSh.length) findings.push(mk('High', cat, 'A build step pipes a download into a shell', 'curl | sh executes whatever the remote server returns at build time.', pipeSh.slice(0, 2).map(h => ev('image history', 'created_by', clip(h, 140)))));
			const buildArg = hits(/--build-arg\s+\S*(?:TOKEN|PASSWORD|SECRET|KEY)\S*=\S+|ARG\s+\S*(?:TOKEN|PASSWORD|SECRET)\S*=\S+|_authToken=/i); if (buildArg.length) findings.push(mk('High', cat, 'A credential was passed at build time and is recorded in the image history', 'Build arguments and npm tokens stay readable in the layer history even if a later step deletes the file.', buildArg.slice(0, 2).map(h => ev('image history', 'created_by', clip(h.replace(/(=)[^\s&]+/g, '$1…'), 140)))));
			const remoteAdd = hits(/\bADD\s+https?:\/\//i); if (remoteAdd.length) findings.push(mk('Medium', cat, 'ADD from a remote URL', 'The fetched file is not pinned by a digest, so a rebuild can silently pick up different content.', remoteAdd.slice(0, 2).map(h => ev('image history', 'created_by', clip(h, 140)))));
			const perms = hits(/chmod\s+(?:-R\s+)?(?:777|a\+rwx|\+s|u\+s|[2467]\d{3})\b/i); if (perms.length) findings.push(mk('Medium', cat, 'Overly permissive file modes set during the build', 'World-writable or setuid files widen what a compromised process can do.', perms.slice(0, 2).map(h => ev('image history', 'created_by', clip(h, 140)))));
			feedEndpoints(hist.join('\n') + '\n' + env.join('\n'), c.name);
			// layers
			const sens = [], suid = []; let files = 0, osName = '', scannedLayers = 0, skipped = 0, budget = 512 * 1024 * 1024;
			for (let i = 0; i < Math.min(layerEntries.length, 60); i++) { const le = layerEntries[i]; if (!le) continue; try { let lb = tarFile(t.bytes, le); if (isGzip(lb)) lb = await gunzip(lb, 256 * 1024 * 1024); if (lb.length > budget) { skipped++; continue; } budget -= lb.length; const ents = parseTar(lb); scannedLayers++;
				for (const e of ents) { const nm = e.name.replace(/^\.\//, ''); if (e.type !== '0' && e.type !== '7' && e.type !== '\0') continue; files++; if (e.mode & 0o6000) suid.push(`${nm} (layer ${i + 1})`);
					if (SENSITIVE_FILE.test('/' + nm) && !/(?:^|\/)(?:usr|etc)\/(?:share|ssl)\/(?:ca-certificates|certs)\//.test('/' + nm) && !/\/(?:node_modules|site-packages|dist-packages|gems)\//.test(nm)) { let priv = false; if (e.size < 65536) priv = /PRIVATE KEY-----/.test(td().decode(tarFile(lb, e))); sens.push({ nm, layer: i + 1, priv }); }
					if (nm === 'etc/os-release' && e.size < 4096) { const m = /PRETTY_NAME="?([^"\n]+)/.exec(td().decode(tarFile(lb, e))); if (m) osName = m[1]; } } } catch (err) { skipped++; } }
			if (osName) rows.push(row('Base OS', osName)); rows.push(row('Files in layers', files)); if (skipped) rows.push(row('Layers not read', `${skipped} (too large or unreadable)`));
			const pk = sens.filter(s => s.priv); if (pk.length) findings.push(mk('High', cat, `Private key file${pk.length > 1 ? 's' : ''} inside the image`, 'Anyone who pulls the image can read the key. Deleting it in a later layer does not remove it from the earlier one.', pk.slice(0, 3).map(s => ev(`layer ${s.layer}`, s.nm, 'PRIVATE KEY'))));
			const other = sens.filter(s => !s.priv); if (other.length) findings.push(mk('Medium', cat, `${other.length} credential or configuration file${other.length > 1 ? 's' : ''} inside the image`, 'Files like .env, .npmrc, .aws/credentials and .git/config often hold secrets. Deleting them in a later layer leaves them in the earlier one.', other.slice(0, 3).map(s => ev(`layer ${s.layer}`, s.nm, 'sensitive file name'))));
			if (suid.length) findings.push(mk('Low', cat, `${suid.length} setuid / setgid file${suid.length > 1 ? 's' : ''}`, 'Distribution base images contain a few; extras are a privilege-escalation surface.', suid.slice(0, 3).map(s => ev('image layers', 'file', s))));
			if (!findings.some(f => f.sev !== 'Info' && f.sev !== 'Low')) findings.push(mk('Info', cat, 'No secrets, remote shell pipes or credential files found', 'Checked the config, build history and layer file names. Package versions inside layers were not scanned for vulnerabilities.', []));
			return { type: 'container', family: 'Container', format: man ? 'Docker image archive' : 'OCI image layout', mime: 'application/x-tar', rows, tags, lists: [{ title: 'Build history', items: hist.slice(0, 40).map(h => clip(h, 220)) }, { title: 'Environment (names only)', items: env.map(e => e.split('=')[0]).slice(0, 60) }].filter(l => l.items.length), findings };
		}
	});

	F.register({
		id: 'tar', label: 'tar archive', priority: 90, hint: 'Entries, permissions, path traversal and secrets',
		match: (c) => c.ext === 'tar' || ((c.isGzip || isTar(c.u8)) && /^(?:tar|gz|tgz|)$/.test(c.ext)),
		async analyze(c) {
			const cat = 'Archive'; const t = await tarOf(c); if (!t.entries.length && !isTar(t.bytes)) { const ident = F.util.identify(t.bytes); const rows = [row('Compressed size', human(c.u8.length)), row('Expanded size', human(t.bytes.length)), row('Content', ident || (F.util.looksText(t.bytes) ? 'text' : 'binary data'))]; const findings = [mk('Info', cat, `gzip file containing ${ident || 'a single file'}`, 'Not a tar archive, so there is no file list.', [])]; const s = F.util.looksText(t.bytes) ? td().decode(t.bytes.subarray(0, 16 * 1024 * 1024)) : latin1(t.bytes, 0, Math.min(t.bytes.length, 16 * 1024 * 1024)); findings.push(...secretScan(s, 'the content', cat)); feedEndpoints(s, c.name); return { type: 'gzip', family: 'Archive', format: 'gzip-compressed file', mime: 'application/gzip', rows, tags: [], lists: [], findings }; }
			const findings = [], rows = [row('Entries', t.entries.length), row('Expanded size', human(t.bytes.length))]; const all = parseTar(t.bytes);
			const trav = all.filter(e => /(?:^|\/)\.\.(?:\/|$)/.test(e.name) || /^\//.test(e.name) || /^[A-Za-z]:[\\/]/.test(e.name)); if (trav.length) findings.push(mk('High', cat, `${trav.length} entr${trav.length > 1 ? 'ies' : 'y'} escape the extraction directory`, 'Paths with .. or a leading / write outside the target folder when extracted by an unsafe tool (the "tar slip" bug class).', trav.slice(0, 3).map(e => ev('tar entries', e.name, 'path traversal'))));
			const links = all.filter(e => (e.type === '1' || e.type === '2') && (/^\//.test(e.link) || /(?:^|\/)\.\.(?:\/|$)/.test(e.link))); if (links.length) findings.push(mk('High', cat, `${links.length} link${links.length > 1 ? 's' : ''} pointing outside the archive`, 'A symlink to an absolute path followed by a file written through it is the classic way to overwrite arbitrary files on extraction.', links.slice(0, 3).map(e => ev('tar entries', e.name, `→ ${e.link}`))));
			const dev = all.filter(e => e.type === '3' || e.type === '4'); if (dev.length) findings.push(mk('Medium', cat, `${dev.length} device node${dev.length > 1 ? 's' : ''}`, 'Device files do not belong in a source or package archive.', dev.slice(0, 3).map(e => ev('tar entries', e.name, 'device node'))));
			const su = t.entries.filter(e => e.mode & 0o6000); if (su.length) findings.push(mk('Medium', cat, `${su.length} setuid / setgid file${su.length > 1 ? 's' : ''}`, '', su.slice(0, 3).map(e => ev('tar entries', e.name, '0' + e.mode.toString(8)))));
			const exe = t.entries.filter(e => e.mode & 0o111 && EXEC_NAME.test(e.name)); const hidden = t.entries.filter(e => /(?:^|\/)\.[^/]+$/.test(e.name) && SENSITIVE_FILE.test('/' + e.name)); if (hidden.length) findings.push(mk('Medium', cat, `${hidden.length} credential or configuration file${hidden.length > 1 ? 's' : ''}`, '', hidden.slice(0, 3).map(e => ev('tar entries', e.name, human(e.size)))));
			let text = ''; for (const e of t.entries.filter(x => x.size < 256 * 1024 && /\.(?:txt|md|json|ya?ml|toml|cfg|conf|ini|env|sh|py|js|rb|php|pem|key)$/i.test(x.name) || SENSITIVE_FILE.test('/' + x.name)).slice(0, 300)) text += td().decode(tarFile(t.bytes, e)) + '\n'; findings.push(...secretScan(text.slice(0, 8 * 1024 * 1024), 'the archive files', cat)); feedEndpoints(text.slice(0, 2 * 1024 * 1024), c.name);
			if (!findings.length) findings.push(mk('Info', cat, 'No traversal paths, special files or secrets found', '', []));
			return { type: 'tar', family: 'Archive', format: isGzip(c.u8) ? 'tar archive (gzip)' : 'tar archive', mime: 'application/x-tar', rows, tags: [], lists: [{ title: 'Entries', items: t.entries.slice(0, 80).map(e => `${e.name} (${human(e.size)})`) }, { title: 'Executable files', items: exe.slice(0, 40).map(e => e.name) }].filter(l => l.items.length), findings };
		}
	});

	// =====================================================================
	// Torrent (bencode)
	// =====================================================================
	function bdec(u8) {
		let p = 0; let infoSpan = null;
		const read = (d) => {
			if (d > 40) throw new Error('bencode nesting too deep'); const c = u8[p];
			if (c === 0x69) { const e = u8.indexOf(0x65, p); if (e < 0) throw new Error('unterminated integer'); const n = Number(latin1(u8, p + 1, e)); p = e + 1; return n; }
			if (c === 0x6c) { p++; const a = []; while (u8[p] !== 0x65) { if (p >= u8.length) throw new Error('unterminated list'); a.push(read(d + 1)); } p++; return a; }
			if (c === 0x64) { p++; const m = new Map(); while (u8[p] !== 0x65) { if (p >= u8.length) throw new Error('unterminated dictionary'); const k = read(d + 1); if (!(k instanceof Uint8Array)) throw new Error('dictionary key is not a string'); const ks = td().decode(k); const s = p; const v = read(d + 1); if (d === 0 && ks === 'info') infoSpan = [s, p]; m.set(ks, v); } p++; return m; }
			if (c >= 0x30 && c <= 0x39) { const col = u8.indexOf(0x3a, p); if (col < 0) throw new Error('bad string length'); const n = Number(latin1(u8, p, col)); if (!(n >= 0) || col + 1 + n > u8.length) throw new Error('string runs past the end'); const s = u8.subarray(col + 1, col + 1 + n); p = col + 1 + n; return s; }
			throw new Error('unexpected byte 0x' + (c || 0).toString(16) + ' at ' + p);
		};
		const v = read(0); return { v, infoSpan };
	}
	F.register({
		id: 'torrent', label: 'torrent', priority: 12, hint: 'Bencode metadata, file paths, trackers and info hash',
		match: (c) => c.ext === 'torrent' || (c.u8[0] === 0x64 && /^d\d+:/.test(latin1(c.u8, 0, 12))),
		async analyze(c) {
			const cat = 'Torrent'; const { v: root, infoSpan } = bdec(c.u8); if (!(root instanceof Map) || !(root.get('info') instanceof Map)) throw new Error('no info dictionary'); const info = root.get('info'); const s = (m, k) => (m.get(k) instanceof Uint8Array ? td().decode(m.get(k)) : '');
			const findings = [], rows = [], tags = []; const name = s(info, 'name'); const plen = info.get('piece length'); const pieces = info.get('pieces') instanceof Uint8Array ? info.get('pieces').length / 20 : 0;
			let files = []; if (Array.isArray(info.get('files'))) files = info.get('files').slice(0, 100000).map(f => ({ path: A(f.get('path'), 64).map(x => td().decode(x)).join('/'), len: Number(f.get('length')) || 0 })); else if (info.get('length') !== undefined) files = [{ path: name, len: Number(info.get('length')) || 0 }];
			const total = files.reduce((n, f) => n + f.len, 0); const ih = infoSpan ? await sha('SHA-1', c.u8.subarray(infoSpan[0], infoSpan[1])) : ''; const ih2 = infoSpan && info.get('meta version') === 2 ? await sha('SHA-256', c.u8.subarray(infoSpan[0], infoSpan[1])) : '';
			rows.push(row('Name', name)); rows.push(row('Files', files.length)); rows.push(row('Total size', human(total))); if (plen) rows.push(row('Piece length', human(plen))); if (ih) rows.push(row('Info hash (v1)', ih)); if (ih2) rows.push(row('Info hash (v2)', ih2)); rows.push(row('Private', info.get('private') === 1 ? 'yes' : 'no')); if (s(root, 'created by')) rows.push(row('Created by', s(root, 'created by'))); if (typeof root.get('creation date') === 'number') rows.push(row('Created', new Date(root.get('creation date') * 1000).toISOString().slice(0, 10))); if (s(root, 'comment')) rows.push(row('Comment', clip(s(root, 'comment'), 200)));
			const trackers = uniq([s(root, 'announce'), ...A(root.get('announce-list'), 200).flatMap(t => A(t, 50).map(x => td().decode(x)))].filter(Boolean)); const seeds = root.get('url-list') instanceof Uint8Array ? [td().decode(root.get('url-list'))] : A(root.get('url-list'), 50).map(x => td().decode(x));
			rows.push(row('Trackers', trackers.length)); if (seeds.length) { rows.push(row('Web seeds', seeds.length)); tags.push('web seeds'); }
			const bad = files.filter(f => /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(f.path) || /^[\\/]/.test(f.path) || /^[A-Za-z]:/.test(f.path) || /:[^/\\]*$/.test(f.path.split('/').pop() || '')); if (bad.length || /(?:^|[\\/])\.\.(?:[\\/]|$)|^[\\/]|^[A-Za-z]:/.test(name)) findings.push(mk('High', cat, 'File paths that escape the download folder', 'Paths with .., a leading slash, a drive letter or an NTFS stream name can write outside the folder you chose in a client that does not sanitise them.', (bad.length ? bad : [{ path: name }]).slice(0, 3).map(f => ev('torrent files', 'path', f.path))));
			const spoof = files.filter(f => /[\u202a-\u202e\u2066-\u2069]/.test(f.path) || /\.(?:pdf|docx?|xlsx?|jpe?g|png|gif|mp[34]|avi|mkv|txt|zip|rar|iso)\s*\.(?:exe|scr|bat|cmd|js|vbs|ps1|lnk|hta|jar|msi|com)$/i.test(f.path)); if (spoof.length) findings.push(mk('High', cat, 'File name disguises an executable', 'A right-to-left override character or a double extension makes a program look like a document or video.', spoof.slice(0, 3).map(f => ev('torrent files', 'path', JSON.stringify(f.path).slice(0, 120)))));
			const exe = files.filter(f => EXEC_NAME.test(f.path) && !spoof.includes(f)); if (exe.length) findings.push(mk('Medium', cat, `${exe.length} executable or script file${exe.length > 1 ? 's' : ''} in the download`, 'Media and document torrents should not contain programs.', exe.slice(0, 3).map(f => ev('torrent files', 'path', f.path))));
			if (files.some(f => /[\u0000-\u001f]/.test(f.path))) findings.push(mk('Medium', cat, 'Control characters in file names', '', []));
			if (plen && pieces && total && Math.ceil(total / plen) !== pieces) findings.push(mk('Medium', cat, 'Piece count does not match the file sizes', `The metadata declares ${pieces} pieces but ${Math.ceil(total / plen)} are needed for ${human(total)}. The file is corrupt or hand-edited.`, [ev('torrent info', 'pieces', `${pieces} vs ${Math.ceil(total / plen)}`)]));
			if (files.length > 20000) findings.push(mk('Low', cat, `${files.length} files`, 'Very large file lists strain clients.', []));
			feedEndpoints([...trackers, ...seeds, s(root, 'comment')].join('\n'), c.name); if (!findings.length) findings.push(mk('Info', cat, 'No path traversal, spoofed names or executables found', 'Checked file paths, trackers and piece counts. The content itself is not in the file.', []));
			return { type: 'torrent', family: 'Torrent', format: 'BitTorrent metainfo (.torrent)', mime: 'application/x-bittorrent', rows, tags, lists: [{ title: 'Trackers', items: trackers }, { title: 'Web seeds', items: seeds }, { title: 'Files', items: files.slice(0, 80).map(f => `${f.path} (${human(f.len)})`) }].filter(l => l.items.length), findings, name: name || undefined };
		}
	});
})();
