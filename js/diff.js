/*
 * ByteSift — compare two versions of an artifact (local analysis vs earlier local analysis or vs a published report).
 *
 * The engine (ByteSiftDiff.diffReports) is a pure function over report JSON, the same shape that is published to Nostr,
 * so it works for APKs and for npm / PyPI packages, and can diff a local result against any relay report.
 *
 * Output = {meta, highlights[], sections[]}. Highlights answer "is this update safe?": signer changed, new high-risk
 * permissions, newly exported components, new install scripts, cleartext / user-CA trust, new native code, new endpoints.
 *
 * Baselines that came from relays are trimmed (see report.truncatedLists): sections touching trimmed lists are marked
 * incomplete, because "added" items may simply have been left out of the trimmed baseline.
 *
 * Classic script, loaded after view.js (uses window.ByteSiftLookup / ByteSiftTrust) and js.js (buildReportData, state).
 */
(function () {
	'use strict';

	const SEV_ORDER = { High: 0, Medium: 1, Low: 2, Info: 3 };
	const arr = (v) => (Array.isArray(v) ? v : []);
	const str = (v) => (typeof v === 'string' ? v : v == null ? '' : String(v));
	const get = (o, path) => path.split('.').reduce((a, k) => (a == null ? a : a[k]), o);
	const eq = (a, b) => JSON.stringify(a) === JSON.stringify(b);
	const shortHash = (h) => str(h).slice(0, 12);

	function diffMaps(base, cur) {
		const added = [], removed = [], changed = [];
		for (const [k, v] of cur) { if (!base.has(k)) added.push(v); else if (!eq(base.get(k), v)) changed.push({ before: base.get(k), after: v }); }
		for (const [k, v] of base) if (!cur.has(k)) removed.push(v);
		return { added, removed, changed };
	}
	const mapBy = (list, keyFn) => { const m = new Map(); arr(list).forEach(x => { if (x != null) m.set(keyFn(x), x); }); return m; };

	function truncatedSet(r) {
		const t = r && r.truncatedLists && typeof r.truncatedLists === 'object' ? r.truncatedLists : (r && r.truncated && typeof r.truncated === 'object' ? r.truncated : {});
		return new Set(Object.keys(t));
	}

	// ------------------------------------------------------------------ the engine
	function diffReports(base, cur) {
		base = base || {}; cur = cur || {};
		const truncB = truncatedSet(base), truncC = truncatedSet(cur);
		const incompleteKeys = new Set([...truncB, ...truncC]);
		const sections = [];
		const H = [];
		const hl = (sev, title, detail, items) => H.push({ sev, title, detail: detail || '', items: arr(items).slice(0, 8).map(str) });

		const sameFile = !!base.sha256 && base.sha256 === cur.sha256;
		const typeB = get(base, 'artifact.type') || '', typeC = get(cur, 'artifact.type') || '';
		const meta = {
			sameFile, sameType: !typeB || !typeC || typeB === typeC,
			baseline: { sha256: base.sha256 || '', name: get(base, 'artifact.name') || base.appId || '', version: get(base, 'artifact.version') || base.version || '', type: typeB, size: base.size },
			current: { sha256: cur.sha256 || '', name: get(cur, 'artifact.name') || cur.appId || '', version: get(cur, 'artifact.version') || cur.version || '', type: typeC, size: cur.size },
			incomplete: [...incompleteKeys]
		};

		const section = (id, title, d, opts = {}) => {
			const n = d.added.length + d.removed.length + d.changed.length;
			if (n || opts.always) sections.push({ id, title, ...d, incomplete: !!opts.incomplete, note: opts.note || '' });
			return d;
		};
		const inc = (...keys) => keys.some(k => incompleteKeys.has(k));

		// ---- permissions
		const permKey = (p) => str(p.name);
		const perm = section('permissions', 'Permissions', diffMaps(mapBy(base.permissions, permKey), mapBy(cur.permissions, permKey)), { incomplete: inc('permissions') });
		const newHighPerms = perm.added.filter(p => p.risk === 'High Risk' || p.riskLevel === 'High Risk');
		if (newHighPerms.length) hl('High', `${newHighPerms.length} new high-risk permission${newHighPerms.length > 1 ? 's' : ''}`, 'The new version asks for more sensitive access.', newHighPerms.map(p => p.name));
		const otherPerms = perm.added.filter(p => !newHighPerms.includes(p));
		if (otherPerms.length) hl('Low', `${otherPerms.length} new permission${otherPerms.length > 1 ? 's' : ''}`, '', otherPerms.map(p => p.name));
		const escalated = perm.changed.filter(c => (c.after.risk === 'High Risk') && c.before.risk !== 'High Risk');
		if (escalated.length) hl('Medium', 'Permission risk level increased', '', escalated.map(c => c.after.name));

		// ---- signing
		const leafsOf = (r) => arr(get(r, 'audit.signing.certs')).filter(c => c && c.leaf);
		const lb = leafsOf(base), lc = leafsOf(cur);
		const certKey = (c) => c.sha256;
		const cert = section('signing', 'Signing certificate', diffMaps(mapBy(lb, certKey), mapBy(lc, certKey)));
		const lineage = !!(get(base, 'audit.signing.lineage') || get(cur, 'audit.signing.lineage'));
		const fmt = (c) => `${str(c.subject).slice(0, 80)} · SHA-256 ${shortHash(c.sha256)}…`;
		if (lb.length && lc.length && (cert.added.length || cert.removed.length)) hl(lineage ? 'Info' : 'High', lineage ? 'Signing key rotated (proof-of-rotation present)' : 'Signing certificate changed', lineage ? 'A v3 rotation lineage is present, so this can be legitimate.' : 'The new version is not signed by the same key. Android will refuse to install it over the old version, and it may be a repackaged build.', [...cert.removed.map(c => 'was ' + fmt(c)), ...cert.added.map(c => 'now ' + fmt(c))]);
		else if (lb.length && !lc.length && get(cur, 'audit.signing.checked')) hl('High', 'The new version is not signed', '', []);
		if (lc.some(c => c.debug) && !lb.some(c => c.debug)) hl('High', 'Now signed with the Android debug certificate', 'A debug build is not a release build.', lc.filter(c => c.debug).map(fmt));
		const schemesB = new Set(arr(get(base, 'audit.signing.schemes'))), schemesC = new Set(arr(get(cur, 'audit.signing.schemes')));
		const lostSchemes = [...schemesB].filter(s => !schemesC.has(s));
		if (lostSchemes.length && schemesC.size) hl('Medium', 'Signature schemes dropped: ' + lostSchemes.join(', '), 'Older schemes alone offer weaker integrity protection.', []);

		// ---- manifest flags
		const FLAGS = [['debuggable', 'High', true], ['testOnly', 'High', true], ['allowBackup', 'Medium', true], ['usesCleartextTraffic', 'Medium', true]];
		const mb = get(base, 'audit.manifest') || {}, mc = get(cur, 'audit.manifest') || {};
		const flagRows = [];
		for (const k of ['package', 'versionName', 'versionCode', 'minSdk', 'targetSdk', 'debuggable', 'allowBackup', 'usesCleartextTraffic', 'testOnly']) {
			if (mb[k] !== undefined || mc[k] !== undefined) if (!eq(mb[k] ?? null, mc[k] ?? null)) flagRows.push({ key: k, before: mb[k] ?? null, after: mc[k] ?? null });
		}
		if (flagRows.length) sections.push({ id: 'manifest', title: 'Manifest', added: [], removed: [], changed: flagRows.map(r => ({ before: { name: r.key, value: r.before }, after: { name: r.key, value: r.after } })), incomplete: false, note: '' });
		for (const [k, sev, bad] of FLAGS) if (mc[k] === bad && mb[k] !== bad) hl(sev, `${k} became ${bad}`, k === 'debuggable' ? 'Anyone with adb can attach a debugger and read app data.' : '', []);
		if (Number.isFinite(mb.targetSdk) && Number.isFinite(mc.targetSdk) && mc.targetSdk < mb.targetSdk) hl('Medium', `targetSdkVersion decreased (${mb.targetSdk} → ${mc.targetSdk})`, 'Lower target SDKs get legacy, weaker security defaults.', []);
		if (mb.package && mc.package && mb.package !== mc.package) hl('High', `Application id changed (${mb.package} → ${mc.package})`, 'This is a different app, not an update of the same one.', []);

		// ---- exported components
		const exp = (r) => arr(get(r, 'audit.components')).filter(c => c && c.x === true);
		const compKey = (c) => `${c.t}|${c.n}`;
		const comp = section('components', 'Exported components', diffMaps(mapBy(exp(base), compKey), mapBy(exp(cur), compKey)), { incomplete: inc('audit.components') });
		const risky = comp.added.filter(c => !c.g && !c.l);
		const byType = (t) => risky.filter(c => c.t === t);
		if (byType('provider').length) hl('High', `${byType('provider').length} newly exported content provider${byType('provider').length > 1 ? 's' : ''} without a permission`, 'Other apps can query them.', byType('provider').map(c => c.n));
		const svc = byType('service').concat(byType('receiver'));
		if (svc.length) hl('Medium', `${svc.length} newly exported service / receiver${svc.length > 1 ? 's' : ''} without a permission`, 'Other apps can start or message them.', svc.map(c => c.n));
		const act = byType('activity').concat(byType('activity-alias'));
		if (act.length) hl('Low', `${act.length} newly exported activit${act.length > 1 ? 'ies' : 'y'}`, '', act.map(c => c.n));

		// ---- deep links
		const dl = section('deeplinks', 'Deep links', diffMaps(mapBy(get(base, 'audit.deepLinks'), d => d.u), mapBy(get(cur, 'audit.deepLinks'), d => d.u)), { incomplete: inc('audit.deepLinks') });
		const oauth = dl.added.filter(d => d.k === 'custom-scheme' && d.o);
		if (oauth.length) hl('Medium', `${oauth.length} new OAuth-style redirect${oauth.length > 1 ? 's' : ''} on a custom URL scheme`, 'Any installed app can claim the same scheme and intercept the callback.', oauth.map(d => d.u));
		else if (dl.added.length) hl('Low', `${dl.added.length} new deep link${dl.added.length > 1 ? 's' : ''}`, '', dl.added.map(d => d.u));

		// ---- network security config
		const nsFacts = (r) => {
			const n = get(r, 'audit.networkSecurity'); if (!n) return null;
			const doms = arr(n.domains);
			return {
				baseCleartext: !!(n.base && n.base.cleartext === true), baseUserCA: !!(n.base && arr(n.base.anchors).includes('user')),
				cleartextDomains: new Set(doms.filter(d => d.cleartext === true).flatMap(d => arr(d.domains).map(x => x.name))),
				userCADomains: new Set(doms.filter(d => arr(d.anchors).includes('user')).flatMap(d => arr(d.domains).map(x => x.name))),
				pinned: new Set(doms.filter(d => arr(d.pins).length).flatMap(d => arr(d.domains).map(x => x.name)))
			};
		};
		const nb = nsFacts(base), nc = nsFacts(cur);
		if (nb || nc) {
			const rows = [];
			const flag = (name, b, c) => { if (b !== c) rows.push({ before: { name, value: b }, after: { name, value: c } }); };
			flag('base: cleartext permitted', nb ? nb.baseCleartext : null, nc ? nc.baseCleartext : null);
			flag('base: trusts user CAs', nb ? nb.baseUserCA : null, nc ? nc.baseUserCA : null);
			flag('cleartext domains', nb ? [...nb.cleartextDomains].sort().join(', ') || '—' : null, nc ? [...nc.cleartextDomains].sort().join(', ') || '—' : null);
			flag('pinned domains', nb ? [...nb.pinned].sort().join(', ') || '—' : null, nc ? [...nc.pinned].sort().join(', ') || '—' : null);
			if (rows.length) sections.push({ id: 'nsc', title: 'Network security config', added: [], removed: [], changed: rows, incomplete: false, note: '' });
			if (nc && nc.baseCleartext && !(nb && nb.baseCleartext)) hl('High', 'Cleartext (http://) now permitted for all domains', '', []);
			if (nc && nc.baseUserCA && !(nb && nb.baseUserCA)) hl('High', 'Now trusts user-installed CA certificates', 'Enables traffic interception on devices with a user CA.', []);
			const newClear = nc ? [...nc.cleartextDomains].filter(d => !(nb && nb.cleartextDomains.has(d))) : [];
			if (newClear.length) hl('Medium', `Cleartext newly allowed for ${newClear.length} domain${newClear.length > 1 ? 's' : ''}`, '', newClear);
			const lostPins = nb ? [...nb.pinned].filter(d => !(nc && nc.pinned.has(d))) : [];
			if (lostPins.length) hl('Medium', `Certificate pinning removed for ${lostPins.length} domain${lostPins.length > 1 ? 's' : ''}`, '', lostPins);
		}

		// ---- endpoints
		const epKey = (e) => str(e.value);
		const ep = section('endpoints', 'Network endpoints', diffMaps(mapBy(base.endpoints, epKey), mapBy(cur.endpoints, epKey)), { incomplete: inc('endpoints'), note: inc('endpoints') ? 'A trimmed report keeps only part of this list; "added" entries may already have existed.' : '' });
		const ipAdds = ep.added.filter(e => /^\d{1,3}(\.\d{1,3}){3}/.test(str(e.value)));
		const httpAdds = ep.added.filter(e => /^http:/i.test(str(e.value)));
		if (ipAdds.length) hl('Low', `${ipAdds.length} new raw IP address${ipAdds.length > 1 ? 'es' : ''} contacted`, '', ipAdds.map(e => e.value));
		if (httpAdds.length) hl('Low', `${httpAdds.length} new cleartext http:// endpoint${httpAdds.length > 1 ? 's' : ''}`, '', httpAdds.map(e => e.value));
		const otherEp = ep.added.length - ipAdds.length - httpAdds.length;
		if (otherEp > 0) hl('Info', `${otherEp} new network endpoint${otherEp > 1 ? 's' : ''}`, '', ep.added.filter(e => !ipAdds.includes(e) && !httpAdds.includes(e)).map(e => e.value));

		// ---- trackers, native, backend services, secrets
		const tr = section('trackers', 'Trackers & SDKs', diffMaps(mapBy(get(base, 'audit.trackers'), t => t.name), mapBy(get(cur, 'audit.trackers'), t => t.name)), { incomplete: inc('audit.trackers') });
		if (tr.added.length) hl('Low', `${tr.added.length} new tracker / SDK${tr.added.length > 1 ? 's' : ''}`, '', tr.added.map(t => `${t.name} (${t.cat})`));
		const natLibs = (r) => [...new Set(arr(get(r, 'audit.native.libs')).map(l => l && l.name).filter(Boolean))];
		const nat = section('native', 'Native libraries', diffMaps(mapBy(natLibs(base), x => x), mapBy(natLibs(cur), x => x)), { incomplete: inc('audit.native.libs') });
		if (nat.added.length) hl('Low', `${nat.added.length} new native librar${nat.added.length > 1 ? 'ies' : 'y'}`, 'Compiled code cannot be reviewed as source.', nat.added);
		const pk = section('packers', 'Frameworks & packers', diffMaps(mapBy([...arr(get(base, 'audit.native.frameworks')), ...arr(get(base, 'audit.native.packers'))], x => x.name), mapBy([...arr(get(cur, 'audit.native.frameworks')), ...arr(get(cur, 'audit.native.packers'))], x => x.name)));
		const newPackers = arr(get(cur, 'audit.native.packers')).filter(p => !arr(get(base, 'audit.native.packers')).some(q => q.name === p.name));
		if (newPackers.length) hl('Medium', 'New commercial packer / protector', 'Packed code hides behaviour from static analysis.', newPackers.map(p => p.name));
		section('backend', 'Backend services', diffMaps(mapBy(base.backendServices, x => str(x)), mapBy(cur.backendServices, x => str(x))));
		const secKey = (s) => `${s.type}|${s.value}`;
		const sec = section('secrets', 'Secrets', diffMaps(mapBy(base.secrets, secKey), mapBy(cur.secrets, secKey)), { incomplete: inc('secrets') });
		const hiSec = sec.added.filter(s => s.confidence === 'High');
		if (hiSec.length) hl('High', `${hiSec.length} new high-confidence secret${hiSec.length > 1 ? 's' : ''}`, 'Values are masked in reports.', hiSec.map(s => s.type));
		else if (sec.added.length) hl('Low', `${sec.added.length} new possible secret${sec.added.length > 1 ? 's' : ''}`, '', sec.added.map(s => s.type));
		const crypto_ = section('crypto', 'Nostr / Lightning / Bitcoin indicators', diffMaps(mapBy(get(base, 'audit.crypto'), c => `${c.kind}|${c.value}`), mapBy(get(cur, 'audit.crypto'), c => `${c.kind}|${c.value}`)));
		if (crypto_.added.some(c => c.kind === 'nsec')) hl('High', 'An embedded Nostr private key (nsec) appeared', '', []);

		// ---- packages (npm / PyPI)
		const pb = get(base, 'audit.pkg'), pc = get(cur, 'audit.pkg');
		if (pb || pc) {
			const sb = mapBy(get(base, 'audit.pkg.scripts'), s => s.hook), sc = mapBy(get(cur, 'audit.pkg.scripts'), s => s.hook);
			const scripts = section('scripts', 'Lifecycle / install scripts', diffMaps(sb, sc));
			const newInstall = scripts.added.filter(s => s.install), changedInstall = scripts.changed.filter(c => c.after.install);
			if (newInstall.length) hl('High', `New install-time script${newInstall.length > 1 ? 's' : ''}: ${newInstall.map(s => s.hook).join(', ')}`, 'It runs automatically when the package is installed. Compromised updates commonly add one.', newInstall.map(s => `${s.hook}: ${s.command}`));
			if (changedInstall.length) hl('High', 'Install-time script changed', 'Review the new command.', changedInstall.map(c => `${c.after.hook}: ${str(c.before.command)} → ${str(c.after.command)}`));
			const depKey = (d) => `${d.t}|${d.n}`;
			const deps = section('deps', 'Dependencies', diffMaps(mapBy(get(base, 'audit.pkg.deps.list'), depKey), mapBy(get(cur, 'audit.pkg.deps.list'), depKey)), { incomplete: inc('audit.pkg.deps.list') });
			const runAdds = deps.added.filter(d => d.t === 'run');
			if (runAdds.length) hl(runAdds.length > 5 ? 'Medium' : 'Low', `${runAdds.length} new runtime dependenc${runAdds.length > 1 ? 'ies' : 'y'}`, 'Each is new code that runs in your build or app.', runAdds.map(d => `${d.n} ${d.v}`));
			const nonReg = [...deps.added, ...deps.changed.map(c => c.after)].filter(d => (d.t === 'run' || d.t === 'opt') && /^(?:git\+|git:|github:|https?:|file:|ssh:|link:)/i.test(str(d.v)));
			if (nonReg.length) hl('Medium', `${nonReg.length} dependenc${nonReg.length > 1 ? 'ies' : 'y'} from a non-registry source`, '', nonReg.map(d => `${d.n} ${d.v}`));
			const pn = section('pkgnative', 'Package native binaries', diffMaps(mapBy(get(base, 'audit.pkg.natives'), n => n.path), mapBy(get(cur, 'audit.pkg.natives'), n => n.path)));
			if (pn.added.length) hl('Medium', `${pn.added.length} new native binar${pn.added.length > 1 ? 'ies' : 'y'} in the package`, '', pn.added.map(n => n.path));
			const rb = get(base, 'audit.pkg.record'), rc = get(cur, 'audit.pkg.record');
			if (rc && rc.mismatched > 0 && !(rb && rb.mismatched > 0)) hl('High', `${rc.mismatched} file${rc.mismatched > 1 ? 's' : ''} no longer match the wheel RECORD`, 'The wheel was modified after it was built.', []);
			const ib = get(base, 'audit.pkg.integrity'), ic = get(cur, 'audit.pkg.integrity');
			if (pb && pc && pb.name === pc.name && pb.version === pc.version && ib && ic && ib !== ic) hl('High', 'Same name and version, different contents', 'The package version was republished with different bytes.', [`was ${ib.slice(0, 30)}…`, `now ${ic.slice(0, 30)}…`]);
			if (pb && pc && pb.name !== pc.name) hl('High', `Package name changed (${pb.name} → ${pc.name})`, '', []);
		}


		// ---- documents (Office)
		const xb = get(base, 'audit.doc'), xc = get(cur, 'audit.doc');
		if (xb || xc) {
			const mac = section('macros', 'VBA macros', diffMaps(mapBy(get(base, 'audit.doc.macros'), m => m.name), mapBy(get(cur, 'audit.doc.macros'), m => m.name)));
			const hadMacros = arr(get(base, 'audit.doc.macros')).length > 0;
			if (mac.added.length && !hadMacros) hl('High', 'The document now contains VBA macros', 'Macros are the most common way Office documents run code.', mac.added.map(m => `${m.name}${m.auto ? ' (auto-run)' : ''}`));
			else if (mac.added.length) hl('High', `${mac.added.length} new macro module${mac.added.length > 1 ? 's' : ''}`, '', mac.added.map(m => m.name));
			const srcChanged = mac.changed.filter(c => c.before.sha256 && c.after.sha256 && c.before.sha256 !== c.after.sha256);
			if (srcChanged.length) hl('High', 'Macro source changed', 'The code of an existing macro module is different.', srcChanged.map(c => c.after.name));
			const newAuto = mac.added.filter(m => m.auto).length || mac.changed.filter(c => c.after.auto && !c.before.auto).length;
			if (newAuto && hadMacros) hl('High', 'A macro now runs automatically on open', '', []);
			const exs = section('externals', 'External references', diffMaps(mapBy(get(base, 'audit.doc.externals'), e => `${e.type}|${e.target}`), mapBy(get(cur, 'audit.doc.externals'), e => `${e.type}|${e.target}`)), { incomplete: inc('audit.doc.externals') });
			const remoteTpl = exs.added.filter(e => e.type === 'attachedTemplate' && e.kind !== 'other');
			if (remoteTpl.length) hl('High', 'New remote template reference', 'Remote template injection pulls content in after delivery.', remoteTpl.map(e => e.target));
			const uncHyper = exs.added.filter(e => e.kind === 'unc' && e.type === 'hyperlink'); if (uncHyper.length) hl('Low', `${uncHyper.length} new hyperlink${uncHyper.length > 1 ? 's' : ''} to a network share`, 'Following one can leak the user\'s NTLM hash.', uncHyper.map(e => e.target));
			const unc = exs.added.filter(e => e.kind === 'unc' && e.type !== 'hyperlink'); if (unc.length) hl('High', `${unc.length} new UNC / file:// reference${unc.length > 1 ? 's' : ''}`, 'Can leak the user\'s NTLM hash when opened.', unc.map(e => e.target));
			const linked = exs.added.filter(e => !remoteTpl.includes(e) && !unc.includes(e) && !/^(?:image|hyperlink)$/.test(e.type)); if (linked.length) hl('Medium', `${linked.length} new linked external object${linked.length > 1 ? 's' : ''}`, '', linked.map(e => e.target));
			const imgs = exs.added.filter(e => e.type === 'image'); if (imgs.length) hl('Low', `${imgs.length} new remote image${imgs.length > 1 ? 's' : ''} (tracking pixel risk)`, '', imgs.map(e => e.target));
			const emb = section('embedded', 'Embedded files', diffMaps(mapBy(get(base, 'audit.doc.embedded'), e => e.name), mapBy(get(cur, 'audit.doc.embedded'), e => e.name)), { incomplete: inc('audit.doc.embedded') });
			const execEmb = emb.added.filter(e => e.exec); if (execEmb.length) hl('High', `${execEmb.length} new embedded executable or script file${execEmb.length > 1 ? 's' : ''}`, '', execEmb.map(e => e.name)); else if (emb.added.length) hl('Low', `${emb.added.length} new embedded file${emb.added.length > 1 ? 's' : ''}`, '', emb.added.map(e => e.name));
			const ddeB = new Set(arr(get(base, 'audit.doc.dde'))), ddeNew = arr(get(cur, 'audit.doc.dde')).filter(d => !ddeB.has(d)); if (ddeNew.length) hl('High', 'New DDE command', 'DDE lets a document launch a program once the user accepts a prompt.', ddeNew);
			const sh = section('sheets', 'Sheets', diffMaps(mapBy(get(base, 'audit.doc.sheets'), s => s.name), mapBy(get(cur, 'audit.doc.sheets'), s => s.name)), { incomplete: inc('audit.doc.sheets') });
			const hid = sh.added.filter(s => s.state !== 'visible' || s.type === 'XLM macro sheet'); if (hid.length) hl('Medium', `${hid.length} new hidden or macro sheet${hid.length > 1 ? 's' : ''}`, '', hid.map(s => `${s.name} (${s.type}, ${s.state})`));
			if (!!get(cur, 'audit.doc.encrypted') && !get(base, 'audit.doc.encrypted')) hl('Low', 'The new version is encrypted', 'Its contents cannot be inspected.', []);
		}

		// ---- models (GGUF)
		const mb2 = get(base, 'audit.gguf'), mc2 = get(cur, 'audit.gguf');
		if (mb2 || mc2) {
			const metaRows = (r) => arr(get(r, 'audit.gguf.meta')).map(m => ({ n: m.k, v: m.v, t: m.t }));
			const gm = section('ggufmeta', 'Model metadata', diffMaps(mapBy(metaRows(base), m => m.n), mapBy(metaRows(cur), m => m.n)));
			const typeRows = (r) => arr(get(r, 'audit.gguf.types')).map(t => ({ n: t.t, v: `${t.count} tensors, ${t.bytes} bytes`, t: 'quant' }));
			section('ggufquant', 'Tensor types', diffMaps(mapBy(typeRows(base), t => t.n), mapBy(typeRows(cur), t => t.n)));
			const tb = get(base, 'audit.gguf.template'), tc = get(cur, 'audit.gguf.template');
			if (tb && tc && tb.sha256 && tc.sha256 && tb.sha256 !== tc.sha256) hl('High', 'Chat template changed', 'The template is prompt text and Jinja code applied to every conversation. Read the new version before using the model.', [`was ${shortHash(tb.sha256)}… (${tb.length} chars)`, `now ${shortHash(tc.sha256)}… (${tc.length} chars)`]);
			else if (!tb && tc) hl('Medium', 'A chat template was added', '', [`${shortHash(tc.sha256)}… (${tc.length} chars)`]);
			else if (tb && !tc) hl('Low', 'The chat template was removed', '', []);
			const ab = str(get(base, 'audit.gguf.info.arch')), ac = str(get(cur, 'audit.gguf.info.arch'));
			if (ab && ac && ab !== ac) hl('High', `Architecture changed (${ab} → ${ac})`, 'This is a different model family, not a new version of the same one.', []);
			const lb = get(base, 'audit.gguf.layoutSha256'), lc = get(cur, 'audit.gguf.layoutSha256');
			if (lb && lc && lb !== lc) hl('Medium', 'Tensor table changed', 'Tensor names, shapes or types differ: a different architecture variant, re-quantization or added tensors.', [`was ${get(base, 'audit.gguf.tensorCount')} tensors`, `now ${get(cur, 'audit.gguf.tensorCount')} tensors`]);
			const pb2 = get(base, 'audit.gguf.params'), pc2 = get(cur, 'audit.gguf.params');
			if (pb2 > 0 && pc2 > 0 && Math.abs(pc2 - pb2) / pb2 > 0.01) hl('Medium', 'Parameter count changed by more than 1%', '', [`was ${pb2}`, `now ${pc2}`]);
			const nu = gm.added.filter(m => /^general\.(?:url|source|repo|license)/.test(m.n)); if (nu.length) hl('Low', 'New provenance fields in the metadata', '', nu.map(m => `${m.n}: ${m.v}`));
		}

		// ---- Windows executables (PE)
		const eb = get(base, 'audit.pe'), ec = get(cur, 'audit.pe');
		if (eb || ec) {
			const impRows = (r) => arr(get(r, 'audit.pe.importsFlat')).map(x => ({ n: str(x), t: 'import' }));
			const im = section('peimports', 'Imported functions', diffMaps(mapBy(impRows(base), x => x.n), mapBy(impRows(cur), x => x.n)));
			const secRows = (r) => arr(get(r, 'audit.pe.sections')).map(s => ({ n: str(s.name), v: `${s.perm} entropy ${s.entropy} ${s.rsize} bytes`, t: 'section' }));
			section('pesections', 'Sections', diffMaps(mapBy(secRows(base), x => x.n), mapBy(secRows(cur), x => x.n)));
			const expRows = (r) => arr(get(r, 'audit.pe.exports')).map(x => ({ n: str(x), t: 'export' }));
			section('peexports', 'Exported functions', diffMaps(mapBy(expRows(base), x => x.n), mapBy(expRows(cur), x => x.n)));
			const sb = get(base, 'audit.pe.sig'), sc = get(cur, 'audit.pe.sig');
			if (sb && sb.present && sc && !sc.present) hl('High', 'The digital signature was removed', 'The earlier version was signed; this one is not.', [`was signed: ${arr(sb.names).slice(0, 2).join('; ')}`]);
			if (sc && sc.present && sc.match === false) hl('High', 'The new file does not match its own signature', 'It was modified after signing.', []);
			if (sb && sc && sb.present && sc.present && arr(sb.names)[0] && arr(sc.names)[0] && arr(sb.names)[0] !== arr(sc.names)[0]) hl('Medium', 'Signer changed', '', [`was ${arr(sb.names)[0]}`, `now ${arr(sc.names)[0]}`]);
			const ib = str(get(base, 'audit.pe.imphash')), ic = str(get(cur, 'audit.pe.imphash'));
			if (ib && ic && ib !== ic) hl('Low', 'Import hash (imphash) changed', 'The set or order of imported functions differs.', [`was ${ib}`, `now ${ic}`]);
			const ob = get(base, 'audit.pe.overlay.size') || 0, oc = get(cur, 'audit.pe.overlay.size') || 0;
			if (Math.abs(oc - ob) > 65536) hl('Medium', 'Appended data (overlay) changed size', '', [`was ${ob} bytes`, `now ${oc} bytes`]);
			const gb3 = new Set(arr(get(base, 'audit.pe.apiGroups')).map(g => g.group)); const ng = arr(get(cur, 'audit.pe.apiGroups')).filter(g => !gb3.has(g.group));
			if (ng.length) hl('Medium', `New behaviour classes in the import table: ${ng.map(g => g.group).slice(0, 3).join(', ')}`, '', ng.flatMap(g => g.funcs).slice(0, 6));
			const pb3 = str(get(base, 'audit.pe.pdb')), pc3 = str(get(cur, 'audit.pe.pdb'));
			if (pb3 && pc3 && pb3 !== pc3) hl('Low', 'Build (PDB) path changed', '', [`was ${pb3}`, `now ${pc3}`]);
		}

		// ---- generic file analyzers (documents, packages, containers, models, firmware, data, certificates ...)
		const fxb = get(base, 'audit.file'), fxc = get(cur, 'audit.file');
		if (fxb || fxc) {
			if (fxb && fxc && fxb.type !== fxc.type) hl('Medium', `File type changed (${str(fxb.type)} → ${str(fxc.type)})`, 'The two files are different kinds of artifact.', []);
			const fr = (r) => arr(get(r, 'audit.file.rows')).map(x => ({ n: str(x.k), v: str(x.v), t: 'detail' }));
			section('filerows', 'Details', diffMaps(mapBy(fr(base), x => x.n), mapBy(fr(cur), x => x.n)));
			const titles = [...new Set([...arr(get(base, 'audit.file.lists')), ...arr(get(cur, 'audit.file.lists'))].map(l => str(l.title)))];
			for (const t of titles) { const li = (r) => { const l = arr(get(r, 'audit.file.lists')).find(x => str(x.title) === t); return l ? arr(l.items).map(i => ({ n: str(i), t: 'item' })) : []; }; section('filelist-' + t, t, diffMaps(mapBy(li(base), x => x.n), mapBy(li(cur), x => x.n))); }
		}

		// ---- findings (new / resolved), normalised so counts and numbers do not cause noise
		const normTitle = (t) => str(t).replace(/\(\d+ places? in \d+ files?\)/g, '').replace(/\d+/g, 'N').trim();
		const fKey = (f) => `${f.cat}|${normTitle(f.title)}`;
		const fnd = section('findings', 'Audit findings', diffMaps(mapBy(get(base, 'audit.findings'), fKey), mapBy(get(cur, 'audit.findings'), fKey)), { incomplete: inc('audit.findings') });
		const newHigh = fnd.added.filter(f => f.sev === 'High').filter(f => !H.some(h => h.title && str(f.title).toLowerCase().includes(h.title.slice(0, 18).toLowerCase())));
		if (newHigh.length) hl('High', `${newHigh.length} new High-severity finding${newHigh.length > 1 ? 's' : ''}`, '', newHigh.map(f => f.title));
		const sevUp = fnd.changed.filter(c => SEV_ORDER[c.after.sev] < SEV_ORDER[c.before.sev]);
		if (sevUp.length) hl('Medium', 'Finding severity increased', '', sevUp.map(c => `${normTitle(c.after.title)}: ${c.before.sev} → ${c.after.sev}`));

		// ---- identity (always shown)
		const idRows = [];
		const idRow = (name, b, c) => { if (!eq(b ?? null, c ?? null)) idRows.push({ before: { name, value: b ?? '—' }, after: { name, value: c ?? '—' } }); };
		idRow('name', meta.baseline.name, meta.current.name); idRow('version', meta.baseline.version, meta.current.version);
		idRow('SHA-256', shortHash(meta.baseline.sha256) + '…', shortHash(meta.current.sha256) + '…'); idRow('size (bytes)', base.size, cur.size);
		if (xb || xc) { idRow('author', get(base, 'audit.doc.meta.author'), get(cur, 'audit.doc.meta.author')); idRow('last modified by', get(base, 'audit.doc.meta.lastModifiedBy'), get(cur, 'audit.doc.meta.lastModifiedBy')); idRow('application', get(base, 'audit.doc.meta.application'), get(cur, 'audit.doc.meta.application')); }
		idRow('analyzer', get(base, 'analyzer.version'), get(cur, 'analyzer.version')); idRow('claimed verdict', base.verdict, cur.verdict);
		if (idRows.length) sections.unshift({ id: 'identity', title: 'Identity', added: [], removed: [], changed: idRows, incomplete: false, note: '' });

		H.sort((a, b) => SEV_ORDER[a.sev] - SEV_ORDER[b.sev]);
		return { v: 1, meta, highlights: H, sections };
	}

	// ------------------------------------------------------------------ UI
	const esc = (s) => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
	const SEV = {
		High: 'bg-rose-500/15 text-rose-300 border-rose-500/40', Medium: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
		Low: 'bg-sky-500/15 text-sky-300 border-sky-500/40', Info: 'bg-slate-700/40 text-slate-300 border-slate-600'
	};
	const ui = { previous: [], baseline: null, result: null, lookup: { sha: '', status: '', list: [], sel: 0 }, shown: false };
	const MAX_PREVIOUS = 4;

	function liveReport() { return JSON.parse(JSON.stringify(buildReportData())); }
	const curSha = () => (typeof state !== 'undefined' && state.sha256) || '';

	function runDiff() {
		if (!ui.baseline) return;
		try { ui.result = diffReports(ui.baseline.report, liveReport()); }
		catch (err) { console.error(err); ui.result = null; ui.error = 'Comparison failed: ' + (err && err.message ? err.message : err); }
		updateBadge();
		render();
	}
	function updateBadge() {
		const b = document.getElementById('badge-diff'); if (!b) return;
		const n = ui.result ? ui.result.highlights.filter(h => h.sev !== 'Info').length : 0;
		b.textContent = ui.result ? String(n) : '0';
		b.className = 'px-2 py-0.5 text-xs rounded-full ' + (ui.result && ui.result.highlights.some(h => h.sev === 'High') ? 'bg-rose-500/20 text-rose-300' : n ? 'bg-amber-500/20 text-amber-300' : 'bg-cyan-500/20 text-cyan-300');
	}

	const chip = (t, cls = 'bg-slate-800 text-slate-300 border-slate-700') => `<span class="px-2 py-0.5 rounded-md border text-[11px] ${cls}">${esc(t)}</span>`;
	const card = (title, body, right = '') => `<section class="bg-slate-900 border border-slate-800 rounded-xl shadow overflow-hidden"><header class="px-4 py-3 border-b border-slate-800 flex items-center justify-between gap-3"><h3 class="text-sm font-semibold text-white">${esc(title)}</h3><span class="text-xs text-slate-400">${right}</span></header><div class="p-4">${body}</div></section>`;
	const label = (m) => `${m.name || '(unnamed)'}${m.version ? ' ' + m.version : ''} · ${shortHash(m.sha256)}…`;
	const showVal = (o) => esc(o && typeof o === 'object' ? (o.value !== undefined ? `${o.name}: ${String(o.value)}` : (o.name || o.n || o.u || o.value || o.path || o.title || JSON.stringify(o).slice(0, 160))) : String(o));

	function rowText(x) {
		if (x == null) return '';
		if (typeof x === 'string') return x;
		if (x.t && x.n) return `${x.t} · ${x.n}`;                          // component
		if (x.u) return `${x.u}  (${x.k})`;                               // deep link
		if (x.name && x.cat) return `${x.name} (${x.cat})`;               // tracker
		if (x.cat && x.title) return `[${x.sev}] ${x.title}`;             // finding
		if (x.hook) return `${x.hook}: ${x.command}`;                     // script
		if (x.n && x.v !== undefined) return `${x.n} ${x.v}  (${x.t})`;   // dependency
		if (x.sha256 && x.subject) return `${x.subject} · ${shortHash(x.sha256)}…`;
		if (x.type && x.value && x.confidence) return `${x.type}: ${x.value}`;
		if (x.value !== undefined && x.name === undefined) return String(x.value);
		if (x.name) return x.risk ? `${x.name}  (${x.risk})` : String(x.name);
		if (x.path) return `${x.path}${x.size ? ' · ' + x.size + ' bytes' : ''}`;
		return JSON.stringify(x).slice(0, 160);
	}

	function sectionHtml(s) {
		const rows = [];
		s.added.slice(0, 100).forEach(x => rows.push(`<tr><td class="py-1.5 px-3 w-8 text-emerald-400 font-mono">+</td><td class="py-1.5 px-3 font-mono text-xs text-slate-200 break-all">${esc(rowText(x))}</td></tr>`));
		s.removed.slice(0, 100).forEach(x => rows.push(`<tr><td class="py-1.5 px-3 w-8 text-rose-400 font-mono">−</td><td class="py-1.5 px-3 font-mono text-xs text-slate-400 break-all line-through decoration-slate-600">${esc(rowText(x))}</td></tr>`));
		s.changed.slice(0, 100).forEach(c => rows.push(`<tr><td class="py-1.5 px-3 w-8 text-amber-400 font-mono">~</td><td class="py-1.5 px-3 font-mono text-xs text-slate-200 break-all"><span class="text-slate-500">${esc(rowText(c.before))}</span> → ${esc(rowText(c.after))}</td></tr>`));
		const total = s.added.length + s.removed.length + s.changed.length;
		const counts = [s.added.length && `+${s.added.length}`, s.removed.length && `−${s.removed.length}`, s.changed.length && `~${s.changed.length}`].filter(Boolean).join(' ');
		return card(s.title, `${s.incomplete ? `<p class="mb-2 text-xs text-amber-300">${esc(s.note || 'A trimmed report keeps only part of this list, so some differences may be artifacts of trimming.')}</p>` : ''}<div class="overflow-x-auto max-h-[360px]"><table class="w-full text-left"><tbody class="divide-y divide-slate-800/60">${rows.join('')}</tbody></table></div>${total > 300 ? '<p class="text-xs text-slate-500 mt-2">Showing the first 100 of each kind.</p>' : ''}`, esc(counts));
	}

	function pickerHtml() {
		const prev = ui.previous.filter(p => p.sha256 !== curSha());
		const lk = ui.lookup;
		const baseSel = ui.baseline ? `<div class="text-xs text-slate-300">Baseline: <span class="font-mono text-slate-100">${esc(ui.baseline.label)}</span> ${ui.baseline.trust ? chip(ui.baseline.trust, ui.baseline.trust === 'ByteSift-signed report' ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30' : 'bg-slate-800 text-slate-400 border-slate-700') : ''}</div>` : '';
		const localOpts = prev.length ? `<div class="space-y-1.5"><div class="text-xs text-slate-400">Earlier analyses in this session</div><div class="flex flex-wrap gap-2">${prev.map((p, i) => `<button type="button" data-diff-local="${i}" class="diff-act px-3 py-1.5 text-xs rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 text-slate-200">${esc(p.label)}</button>`).join('')}</div></div>` : '<p class="text-xs text-slate-500">Analyze another version first and it will appear here, or look one up by SHA-256 below.</p>';
		const lookup = `<div class="space-y-1.5"><div class="text-xs text-slate-400">Published report of another version (SHA-256)</div><div class="flex gap-2"><input id="diffShaInput" type="text" spellcheck="false" autocomplete="off" placeholder="64-character SHA-256 of the older version" value="${esc(lk.sha)}" class="flex-grow min-w-0 px-2 py-1.5 bg-slate-950 border border-slate-700 rounded text-xs font-mono text-slate-200"><button type="button" id="diffLookupBtn" class="px-3 py-1.5 text-xs rounded-lg bg-purple-600 hover:bg-purple-500 text-white">Look up</button></div>${lk.status ? `<div class="text-xs ${/^(No|Could|Enter|Lookup)/.test(lk.status) ? 'text-amber-300' : 'text-slate-400'}">${esc(lk.status)}</div>` : ''}${lk.list.length ? `<div class="flex flex-wrap gap-2 pt-1">${lk.list.map((e, i) => `<button type="button" data-diff-pub="${i}" class="diff-act px-3 py-1.5 text-xs rounded-lg border ${i === lk.sel && ui.baseline && ui.baseline.published ? 'border-purple-500 bg-purple-500/10' : 'border-slate-700 bg-slate-800 hover:bg-slate-700'} text-slate-200">${esc(e.title)}</button>`).join('')}</div>` : ''}</div>`;
		return card('Compare with another version', `<div class="space-y-4">${baseSel}${localOpts}${lookup}</div>`);
	}

	function resultHtml() {
		const r = ui.result;
		if (!r) return '';
		const m = r.meta, parts = [];
		const banner = [
			`<div class="text-sm text-slate-200">Changes from <span class="font-mono">${esc(label(m.baseline))}</span> to <span class="font-mono">${esc(label(m.current))}</span></div>`,
			m.sameFile ? '<div class="text-xs text-amber-300 mt-1">Same SHA-256: this compares two analyses of the identical file (analyzer versions, claims, findings), not two versions.</div>' : '',
			!m.sameType ? `<div class="text-xs text-amber-300 mt-1">Different artifact types (${esc(m.baseline.type || '?')} vs ${esc(m.current.type || '?')}); only shared fields are compared.</div>` : '',
			m.incomplete.length ? `<div class="text-xs text-amber-300 mt-1">One side is a trimmed report (${esc(m.incomplete.slice(0, 6).join(', '))}). Sections that depend on trimmed lists may show false additions.</div>` : ''
		].join('');
		const hs = r.highlights.length ? `<ul class="space-y-2">${r.highlights.map(h => `<li class="flex gap-3 items-start"><span class="shrink-0 px-2 py-0.5 rounded-md border text-[11px] font-semibold ${SEV[h.sev]}">${esc(h.sev)}</span><div class="min-w-0"><div class="text-sm text-slate-100">${esc(h.title)}</div>${h.detail ? `<div class="text-xs text-slate-400 mt-0.5">${esc(h.detail)}</div>` : ''}${h.items.map(i => `<div class="text-[11px] font-mono text-slate-500 mt-0.5 break-all">${esc(i)}</div>`).join('')}</div></li>`).join('')}</ul>` : '<p class="text-sm text-emerald-400">No security-relevant changes detected between these two reports.</p>';
		parts.push(card('Update-safety highlights', banner + `<div class="mt-3">${hs}</div><p class="mt-3 text-[11px] text-slate-500">Observations from static analysis, not a verdict. A comparison can only describe what these two analyses found.</p>`, `${r.highlights.length}`));
		r.sections.forEach(s => parts.push(sectionHtml(s)));
		return parts.join('');
	}

	function render() {
		const panel = document.getElementById('panel-diff');
		if (!panel) return;
		panel.innerHTML = pickerHtml() + (ui.error ? `<p class="text-sm text-rose-400">${esc(ui.error)}</p>` : '') + resultHtml();
		const lbl = document.getElementById('visibleCountLabel');
		if (lbl) lbl.textContent = ui.result ? `${ui.result.highlights.length} highlight${ui.result.highlights.length === 1 ? '' : 's'}` : 'no comparison yet';
	}

	// ------------------------------------------------------------------ baselines
	function snapshotCurrent() {
		try {
			if (typeof state === 'undefined' || state.viewOnly || !state.sha256) return;
			const report = liveReport();
			const m = report.artifact || {};
			const entry = { sha256: report.sha256, label: `${m.name || report.fileName || 'file'}${m.version ? ' ' + m.version : ''} · ${shortHash(report.sha256)}…`, report, at: Date.now() };
			ui.previous = [entry, ...ui.previous.filter(p => p.sha256 !== entry.sha256)].slice(0, MAX_PREVIOUS + 1);
		} catch (err) { console.warn('snapshot failed', err); }
	}

	async function lookupBaseline(shaRaw) {
		const lk = ui.lookup;
		const sha = String(shaRaw || '').trim().toLowerCase();
		lk.sha = sha; lk.list = []; lk.sel = 0;
		if (!/^[0-9a-f]{64}$/.test(sha)) { lk.status = 'Enter a 64-character lowercase hex SHA-256.'; return render(); }
		if (typeof window.ByteSiftLookup !== 'function') { lk.status = 'Lookup is unavailable on this page.'; return render(); }
		lk.status = 'Asking relays…'; render();
		try {
			const res = await window.ByteSiftLookup(sha);
			if (!res.list.length) { lk.status = 'No published report found for that SHA-256.'; return render(); }
			const T = window.ByteSiftTrust || { isTrusted: () => false, npubOf: (h) => h };
			lk.list = res.list.map(e => ({ ev: e, trusted: T.isTrusted(e.pubkey), title: `${T.isTrusted(e.pubkey) ? 'ByteSift-signed' : 'Unverified'} · ${T.npubOf(e.pubkey).slice(0, 12)}… · ${new Date(e.created_at * 1000).toLocaleDateString()}` }));
			lk.status = `${res.list.length} report${res.list.length === 1 ? '' : 's'} found; using the first.`;
			chooseBaselinePublished(0);
		} catch (err) {
			lk.status = err && err.code === 'verifier' ? 'Lookup failed: the signature verifier (verify.js) could not be loaded.' : 'Lookup failed: ' + (err && err.message ? err.message : err);
			render();
		}
	}
	function chooseBaselinePublished(i) {
		const e = ui.lookup.list[i]; if (!e) return;
		ui.lookup.sel = i;
		ui.baseline = { published: true, label: `published report ${shortHash(e.ev._report.sha256)}…`, trust: e.trusted ? 'ByteSift-signed report' : 'Unverified third-party report', report: e.ev._report };
		runDiff();
	}
	function chooseBaselineLocal(i) {
		const prev = ui.previous.filter(p => p.sha256 !== curSha())[i]; if (!prev) return;
		ui.baseline = { published: false, label: prev.label, trust: 'your earlier local analysis', report: prev.report };
		runDiff();
	}

	function onClick(e) {
		const t = e.target.closest && e.target.closest('button');
		if (!t) return;
		if (t.id === 'diffLookupBtn') { const inp = document.getElementById('diffShaInput'); lookupBaseline(inp && inp.value); }
		else if (t.dataset.diffLocal !== undefined) chooseBaselineLocal(Number(t.dataset.diffLocal));
		else if (t.dataset.diffPub !== undefined) chooseBaselinePublished(Number(t.dataset.diffPub));
	}
	document.addEventListener('click', (e) => { const p = document.getElementById('panel-diff'); if (p && p.contains(e.target)) onClick(e); });
	document.addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.target && e.target.id === 'diffShaInput') lookupBaseline(e.target.value); });

	window.addEventListener('bytesift:report-ready', () => {
		// a new current file: earlier result no longer applies (the old analysis is kept as a baseline candidate)
		if (typeof state !== 'undefined' && !state.viewOnly) {
			const sha = curSha();
			ui.result = null; ui.error = ''; ui.baseline = null; ui.lookup.list = []; ui.lookup.status = '';
			snapshotCurrent();
			if (ui.previous.length && ui.previous[0].sha256 === sha) { /* newest first; filtered out of the picker while current */ }
		} else { ui.result = null; ui.baseline = null; ui.lookup.list = []; ui.lookup.status = ''; }
		updateBadge();
		if (typeof state !== 'undefined' && state.activeTab === 'diff') render();
	});

	window.renderDiffTab = render;
	window.ByteSiftDiff = { diffReports, rowText, _ui: ui };
})();
