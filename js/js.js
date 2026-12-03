// =========================================================================
// GLOBAL STATE & SECURITY CLASSIFICATION RULES
// =========================================================================
const state = {
	fileName: '',
	fileSize: 0,
	detectedFormat: '',
	appIdentifier: 'Unknown',
	scannedFiles: [],
	permissions: [],   // { name, category, riskLevel, description, source }
	endpoints: [],     // { value, type, isNoise, sources: [] }
	components: [],    // { name, type, source }
	secrets: [],       // { confidence: 'High'|'Medium'|'Low', type, value, sources: [] }
	backendServices: [], // { name, detected, evidence: [] }
	rawStrings: [],    // { value, source } (filtered to interesting strings only)
	activeTab: 'permissions',
	searchQuery: '',
	onlyHighRisk: false,
	showNoise: false,
	minStringLen: 6,
	secretConfidenceFilter: 'ALL',
	developerMode: false
};

const BACKEND_SERVICE_DEFS = [
	{ id: 'firebase', name: 'Firebase', patterns: [/firebaseio\.com/i, /firebasestorage\.googleapis\.com/i, /firebaseapp\.com/i, /google-services\.json/i, /com\.google\.firebase\./i] },
	{ id: 'ga', name: 'Google Analytics', patterns: [/google-analytics\.com/i, /app-measurement\.com/i, /com\.google\.android\.gms\.analytics/i, /GA_MEASUREMENT_ID/i] },
	{ id: 'crashlytics', name: 'Crashlytics', patterns: [/crashlytics\.com/i, /firebasecrashlytics/i, /com\.google\.firebase\.crashlytics/i] },
	{ id: 'onesignal', name: 'OneSignal', patterns: [/onesignal\.com/i, /com\.onesignal\./i, /ONESIGNAL_APP_ID/i] },
	{ id: 'sentry', name: 'Sentry', patterns: [/sentry\.io/i, /io\.sentry\./i, /SENTRY_DSN/i] },
	{ id: 'stripe', name: 'Stripe', patterns: [/api\.stripe\.com/i, /com\.stripe\./i, /(?:pk|sk)_(?:live|test)_[0-9A-Za-z]{10,}/] },
	{ id: 'aws', name: 'AWS', patterns: [/amazonaws\.com/i, /AKIA[0-9A-Z]{16}/, /com\.amazonaws\./i] },
	{ id: 'appsflyer', name: 'AppsFlyer', patterns: [/appsflyer\.com/i, /com\.appsflyer\./i] },
	{ id: 'adjust', name: 'Adjust', patterns: [/adjust\.com/i, /com\.adjust\.sdk/i] },
	{ id: 'amplitude', name: 'Amplitude', patterns: [/amplitude\.com/i, /com\.amplitude\./i] }
];

const SECRET_KEYWORD_REGEX = /\b(?:password|passwd|pwd|secret|apikey|api_key|api-key|client_secret|auth_token|access_token|refresh_token|x-api-key|private_key|db_url|database_url|postgres:\/\/|mysql:\/\/|mongodb(?:\+srv)?:\/\/|redis:\/\/)\b/i;

const INTERESTING_STRING_REGEX = /(?:api|token|secret|auth|firebase|aws|stripe|oauth|jwt|bearer|password|passwd|pwd|key|endpoint|webhook|dsn|https?:\/\/|wss?:\/\/|[a-z0-9-]+\.(?:com|io|net|org|dev|app|cloud|co)(?:\/|$))/i;

const PERMISSION_RULES = [
	// 🔴 High Risk: Camera, Mic, Location, SMS/Contacts, Accessibility, Overlay, Install/Storage admin
	{ level: 'High Risk', pattern: /RECORD_AUDIO|NSMicrophoneUsageDescription/i, label: 'Microphone Access', desc: 'Records audio from the device microphone.' },
	{ level: 'High Risk', pattern: /CAMERA|NSCameraUsageDescription/i, label: 'Camera Access', desc: 'Captures photos or video using the device camera.' },
	{ level: 'High Risk', pattern: /SMS|MMS|READ_CALL_LOG|WRITE_CALL_LOG|CALL_PHONE|PROCESS_OUTGOING_CALLS/i, label: 'SMS & Call Logs', desc: 'Reads or sends SMS/MMS messages or accesses call history.' },
	{ level: 'High Risk', pattern: /CONTACTS|NSContactsUsageDescription/i, label: 'Contacts Access', desc: 'Reads or modifies address book contacts.' },
	{ level: 'High Risk', pattern: /LOCATION|NSLocation.*UsageDescription/i, label: 'Location Access', desc: 'Accesses coarse, fine, or background device location.' },
	{ level: 'High Risk', pattern: /BIND_ACCESSIBILITY_SERVICE|SYSTEM_ALERT_WINDOW|REQUEST_INSTALL_PACKAGES|MANAGE_EXTERNAL_STORAGE|DEVICE_ADMIN/i, label: 'Privileged / System Control', desc: 'Requests high-privilege overlay, accessibility, package install, or broad storage control.' },

	// 🟡 Sensitive: Foreground services, background wake/boot, sensors, browser APIs
	{ level: 'Sensitive', pattern: /FOREGROUND_SERVICE|WAKE_LOCK|RECEIVE_BOOT_COMPLETED|BACKGROUND_FETCH|UIBackgroundModes/i, label: 'Background & Lifecycle', desc: 'Runs foreground/background tasks, keeps device awake, or starts on boot.' },
	{ level: 'Sensitive', pattern: /BLUETOOTH|NSBluetooth.*UsageDescription|BODY_SENSORS|ACTIVITY_RECOGNITION|NSFaceIDUsageDescription|NSMotionUsageDescription/i, label: 'Sensors & Peripherals', desc: 'Accesses Bluetooth devices, biometrics, or activity sensors.' },
	{ level: 'Sensitive', pattern: /webRequest|proxy|history|bookmarks|tabs|management/i, label: 'Sensitive Browser API', desc: 'Inspects browser tabs, history, bookmarks, or network requests.' },

	// 🟢 Normal: Standard baseline app capabilities
	{ level: 'Normal', pattern: /(?:^|\.)INTERNET$/i, label: 'Internet Access', desc: 'Allows the application to access network sockets and communicate over the Internet.' },
	{ level: 'Normal', pattern: /(?:^|\.)ACCESS_NETWORK_STATE$/i, label: 'Network State', desc: 'Allows the application to determine whether network connectivity is available.' },
	{ level: 'Normal', pattern: /(?:^|\.)ACCESS_WIFI_STATE$/i, label: 'Wi-Fi State', desc: 'Allows the application to view information about Wi-Fi connectivity.' }
];

// Noise / XML namespace schema URLs commonly found in compiled manifests & bytecode
const NOISE_URL_PATTERNS = [
	/^https?:\/\/schemas\.android\.com\//i,
	/^https?:\/\/www\.w3\.org\//i,
	/^https?:\/\/xml\.org\//i,
	/^https?:\/\/ns\.adobe\.com\//i,
	/^https?:\/\/purl\.org\//i,
	/^https?:\/\/java\.sun\.com\//i,
	/^https?:\/\/javax\.xml\//i,
	/^https?:\/\/developer\.android\.com\/reference/i,
	/^https?:\/\/localhost(?::\d+)?(?:\/|$)/i,
	/^https?:\/\/127\.0\.0\.1(?::\d+)?(?:\/|$)/i,
	/^https?:\/\/example\.com/i,
	// Office Open XML namespaces and relationship types: present in every document, never an endpoint
	/^https?:\/\/schemas\.openxmlformats\.org\//i,
	/^https?:\/\/schemas\.microsoft\.com\//i,
	/^https?:\/\/purl\.oclc\.org\//i,
	/^https?:\/\/schemas\.xmlsoap\.org\//i
];

// =========================================================================
// DOM INITIALIZATION & EVENT BINDINGS
// =========================================================================
const dropZone = document.getElementById('dropZone');
const fileInput = document.getElementById('fileInput');
const dropZoneContainer = document.getElementById('dropZoneContainer');
const loadingState = document.getElementById('loadingState');
const resultsDashboard = document.getElementById('resultsDashboard');
const resetBtn = document.getElementById('resetBtn');
const searchInput = document.getElementById('searchInput');

dropZone.addEventListener('click', () => fileInput.click());

['dragenter', 'dragover', 'dragleave', 'drop'].forEach(evt => {
	dropZone.addEventListener(evt, e => { e.preventDefault(); e.stopPropagation(); }, false);
	document.body.addEventListener(evt, e => { e.preventDefault(); e.stopPropagation(); }, false);
});

['dragenter', 'dragover'].forEach(evt => {
	dropZone.addEventListener(evt, () => dropZone.classList.add('border-cyan-400', 'bg-slate-900'));
});

['dragleave', 'drop'].forEach(evt => {
	dropZone.addEventListener(evt, () => dropZone.classList.remove('border-cyan-400', 'bg-slate-900'));
});

dropZone.addEventListener('drop', e => {
	if (e.dataTransfer.files.length > 0) processUploadedFile(e.dataTransfer.files[0]);
});

fileInput.addEventListener('change', e => {
	if (e.target.files.length > 0) processUploadedFile(e.target.files[0]);
});

resetBtn.addEventListener('click', () => {
	fileInput.value = '';
	resultsDashboard.classList.add('hidden');
	resetBtn.classList.add('hidden');
	dropZoneContainer.classList.remove('hidden');
	hideNotification();
});

document.getElementById('developerModeCheckbox').addEventListener('change', e => {
	state.developerMode = e.target.checked;
	document.getElementById('devStringsTabBtn').classList.toggle('hidden', !state.developerMode);
	if (!state.developerMode && state.activeTab === 'strings') {
		document.querySelector('.tab-btn[data-tab="secrets"]').click();
	}
});

// Tab Switching
document.querySelectorAll('.tab-btn').forEach(btn => {
	btn.addEventListener('click', () => {
		document.querySelectorAll('.tab-btn').forEach(b => {
			b.classList.remove('border-cyan-400', 'text-cyan-400');
			b.classList.add('border-transparent', 'text-slate-400');
		});
		btn.classList.remove('border-transparent', 'text-slate-400');
		btn.classList.add('border-cyan-400', 'text-cyan-400');

		state.activeTab = btn.dataset.tab;
		document.querySelectorAll('.tab-panel').forEach(p => p.classList.add('hidden'));
		document.getElementById(`panel-${state.activeTab}`).classList.remove('hidden');

		// Toggle contextual filter controls
		document.getElementById('filterHighRiskContainer').classList.toggle('hidden', state.activeTab !== 'permissions');
		document.getElementById('filterNoiseContainer').classList.toggle('hidden', state.activeTab !== 'endpoints');
		document.getElementById('filterMinLenContainer').classList.toggle('hidden', state.activeTab !== 'strings');
		document.getElementById('secretConfidenceSelect').classList.toggle('hidden', state.activeTab !== 'secrets');

		renderCurrentTab();
	});
});

// Search & Filter Listeners
searchInput.addEventListener('input', e => {
	state.searchQuery = e.target.value.toLowerCase().trim();
	renderCurrentTab();
});

document.getElementById('onlyHighRiskCheckbox').addEventListener('change', e => {
	state.onlyHighRisk = e.target.checked;
	renderCurrentTab();
});

document.getElementById('showNoiseCheckbox').addEventListener('change', e => {
	state.showNoise = e.target.checked;
	renderCurrentTab();
});

document.getElementById('minStringLenInput').addEventListener('input', e => {
	const val = parseInt(e.target.value, 10);
	state.minStringLen = isNaN(val) ? 4 : Math.max(1, val);
	renderCurrentTab();
});

document.getElementById('secretConfidenceSelect').addEventListener('change', e => {
	state.secretConfidenceFilter = e.target.value;
	renderCurrentTab();
});

// Export & Copy Actions
document.getElementById('downloadJsonBtn').addEventListener('click', downloadJsonReport);
document.getElementById('copyEndpointsBtn').addEventListener('click', copyAllActiveEndpoints);

// =========================================================================
// MAIN FILE ROUTING & FORMAT DETECTION
// =========================================================================
async function processUploadedFile(file) {
	hideNotification();
	resetAnalysisState(file);

	dropZoneContainer.classList.add('hidden');
	resultsDashboard.classList.add('hidden');
	loadingState.classList.remove('hidden');

	try {
		// GGUF models are routed first: they are often many GB, so only the header is read (never file.arrayBuffer()).
		if (window.ByteSiftGguf) {
			if (await window.ByteSiftGguf.sniff(file)) {
				await window.ByteSiftGguf.analyzeFile(file);
				finalizeAndRenderDashboard();
				return;
			}
			if (getFileExtension(file.name) === 'gguf') throw new Error('This file is named .gguf but does not start with the GGUF signature, so it is not a valid GGUF model (or the download is damaged).');
		}
		// Files too big to hold in memory (multi-GB safetensors and similar): header-level analysis through file.slice.
		if (window.ByteSiftFormats && await window.ByteSiftFormats.analyzeLarge(file)) { finalizeAndRenderDashboard(); return; }
		updateProgress('Reading File Buffer...', `Loading ${file.name} (${formatBytes(file.size)})`, 10);
		const buffer = await file.arrayBuffer();
		try { state.sha256 = await computeSha256Hex(buffer); } catch (hashErr) { console.warn('SHA-256 unavailable:', hashErr); state.sha256 = ''; }
		// The moment the hash exists, announce it: view.js starts a relay lookup in parallel with the local analysis below.
		if (state.sha256) window.dispatchEvent(new CustomEvent('bytesift:file-hashed', { detail: { sha256: state.sha256, size: file.size } }));
		// SHA-1 + MD5 are only needed for the published report: compute them in the background (publish.js awaits this).
		state.hashReady = computeExtraHashes(buffer, state);
		state.mimeType = guessMimeType(getFileExtension(file.name));
		const ext = getFileExtension(file.name);

		// Packages (npm .tgz, PyPI .whl / sdist) are handled by pkg.js; it returns false for anything else
		const peHandled = window.ByteSiftPe ? await window.ByteSiftPe.analyzeFile(file, buffer, ext) : false;
		const docHandled = peHandled || ((typeof analyzeDocumentFile === 'function') ? await analyzeDocumentFile(file, buffer, ext) : false);
		const pkgHandled = docHandled || ((typeof analyzePackageFile === 'function') ? await analyzePackageFile(file, buffer, ext) : false);

		// Route 6: Standalone Raw Files (.xml, .dex)
		if (pkgHandled) {
			// done: state.audit.pkg is filled
		}
		else if (ext === 'xml' || isBinaryAXML(buffer)) {
			state.detectedFormat = 'Binary AndroidManifest.xml';
			state.scannedFiles.push(file.name);
			updateProgress('Parsing Binary AXML...', 'Decoding UTF-8 & UTF-16LE string pool', 50);
			const strings = parseAXMLStringPool(buffer);
			collectRawStrings(strings, file.name);
			extractAndroidManifestMetadata(strings, file.name);
			if (typeof auditStandaloneManifest === 'function') auditStandaloneManifest(buffer);
		} 
		else if (ext === 'dex' || isDexBinary(buffer)) {
			state.detectedFormat = 'Dalvik Executable (.dex)';
			state.scannedFiles.push(file.name);
			state.appIdentifier = file.name;
			updateProgress('Scanning DEX Bytecode...', 'Extracting URLs, WebSockets & IPv4 endpoints', 50);
			await scanBinaryInChunks(buffer, file.name, true);
			if (typeof auditCollectDex === 'function') auditCollectDex(buffer);
		} 
		else if (window.ByteSiftFormats && await window.ByteSiftFormats.analyzeFile(file, buffer, ext)) {
			// handled by the format registry (fmt-*.js): documents, packages, containers, models, firmware, data, certificates ...
		}
		else {
			// Archive-based formats (.apk, .xapk, .apks, .aab, .ipa, .crx, .xpi, .zip)
			const zipBuffer = stripCrxHeaderIfNeeded(buffer, ext);
			let zip;
			try {
				zip = await JSZip.loadAsync(zipBuffer);
			} catch (zipErr) {
				throw new Error('Unable to unpack file as ZIP/Package archive. The file may be corrupted or an unsupported format.');
			}

			const entries = Object.keys(zip.files).filter(k => !zip.files[k].dir);
			if (entries.length === 0) {
				throw new Error('Archive is empty and contains no inspectable files.');
			}

			// Detect archive type based on extension & internal structure
			const nestedApks = entries.filter(e => e.toLowerCase().endsWith('.apk'));
			const hasAabManifest = entries.some(e => e === 'base/manifest/AndroidManifest.xml');
			const hasStandardManifest = entries.some(e => e === 'AndroidManifest.xml');
			const hasPayloadApp = entries.some(e => /^Payload\/[^/]+\.app\//i.test(e));
			const hasExtensionManifest = entries.some(e => e === 'manifest.json');

			if (ext === 'xapk' || ext === 'apks' || (nestedApks.length > 0 && !hasStandardManifest)) {
				state.detectedFormat = ext === 'xapk' ? 'XAPK Split Package' : 'Split APK Archive (.apks)';
				await analyzeSplitApkArchive(zip, nestedApks);
			} 
			else if (ext === 'aab' || hasAabManifest) {
				state.detectedFormat = 'Android App Bundle (.aab)';
				await analyzeAabArchive(zip, entries);
			} 
			else if (ext === 'ipa' || hasPayloadApp) {
				state.detectedFormat = 'iOS App Package (.ipa)';
				await analyzeIpaArchive(zip, entries);
			} 
			else if (hasStandardManifest) {
				state.detectedFormat = 'Android Package (.apk)';
				await analyzeStandardApkArchive(zip, entries, '', zipBuffer);
			} 
			else if (ext === 'crx' || ext === 'xpi' || hasExtensionManifest) {
				state.detectedFormat = ext === 'xpi' ? 'Firefox Extension (.xpi)' : ext === 'crx' ? 'Chrome Extension (.crx)' : 'Browser Extension (.zip)';
				await analyzeExtensionArchive(zip, entries);
			} 
			else {
				// Generic ZIP fallback: scan text/json/xml/binary files for endpoints and strings
				state.detectedFormat = 'Generic ZIP Archive';
				state.appIdentifier = file.name;
				await analyzeGenericArchive(zip, entries);
			}
		}

		finalizeAndRenderDashboard();
	} catch (err) {
		console.error(err);
		loadingState.classList.add('hidden');
		dropZoneContainer.classList.remove('hidden');
		showNotification(err.message || 'An unexpected error occurred while parsing the file.', 'error');
	}
}

function resetAnalysisState(file) {
	state.fileName = file.name;
	state.fileSize = file.size;
	state.sha256 = '';
	state.sha1 = '';
	state.md5 = '';
	state.hashReady = null;
	state.mimeType = '';
	state.viewOnly = false;
	state.artifact = null;
	state.audit = (typeof newAuditState === 'function') ? newAuditState() : null;
	state.detectedFormat = '';
	state.appIdentifier = 'Unknown';
	state.scannedFiles = [];
	state.permissions = [];
	state.endpoints = [];
	state.components = [];
	state.secrets = [];
	state.backendServices = BACKEND_SERVICE_DEFS.map(d => ({
		id: d.id,
		name: d.name,
		detected: false,
		evidence: []
	}));
	state.rawStrings = [];
	state.searchQuery = '';
	searchInput.value = '';
	state._permMap = new Map();
	state._endpointMap = new Map();
	state._compMap = new Map();
	state._secretMap = new Map();
	state._serviceMap = new Map(state.backendServices.map(s => [s.id, s]));
	state._stringSet = new Set();
}

// =========================================================================
// 1. STANDARD APK ANALYZER (.apk)
// =========================================================================
async function analyzeStandardApkArchive(zip, entries, prefixLabel, rawBuffer) {
	const manifestEntry = zip.file('AndroidManifest.xml');
	if (manifestEntry) {
		const label = prefixLabel ? `${prefixLabel} -> AndroidManifest.xml` : 'AndroidManifest.xml';
		state.scannedFiles.push(label);
		updateProgress('Parsing AndroidManifest.xml...', `Extracting binary string pool (${label})`, 30);
		const manifestBuf = await manifestEntry.async('arraybuffer');
		const strings = parseAXMLStringPool(manifestBuf);
		collectRawStrings(strings, label);
		extractAndroidManifestMetadata(strings, label);
	}

	const dexEntries = entries.filter(e => /^classes\d*\.dex$/i.test(e)).sort();
	for (let i = 0; i < dexEntries.length; i++) {
		const dexName = dexEntries[i];
		const label = prefixLabel ? `${prefixLabel} -> ${dexName}` : dexName;
		state.scannedFiles.push(label);
		const pct = 35 + Math.round(((i + 1) / Math.max(1, dexEntries.length)) * 60);
		updateProgress(`Scanning DEX Bytecode (${i + 1}/${dexEntries.length})...`, `Inspecting ${label}`, pct);
		const dexBuf = await zip.file(dexName).async('arraybuffer');
		await scanBinaryInChunks(dexBuf, label, true);
		if (typeof auditCollectDex === 'function') auditCollectDex(dexBuf);
	}

	if (typeof auditAndroidPackage === 'function') {
		updateProgress('Auditing package...', 'Signing certificate, exported components, network config', 85);
		await auditAndroidPackage(zip, entries, prefixLabel, rawBuffer);
	}
}

// =========================================================================
// 2. SPLIT APK ANALYZER (.xapk & .apks)
// =========================================================================
async function analyzeSplitApkArchive(zip, nestedApks) {
	if (nestedApks.length === 0) {
		throw new Error('No nested .apk files found inside split archive.');
	}

	// Prioritize base.apk first so primary package name & permissions are established
	nestedApks.sort((a, b) => {
		const aBase = /base\.apk$/i.test(a) ? 0 : 1;
		const bBase = /base\.apk$/i.test(b) ? 0 : 1;
		return aBase - bBase || a.localeCompare(b);
	});

	// Check if XAPK includes top-level manifest.json metadata
	const xapkMeta = zip.file('manifest.json');
	if (xapkMeta) {
		try {
			const metaText = await xapkMeta.async('string');
			const metaJson = JSON.parse(metaText);
			if (metaJson.package_name) state.appIdentifier = metaJson.package_name;
			if (metaJson.name) addComponent('App Name', metaJson.name, 'manifest.json');
			if (metaJson.version_name) addComponent('Version Name', metaJson.version_name, 'manifest.json');
		} catch (_) {}
	}

	for (let i = 0; i < nestedApks.length; i++) {
		const apkPath = nestedApks[i];
		const basePct = 15 + Math.round((i / nestedApks.length) * 80);
		updateProgress(`Unpacking Split APK (${i + 1}/${nestedApks.length})...`, apkPath, basePct);

		const apkBuf = await zip.file(apkPath).async('arraybuffer');
		const innerZip = await JSZip.loadAsync(apkBuf);
		const innerEntries = Object.keys(innerZip.files).filter(k => !innerZip.files[k].dir);
		await analyzeStandardApkArchive(innerZip, innerEntries, apkPath, apkBuf);
	}
}

// =========================================================================
// 3. ANDROID APP BUNDLE ANALYZER (.aab)
// =========================================================================
async function analyzeAabArchive(zip, entries) {
	// Inspect base/manifest/AndroidManifest.xml (and any feature module manifests)
	const manifestEntries = entries.filter(e => e.endsWith('/manifest/AndroidManifest.xml'));
	for (const mPath of manifestEntries) {
		state.scannedFiles.push(mPath);
		updateProgress('Inspecting AAB Manifest...', mPath, 30);
		const buf = await zip.file(mPath).async('arraybuffer');
		// AAB manifests are Protobuf-encoded; extract printable UTF-8 strings
		const strings = extractPrintableStringsFromBuffer(buf, 4);
		collectRawStrings(strings, mPath);
		extractAndroidManifestMetadata(strings, mPath);
	}

	// Inspect base/dex/classes*.dex and other module DEX files
	const dexEntries = entries.filter(e => /\/dex\/classes\d*\.dex$/i.test(e)).sort();
	for (let i = 0; i < dexEntries.length; i++) {
		const dPath = dexEntries[i];
		state.scannedFiles.push(dPath);
		const pct = 40 + Math.round(((i + 1) / Math.max(1, dexEntries.length)) * 55);
		updateProgress(`Scanning Bundle DEX (${i + 1}/${dexEntries.length})...`, dPath, pct);
		const dexBuf = await zip.file(dPath).async('arraybuffer');
		await scanBinaryInChunks(dexBuf, dPath, true);
	}
}

// =========================================================================
// 4. iOS APP PACKAGE ANALYZER (.ipa)
// =========================================================================
async function analyzeIpaArchive(zip, entries) {
	// Locate Payload/*.app/Info.plist
	const infoPlistPath = entries.find(e => /^Payload\/[^/]+\.app\/Info\.plist$/i.test(e));
	let executableName = null;
	let appFolderPrefix = null;

	if (infoPlistPath) {
		appFolderPrefix = infoPlistPath.substring(0, infoPlistPath.lastIndexOf('/') + 1);
		state.scannedFiles.push(infoPlistPath);
		updateProgress('Inspecting iOS Info.plist...', infoPlistPath, 25);

		const plistBuf = await zip.file(infoPlistPath).async('arraybuffer');
		const plistStrings = extractPrintableStringsFromBuffer(plistBuf, 3);
		collectRawStrings(plistStrings, infoPlistPath);

		// Parse Info.plist (XML or Binary bplist string extraction)
		const plistText = new TextDecoder('utf-8', { fatal: false }).decode(plistBuf);
		if (plistText.includes('<!DOCTYPE plist') || plistText.includes('<plist')) {
			parseXmlPlist(plistText, infoPlistPath, (execName) => { executableName = execName; });
		} else {
			parseBinaryPlistStrings(plistStrings, infoPlistPath);
		}
	} else {
		const anyAppEntry = entries.find(e => /^Payload\/[^/]+\.app\//i.test(e));
		if (anyAppEntry) {
			const parts = anyAppEntry.split('/');
			appFolderPrefix = `${parts[0]}/${parts[1]}/`;
		}
	}

	// Locate the main Mach-O app binary inside Payload/*.app/
	if (appFolderPrefix) {
		const appBundleName = appFolderPrefix.split('/')[1].replace(/\.app$/i, '');
		let mainBinaryPath = null;

		if (executableName && entries.includes(appFolderPrefix + executableName)) {
			mainBinaryPath = appFolderPrefix + executableName;
		} else if (entries.includes(appFolderPrefix + appBundleName)) {
			mainBinaryPath = appFolderPrefix + appBundleName;
		} else {
			// Fallback: pick the largest extensionless file directly inside Payload/*.app/
			const rootFiles = entries.filter(e => {
				if (!e.startsWith(appFolderPrefix)) return false;
				const rel = e.slice(appFolderPrefix.length);
				return !rel.includes('/') && !rel.includes('.');
			});
			if (rootFiles.length > 0) {
				rootFiles.sort((a, b) => (zip.files[b]._data?.uncompressedSize || 0) - (zip.files[a]._data?.uncompressedSize || 0));
				mainBinaryPath = rootFiles[0];
			}
		}

		if (mainBinaryPath) {
			state.scannedFiles.push(mainBinaryPath);
			updateProgress('Scanning Mach-O App Binary...', `Chunk-scanning ${mainBinaryPath}`, 55);
			const binBuf = await zip.file(mainBinaryPath).async('arraybuffer');
			await scanBinaryInChunks(binBuf, mainBinaryPath, true);
		}
	}
}

function parseXmlPlist(xmlText, source, onExecFound) {
	try {
		const parser = new DOMParser();
		const doc = parser.parseFromString(xmlText, 'text/xml');
		const keys = doc.querySelectorAll('dict > key');

		keys.forEach(keyEl => {
			const keyName = keyEl.textContent.trim();
			const valEl = keyEl.nextElementSibling;
			if (!valEl) return;

			if (keyName === 'CFBundleIdentifier' && valEl.tagName === 'string') {
				state.appIdentifier = valEl.textContent.trim();
				addComponent('Bundle Identifier', state.appIdentifier, source);
			} else if (keyName === 'CFBundleDisplayName' || keyName === 'CFBundleName') {
				addComponent(keyName, valEl.textContent.trim(), source);
			} else if (keyName === 'CFBundleShortVersionString' && valEl.tagName === 'string') {
				addComponent('App Version', valEl.textContent.trim(), source);
			} else if (keyName === 'CFBundleExecutable' && valEl.tagName === 'string') {
				const exec = valEl.textContent.trim();
				addComponent('Main Executable', exec, source);
				if (onExecFound) onExecFound(exec);
			} else if (/^NS.*UsageDescription$/i.test(keyName) && valEl.tagName === 'string') {
				addPermission(keyName, 'iOS Privacy Usage', valEl.textContent.trim(), source);
			} else if (keyName === 'CFBundleURLTypes' && valEl.tagName === 'array') {
				const schemeStrings = valEl.querySelectorAll('string');
				schemeStrings.forEach(s => {
					const val = s.textContent.trim();
					if (val && val !== 'Editor' && val !== 'Viewer') {
						addComponent('URL Scheme / Role', val, source);
					}
				});
			} else if (keyName === 'LSApplicationQueriesSchemes' && valEl.tagName === 'array') {
				valEl.querySelectorAll('string').forEach(s => {
					addComponent('Queried URL Scheme', s.textContent.trim(), source);
				});
			}
		});
	} catch (e) {
		console.warn('XML plist parse fallback triggered', e);
	}
}

function parseBinaryPlistStrings(strings, source) {
	for (let i = 0; i < strings.length; i++) {
		const s = strings[i];
		if (/^NS[A-Za-z]+UsageDescription$/.test(s)) {
			const nextVal = strings[i + 1] && !strings[i + 1].startsWith('NS') ? strings[i + 1] : 'iOS Privacy Purpose String';
			addPermission(s, 'iOS Privacy Usage', nextVal, source);
		} else if (/^[a-z0-9-]+(\.[a-z0-9-]+){2,}$/i.test(s) && !s.startsWith('com.apple.') && state.appIdentifier === 'Unknown') {
			state.appIdentifier = s;
			addComponent('Bundle Identifier', s, source);
		} else if (/^[a-zA-Z][a-zA-Z0-9+.-]{1,25}:\/\/$/.test(s)) {
			addComponent('URL Scheme', s, source);
		}
	}
}

// =========================================================================
// 5. BROWSER EXTENSION ANALYZER (.crx / .xpi / .zip)
// =========================================================================
function stripCrxHeaderIfNeeded(buffer, ext) {
	const bytes = new Uint8Array(buffer);
	// CRX files begin with magic "Cr24" (0x43 0x72 0x32 0x34)
	if (bytes.length > 16 && bytes[0] === 0x43 && bytes[1] === 0x72 && bytes[2] === 0x32 && bytes[3] === 0x34) {
		const view = new DataView(buffer);
		const version = view.getUint32(4, true);
		if (version === 2 && bytes.length > 16) {
			const pubKeyLen = view.getUint32(8, true);
			const sigLen = view.getUint32(12, true);
			const zipOffset = 16 + pubKeyLen + sigLen;
			if (zipOffset < bytes.length) return buffer.slice(zipOffset);
		} else if (version === 3 && bytes.length > 12) {
			const headerLen = view.getUint32(8, true);
			const zipOffset = 12 + headerLen;
			if (zipOffset < bytes.length) return buffer.slice(zipOffset);
		}
	}
	return buffer;
}

async function analyzeExtensionArchive(zip, entries) {
	const manifestFile = zip.file('manifest.json');
	if (!manifestFile) {
		throw new Error('manifest.json not found in browser extension archive.');
	}

	state.scannedFiles.push('manifest.json');
	updateProgress('Parsing Extension manifest.json...', 'Inspecting permissions, host permissions, and content scripts', 25);

	const manifestText = await manifestFile.async('string');
	let manifest;
	try {
		// Strip single-line comments if present in relaxed manifest.json
		manifest = JSON.parse(manifestText.replace(/^\s*\/\/.*$/gm, ''));
	} catch (e) {
		throw new Error('Failed to parse manifest.json: Invalid JSON format.');
	}

	state.appIdentifier = `${manifest.name || state.fileName} (v${manifest.version || '?'})`;
	if (manifest.manifest_version) addComponent('Manifest Version', `MV${manifest.manifest_version}`, 'manifest.json');
	if (manifest.name) addComponent('Extension Name', manifest.name, 'manifest.json');
	if (manifest.version) addComponent('Version', manifest.version, 'manifest.json');
	if (manifest.description) addComponent('Description', manifest.description, 'manifest.json');

	// Background scripts / service worker
	if (manifest.background) {
		if (manifest.background.service_worker) {
			addComponent('Background Service Worker', manifest.background.service_worker, 'manifest.json');
		}
		if (Array.isArray(manifest.background.scripts)) {
			manifest.background.scripts.forEach(s => addComponent('Background Script', s, 'manifest.json'));
		}
	}

	// Permissions & Optional Permissions
	const perms = Array.isArray(manifest.permissions) ? manifest.permissions : [];
	const optPerms = Array.isArray(manifest.optional_permissions) ? manifest.optional_permissions : [];
	const hostPerms = Array.isArray(manifest.host_permissions) ? manifest.host_permissions : [];

	perms.forEach(p => {
		if (p.includes('://') || p === '<all_urls>') {
			addPermission(p, 'Host Permission (MV2)', 'Grants access to matching web origins.', 'manifest.json');
		} else {
			addPermission(p, 'Extension API Permission', 'Requested browser extension API capability.', 'manifest.json');
		}
	});

	optPerms.forEach(p => addPermission(p, 'Optional Permission', 'Requested dynamically at runtime.', 'manifest.json'));
	hostPerms.forEach(hp => addPermission(hp, 'Host Permission (MV3)', 'Grants cross-origin access to matching URLs.', 'manifest.json'));

	// Content Scripts
	if (Array.isArray(manifest.content_scripts)) {
		manifest.content_scripts.forEach((cs, idx) => {
			const matches = (cs.matches || []).join(', ');
			const scripts = (cs.js || []).join(', ');
			addComponent(`Content Script #${idx + 1}`, `Scripts: [${scripts}] → Matches: [${matches}]`, 'manifest.json');
		});
	}

	// Web Accessible Resources
	if (Array.isArray(manifest.web_accessible_resources)) {
		manifest.web_accessible_resources.forEach(res => {
			const val = typeof res === 'string' ? res : (res.resources || []).join(', ');
			if (val) addComponent('Web Accessible Resource', val, 'manifest.json');
		});
	}

	// Scan all .js, .html, and .json files for external URLs & API endpoints
	const scanTargets = entries.filter(e => /\.(js|mjs|html|json)$/i.test(e));
	for (let i = 0; i < scanTargets.length; i++) {
		const filePath = scanTargets[i];
		state.scannedFiles.push(filePath);
		const pct = 35 + Math.round(((i + 1) / Math.max(1, scanTargets.length)) * 60);
		updateProgress(`Scanning Extension Scripts (${i + 1}/${scanTargets.length})...`, filePath, pct);

		const buf = await zip.file(filePath).async('arraybuffer');
		await scanBinaryInChunks(buf, filePath, filePath.endsWith('.js'));
	}
}

async function analyzeGenericArchive(zip, entries) {
	const targets = entries.slice(0, 150); // Cap generic archive scan to 150 files
	for (let i = 0; i < targets.length; i++) {
		const filePath = targets[i];
		state.scannedFiles.push(filePath);
		const pct = 20 + Math.round(((i + 1) / Math.max(1, targets.length)) * 75);
		updateProgress(`Scanning Archive File (${i + 1}/${targets.length})...`, filePath, pct);
		const buf = await zip.file(filePath).async('arraybuffer');
		await scanBinaryInChunks(buf, filePath, false);
	}
}

// =========================================================================
// BINARY ANDROID MANIFEST (AXML) PARSER & METADATA EXTRACTOR
// =========================================================================
function isBinaryAXML(buffer) {
	if (buffer.byteLength < 8) return false;
	const view = new DataView(buffer);
	return view.getUint16(0, true) === 0x0003; // RES_XML_TYPE
}

function isDexBinary(buffer) {
	if (buffer.byteLength < 8) return false;
	const bytes = new Uint8Array(buffer, 0, 4);
	// "dex\n" -> 0x64 0x65 0x78 0x0A
	return bytes[0] === 0x64 && bytes[1] === 0x65 && bytes[2] === 0x78 && bytes[3] === 0x0A;
}

function parseAXMLStringPool(arrayBuffer) {
	const view = new DataView(arrayBuffer);
	const bytes = new Uint8Array(arrayBuffer);

	if (view.byteLength < 16) {
		throw new Error('AndroidManifest.xml is truncated or empty.');
	}

	const fileType = view.getUint16(0, true);
	if (fileType !== 0x0003) {
		// Fallback if uncompiled text XML was dropped
		const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
		if (text.includes('<manifest')) {
			const matches = text.match(/"([^"]+)"/g) || [];
			return matches.map(m => m.slice(1, -1));
		}
		throw new Error(`Invalid binary AndroidManifest.xml header (0x${fileType.toString(16)}).`);
	}

	let offset = view.getUint16(2, true);
	let stringPoolOffset = -1;

	while (offset + 8 <= view.byteLength) {
		const chunkType = view.getUint16(offset, true);
		const chunkSize = view.getUint32(offset + 4, true);
		if (chunkSize < 8) break;
		if (chunkType === 0x0001) { // RES_STRING_POOL_TYPE
			stringPoolOffset = offset;
			break;
		}
		offset += chunkSize;
	}

	if (stringPoolOffset === -1) {
		throw new Error('Could not find RES_STRING_POOL_TYPE chunk in AndroidManifest.xml.');
	}

	const stringCount = view.getUint32(stringPoolOffset + 8, true);
	const flags = view.getUint32(stringPoolOffset + 16, true);
	const stringsStart = view.getUint32(stringPoolOffset + 20, true);

	const isUTF8 = (flags & (1 << 8)) !== 0;
	const offsetsArrayStart = stringPoolOffset + 28;
	const dataStart = stringPoolOffset + stringsStart;

	const results = [];
	const utf8Decoder = new TextDecoder('utf-8', { fatal: false });
	const utf16Decoder = new TextDecoder('utf-16le', { fatal: false });

	for (let i = 0; i < stringCount; i++) {
		const entryOffsetPos = offsetsArrayStart + (i * 4);
		if (entryOffsetPos + 4 > view.byteLength) break;

		const strRelOffset = view.getUint32(entryOffsetPos, true);
		let pos = dataStart + strRelOffset;
		if (pos >= view.byteLength) continue;

		try {
			if (isUTF8) {
				let u16len = bytes[pos++];
				if ((u16len & 0x80) !== 0) u16len = ((u16len & 0x7F) << 8) | bytes[pos++];
				let u8len = bytes[pos++];
				if ((u8len & 0x80) !== 0) u8len = ((u8len & 0x7F) << 8) | bytes[pos++];

				if (pos + u8len <= bytes.length) {
					results.push(utf8Decoder.decode(bytes.subarray(pos, pos + u8len)));
				}
			} else {
				let u16len = view.getUint16(pos, true);
				pos += 2;
				if ((u16len & 0x8000) !== 0) {
					const low = view.getUint16(pos, true);
					pos += 2;
					u16len = ((u16len & 0x7FFF) << 16) | low;
				}
				const byteLen = u16len * 2;
				if (pos + byteLen <= bytes.length) {
					results.push(utf16Decoder.decode(bytes.subarray(pos, pos + byteLen)));
				}
			}
		} catch (_) {}
	}

	return results;
}

function extractAndroidManifestMetadata(strings, sourceLabel) {
	const frameworkPrefixes = [
		'http://schemas.android.com/', 'android.intent.', 'android.permission.',
		'android.hardware.', 'android.software.', 'android.app.', 'android.os.',
		'android.view.', 'android.widget.', 'android.webkit.', 'android.net.',
		'android.content.', 'android.media.', 'android.support.', 'androidx.',
		'com.google.android.gms.', 'com.google.firebase.'
	];

	const packageCandidates = [];

	strings.forEach(raw => {
		const s = raw.trim();
		if (!s) return;

		// Extract URLs if embedded in manifest
		scanTextChunkForEndpoints(s, sourceLabel);

		// 1. Permissions (android.permission.* or custom *.permission.*)
		if (s.startsWith('android.permission.') || /^[a-zA-Z0-9_.]+\.permission\.[A-Z0-9_]+$/.test(s)) {
			const cat = s.startsWith('android.permission.') ? 'Android System Permission' : 'Custom App Permission';
			addPermission(s, cat, 'Declared in AndroidManifest.xml', sourceLabel);
			return;
		}

		// 2. Candidate Package Names
		if (/^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,6}$/.test(s)) {
			const isFramework = frameworkPrefixes.some(p => s.startsWith(p)) || s.startsWith('android.') || s.startsWith('com.android.');
			if (!isFramework) packageCandidates.push(s);
		}
	});

	// Determine primary package name (only overwrite if currently Unknown or if base.apk)
	if (packageCandidates.length > 0 && (state.appIdentifier === 'Unknown' || sourceLabel.includes('base.apk'))) {
		let best = packageCandidates[0];
		let bestScore = -1;
		for (const cand of packageCandidates) {
			const score = strings.filter(str => str.startsWith(cand + '.')).length;
			if (score > bestScore) {
				bestScore = score;
				best = cand;
			}
		}
		state.appIdentifier = best;
	}

	// 3. Extract Custom Activities, Services, Receivers, Providers
	const javaClassRegex = /^[a-zA-Z_$][a-zA-Z0-9_$]*(\.[a-zA-Z_$][a-zA-Z0-9_$]*)+$/;
	const relativeClassRegex = /^\.[a-zA-Z_$][a-zA-Z0-9_$.]*$/;

	strings.forEach(raw => {
		const s = raw.trim();
		if (!s || s.includes('.permission.') || s.startsWith('http')) return;

		let resolvedClass = null;
		if (relativeClassRegex.test(s)) {
			resolvedClass = state.appIdentifier !== 'Unknown' ? `${state.appIdentifier}${s}` : s;
		} else if (javaClassRegex.test(s)) {
			const parts = s.split('.');
			const last = parts[parts.length - 1];
			if (/^[A-Z]/.test(last) && !s.startsWith('android.R$') && !s.startsWith('android.attr')) {
				if (!s.startsWith('android.') || (state.appIdentifier !== 'Unknown' && s.startsWith(state.appIdentifier + '.'))) {
					resolvedClass = s;
				}
			}
		}

		if (resolvedClass) {
			let compType = 'Component / Class';
			if (/Activity$/i.test(resolvedClass)) compType = 'Activity';
			else if (/Service$/i.test(resolvedClass)) compType = 'Service';
			else if (/Receiver$/i.test(resolvedClass)) compType = 'BroadcastReceiver';
			else if (/Provider$/i.test(resolvedClass)) compType = 'ContentProvider';
			else if (/Application$|App$/i.test(resolvedClass)) compType = 'Application';
			addComponent(compType, resolvedClass, sourceLabel);
		}
	});
}

// =========================================================================
// CHUNKED NON-BLOCKING BINARY & ENDPOINT SCANNER
// =========================================================================
/**
 * Processes large .dex and .ipa Mach-O binaries in 2MB chunks, yielding to the
 * browser event loop between chunks so the UI remains responsive.
 */
async function scanBinaryInChunks(arrayBuffer, sourceLabel, collectStringsFlag) {
	const CHUNK_SIZE = 2 * 1024 * 1024; // 2 MB per chunk
	const OVERLAP = 512; // Overlap bytes so URLs split across chunk boundaries aren't missed
	const bytes = new Uint8Array(arrayBuffer);
	const totalLen = bytes.length;
	const decoder = new TextDecoder('utf-8', { fatal: false });
	let hasCryptoContext = false;

	for (let offset = 0; offset < totalLen; offset += CHUNK_SIZE) {
		const end = Math.min(totalLen, offset + CHUNK_SIZE + OVERLAP);
		const slice = bytes.subarray(offset, end);

		// Fast ASCII/UTF-8 decode of chunk
		const textChunk = decoder.decode(slice);
		if (!hasCryptoContext && /\b(?:ASN1ObjectIdentifier|X509Certificate|SubjectPublicKeyInfo|BouncyCastle|Conscrypt|SpongyCastle|KeyUsage)\b/.test(textChunk)) {
			hasCryptoContext = true;
		}
		scanTextChunkForEndpoints(textChunk, sourceLabel, hasCryptoContext);

		// Extract all unique printable strings for the Raw String Inspector
		if (collectStringsFlag) {
			const matches = textChunk.match(/[\x20-\x7E]{5,240}/g);
			if (matches) {
				for (let i = 0; i < matches.length; i++) {
					const str = matches[i].trim();
					if (str.length >= 5 && looksInterestingString(str) && !state._stringSet.has(str)) {
						state._stringSet.add(str);
						state.rawStrings.push({ value: str, source: sourceLabel });
					}
				}
			}
		}

		// Yield to UI thread every chunk
		if (totalLen > CHUNK_SIZE) {
			await new Promise(r => setTimeout(r, 0));
		}
	}

	// Reclassify any low-octet IPv4 candidates from this file if crypto/ASN.1 markers appeared in later chunks
	if (hasCryptoContext) {
		for (const ep of state.endpoints) {
			if (ep.type === 'IPv4' && ep.sources.includes(sourceLabel) && !ep.value.includes(':')) {
				const octets = ep.value.split('.').map(Number);
				if (ep.value.length < 12 && octets.every(n => n < 40)) {
					ep.type = 'OID';
					ep.isNoise = true;
				}
			}
		}
	}
}

function scanTextChunkForEndpoints(text, sourceLabel, hasCryptoContext = false) {
	// Detect backend SDKs & cloud services in text chunks
	detectBackendServicesInText(text, sourceLabel);

	// Scan for secrets, tokens, API keys, and sensitive credential patterns
	scanTextChunkForSecrets(text, sourceLabel);

	// 1. Match http://, https://, ws://, wss:// URLs
	const urlRegex = /\b(?:https?|wss?):\/\/[a-zA-Z0-9.-]+(?::\d{1,5})?(?:\/[^\s"'<>\\^`{|}\x00-\x1F\x7F]*)?/gi;
	let match;
	while ((match = urlRegex.exec(text)) !== null) {
		let url = match[0].replace(/[),;.\]'"]+$/, '');
		if (url.length >= 10) {
			const proto = url.split('://')[0].toUpperCase();
			addEndpoint(url, proto, sourceLabel);
		}
	}

	// 2. Match standalone IPv4 addresses (excluding common version strings via boundary & octet checks)
	const ipv4Regex = /(?<![0-9.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?::\d{1,5})?(?![0-9.])/g;
	while ((match = ipv4Regex.exec(text)) !== null) {
		const ipCandidate = match[0];
		const hostPart = ipCandidate.split(':')[0];
		const octets = hostPart.split('.').map(Number);

		// Filter out common non-routable / version-like noise (0.0.0.0, 255.255.255.255, 1.0.0.0, 2.0.0.0)
		if (hostPart === '0.0.0.0' || hostPart === '255.255.255.255') continue;
		if (octets[0] === 0) continue;
		if (octets[1] === 0 && octets[2] === 0 && octets[3] === 0 && !ipCandidate.includes(':')) continue;

		// Check if this 4-part dotted number is an X.509 / ASN.1 Object Identifier (OID)
		if (!ipCandidate.includes(':') && looksLikeOid(hostPart, text, match.index, hasCryptoContext)) {
			addEndpoint(hostPart, 'OID', sourceLabel, true);
			continue;
		}

		addEndpoint(ipCandidate, 'IPv4', sourceLabel);
	}
}

/**
 * Detects ASN.1 / X.509 Object Identifiers (e.g., 2.5.29.14, 1.3.6.1, 1.9.4.1, 2.2.26.1, 3.1.2.1)
 * using known PKI/ITU-T/ISO OID arcs, low-octet OID heuristics, and crypto library context.
 */
function looksLikeOid(hostPart, fullText, matchIndex, hasCryptoContext = false) {
	const oidPrefixes = [
		'1.2.2.',     // ISO/ITU-T registration arcs
		'1.2.840.',   // USA (RSA, PKCS, ANSI X9)
		'1.3.6.1.',   // IETF / PKIX / Internet Directory
		'1.3.14.',    // OIW (SHA-1, legacy crypto)
		'1.3.36.',    // TeleTrusT (ECC Brainpool)
		'1.3.101.',   // EdDSA / X25519 / X448
		'1.3.132.',   // Certicom (SECG elliptic curves)
		'2.5.4.',     // X.500 Attribute Types (CN, O, OU, C)
		'2.5.29.',    // X.509 Certificate Extensions
		'2.16.840.'   // Joint-ISO-ITU-T USA (AES, SHA-2)
	];

	if (oidPrefixes.some(p => hostPart.startsWith(p))) {
		return true;
	}

	const octets = hostPart.split('.').map(Number);

	// Low-octet heuristic: short 4-part identifiers where all components are < 40 (e.g., 1.9.4.1, 2.2.26.1, 3.1.2.1)
	// Note: valid ASN.1 root arcs are 0, 1, 2 (and occasionally version/OID-like 3.x.x.x); public IPs like 8.8.8.8
	// or 1.1.1.1 are excluded only if they are well-known public DNS resolvers.
	const knownPublicResolvers = new Set(['1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9']);
	if (!knownPublicResolvers.has(hostPart) && hostPart.length < 12 && octets.every(n => n < 40)) {
		return true;
	}

	// Inspect surrounding 120-character window or DEX-level ASN.1/X.509 library context
	const winStart = Math.max(0, matchIndex - 120);
	const winEnd = Math.min(fullText.length, matchIndex + hostPart.length + 120);
	const contextWindow = fullText.slice(winStart, winEnd);

	if (hasCryptoContext || /\b(?:OID|ObjectIdentifier|ASN1|X509|SubjectKeyIdentifier|KeyUsage|BasicConstraints|AuthorityKeyIdentifier|ExtendedKeyUsage|CertificatePolicies|PKCS|BouncyCastle|Conscrypt|SpongyCastle)\b/i.test(contextWindow)) {
		if (octets[0] <= 3 && octets[1] < 60) {
			return true;
		}
	}

	// ITU-T/ISO root arcs (1.2.x.x, 1.3.x.x, 2.5.x.x, 2.16.x.x) are IANA-reserved / non-routable in IPv4
	if ((octets[0] === 1 && (octets[1] === 2 || octets[1] === 3)) ||
		(octets[0] === 2 && (octets[1] === 5 || octets[1] === 16))) {
		return true;
	}

	return false;
}

function extractPrintableStringsFromBuffer(arrayBuffer, minLen = 4) {
	const bytes = new Uint8Array(arrayBuffer);
	const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
	const regex = new RegExp(`[\\x20-\\x7E]{${minLen},300}`, 'g');
	return text.match(regex) || [];
}

// =========================================================================
// DEDUPLICATION & CLASSIFICATION HELPERS
// =========================================================================
function addPermission(name, category, defaultDesc, source) {
	if (!name) return;
	if (state._permMap.has(name)) {
		const existing = state._permMap.get(name);
		if (!existing.sources.includes(source)) existing.sources.push(source);
		return;
	}

	let riskLevel = 'Normal';
	let description = defaultDesc;

	for (const rule of PERMISSION_RULES) {
		if (rule.pattern.test(name)) {
			riskLevel = rule.level;
			if (defaultDesc === 'Declared in AndroidManifest.xml' || defaultDesc === 'Requested browser extension API capability.') {
				description = `${rule.label}: ${rule.desc}`;
			}
			break;
		}
	}

	const entry = { name, category, riskLevel, description, sources: [source] };
	state._permMap.set(name, entry);
	state.permissions.push(entry);
}
function addEndpoint(value, type, source, forceNoise = false) {
	if (!value) return;
	if (state._endpointMap.has(value)) {
		const existing = state._endpointMap.get(value);
		if (!existing.sources.includes(source)) existing.sources.push(source);
		return;
	}

	const isNoise = forceNoise ||
					NOISE_URL_PATTERNS.some(rx => rx.test(value)) ||
					value === '127.0.0.1' ||
					value.startsWith('127.0.0.1:');

	const entry = { value, type, isNoise, sources: [source] };
	state._endpointMap.set(value, entry);
	state.endpoints.push(entry);
}

function addComponent(type, name, source) {
	if (!name) return;
	const key = `${type}::${name}`;
	if (state._compMap.has(key)) {
		const existing = state._compMap.get(key);
		if (!existing.sources.includes(source)) existing.sources.push(source);
		return;
	}
	const entry = { type, name, sources: [source] };
	state._compMap.set(key, entry);
	state.components.push(entry);
}

function collectRawStrings(stringsArray, sourceLabel) {
	for (const s of stringsArray) {
		const trimmed = s.trim();
		if (trimmed.length >= 3) {
			detectBackendServicesInText(trimmed, sourceLabel);
			scanTextChunkForSecrets(trimmed, sourceLabel);
			if (looksInterestingString(trimmed) && !state._stringSet.has(trimmed)) {
				state._stringSet.add(trimmed);
				state.rawStrings.push({ value: trimmed, source: sourceLabel });
			}
		}
	}
}

function looksInterestingString(str) {
	if (!str || str.length < 4) return false;
	return INTERESTING_STRING_REGEX.test(str);
}

function detectBackendServicesInText(text, sourceLabel) {
	if (!text || !state._serviceMap) return;
	for (const def of BACKEND_SERVICE_DEFS) {
		if (def.patterns.some(rx => rx.test(text))) {
			const svc = state._serviceMap.get(def.id);
			if (svc) {
				svc.detected = true;
				if (svc.evidence.length < 3 && !svc.evidence.includes(sourceLabel)) {
					svc.evidence.push(sourceLabel);
				}
			}
		}
	}
}

function addSecretFinding(confidence, type, value, source) {
	if (!value) return;
	const trimmed = String(value).trim();
	if (!trimmed || trimmed.length > 300) return;

	const key = `${type}::${trimmed}`;
	if (state._secretMap.has(key)) {
		const existing = state._secretMap.get(key);
		if (!existing.sources.includes(source)) existing.sources.push(source);
		return;
	}

	const entry = { confidence, type, value: trimmed, sources: [source] };
	state._secretMap.set(key, entry);
	state.secrets.push(entry);
}

function scanTextChunkForSecrets(text, sourceLabel) {
	if (!text) return;
	if (typeof auditScanText === 'function') auditScanText(text, sourceLabel);

	// High Confidence: Google API Keys / Firebase Web API Keys
	const googleApiMatches = text.match(/\bAIza[0-9A-Za-z_-]{35}\b/g);
	if (googleApiMatches) {
		googleApiMatches.forEach(m => {
			const isFirebaseCtx = /firebase|google-services|firebaseio|firebasestorage/i.test(text);
			addSecretFinding('High', isFirebaseCtx ? 'Firebase / Google API Key' : 'Google API Key', m, sourceLabel);
		});
	}

	// High Confidence: AWS Access Key IDs
	const awsKeyMatches = text.match(/\bAKIA[0-9A-Z]{16}\b/g);
	if (awsKeyMatches) {
		awsKeyMatches.forEach(m => addSecretFinding('High', 'AWS Access Key', m, sourceLabel));
	}

	// High Confidence: Stripe Live / Secret Keys
	const stripeMatches = text.match(/\b(?:pk|sk)_live_[0-9A-Za-z]{10,}\b/g);
	if (stripeMatches) {
		stripeMatches.forEach(m => addSecretFinding('High', m.startsWith('sk_') ? 'Stripe Secret Key' : 'Stripe Publishable Key', m, sourceLabel));
	}

	// High Confidence: GitHub Tokens
	const ghMatches = text.match(/\b(?:github_pat_[0-9A-Za-z_]{20,}|ghp_[0-9A-Za-z]{20,})\b/g);
	if (ghMatches) {
		ghMatches.forEach(m => addSecretFinding('High', 'GitHub Token', m, sourceLabel));
	}

	// High Confidence: Production Database Connection Strings
	const dbConnMatches = text.match(/\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^\s"'<>`{}]{8,}/gi);
	if (dbConnMatches) {
		dbConnMatches.forEach(m => addSecretFinding('High', 'Database Connection String', m, sourceLabel));
	}

	// Medium Confidence: AWS Secret Key candidate only near AWS / secret / access_key context
	if (/\b(?:aws|secret|access_key|aws_secret)\b/i.test(text)) {
		const awsSecretMatches = text.match(/\b[A-Za-z0-9/+=]{40}\b/g);
		if (awsSecretMatches) {
			awsSecretMatches.forEach(m => addSecretFinding('Medium', 'AWS Secret Candidate', m, sourceLabel));
		}
	}

	// Medium Confidence: JWT Tokens
	const jwtMatches = text.match(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g);
	if (jwtMatches) {
		jwtMatches.forEach(m => addSecretFinding('Medium', 'JWT Token', m, sourceLabel));
	}

	// Medium Confidence: Generic Bearer Tokens
	const bearerMatches = text.match(/\bBearer\s+[A-Za-z0-9._-]{20,}\b/g);
	if (bearerMatches) {
		bearerMatches.forEach(m => addSecretFinding('Medium', 'Bearer Token', m, sourceLabel));
	}

	// Low Confidence: Sensitive credential/password keywords & nearby literals
	const kwRegex = /\b(password|passwd|pwd|secret|apikey|api_key|client_secret|auth_token|x-api-key)\b/gi;
	let kwMatch;
	while ((kwMatch = kwRegex.exec(text)) !== null) {
		const keyword = kwMatch[1];
		const start = Math.max(0, kwMatch.index - 25);
		const end = Math.min(text.length, kwMatch.index + keyword.length + 60);
		const snippet = text.slice(start, end).replace(/[\x00-\x1F]+/g, ' ').trim();
		const assignedVal = snippet.match(/(?:password|passwd|pwd|secret|apikey|api_key|client_secret|auth_token|x-api-key)\s*[:=]\s*["']?([A-Za-z0-9._\-@!#$%^&*+/=]{4,80})/i);
		const valToStore = assignedVal && assignedVal[1] ? `${keyword}: ${assignedVal[1]}` : `${keyword} (${snippet.slice(0, 64)})`;
		addSecretFinding('Low', 'Credential Keyword', valToStore, sourceLabel);
	}
}

// =========================================================================
// UI DASHBOARD RENDERING
// =========================================================================
function finalizeAndRenderDashboard() {
	updateProgress('Finalizing Report...', 'Organizing extracted findings', 100);
	if (typeof finalizeAudit === 'function') finalizeAudit();

	// Sort permissions (High Risk -> Sensitive -> Normal, then alphabetical)
	const riskOrder = { 'High Risk': 0, 'Sensitive': 1, 'Normal': 2 };
	state.permissions.sort((a, b) => {
		const diff = (riskOrder[a.riskLevel] ?? 2) - (riskOrder[b.riskLevel] ?? 2);
		if (diff !== 0) return diff;
		return a.name.localeCompare(b.name);
	});

	// Sort endpoints (Active non-noise first, then alphabetical)
	state.endpoints.sort((a, b) => {
		if (a.isNoise !== b.isNoise) return a.isNoise ? 1 : -1;
		return a.value.localeCompare(b.value);
	});

	// Sort secrets by confidence (High -> Medium -> Low)
	const confOrder = { 'High': 0, 'Medium': 1, 'Low': 2 };
	state.secrets.sort((a, b) => {
		const diff = (confOrder[a.confidence] ?? 2) - (confOrder[b.confidence] ?? 2);
		if (diff !== 0) return diff;
		return a.type.localeCompare(b.type);
	});

	state.components.sort((a, b) => a.type.localeCompare(b.type) || a.name.localeCompare(b.name));

	// Populate Summary Card
	document.getElementById('summaryFormatBadge').textContent = state.detectedFormat;
	document.getElementById('summarySizeBadge').textContent = formatBytes(state.fileSize);
	document.getElementById('summaryInternalFilesBadge').textContent = `${state.scannedFiles.length} internal file${state.scannedFiles.length === 1 ? '' : 's'} scanned`;
	document.getElementById('summaryFileName').textContent = state.fileName;
	document.getElementById('summaryFileName').title = state.fileName;
	document.getElementById('summaryAppId').textContent = state.appIdentifier;

	const highRiskTotal = state.permissions.filter(p => p.riskLevel === 'High Risk').length;
	const sensitiveTotal = state.permissions.filter(p => p.riskLevel === 'Sensitive').length;
	const activeEndpointsTotal = state.endpoints.filter(e => !e.isNoise).length;
	const noiseEndpointsTotal = state.endpoints.filter(e => e.isNoise).length;
	const detectedServicesCount = state.backendServices.filter(s => s.detected).length;

	document.getElementById('statPermissionsCount').textContent = state.permissions.length;
	document.getElementById('statHighRiskCount').textContent = `${highRiskTotal} high-risk · ${sensitiveTotal} sensitive`;
	document.getElementById('statEndpointsCount').textContent = activeEndpointsTotal;
	document.getElementById('statNoiseCount').textContent = `${noiseEndpointsTotal} schema/noise`;
	document.getElementById('statComponentsCount').textContent = state.components.length;
	document.getElementById('statSecretsCount').textContent = state.secrets.length;
	document.getElementById('statServicesCount').textContent = `${detectedServicesCount} service${detectedServicesCount === 1 ? '' : 's'}`;

	// Update Tab Badges
	document.getElementById('badge-permissions').textContent = state.permissions.length;
	document.getElementById('badge-endpoints').textContent = activeEndpointsTotal;
	document.getElementById('badge-components').textContent = state.components.length;
	document.getElementById('badge-secrets').textContent = state.secrets.length;
	document.getElementById('badge-strings').textContent = state.rawStrings.length;

	renderBackendServicesGrid();

	setTimeout(() => {
		loadingState.classList.add('hidden');
		resultsDashboard.classList.remove('hidden');
		resetBtn.classList.remove('hidden');
		renderCurrentTab();
		window.dispatchEvent(new CustomEvent('bytesift:report-ready'));
	}, 150);
}

function renderBackendServicesGrid() {
	const grid = document.getElementById('backendServicesGrid');
	const detectedCount = state.backendServices.filter(s => s.detected).length;
	document.getElementById('servicesSummaryBadge').textContent = `${detectedCount} / ${state.backendServices.length} detected`;

	grid.innerHTML = state.backendServices.map(svc => {
		const statusBadge = svc.detected
			? `<span class="text-emerald-400 font-semibold">✅</span>`
			: `<span class="text-slate-500 font-semibold">❌</span>`;
		const cardClass = svc.detected
			? 'bg-emerald-950/25 border-emerald-500/35 text-emerald-200'
			: 'bg-slate-950/50 border-slate-800/80 text-slate-500';

		return `
			<div class="px-3 py-2.5 rounded-lg border ${cardClass} flex items-center justify-between text-xs">
				<span class="font-medium truncate">${escapeHtml(svc.name)}</span>
				${statusBadge}
			</div>
		`;
	}).join('');
}

function renderCurrentTab() {
	const q = state.searchQuery;
	const tab = state.activeTab;
	let count = 0;

	if (tab === 'audit') {
		if (typeof renderAuditTab === 'function') renderAuditTab();
		return;
	}
	if (tab === 'diff') {
		if (typeof renderDiffTab === 'function') renderDiffTab();
		return;
	}

	if (tab === 'permissions') {
		const tbody = document.getElementById('tbody-permissions');
		const filtered = state.permissions.filter(p => {
			if (state.onlyHighRisk && p.riskLevel === 'Normal') return false;
			if (!q) return true;
			return p.name.toLowerCase().includes(q) ||
				   p.category.toLowerCase().includes(q) ||
				   p.riskLevel.toLowerCase().includes(q) ||
				   p.description.toLowerCase().includes(q);
		});
		count = filtered.length;

		tbody.innerHTML = filtered.length === 0
			? emptyTableRow(5, 'No matching permissions or privacy keys found.')
			: filtered.map((item, i) => {
				const isHigh = item.riskLevel === 'High Risk';
				const isSensitive = item.riskLevel === 'Sensitive';
				let badgeHtml;
				if (isHigh) {
					badgeHtml = `<span class="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold bg-rose-500/15 text-rose-300 border border-rose-500/35">High Risk</span>`;
				} else if (isSensitive) {
					badgeHtml = `<span class="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold bg-amber-500/15 text-amber-300 border border-amber-500/35">Sensitive</span>`;
				} else {
					badgeHtml = `<span class="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-emerald-500/10 text-emerald-300 border border-emerald-500/25">Normal</span>`;
				}

				const rowTextColor = isHigh
					? 'text-rose-200 font-medium'
					: isSensitive
						? 'text-amber-200 font-medium'
						: 'text-slate-200';

				return `
					<tr class="hover:bg-slate-800/40 transition-colors">
						<td class="py-3 px-4 font-mono text-xs text-slate-500">${i + 1}</td>
						<td class="py-3 px-4 font-mono text-xs sm:text-sm ${rowTextColor} break-all">${escapeHtml(item.name)}</td>
						<td class="py-3 px-4">${badgeHtml}</td>
						<td class="py-3 px-4 text-xs text-slate-400">${escapeHtml(item.description)}</td>
						<td class="py-3 px-4 text-right">
							<button onclick="copyToClipboard('${escapeJs(item.name)}')" class="text-xs text-slate-400 hover:text-cyan-400 font-medium">Copy</button>
						</td>
					</tr>
				`;
			}).join('');
	}
	else if (tab === 'endpoints') {
		const tbody = document.getElementById('tbody-endpoints');
		const filtered = state.endpoints.filter(ep => {
			if (!state.showNoise && ep.isNoise) return false;
			if (!q) return true;
			return ep.value.toLowerCase().includes(q) ||
				   ep.type.toLowerCase().includes(q) ||
				   ep.sources.some(s => s.toLowerCase().includes(q));
		});
		count = filtered.length;

		tbody.innerHTML = filtered.length === 0
			? emptyTableRow(5, 'No matching network endpoints or IPv4 addresses found.')
			: filtered.map((item, i) => {
				let typeBadge = 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30';
				if (item.type === 'HTTP' || item.type === 'WS') typeBadge = 'bg-amber-500/15 text-amber-300 border-amber-500/30';
				else if (item.type === 'IPv4') typeBadge = 'bg-purple-500/15 text-purple-300 border-purple-500/30';
				else if (item.type === 'WSS') typeBadge = 'bg-sky-500/15 text-sky-300 border-sky-500/30';
				else if (item.type === 'OID') typeBadge = 'bg-slate-800 text-slate-300 border-slate-600';

				const noiseTag = item.isNoise
					? `<span class="ml-2 px-1.5 py-0.5 text-[10px] rounded bg-slate-800 text-slate-400 border border-slate-700">${item.type === 'OID' ? 'ASN.1 OID' : 'Schema / Noise'}</span>`
					: '';

				return `
					<tr class="hover:bg-slate-800/40 transition-colors ${item.isNoise ? 'opacity-65' : ''}">
						<td class="py-3 px-4 font-mono text-xs text-slate-500">${i + 1}</td>
						<td class="py-3 px-4">
							<span class="inline-block px-2 py-0.5 text-xs font-mono font-semibold rounded border ${typeBadge}">
								${escapeHtml(item.type)}
							</span>
						</td>
						<td class="py-3 px-4 font-mono text-xs sm:text-sm text-sky-300 break-all">
							${escapeHtml(item.value)}${noiseTag}
						</td>
						<td class="py-3 px-4 font-mono text-xs text-slate-400 break-all">${escapeHtml(item.sources.join(', '))}</td>
						<td class="py-3 px-4 text-right">
							<button onclick="copyToClipboard('${escapeJs(item.value)}')" class="text-xs text-slate-400 hover:text-cyan-400 font-medium">Copy</button>
						</td>
					</tr>
				`;
			}).join('');
	}
	else if (tab === 'components') {
		const tbody = document.getElementById('tbody-components');
		const filtered = state.components.filter(c => {
			if (!q) return true;
			return c.name.toLowerCase().includes(q) ||
				   c.type.toLowerCase().includes(q) ||
				   c.sources.some(s => s.toLowerCase().includes(q));
		});
		count = filtered.length;

		tbody.innerHTML = filtered.length === 0
			? emptyTableRow(5, 'No matching components or metadata entries found.')
			: filtered.map((item, i) => `
				<tr class="hover:bg-slate-800/40 transition-colors">
					<td class="py-3 px-4 font-mono text-xs text-slate-500">${i + 1}</td>
					<td class="py-3 px-4">
						<span class="inline-block px-2.5 py-0.5 text-xs font-medium rounded-full bg-amber-500/15 text-amber-300 border border-amber-500/30">
							${escapeHtml(item.type)}
						</span>
					</td>
					<td class="py-3 px-4 font-mono text-xs sm:text-sm text-slate-200 break-all">${escapeHtml(item.name)}</td>
					<td class="py-3 px-4 font-mono text-xs text-slate-400 break-all">${escapeHtml(item.sources.join(', '))}</td>
					<td class="py-3 px-4 text-right">
						<button onclick="copyToClipboard('${escapeJs(item.name)}')" class="text-xs text-slate-400 hover:text-cyan-400 font-medium">Copy</button>
					</td>
				</tr>
			`).join('');
	}
	else if (tab === 'secrets') {
		const tbody = document.getElementById('tbody-secrets');
		const filtered = state.secrets.filter(sec => {
			if (state.secretConfidenceFilter !== 'ALL' && sec.confidence !== state.secretConfidenceFilter) return false;
			if (!q) return true;
			return sec.value.toLowerCase().includes(q) ||
				   sec.type.toLowerCase().includes(q) ||
				   sec.confidence.toLowerCase().includes(q) ||
				   sec.sources.some(s => s.toLowerCase().includes(q));
		});
		count = filtered.length;

		tbody.innerHTML = filtered.length === 0
			? emptyTableRow(6, 'No secrets or credential indicators matched the current filter.')
			: filtered.map((item, i) => {
				let confBadge = 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30';
				let confIcon = '🟢';
				if (item.confidence === 'High') {
					confBadge = 'bg-rose-500/15 text-rose-300 border-rose-500/35';
					confIcon = '🔴';
				} else if (item.confidence === 'Medium') {
					confBadge = 'bg-amber-500/15 text-amber-300 border-amber-500/35';
					confIcon = '🟡';
				}

				return `
					<tr class="hover:bg-slate-800/40 transition-colors">
						<td class="py-3 px-4 font-mono text-xs text-slate-500">${i + 1}</td>
						<td class="py-3 px-4">
							<span class="inline-flex items-center space-x-1 px-2.5 py-0.5 text-xs font-semibold rounded-full border ${confBadge}">
								<span>${confIcon}</span>
								<span>${escapeHtml(item.confidence)}</span>
							</span>
						</td>
						<td class="py-3 px-4 text-xs font-medium text-slate-200">${escapeHtml(item.type)}</td>
						<td class="py-3 px-4 font-mono text-xs sm:text-sm text-rose-200 break-all">${escapeHtml(item.value)}</td>
						<td class="py-3 px-4 font-mono text-xs text-slate-400 break-all">${escapeHtml(item.sources.join(', '))}</td>
						<td class="py-3 px-4 text-right">
							<button onclick="copyToClipboard('${escapeJs(item.value)}')" class="text-xs text-slate-400 hover:text-cyan-400 font-medium">Copy</button>
						</td>
					</tr>
				`;
			}).join('');
	}
	else if (tab === 'strings') {
		const tbody = document.getElementById('tbody-strings');
		const minLen = state.minStringLen;
		const filtered = state.rawStrings.filter(s => {
			if (s.value.length < minLen) return false;
			if (!q) return true;
			return s.value.toLowerCase().includes(q) || s.source.toLowerCase().includes(q);
		});
		count = filtered.length;

		if (filtered.length === 0) {
			tbody.innerHTML = emptyTableRow(4, 'No extracted strings match the current length or search filter.');
		} else {
			// Render up to 1,500 rows for smooth DOM performance while searching the full list
			const slice = filtered.slice(0, 1500);
			tbody.innerHTML = slice.map((item, i) => `
				<tr class="hover:bg-slate-800/40 transition-colors">
					<td class="py-2.5 px-4 font-mono text-xs text-slate-500">${i + 1}</td>
					<td class="py-2.5 px-4 font-mono text-xs text-slate-300 break-all">${escapeHtml(item.value)}</td>
					<td class="py-2.5 px-4 font-mono text-xs text-slate-500 truncate max-w-[180px]" title="${escapeHtml(item.source)}">${escapeHtml(item.source)}</td>
					<td class="py-2.5 px-4 text-right">
						<button onclick="copyToClipboard('${escapeJs(item.value)}')" class="text-xs text-slate-400 hover:text-cyan-400 font-medium">Copy</button>
					</td>
				</tr>
			`).join('');
		}
	}

	document.getElementById('visibleCountLabel').textContent = `${count} result${count === 1 ? '' : 's'}${tab === 'strings' && count > 1500 ? ' (showing top 1,500)' : ''}`;
}

function emptyTableRow(colspan, message) {
	return `<tr><td colspan="${colspan}" class="py-12 text-center text-sm text-slate-500">${escapeHtml(message)}</td></tr>`;
}

// =========================================================================
// PUBLISHABLE REPORT (used by publish.js -> Nostr kind 35100)
// =========================================================================
async function computeExtraHashes(arrayBuffer, st) {
	const sha = st.sha256;
	try {
		const sha1 = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-1', arrayBuffer)), b => b.toString(16).padStart(2, '0')).join('');
		const md5 = await md5HexAsync(arrayBuffer);
		if (st.sha256 === sha) { st.sha1 = sha1; st.md5 = md5; }   // ignore if the user already dropped another file
	} catch (err) { console.warn('SHA-1 / MD5 unavailable:', err); }
}

// Incremental MD5 (RFC 1321). SubtleCrypto has no MD5. Processes 4 MB slices and yields between them.
const MD5_K = new Int32Array(64).map((_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) | 0);
const MD5_S = [7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
	4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21];
function md5Blocks(h, dv, off, end, M) {
	let [a0, b0, c0, d0] = h;
	for (; off + 64 <= end; off += 64) {
		for (let i = 0; i < 16; i++) M[i] = dv.getInt32(off + i * 4, true);
		let a = a0, b = b0, c = c0, d = d0;
		for (let i = 0; i < 64; i++) {
			let f, g;
			if (i < 16) { f = (b & c) | (~b & d); g = i; }
			else if (i < 32) { f = (d & b) | (~d & c); g = (5 * i + 1) & 15; }
			else if (i < 48) { f = b ^ c ^ d; g = (3 * i + 5) & 15; }
			else { f = c ^ (b | ~d); g = (7 * i) & 15; }
			const x = (a + f + MD5_K[i] + M[g]) | 0;
			a = d; d = c; c = b;
			b = (b + ((x << MD5_S[i]) | (x >>> (32 - MD5_S[i])))) | 0;
		}
		a0 = (a0 + a) | 0; b0 = (b0 + b) | 0; c0 = (c0 + c) | 0; d0 = (d0 + d) | 0;
	}
	h[0] = a0; h[1] = b0; h[2] = c0; h[3] = d0;
	return off;
}
async function md5HexAsync(arrayBuffer) {
	const h = [0x67452301, 0xefcdab89 | 0, 0x98badcfe | 0, 0x10325476], M = new Int32Array(16);
	const len = arrayBuffer.byteLength, SLICE = 4 * 1024 * 1024;           // multiple of 64
	const whole = len - (len % 64);
	for (let off = 0; off < whole; off += SLICE) {
		const end = Math.min(off + SLICE, whole);
		md5Blocks(h, new DataView(arrayBuffer, 0, end), off, end, M);
		await new Promise(r => setTimeout(r, 0));
	}
	const tail = new Uint8Array(len - whole < 56 ? 64 : 128);
	tail.set(new Uint8Array(arrayBuffer, whole, len - whole));
	tail[len - whole] = 0x80;
	const tdv = new DataView(tail.buffer);
	tdv.setUint32(tail.length - 8, (len * 8) >>> 0, true);
	tdv.setUint32(tail.length - 4, Math.floor(len / 536870912), true);       // high 32 bits of bit length
	md5Blocks(h, tdv, 0, tail.length, M);
	const out = new DataView(new ArrayBuffer(16));
	h.forEach((v, i) => out.setInt32(i * 4, v, true));
	return Array.from(new Uint8Array(out.buffer), b => b.toString(16).padStart(2, '0')).join('');
}

async function computeSha256Hex(arrayBuffer) {
	const digest = await crypto.subtle.digest('SHA-256', arrayBuffer); // needs https:// or localhost
	return Array.from(new Uint8Array(digest)).map(b => b.toString(16).padStart(2, '0')).join('');
}

function guessMimeType(ext) {
	const map = {
		doc: 'application/msword', xls: 'application/vnd.ms-excel', ppt: 'application/vnd.ms-powerpoint', docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
		exe: 'application/vnd.microsoft.portable-executable', dll: 'application/vnd.microsoft.portable-executable', gguf: 'application/octet-stream', tgz: 'application/gzip', gz: 'application/gzip', tar: 'application/x-tar', whl: 'application/zip',
		apk: 'application/vnd.android.package-archive',
		xapk: 'application/zip', apks: 'application/zip', zip: 'application/zip',
		aab: 'application/octet-stream', dex: 'application/octet-stream',
		ipa: 'application/x-itunes-ipa',
		crx: 'application/x-chrome-extension',
		xpi: 'application/x-xpinstall',
		xml: 'application/xml'
	};
	return map[ext] || '';
}

// Universal artifact descriptor: what kind of file this report is about.
function artifactInfo() {
	if (state.artifact) return state.artifact;
	const f = state.detectedFormat || '';
	const type = /\.xapk|Split/i.test(f) ? 'android-split-package' : /\.aab/i.test(f) ? 'android-app-bundle' : /\.apk|Android Package/i.test(f) ? 'android-apk' : /\.ipa/i.test(f) ? 'ios-ipa' : /Extension/i.test(f) ? 'browser-extension' : /\.dex/i.test(f) ? 'android-dex' : /Manifest/i.test(f) ? 'android-manifest' : /ZIP/i.test(f) ? 'zip-archive' : 'unknown';
	const m = state.audit && state.audit.manifest;
	return { type, name: (m && m.package) || state.appIdentifier || undefined, version: (m && m.versionName) || undefined };
}

// Heuristic verdict. Static analysis cannot prove a file is safe: tune the thresholds to your policy.
// Never returns "malicious" automatically.
const ANALYZER_VERSION = '1.2.0';
const RISK_LIMITATIONS = [
	'Static, heuristic analysis only; runtime behaviour was not observed.',
	'Signing certificates are read from the package, not cryptographically verified.',
	'Obfuscated, packed or encrypted code can hide behaviour from these checks.',
	'SDK / tracker detection relies on package names and may miss renamed code.',
	'"No indicators found" does not mean the file is safe.'
];

// A verdict is a CLAIM made by whoever publishes the report. The reasons (basis) are published with it.
function assessRisk() {
	if (!state.scannedFiles.length) return { verdict: 'unknown', level: 'unknown', basis: ['Nothing could be analyzed.'] };
	const highRisk = state.permissions.filter(p => p.riskLevel === 'High Risk').length;
	const highSecrets = state.secrets.filter(s => s.confidence === 'High').length;
	const sg = state.audit && state.audit.signing;
	const basis = [];
	if (highSecrets > 0) basis.push(`${highSecrets} high-confidence secret${highSecrets > 1 ? 's' : ''} found`);
	if (highRisk >= 3) basis.push(`${highRisk} high-risk permissions requested`);
	if (sg && sg.apksChecked > 0 && sg.apksSigned === 0) basis.push('Package is unsigned');
	if (sg && sg.certs.some(c => c.leaf && c.debug)) basis.push('Signed with the Android debug certificate');
	const pkgHigh = (state.audit && (state.audit.pkg || state.audit.doc || state.audit.gguf || state.audit.pe || state.audit.file) && state.audit.findings) ? state.audit.findings.filter(f => /^(?:Package|Document|Model|Binary|Data|Security|Container|Firmware|Archive|Torrent|Other)$/.test(f.cat) && f.sev === 'High') : [];
	pkgHigh.slice(0, 4).forEach(f => basis.push(f.title));
	return basis.length
		? { verdict: 'suspicious', level: 'indicators_found', basis }
		: { verdict: 'clean', level: 'no_indicators_found', basis: ['No high-risk indicator matched the static checks.'] };
}
function computeVerdict() { return assessRisk().verdict; }

// Secret values are masked: the report is PUBLIC once broadcast to relays.
function redactSecret(v) {
	const s = String(v || '');
	return s.length <= 6 ? '***' : s.slice(0, 3) + '***[' + s.length + ' chars]';
}

// Compact, deterministic (fixed key order, no timestamps) report for publishing.
function buildReportData() {
	return {
		schema: 'bytesift.report/1',
		tool: 'ByteSift Static Analyzer',
		sha256: state.sha256 || '',
		sha1: state.sha1 || undefined,
		md5: state.md5 || undefined,
		artifact: artifactInfo(),
		analyzer: { name: 'ByteSift', version: ANALYZER_VERSION },
		verdict: computeVerdict(),
		risk: (function () { const r = assessRisk(); return { level: r.level, confidence: 'static-analysis-only', basis: r.basis, limitations: (state.audit && state.audit.pkg && window.ByteSiftPkg) ? window.ByteSiftPkg.LIMITATIONS : (state.audit && state.audit.doc && window.ByteSiftDoc) ? window.ByteSiftDoc.LIMITATIONS : (state.audit && state.audit.gguf && window.ByteSiftGguf) ? window.ByteSiftGguf.LIMITATIONS : (state.audit && state.audit.pe && window.ByteSiftPe) ? window.ByteSiftPe.LIMITATIONS : (state.audit && state.audit.file && window.ByteSiftFormats) ? window.ByteSiftFormats.LIMITATIONS : RISK_LIMITATIONS }; })(),
		mimeType: state.mimeType || '',
		size: state.fileSize,
		fileName: state.fileName,
		format: state.detectedFormat,
		appId: state.appIdentifier,
		version: (state.audit && state.audit.manifest && state.audit.manifest.versionName) || undefined,
		versionCode: (state.audit && state.audit.manifest && state.audit.manifest.versionCode != null) ? state.audit.manifest.versionCode : undefined,
		scannedFiles: state.scannedFiles.length,
		summary: {
			permissions: state.permissions.length,
			highRiskPermissions: state.permissions.filter(p => p.riskLevel === 'High Risk').length,
			activeEndpoints: state.endpoints.filter(e => !e.isNoise).length,
			components: state.components.length,
			secrets: state.secrets.length,
			backendServices: state.backendServices.filter(s => s.detected).length
		},
		permissions: state.permissions.map(p => ({ name: p.name, risk: p.riskLevel, category: p.category })),
		endpoints: state.endpoints.filter(e => !e.isNoise).map(e => ({ value: e.value, type: e.type })),
		components: state.components.map(c => ({ type: c.type, name: c.name })),
		secrets: state.secrets.map(s => ({ confidence: s.confidence, type: s.type, value: redactSecret(s.value), sources: (s.sources || []).slice(0, 3) })),
		backendServices: state.backendServices.filter(s => s.detected).map(s => s.name),
		audit: (typeof buildAuditReport === 'function') ? buildAuditReport() : null
	};
}

// =========================================================================
// EXPORT & CLIPBOARD ACTIONS
// =========================================================================
function downloadJsonReport() {
	const report = {
		tool: 'ByteSift Static Analyzer',
		analyzedAt: new Date().toISOString(),
		fileMetadata: {
			fileName: state.fileName,
			fileSizeBytes: state.fileSize,
			detectedFormat: state.detectedFormat,
			appIdentifier: state.appIdentifier,
			scannedInternalFiles: state.scannedFiles
		},
		summary: {
			totalPermissions: state.permissions.length,
			highRiskPermissions: state.permissions.filter(p => p.riskLevel === 'High Risk').length,
			activeEndpoints: state.endpoints.filter(e => !e.isNoise).length,
			schemaNoiseEndpoints: state.endpoints.filter(e => e.isNoise).length,
			componentsCount: state.components.length,
			secretsCount: state.secrets.length,
			detectedBackendServices: state.backendServices.filter(s => s.detected).map(s => s.name)
		},
		permissions: state.permissions,
		endpoints: state.endpoints,
		components: state.components,
		secrets: state.secrets,
		backendServices: state.backendServices
	};

	const jsonStr = JSON.stringify(report, null, 2);
	const blob = new Blob([jsonStr], { type: 'application/json' });
	const url = URL.createObjectURL(blob);
	const a = document.createElement('a');
	const safeBase = state.fileName.replace(/[^a-zA-Z0-9._-]/g, '_');
	a.href = url;
	a.download = `${safeBase}_bytesift_report.json`;
	document.body.appendChild(a);
	a.click();
	document.body.removeChild(a);
	URL.revokeObjectURL(url);
	showNotification('JSON report downloaded locally.', 'success');
}

function copyAllActiveEndpoints() {
	const list = state.endpoints
		.filter(e => state.showNoise ? true : !e.isNoise)
		.map(e => e.value);

	if (list.length === 0) {
		showNotification('No endpoints available to copy.', 'warning');
		return;
	}
	copyToClipboard(list.join('\n'), `Copied ${list.length} endpoint${list.length === 1 ? '' : 's'} to clipboard.`);
}

function copyToClipboard(text, customMessage) {
	const ta = document.createElement('textarea');
	ta.value = text;
	ta.style.position = 'fixed';
	ta.style.opacity = '0';
	document.body.appendChild(ta);
	ta.select();
	try {
		document.execCommand('copy');
		const preview = text.length > 48 ? text.slice(0, 48) + '...' : text;
		showNotification(customMessage || `Copied: ${preview}`, 'success');
	} catch (_) {
		showNotification('Clipboard copy failed in this browser context.', 'error');
	}
	document.body.removeChild(ta);
}

// =========================================================================
// UTILITIES & NOTIFICATIONS
// =========================================================================
function updateProgress(title, subtitle, percent) {
	document.getElementById('loadingTitle').textContent = title;
	document.getElementById('loadingSubtitle').textContent = subtitle;
	document.getElementById('loadingProgressBar').style.width = `${percent}%`;
}

let toastTimer;
function showNotification(msg, type = 'info') {
	const banner = document.getElementById('notificationBanner');
	const text = document.getElementById('notificationText');
	const icon = document.getElementById('notificationIcon');

	banner.className = 'mb-6 p-4 rounded-xl border flex items-center justify-between transition-all';
	if (type === 'error') {
		banner.classList.add('bg-rose-950/70', 'border-rose-500/40', 'text-rose-200');
		icon.innerHTML = `<svg class="w-5 h-5 text-rose-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 8v4m0 4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z"></path></svg>`;
	} else if (type === 'warning') {
		banner.classList.add('bg-amber-950/70', 'border-amber-500/40', 'text-amber-200');
		icon.innerHTML = `<svg class="w-5 h-5 text-amber-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"></path></svg>`;
	} else {
		banner.classList.add('bg-emerald-950/70', 'border-emerald-500/40', 'text-emerald-200');
		icon.innerHTML = `<svg class="w-5 h-5 text-emerald-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 13l4 4L19 7"></path></svg>`;
	}

	text.textContent = msg;
	banner.classList.remove('hidden');
	clearTimeout(toastTimer);
	if (type === 'success') {
		toastTimer = setTimeout(hideNotification, 3000);
	}
}

function hideNotification() {
	document.getElementById('notificationBanner').classList.add('hidden');
}

function getFileExtension(filename) {
	const parts = filename.toLowerCase().split('.');
	return parts.length > 1 ? parts.pop() : '';
}

function formatBytes(bytes) {
	if (bytes === 0) return '0 B';
	const k = 1024;
	const sizes = ['B', 'KB', 'MB', 'GB'];
	const i = Math.floor(Math.log(bytes) / Math.log(k));
	return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

function escapeHtml(str) {
	return String(str)
		.replace(/&/g, '&amp;')
		.replace(/</g, '&lt;')
		.replace(/>/g, '&gt;')
		.replace(/"/g, '&quot;')
		.replace(/'/g, '&#039;');
}

function escapeJs(str) {
	return String(str)
		.replace(/\\/g, '\\\\')
		.replace(/'/g, "\\'")
		.replace(/"/g, '\\"')
		.replace(/\n/g, '\\n')
		.replace(/\r/g, '\\r');
}