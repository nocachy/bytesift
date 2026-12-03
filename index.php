<?php
//	@vir2alexport
////////////////////////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////BYTESIFT////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////////////////////////
date_default_timezone_set('UTC');

//error_reporting(-1);
//error_reporting(E_ALL);
//error_reporting(E_ALL & ~E_NOTICE);
//error_reporting(E_ERROR | E_WARNING | E_PARSE);
//error_reporting(E_ERROR | E_WARNING | E_PARSE | E_NOTICE);
error_reporting(E_ERROR);
//ini_set('display_errors', 1);

//include_once "clsdb.php";

//	timer start
$startTime = microtime(TRUE);

//$db = new clsdb();


$raw = $_GET['report'] ?? '';
$report = (is_string($raw) && ctype_xdigit($raw) && strlen($raw) >= 32 && strlen($raw) <= 128) ? strtolower($raw) : '';
$canonical = 'https://bytesift.nostrwat.ch/' . $report;

//	Trusted publishers: a report signed by one of these keys is shown first on /<sha256> pages,
//	ahead of newer reports from anyone else. Hex pubkey or npub1…; order = priority.
$trustedAuthors = [
	// 'npub1…',
	// '64-char-hex-pubkey',
];
$trustedAuthors = array_values(array_unique(array_filter(array_map(function ($k) {
	$k = strtolower(trim((string)$k));
	return (preg_match('/^[0-9a-f]{64}$/', $k) || preg_match('/^npub1[02-9ac-hj-np-z]{58}$/', $k)) ? $k : null;
}, $trustedAuthors))));


//	timer end
$endTime = microtime(TRUE);
$totalTime = $endTime - $startTime;
//echo '<br>Load time: '. number_format($totalTime, 4) .' seconds';

function asset($path){
    return $path .'?v='. (@filemtime($path) ?: 0);
}
?>
<!DOCTYPE html>
<html lang="en" class="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ByteSift — Instant File Hash Lookup & Threat Analysis Reports</title>
	<meta name="description" content="Look up cryptographic file hashes (SHA-256, MD5, SHA-1) on ByteSift to inspect detailed security, metadata, and threat intelligence reports instantly.">
	<link rel="canonical" href="<?= htmlspecialchars($canonical, ENT_QUOTES, 'UTF-8') ?>">
	<meta property="og:type" content="website">
	<meta property="og:site_name" content="ByteSift">
	<meta property="og:title" content="ByteSift — Instant File Hash Lookup & Threat Analysis Reports">
	<meta property="og:description" content="Look up cryptographic file hashes (SHA-256, MD5, SHA-1) on ByteSift to inspect detailed security, metadata, and threat intelligence reports instantly.">
	<meta property="og:url" content="<?= htmlspecialchars($canonical, ENT_QUOTES, 'UTF-8') ?>">
    <!-- Tailwind CSS -->
    <script src="https://cdn.tailwindcss.com"></script>
    <!-- JSZip from CDN -->
    <script src="https://cdnjs.cloudflare.com/ajax/libs/jszip/3.10.1/jszip.min.js"></script>
    <!-- Fonts: Inter & JetBrains Mono -->
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
    <script>
        tailwind.config = {
            darkMode: 'class',
            theme: {
                extend: {
                    fontFamily: {
                        sans: ['Inter', 'sans-serif'],
                        mono: ['JetBrains Mono', 'monospace'],
                    },
                }
            }
        }
    </script>
    <link rel="shortcut icon" href="<?php echo asset('images/logo/1/logo_24.webp');?>" type="image/webp">
	<link rel="stylesheet" id="styless" href="<?php echo asset('css/styles.css');?>">
</head>
<body class="bg-slate-950 text-slate-200 min-h-screen flex flex-col font-sans antialiased selection:bg-cyan-500/30 selection:text-cyan-200">

    <!-- Top Navigation Bar -->
    <header class="border-b border-slate-800/90 bg-slate-900/75 backdrop-blur-md sticky top-0 z-30">
        <div class="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between gap-4">
            <div class="flex items-center space-x-3">
                <div class="w-9 h-9 rounded-xl bg-gradient-to-br from-cyan-500/20 to-emerald-500/20 border border-cyan-500/40 flex items-center justify-center text-cyan-400 shadow-inner">
                    <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M10 20l4-16m4 4l4 4-4 4M6 16l-4-4 4-4"></path>
                    </svg>
                </div>
                <div>
                    <div class="flex items-center space-x-2">
                        <h1 class="text-lg font-bold tracking-tight text-white">ByteSift</h1>
                        <span class="hidden sm:inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-medium bg-emerald-500/10 text-emerald-400 border border-emerald-500/25">
                            <span class="w-1.5 h-1.5 rounded-full bg-emerald-400 mr-1.5 animate-pulse"></span>
                            100% Local / Offline Processing
                        </span>
                    </div>
                    <p class="text-xs text-slate-400 hidden sm:block">Zero-Upload Mobile Package & Extension Static Inspector</p>
                </div>
            </div>

            <div class="flex items-center space-x-3">
                <span class="sm:hidden inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-medium bg-emerald-500/10 text-emerald-400 border border-emerald-500/25">
                    Offline
                </span>
                <button id="resetBtn" class="hidden px-3 py-1.5 text-xs font-medium rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors flex items-center space-x-1.5">
                    <svg class="w-4 h-4 text-cyan-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15"></path>
                    </svg>
                    <span>Analyze New File</span>
                </button>
            </div>
        </div>
    </header>

    <!-- Main Content -->
    <main class="flex-grow max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-8">

        <!-- Non-blocking Notification Banner -->
        <div id="notificationBanner" class="hidden mb-6 p-4 rounded-xl border flex items-center justify-between transition-all">
            <div class="flex items-center space-x-3">
                <span id="notificationIcon" class="shrink-0"></span>
                <p id="notificationText" class="text-sm font-medium"></p>
            </div>
            <button onclick="hideNotification()" class="text-slate-400 hover:text-white p-1">
                <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"></path></svg>
            </button>
        </div>

        <!-- Drag & Drop Upload Zone -->
        <div id="dropZoneContainer" class="max-w-3xl mx-auto mt-4">
            <div id="dropZone" class="relative group cursor-pointer rounded-2xl border-2 border-dashed border-slate-700/90 hover:border-cyan-500/70 bg-slate-900/40 hover:bg-slate-900/80 p-10 sm:p-14 text-center transition-all duration-200 shadow-xl">
                <input type="file" id="fileInput" accept=".apk,.xapk,.apks,.aab,.ipa,.crx,.xpi,.zip,.xml,.dex,.tgz,.gz,.tar,.whl,.docx,.docm,.dotm,.xlsx,.xlsm,.xlsb,.pptx,.pptm,.doc,.xls,.ppt,.dotx,.xltx,.xltm,.xlam,.potx,.potm,.ppsx,.ppsm,.dot,.xlt,.pot,.pps,.gguf,.exe,.dll,.sys,.scr,.ocx,.cpl,.msi,.pdf,.rtf,.crate,.gem,.jar,.war,.ear,.nupkg,.snupkg,.docker,.oci,.safetensors,.onnx,.pt,.pth,.ckpt,.pkl,.bin,.img,.fw,.csv,.tsv,.json,.jsonl,.ndjson,.parquet,.sqlite,.sqlite3,.db,.pem,.crt,.cer,.der,.key,.pfx,.p12,.sig,.asc,.7z,.rar,.tar,.torrent" class="hidden" />

                <div class="w-16 h-16 mx-auto mb-5 rounded-2xl bg-slate-800/90 group-hover:bg-cyan-500/10 border border-slate-700 group-hover:border-cyan-500/40 flex items-center justify-center text-slate-400 group-hover:text-cyan-400 transition-colors">
                    <svg class="w-8 h-8" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5" d="M7 16a4 4 0 01-.88-7.903A5 5 0 1115.9 6L16 6a5 5 0 011 9.9M15 13l-3-3m0 0l-3 3m3-3v12"></path>
                    </svg>
                </div>

                <h2 class="text-xl sm:text-2xl font-semibold text-white mb-2">Drop Package or Binary Artifact Here</h2>
                <p class="text-sm text-slate-400 max-w-lg mx-auto mb-6">
                    All unpacking, binary XML decoding, and bytecode string scanning occur locally in your browser's memory.
                </p>

                <div class="inline-flex items-center space-x-2 px-5 py-2.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white text-sm font-medium shadow-lg shadow-cyan-950/50 transition-colors">
                    <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-8l-4-4m0 0L8 8m4-4v12"></path></svg>
                    <span>Select File to Inspect</span>
                </div>

                <!-- Supported Formats Grid -->
                <div class="mt-8 pt-6 border-t border-slate-800/80 flex flex-wrap justify-center gap-2">
                    <span class="px-2.5 py-1 rounded-md text-xs font-mono bg-slate-950/80 text-emerald-400 border border-slate-800"><span class="text-slate-500">Mobile</span> .apk .aab .apks .xapk .ipa</span>
                    <span class="px-2.5 py-1 rounded-md text-xs font-mono bg-slate-950/80 text-amber-400 border border-slate-800"><span class="text-slate-500">Extensions</span> .crx .xpi</span>
                    <span class="px-2.5 py-1 rounded-md text-xs font-mono bg-slate-950/80 text-sky-400 border border-slate-800"><span class="text-slate-500">Desktop</span> .exe .dll .msi .sys</span>
                    <span class="px-2.5 py-1 rounded-md text-xs font-mono bg-slate-950/80 text-amber-400 border border-slate-800"><span class="text-slate-500">Documents</span> .pdf .docx .xlsx .pptx .rtf</span>
                    <span class="px-2.5 py-1 rounded-md text-xs font-mono bg-slate-950/80 text-rose-400 border border-slate-800"><span class="text-slate-500">Packages</span> .tgz .whl .crate .gem .jar .war .nupkg</span>
                    <span class="px-2.5 py-1 rounded-md text-xs font-mono bg-slate-950/80 text-cyan-400 border border-slate-800"><span class="text-slate-500">Containers</span> .docker .oci</span>
                    <span class="px-2.5 py-1 rounded-md text-xs font-mono bg-slate-950/80 text-fuchsia-400 border border-slate-800"><span class="text-slate-500">AI</span> .gguf .safetensors .onnx</span>
                    <span class="px-2.5 py-1 rounded-md text-xs font-mono bg-slate-950/80 text-orange-400 border border-slate-800"><span class="text-slate-500">Firmware</span> .bin .img .fw</span>
                    <span class="px-2.5 py-1 rounded-md text-xs font-mono bg-slate-950/80 text-teal-400 border border-slate-800"><span class="text-slate-500">Data</span> .csv .json .jsonl .parquet .sqlite</span>
                    <span class="px-2.5 py-1 rounded-md text-xs font-mono bg-slate-950/80 text-red-400 border border-slate-800"><span class="text-slate-500">Security</span> .pem .crt .pfx .sig</span>
                    <span class="px-2.5 py-1 rounded-md text-xs font-mono bg-slate-950/80 text-slate-400 border border-slate-800"><span class="text-slate-500">Archives</span> .zip .tar .gz .7z .rar</span>
                    <span class="px-2.5 py-1 rounded-md text-xs font-mono bg-slate-950/80 text-lime-400 border border-slate-800"><span class="text-slate-500">Torrent</span> .torrent</span>
                    <span class="px-2.5 py-1 rounded-md text-xs font-mono bg-slate-950/80 text-purple-400 border border-slate-800">AndroidManifest.xml</span>
                    <span class="px-2.5 py-1 rounded-md text-xs font-mono bg-slate-950/80 text-purple-400 border border-slate-800">classes.dex</span>
                </div>
            </div>

            <!-- Capabilities Cards -->
            <div class="grid grid-cols-1 md:grid-cols-3 gap-4 mt-8 text-xs text-slate-400">
                <div class="p-4 rounded-xl bg-slate-900/50 border border-slate-800/80">
                    <div class="font-semibold text-slate-200 mb-1 flex items-center space-x-1.5">
                        <span class="w-2 h-2 rounded-full bg-emerald-400"></span>
                        <span>Android & Split Bundles</span>
                    </div>
                    Parses binary UTF-8/UTF-16LE AXML string pools, split APKs, and App Bundles for permissions and components.
                </div>
                <div class="p-4 rounded-xl bg-slate-900/50 border border-slate-800/80">
                    <div class="font-semibold text-slate-200 mb-1 flex items-center space-x-1.5">
                        <span class="w-2 h-2 rounded-full bg-sky-400"></span>
                        <span>iOS & Extension Audits</span>
                    </div>
                    Extracts <code class="text-sky-300">NS*UsageDescription</code> privacy keys, Mach-O binary strings, and <code class="text-amber-300">manifest.json</code> rules.
                </div>
                <div class="p-4 rounded-xl bg-slate-900/50 border border-slate-800/80">
                    <div class="font-semibold text-slate-200 mb-1 flex items-center space-x-1.5">
                        <span class="w-2 h-2 rounded-full bg-cyan-400"></span>
                        <span>Chunked Endpoint Extraction</span>
                    </div>
                    Non-blocking binary scanner detects <code class="text-cyan-300">http(s)://</code>, <code class="text-cyan-300">ws(s)://</code>, and IPv4 endpoints with noise filtering.
                </div>
            </div>
        </div>

        <!-- Chunked Processing Progress State -->
        <div id="loadingState" class="hidden max-w-lg mx-auto mt-16 p-8 rounded-2xl bg-slate-900 border border-slate-800 text-center shadow-2xl">
            <div class="inline-block w-12 h-12 border-4 border-slate-700 border-t-cyan-400 rounded-full animate-spin mb-4"></div>
            <h3 id="loadingTitle" class="text-lg font-semibold text-white">Initializing Analyzer...</h3>
            <p id="loadingSubtitle" class="text-sm text-slate-400 mt-1 mb-5">Reading file buffer into memory</p>
            <div class="w-full bg-slate-800 rounded-full h-2 overflow-hidden">
                <div id="loadingProgressBar" class="bg-gradient-to-r from-cyan-500 to-emerald-400 h-2 rounded-full transition-all duration-150" style="width: 10%"></div>
            </div>
        </div>

        <!-- Analysis Results Dashboard -->
        <div id="resultsDashboard" class="hidden space-y-6">

            <!-- Published (Nostr) report details -->
            <div id="nostrReportMeta" class="hidden bg-slate-900 border border-purple-500/30 rounded-2xl p-5 shadow-lg space-y-1.5"></div>

            <!-- File Summary Card -->
            <div class="bg-slate-900 border border-slate-800 rounded-2xl p-5 sm:p-6 shadow-lg">
                <div class="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-5 border-b border-slate-800/80">
                    <div class="space-y-1 min-w-0">
                        <div class="flex flex-wrap items-center gap-2">
                            <span id="summaryFormatBadge" class="px-2.5 py-0.5 text-xs font-mono font-semibold rounded-md bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
                                APK
                            </span>
                            <span id="summarySizeBadge" class="px-2.5 py-0.5 text-xs font-mono rounded-md bg-slate-800 text-slate-300">
                                0 MB
                            </span>
                            <span id="summaryInternalFilesBadge" class="px-2.5 py-0.5 text-xs font-mono rounded-md bg-slate-800/70 text-slate-400">
                                0 files scanned
                            </span>
                        </div>
                        <h2 id="summaryFileName" class="text-xl sm:text-2xl font-bold text-white truncate pt-1" title="">package.apk</h2>
                        <p id="summaryAppId" class="text-sm font-mono text-emerald-400 truncate">com.example.package</p>
                    </div>

                    <!-- Export & Copy Action Buttons -->
                    <div class="flex flex-wrap items-center gap-2.5 shrink-0">
                        <button id="copyEndpointsBtn" class="px-3.5 py-2 text-xs font-medium rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors flex items-center space-x-1.5">
                            <svg class="w-4 h-4 text-sky-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z"></path></svg>
                            <span>Copy Endpoints</span>
                        </button>
                        <button id="downloadJsonBtn" class="px-4 py-2 text-xs font-semibold rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white shadow-md shadow-cyan-950/50 transition-colors flex items-center space-x-1.5">
                            <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4"></path></svg>
                            <span>Download JSON Report</span>
                        </button>
                        <button id="publishNostrBtn" type="button" class="px-4 py-2 text-xs font-semibold rounded-xl bg-purple-600 hover:bg-purple-500 text-white shadow-md shadow-purple-950/50 transition-colors flex items-center space-x-1.5">
                            <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 19l9 2-9-18-9 18 9-2zm0 0v-8"></path></svg>
                            <span id="publishNostrLabel">Publish to Nostr</span>
                        </button>
                    </div>
                </div>

                <!-- Quick Metric Counters -->
                <div class="grid grid-cols-2 sm:grid-cols-4 gap-4 pt-5">
                    <div class="p-3.5 rounded-xl bg-slate-950/60 border border-slate-800/80">
                        <div class="text-xs text-slate-400 font-medium">Permissions & Privacy</div>
                        <div class="mt-1 flex items-baseline space-x-2">
                            <span id="statPermissionsCount" class="text-2xl font-bold text-white">0</span>
                            <span id="statHighRiskCount" class="text-xs font-medium text-rose-400">0 high-risk</span>
                        </div>
                    </div>
                    <div class="p-3.5 rounded-xl bg-slate-950/60 border border-slate-800/80">
                        <div class="text-xs text-slate-400 font-medium">Active Endpoints & IPs</div>
                        <div class="mt-1 flex items-baseline space-x-2">
                            <span id="statEndpointsCount" class="text-2xl font-bold text-sky-400">0</span>
                            <span id="statNoiseCount" class="text-xs text-slate-500">0 schema/noise</span>
                        </div>
                    </div>
                    <div class="p-3.5 rounded-xl bg-slate-950/60 border border-slate-800/80">
                        <div class="text-xs text-slate-400 font-medium">Components & Metadata</div>
                        <div class="mt-1 flex items-baseline space-x-2">
                            <span id="statComponentsCount" class="text-2xl font-bold text-amber-400">0</span>
                            <span class="text-xs text-slate-500">entries</span>
                        </div>
                    </div>
                    <div class="p-3.5 rounded-xl bg-slate-950/60 border border-slate-800/80">
                        <div class="text-xs text-slate-400 font-medium">Secrets & Services</div>
                        <div class="mt-1 flex items-baseline space-x-2">
                            <span id="statSecretsCount" class="text-2xl font-bold text-rose-400">0</span>
                            <span id="statServicesCount" class="text-xs text-slate-500">0 services</span>
                        </div>
                    </div>
                </div>
            </div>

            <!-- Nostr publish status -->
            <div id="nostrPublishPanel" class="hidden bg-slate-900 border border-purple-500/30 rounded-2xl p-5 shadow-lg space-y-3">
                <div class="flex items-center justify-between gap-3">
                    <p id="nostrStatus" class="text-sm font-medium text-slate-200"></p>
                    <button id="nostrCancelBtn" type="button" class="hidden px-3 py-1 text-xs rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200">Cancel</button>
                </div>
                <div id="nostrRelayList" class="divide-y divide-slate-800/60"></div>
                <div id="nostrLinks" class="hidden space-y-2 pt-2 border-t border-slate-800/80"></div>
            </div>

            <!-- Navigation Tabs -->
            <div class="border-b border-slate-800 flex items-center justify-between gap-2 overflow-x-auto">
                <div class="flex gap-1 sm:gap-2">
                    <button data-tab="permissions" class="tab-btn shrink-0 px-4 py-3 text-sm font-medium border-b-2 border-cyan-400 text-cyan-400 flex items-center space-x-2 transition-colors">
                        <span>Permissions & Privacy</span>
                        <span id="badge-permissions" class="px-2 py-0.5 text-xs rounded-full bg-cyan-500/20 text-cyan-300">0</span>
                    </button>
                    <button data-tab="endpoints" class="tab-btn shrink-0 px-4 py-3 text-sm font-medium border-b-2 border-transparent text-slate-400 hover:text-slate-200 flex items-center space-x-2 transition-colors">
                        <span>Network Endpoints & IPs</span>
                        <span id="badge-endpoints" class="px-2 py-0.5 text-xs rounded-full bg-slate-800 text-slate-300">0</span>
                    </button>
                    <button data-tab="components" class="tab-btn shrink-0 px-4 py-3 text-sm font-medium border-b-2 border-transparent text-slate-400 hover:text-slate-200 flex items-center space-x-2 transition-colors">
                        <span>App Components & Metadata</span>
                        <span id="badge-components" class="px-2 py-0.5 text-xs rounded-full bg-slate-800 text-slate-300">0</span>
                    </button>
                    <button data-tab="secrets" class="tab-btn shrink-0 px-4 py-3 text-sm font-medium border-b-2 border-transparent text-slate-400 hover:text-slate-200 flex items-center space-x-2 transition-colors">
                        <span>Secrets & Credentials</span>
                        <span id="badge-secrets" class="px-2 py-0.5 text-xs rounded-full bg-slate-800 text-slate-300">0</span>
                    </button>
                    <button data-tab="audit" class="tab-btn shrink-0 px-4 py-3 text-sm font-medium border-b-2 border-transparent text-slate-400 hover:text-slate-200 flex items-center space-x-2 transition-colors">
                        <span>Security Audit</span>
                        <span id="badge-audit" class="px-2 py-0.5 text-xs rounded-full bg-cyan-500/20 text-cyan-300">0</span>
                    </button>
                    <button data-tab="diff" class="tab-btn shrink-0 px-4 py-3 text-sm font-medium border-b-2 border-transparent text-slate-400 hover:text-slate-200 flex items-center space-x-2 transition-colors">
                        <span>Compare</span>
                        <span id="badge-diff" class="px-2 py-0.5 text-xs rounded-full bg-cyan-500/20 text-cyan-300">0</span>
                    </button>
                    <button id="devStringsTabBtn" data-tab="strings" class="tab-btn hidden shrink-0 px-4 py-3 text-sm font-medium border-b-2 border-transparent text-slate-400 hover:text-slate-200 flex items-center space-x-2 transition-colors">
                        <span>Raw Strings (Dev)</span>
                        <span id="badge-strings" class="px-2 py-0.5 text-xs rounded-full bg-slate-800 text-slate-300">0</span>
                    </button>
                </div>

                <!-- Developer / Advanced Mode Toggle -->
                <label class="shrink-0 inline-flex items-center space-x-2 text-xs text-slate-400 hover:text-slate-200 cursor-pointer select-none px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 ml-2" title="Reveal filtered interesting strings for reverse engineering">
                    <input type="checkbox" id="developerModeCheckbox" class="rounded bg-slate-800 border-slate-600 text-cyan-500 focus:ring-cyan-500">
                    <span>Developer / Advanced</span>
                </label>
            </div>

            <!-- Filter & Contextual Controls Bar -->
            <div class="flex flex-col md:flex-row md:items-center justify-between gap-3 bg-slate-900/70 p-4 rounded-xl border border-slate-800">
                <div class="relative flex-grow max-w-lg">
                    <div class="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-400">
                        <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z"></path></svg>
                    </div>
                    <input type="text" id="searchInput" placeholder="Search current view..." class="w-full pl-10 pr-4 py-2 bg-slate-950 border border-slate-700 rounded-lg text-sm text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500">
                </div>

                <!-- Tab-Specific Extra Filters -->
                <div class="flex flex-wrap items-center gap-3">
                    <!-- High-risk toggle for Permissions tab -->
                    <label id="filterHighRiskContainer" class="inline-flex items-center space-x-2 text-xs text-slate-300 cursor-pointer select-none bg-slate-950 px-3 py-2 rounded-lg border border-slate-800">
                        <input type="checkbox" id="onlyHighRiskCheckbox" class="rounded bg-slate-800 border-slate-600 text-cyan-500 focus:ring-cyan-500">
                        <span>High-Risk & Sensitive Only</span>
                    </label>

                    <!-- Schema/Noise toggle for Endpoints tab -->
                    <label id="filterNoiseContainer" class="hidden inline-flex items-center space-x-2 text-xs text-slate-300 cursor-pointer select-none bg-slate-950 px-3 py-2 rounded-lg border border-slate-800">
                        <input type="checkbox" id="showNoiseCheckbox" class="rounded bg-slate-800 border-slate-600 text-cyan-500 focus:ring-cyan-500">
                        <span>Include XML Schemas / ASN.1 OIDs</span>
                    </label>

                    <!-- Min length filter for Raw String Inspector -->
                    <div id="filterMinLenContainer" class="hidden inline-flex items-center space-x-2 text-xs text-slate-300 bg-slate-950 px-3 py-1.5 rounded-lg border border-slate-800">
                        <label for="minStringLenInput">Min Length:</label>
                        <input type="number" id="minStringLenInput" value="6" min="3" max="200" class="w-16 px-2 py-0.5 bg-slate-900 border border-slate-700 rounded text-white font-mono text-xs focus:outline-none focus:border-cyan-500">
                    </div>

                    <!-- Confidence filter for Secrets & Credentials tab -->
                    <select id="secretConfidenceSelect" class="hidden bg-slate-950 border border-slate-800 text-xs text-slate-200 rounded-lg px-3 py-2 focus:outline-none focus:border-cyan-500">
                        <option value="ALL">All Confidence Levels</option>
                        <option value="High">High Confidence Only</option>
                        <option value="Medium">Medium Confidence Only</option>
                        <option value="Low">Low Confidence Only</option>
                    </select>

                    <span id="visibleCountLabel" class="text-xs font-mono text-slate-400">0 results</span>
                </div>
            </div>

            <!-- TAB 1: Permissions & Privacy -->
            <div id="panel-permissions" class="tab-panel bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow">
                <div class="overflow-x-auto max-h-[580px]">
                    <table class="w-full text-left border-collapse">
                        <thead class="bg-slate-950/90 sticky top-0 z-10 border-b border-slate-800 text-xs font-semibold uppercase tracking-wider text-slate-400">
                            <tr>
                                <th class="py-3.5 px-4 w-14">#</th>
                                <th class="py-3.5 px-4">Permission / Privacy Key</th>
                                <th class="py-3.5 px-4 w-48">Risk & Category</th>
                                <th class="py-3.5 px-4">Description / Context</th>
                                <th class="py-3.5 px-4 w-20 text-right">Copy</th>
                            </tr>
                        </thead>
                        <tbody id="tbody-permissions" class="divide-y divide-slate-800/60 text-sm"></tbody>
                    </table>
                </div>
            </div>

            <!-- TAB 2: Network Endpoints & IPs -->
            <div id="panel-endpoints" class="tab-panel hidden bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow">
                <div class="overflow-x-auto max-h-[580px]">
                    <table class="w-full text-left border-collapse">
                        <thead class="bg-slate-950/90 sticky top-0 z-10 border-b border-slate-800 text-xs font-semibold uppercase tracking-wider text-slate-400">
                            <tr>
                                <th class="py-3.5 px-4 w-14">#</th>
                                <th class="py-3.5 px-4 w-28">Type</th>
                                <th class="py-3.5 px-4">Extracted Endpoint / IPv4</th>
                                <th class="py-3.5 px-4 w-48">Source File(s)</th>
                                <th class="py-3.5 px-4 w-20 text-right">Copy</th>
                            </tr>
                        </thead>
                        <tbody id="tbody-endpoints" class="divide-y divide-slate-800/60 text-sm"></tbody>
                    </table>
                </div>
            </div>

            <!-- TAB 3: App Components & Metadata -->
            <div id="panel-components" class="tab-panel hidden bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow">
                <div class="overflow-x-auto max-h-[580px]">
                    <table class="w-full text-left border-collapse">
                        <thead class="bg-slate-950/90 sticky top-0 z-10 border-b border-slate-800 text-xs font-semibold uppercase tracking-wider text-slate-400">
                            <tr>
                                <th class="py-3.5 px-4 w-14">#</th>
                                <th class="py-3.5 px-4 w-44">Category / Type</th>
                                <th class="py-3.5 px-4">Identifier / Value</th>
                                <th class="py-3.5 px-4 w-44">Source</th>
                                <th class="py-3.5 px-4 w-20 text-right">Copy</th>
                            </tr>
                        </thead>
                        <tbody id="tbody-components" class="divide-y divide-slate-800/60 text-sm"></tbody>
                    </table>
                </div>
            </div>

            <!-- TAB 4: Secrets, Credentials & Backend Services -->
            <div id="panel-secrets" class="tab-panel hidden space-y-6">
                <!-- Backend Services Detection Card -->
                <div class="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow">
                    <div class="flex items-center justify-between mb-3">
                        <div>
                            <h3 class="text-sm font-semibold text-white uppercase tracking-wider">Backend Services</h3>
                            <p class="text-xs text-slate-400">Detected SDKs, analytics, crash reporting, and cloud backends</p>
                        </div>
                        <span id="servicesSummaryBadge" class="text-xs font-mono text-slate-400">0 detected</span>
                    </div>
                    <div id="backendServicesGrid" class="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-5 gap-2.5"></div>
                </div>

                <!-- Secrets & Credentials Table -->
                <div class="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow">
                    <div class="overflow-x-auto max-h-[520px]">
                        <table class="w-full text-left border-collapse">
                            <thead class="bg-slate-950/90 sticky top-0 z-10 border-b border-slate-800 text-xs font-semibold uppercase tracking-wider text-slate-400">
                                <tr>
                                    <th class="py-3.5 px-4 w-14">#</th>
                                    <th class="py-3.5 px-4 w-36">Confidence</th>
                                    <th class="py-3.5 px-4 w-48">Type</th>
                                    <th class="py-3.5 px-4">Value / Context</th>
                                    <th class="py-3.5 px-4 w-44">Source</th>
                                    <th class="py-3.5 px-4 w-20 text-right">Copy</th>
                                </tr>
                            </thead>
                            <tbody id="tbody-secrets" class="divide-y divide-slate-800/60 text-sm"></tbody>
                        </table>
                    </div>
                </div>
            </div>

            <!-- TAB 5 (Developer Mode): Filtered Interesting Strings Inspector -->
            <!-- TAB: Security Audit -->
            <div id="panel-audit" class="tab-panel hidden space-y-6"></div>

            <!-- TAB: Compare versions -->
            <div id="panel-diff" class="tab-panel hidden space-y-6"></div>

            <div id="panel-strings" class="tab-panel hidden bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow">
                <div class="overflow-x-auto max-h-[580px]">
                    <table class="w-full text-left border-collapse">
                        <thead class="bg-slate-950/90 sticky top-0 z-10 border-b border-slate-800 text-xs font-semibold uppercase tracking-wider text-slate-400">
                            <tr>
                                <th class="py-3.5 px-4 w-20">Index</th>
                                <th class="py-3.5 px-4">Interesting String</th>
                                <th class="py-3.5 px-4 w-40">Source</th>
                                <th class="py-3.5 px-4 w-20 text-right">Copy</th>
                            </tr>
                        </thead>
                        <tbody id="tbody-strings" class="divide-y divide-slate-800/60 text-sm"></tbody>
                    </table>
                </div>
            </div>

        </div>
    </main>

    <!-- Footer -->
    <footer class="border-t border-slate-800/80 py-4 text-center text-xs text-slate-500">
        ByteSift Static Analyzer — Client-side parsing via HTML5 FileReader, TypedArrays, and JSZip. Zero network transmission.
    </footer>

    <script src="<?php echo asset('js/js.js');?>"></script>
    <script src="<?php echo asset('js/audit.js');?>"></script>
    <script src="<?php echo asset('js/pkg.js');?>"></script>
    <script src="<?php echo asset('js/docs.js');?>"></script>
    <script src="<?php echo asset('js/gguf.js');?>"></script>
    <script src="<?php echo asset('js/pe.js');?>"></script>
    <script src="<?php echo asset('js/fmt-core.js');?>"></script>
    <script src="<?php echo asset('js/fmt-docs.js');?>"></script>
    <script src="<?php echo asset('js/fmt-pkgs.js');?>"></script>
    <script src="<?php echo asset('js/fmt-ai.js');?>"></script>
    <script src="<?php echo asset('js/publish.js');?>"></script>
    <script>
        window.BYTESIFT_REPORT = <?= json_encode($report) ?>;
        window.BYTESIFT_TRUSTED_AUTHORS = <?= json_encode($trustedAuthors, JSON_HEX_TAG | JSON_HEX_AMP) ?>;
    </script>
    <script src="<?php echo asset('js/view.js');?>"></script>
    <script src="<?php echo asset('js/diff.js');?>"></script>
</body>
</html>