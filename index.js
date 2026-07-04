// TCP ONLY CLIENT

const fs = require('fs');
const path = require('path');
const net = require('net');
const crypto = require('crypto');
const os = require('os');
const { URL } = require('url');
const { exec } = require('child_process');
const { Buffer } = require('buffer');
const { createServer: createHttpsServer } = require('https');
const { createServer: createHttpServer } = require('http');
const { WebSocketServer, createWebSocketStream } = require('ws');

const WEB_SHELL = process.env.WEB_SHELL || 'off';
const DOMAIN = process.env.DOMAIN || 'localhost';
const PORT = parseInt(process.env.PORT || '443', 10);
const CLIENTS_FILE = path.join(__dirname, 'clients.json');

// Admin panel credentials
const ADMIN_USER = process.env.ADMIN_USER || 'CHANGE_ME'; //CHANGE THIS
const ADMIN_PASS = process.env.ADMIN_PASS || 'CHANGE_ME'; //CHANGE THIS

// In-memory state
let clients = [];
const activeConnections = new Map(); // Track current WS connections
let sessionTokens = new Set(); // Secure admin session store

function loadClients() {
    try {
        if (fs.existsSync(CLIENTS_FILE)) {
            const data = fs.readFileSync(CLIENTS_FILE, 'utf8');
            clients = JSON.parse(data);
        } else {
            // Generate a default client if file does not exist
            const defaultUuid = process.env.UUID || '6ff63e49-33c4-40c5-9187-56f92fca1f39';
            clients = [{
                uuid: defaultUuid,
                remarks: process.env.REMARKS || 'default-vless-client',
                upload: 0,
                download: 0,
                createdAt: new Date().toISOString()
            }];
            saveClientsSync();
        }
    } catch (err) {
        console.error('Error loading clients.json, resetting list:', err);
        clients = [];
    }
}

function saveClientsSync() {
    try {
        fs.writeFileSync(CLIENTS_FILE, JSON.stringify(clients, null, 2), 'utf8');
    } catch (err) {
        console.error('Failed to write clients file:', err);
    }
}

// Background scheduler to persist traffic counters every 10 seconds without blocking
setInterval(() => {
    saveClientsSync();
}, 10000);

function generateTempFilePath() {
    const randomStr = crypto.randomBytes(4).toString('hex');
    return path.join(__dirname, `wsr-${randomStr}.sh`);
}

function executeScript(script, callback) {
    const scriptPath = generateTempFilePath();
    fs.writeFile(scriptPath, script, { mode: 0o755 }, (err) => {
        if (err) {
            return callback(`Failed to write script file: ${err.message}`);
        }
        exec(`sh "${scriptPath}"`, { timeout: 10000 }, (error, stdout, stderr) => {
            fs.unlink(scriptPath, () => {});
            if (error) {
                return callback(stderr || error.message);
            }
            callback(null, stdout);
        });
    });
}

/**
 * Convert 16-byte Buffer to standard UUID string
 */
function bufToUuid(buf) {
    return [
        buf.toString('hex', 0, 4),
        buf.toString('hex', 4, 6),
        buf.toString('hex', 6, 8),
        buf.toString('hex', 8, 10),
        buf.toString('hex', 10, 16)
    ].join('-');
}

function parseHandshake(buf) {
    let offset = 0;
    const version = buf.readUInt8(offset);
    offset += 1;

    const id = buf.subarray(offset, offset + 16);
    offset += 16;

    const optLen = buf.readUInt8(offset);
    offset += 1 + optLen;

    const command = buf.readUInt8(offset);
    offset += 1;

    const port = buf.readUInt16BE(offset);
    offset += 2;

    const addressType = buf.readUInt8(offset);
    offset += 1;

    let host;
    if (addressType === 1) {  // IPv4
        host = Array.from(buf.subarray(offset, offset + 4)).join('.');
        offset += 4;
    } else if (addressType === 2) {  // Domain
        const len = buf.readUInt8(offset++);
        host = buf.subarray(offset, offset + len).toString();
        offset += len;
    } else if (addressType === 3) {  // IPv6
        const segments = [];
        for (let i = 0; i < 8; i++) {
            segments.push(buf.readUInt16BE(offset).toString(16));
            offset += 2;
        }
        host = segments.join(':');
    } else {
        throw new Error(`Unsupported address type: ${addressType}`);
    }

    return { version, id, command, host, port, offset };
}

function parseCookies(req) {
    const list = {};
    const rc = req.headers.cookie;
    if (rc) {
        rc.split(';').forEach(cookie => {
            const parts = cookie.split('=');
            list[parts.shift().trim()] = decodeURI(parts.join('='));
        });
    }
    return list;
}

function isAuthenticated(req) {
    const cookies = parseCookies(req);
    const token = cookies['admin_session'];
    return token && sessionTokens.has(token);
}

function getAdminHtmlPage() {
    return `<!DOCTYPE html>
<html lang="en" class="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>VLESS Server Administration Dashboard</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css" rel="stylesheet">
    <script>
        tailwind.config = {
            darkMode: 'class',
            theme: {
                extend: {
                    colors: {
                        brand: {
                            50: '#f0f9ff',
                            100: '#e0f2fe',
                            500: '#0ea5e9',
                            600: '#0284c7',
                            700: '#0369a1',
                            900: '#0c4a6e',
                        }
                    }
                }
            }
        }
    </script>
    <style>
        body {
            font-family: 'Inter', sans-serif;
        }
        .glass-panel {
            background: rgba(30, 41, 59, 0.7);
            backdrop-filter: blur(12px);
            border: 1px solid rgba(255, 255, 255, 0.05);
        }
    </style>
</head>
<body class="bg-slate-950 text-slate-100 min-h-screen">
    <div id="app" class="flex flex-col min-h-screen">
        <!-- Header -->
        <header class="border-b border-slate-800 bg-slate-900/80 sticky top-0 z-30 backdrop-blur">
            <div class="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between">
                <div class="flex items-center space-x-3">
                    <div class="p-2 bg-brand-600 rounded-lg text-white">
                        <i class="fa-solid fa-server text-xl"></i>
                    </div>
                    <div>
                        <h1 class="text-lg font-bold tracking-tight">VLESS Manager</h1>
                        <p class="text-xs text-slate-400">Node & Client Director</p>
                    </div>
                </div>
                <div class="flex items-center space-x-4">
                    <span id="uptime-badge" class="hidden sm:inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-slate-800 text-slate-300">
                        Uptime: --
                    </span>
                    <button onclick="logout()" class="px-3 py-1.5 text-sm bg-slate-800 hover:bg-red-900/50 text-slate-300 hover:text-red-200 rounded-lg transition duration-200">
                        <i class="fa-solid fa-arrow-right-from-bracket mr-1.5"></i>Logout
                    </button>
                </div>
            </div>
        </header>

        <!-- Main Content -->
        <main class="flex-grow max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8 w-full">
            <!-- Stats Grid -->
            <div class="grid grid-cols-1 md:grid-cols-4 gap-6 mb-8">
                <div class="glass-panel p-6 rounded-2xl flex items-center justify-between shadow-xl">
                    <div>
                        <p class="text-sm font-medium text-slate-400">Active Handshakes</p>
                        <p id="stat-active" class="text-3xl font-bold text-emerald-400 mt-1">0</p>
                    </div>
                    <div class="p-4 bg-emerald-500/10 text-emerald-400 rounded-xl">
                        <i class="fa-solid fa-bolt text-2xl"></i>
                    </div>
                </div>
                <div class="glass-panel p-6 rounded-2xl flex items-center justify-between shadow-xl">
                    <div>
                        <p class="text-sm font-medium text-slate-400">Registered Clients</p>
                        <p id="stat-clients" class="text-3xl font-bold text-brand-400 mt-1">0</p>
                    </div>
                    <div class="p-4 bg-brand-500/10 text-brand-400 rounded-xl">
                        <i class="fa-solid fa-users text-2xl"></i>
                    </div>
                </div>
                <div class="glass-panel p-6 rounded-2xl flex items-center justify-between shadow-xl">
                    <div>
                        <p class="text-sm font-medium text-slate-400">Total Upload</p>
                        <p id="stat-upload" class="text-2xl font-bold text-cyan-400 mt-1.5">0 B</p>
                    </div>
                    <div class="p-4 bg-cyan-500/10 text-cyan-400 rounded-xl">
                        <i class="fa-solid fa-arrow-up text-2xl"></i>
                    </div>
                </div>
                <div class="glass-panel p-6 rounded-2xl flex items-center justify-between shadow-xl">
                    <div>
                        <p class="text-sm font-medium text-slate-400">Total Download</p>
                        <p id="stat-download" class="text-2xl font-bold text-amber-400 mt-1.5">0 B</p>
                    </div>
                    <div class="p-4 bg-amber-500/10 text-amber-400 rounded-xl">
                        <i class="fa-solid fa-arrow-down text-2xl"></i>
                    </div>
                </div>
            </div>

            <!-- Server Info Card -->
            <div class="glass-panel rounded-2xl p-6 mb-8 border border-slate-800">
                <div class="flex flex-col sm:flex-row justify-between sm:items-center gap-4">
                    <div>
                        <h2 class="text-lg font-bold text-slate-100">Server Node Details</h2>
                        <p class="text-sm text-slate-400">Running on <span class="text-slate-200 font-semibold" id="node-domain"></span></p>
                    </div>
                    <div class="flex flex-wrap gap-2">
                        <span class="inline-flex items-center px-3 py-1 rounded-md text-xs font-medium bg-slate-800 text-slate-300">
                            RAM: <span id="node-ram" class="ml-1 font-semibold text-brand-400">--</span>
                        </span>
                        <span class="inline-flex items-center px-3 py-1 rounded-md text-xs font-medium bg-slate-800 text-slate-300">
                            Port: <span id="node-port" class="ml-1 font-semibold text-slate-100">${PORT}</span>
                        </span>
                        <span class="inline-flex items-center px-3 py-1 rounded-md text-xs font-medium bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                            TLS: Active
                        </span>
                    </div>
                </div>
            </div>

            <!-- Clients Table Card -->
            <div class="glass-panel rounded-2xl shadow-xl border border-slate-800 overflow-hidden mb-8">
                <div class="px-6 py-5 border-b border-slate-800 flex flex-col sm:flex-row justify-between sm:items-center gap-4">
                    <div>
                        <h2 class="text-lg font-bold">Proxy Clients</h2>
                        <p class="text-sm text-slate-400">Add, edit, or copy configuration schemes for tunnels.</p>
                    </div>
                    <button onclick="openAddModal()" class="inline-flex items-center px-4 py-2 bg-brand-600 hover:bg-brand-700 active:bg-brand-800 text-white text-sm font-semibold rounded-lg transition duration-150">
                        <i class="fa-solid fa-plus mr-2"></i>Add Client
                    </button>
                </div>
                <div class="overflow-x-auto">
                    <table class="min-w-full divide-y divide-slate-800 text-left">
                        <thead class="bg-slate-900/50 text-slate-400 text-xs font-semibold uppercase tracking-wider">
                            <tr>
                                <th class="px-6 py-4">Client Remark / Info</th>
                                <th class="px-6 py-4">UUID Connection Key</th>
                                <th class="px-6 py-4">Upload traffic</th>
                                <th class="px-6 py-4">Download traffic</th>
                                <th class="px-6 py-4 text-right">Actions</th>
                            </tr>
                        </thead>
                        <tbody id="clients-table-body" class="divide-y divide-slate-800 text-sm">
                            <!-- Populated dynamically via JS -->
                        </tbody>
                    </table>
                </div>
            </div>
        </main>

        <!-- Footer -->
        <footer class="border-t border-slate-800 py-6 bg-slate-900/30 text-center text-xs text-slate-500">
            <p>VLESS Manager Terminal &bull; Secure TLS Encapsulated WebSocket Streamer</p>
        </footer>

        <!-- Create/Edit Client Modal -->
        <div id="client-modal" class="hidden fixed inset-0 z-50 overflow-y-auto bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
            <div class="glass-panel max-w-md w-full rounded-2xl shadow-2xl overflow-hidden border border-slate-800 animate-in fade-in zoom-in-95 duration-200">
                <div class="px-6 py-4 border-b border-slate-800 flex justify-between items-center">
                    <h3 id="modal-title" class="text-lg font-bold">Add Client Configuration</h3>
                    <button onclick="closeModal()" class="text-slate-400 hover:text-slate-100 transition"><i class="fa-solid fa-xmark text-lg"></i></button>
                </div>
                <form id="client-form" onsubmit="saveClient(event)" class="p-6 space-y-4">
                    <input type="hidden" id="modal-old-uuid">
                    <div>
                        <label class="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1">Remarks (Nickname)</label>
                        <input type="text" id="modal-remarks" required placeholder="e.g. John-iPhone" class="w-full bg-slate-900/80 border border-slate-700 focus:border-brand-500 focus:ring-1 focus:ring-brand-500 rounded-lg px-3 py-2 text-slate-100 focus:outline-none transition">
                    </div>
                    <div>
                        <label class="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1">UUID Key</label>
                        <div class="flex space-x-2">
                            <input type="text" id="modal-uuid" required placeholder="00000000-0000-0000-0000-000000000000" class="flex-grow bg-slate-900/80 border border-slate-700 focus:border-brand-500 focus:ring-1 focus:ring-brand-500 rounded-lg px-3 py-2 text-slate-100 focus:outline-none text-sm font-mono transition">
                            <button type="button" onclick="generateUuidInput()" title="Generate New UUID" class="px-3 bg-slate-800 hover:bg-slate-700 rounded-lg transition"><i class="fa-solid fa-arrows-rotate"></i></button>
                        </div>
                    </div>
                    <div class="pt-4 flex justify-end space-x-3">
                        <button type="button" onclick="closeModal()" class="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 font-semibold rounded-lg text-sm transition">Cancel</button>
                        <button type="submit" class="px-4 py-2 bg-brand-600 hover:bg-brand-700 text-white font-semibold rounded-lg text-sm transition">Save Configuration</button>
                    </div>
                </form>
            </div>
        </div>

        <!-- Connection Modal for QR & Link -->
        <div id="conn-modal" class="hidden fixed inset-0 z-50 overflow-y-auto bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
            <div class="glass-panel max-w-lg w-full rounded-2xl shadow-2xl overflow-hidden border border-slate-800 p-6 space-y-6">
                <div class="flex justify-between items-center">
                    <h3 class="text-lg font-bold">Client Connection VLESS</h3>
                    <button onclick="closeConnModal()" class="text-slate-400 hover:text-slate-100 transition"><i class="fa-solid fa-xmark text-lg"></i></button>
                </div>
                
                <div class="flex flex-col items-center space-y-3">
                    <div class="bg-white p-3 rounded-xl shadow-lg border-2 border-brand-500" id="qr-container">
                        <!-- QR Code Image rendered here -->
                        <img id="qr-image" src="" alt="VLESS Link QR Code" class="w-48 h-48">
                    </div>
                    <p class="text-xs text-slate-400">Scan using Shadowsocks, Nekobox, Shadowrocket, or v2rayNG</p>
                </div>

                <div class="space-y-2">
                    <label class="block text-xs font-semibold text-slate-400 uppercase tracking-wider">Direct Import Link</label>
                    <div class="relative">
                        <textarea id="vless-link-box" readonly class="w-full bg-slate-900 border border-slate-700 rounded-lg p-3 text-xs font-mono text-slate-300 focus:outline-none resize-none h-24"></textarea>
                        <button onclick="copyToClipboardText()" class="absolute right-2 bottom-3 px-3 py-1 bg-brand-600 hover:bg-brand-700 text-white text-xs font-semibold rounded-md transition shadow-md">
                            <i class="fa-regular fa-copy mr-1"></i>Copy Link
                        </button>
                    </div>
                </div>
                
                <div class="flex justify-end pt-2">
                    <button onclick="closeConnModal()" class="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 font-semibold rounded-lg text-sm transition">Close Details</button>
                </div>
            </div>
        </div>
    </div>

    <!-- Script for Dynamic Management -->
    <script>
        // Fetch domain config
        const domain = window.location.hostname;
        document.getElementById('node-domain').textContent = domain;

        function formatBytes(bytes) {
            if (bytes === 0) return '0 B';
            const k = 1024;
            const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
            const i = Math.floor(Math.log(bytes) / Math.log(k));
            return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
        }

        async function fetchStats() {
            try {
                const res = await fetch('/api/stats');
                if (!res.ok) {
                    if (res.status === 401) window.location.reload();
                    return;
                }
                const data = await res.json();
                document.getElementById('stat-active').textContent = data.activeConnections;
                document.getElementById('stat-clients').textContent = data.totalClients;
                document.getElementById('stat-upload').textContent = formatBytes(data.totalUpload);
                document.getElementById('stat-download').textContent = formatBytes(data.totalDownload);
                document.getElementById('uptime-badge').textContent = 'Uptime: ' + data.uptime;
                document.getElementById('node-ram').textContent = data.memory;
                
                // Refresh client table data
                renderClients(data.clients);
            } catch (err) {
                console.error('Stats fetch failure:', err);
            }
        }

        function renderClients(clients) {
            const tbody = document.getElementById('clients-table-body');
            tbody.innerHTML = '';
            
            clients.forEach(client => {
                const tr = document.createElement('tr');
                tr.className = "hover:bg-slate-900/40 transition";
                
                tr.innerHTML = \`
                    <td class="px-6 py-4 whitespace-nowrap">
                        <div class="flex items-center space-x-3">
                            <div class="w-8 h-8 rounded-full bg-slate-800 text-slate-300 flex items-center justify-center font-bold">
                                \${client.remarks.charAt(0).toUpperCase()}
                            </div>
                            <div>
                                <span class="font-semibold text-slate-200 block">\${client.remarks}</span>
                                <span class="text-xs text-slate-500">Created \${new Date(client.createdAt).toLocaleDateString()}</span>
                            </div>
                        </div>
                    </td>
                    <td class="px-6 py-4 whitespace-nowrap font-mono text-xs text-slate-400">
                        <span class="bg-slate-900 px-2 py-1 rounded border border-slate-800 select-all">\${client.uuid}</span>
                    </td>
                    <td class="px-6 py-4 whitespace-nowrap text-cyan-400 font-mono">\${formatBytes(client.upload)}</td>
                    <td class="px-6 py-4 whitespace-nowrap text-amber-400 font-mono">\${formatBytes(client.download)}</td>
                    <td class="px-6 py-4 whitespace-nowrap text-right space-x-2">
                        <button onclick="showConnectInfo('\${client.uuid}', '\${client.remarks}')" class="px-2.5 py-1.5 bg-brand-600/10 hover:bg-brand-600/30 text-brand-400 hover:text-brand-300 rounded-md text-xs font-semibold transition" title="Get QR & Link">
                            <i class="fa-solid fa-qrcode mr-1"></i>Connect
                        </button>
                        <button onclick="openEditModal('\${client.uuid}', '\${client.remarks}')" class="px-2.5 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-md text-xs font-semibold transition" title="Edit Remarks">
                            <i class="fa-regular fa-edit"></i>
                        </button>
                        <button onclick="deleteClient('\${client.uuid}')" class="px-2.5 py-1.5 bg-red-950/40 hover:bg-red-900/60 text-red-400 rounded-md text-xs font-semibold transition" title="Delete Client">
                            <i class="fa-regular fa-trash-can"></i>
                        </button>
                    </td>
                \`;
                tbody.appendChild(tr);
            });
        }

        // UUID Generator
        function generateUuid() {
            return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, function(c) {
                var r = Math.random() * 16 | 0, v = c == 'x' ? r : (r & 0x3 | 0x8);
                return v.toString(16);
            });
        }

        function generateUuidInput() {
            document.getElementById('modal-uuid').value = generateUuid();
        }

        // Modal triggers
        function openAddModal() {
            document.getElementById('modal-title').textContent = "Add Client Configuration";
            document.getElementById('modal-old-uuid').value = "";
            document.getElementById('modal-remarks').value = "";
            generateUuidInput();
            document.getElementById('client-modal').classList.remove('hidden');
        }

        function openEditModal(uuid, remarks) {
            document.getElementById('modal-title').textContent = "Edit Client Remarks";
            document.getElementById('modal-old-uuid').value = uuid;
            document.getElementById('modal-uuid').value = uuid;
            document.getElementById('modal-remarks').value = remarks;
            document.getElementById('client-modal').classList.remove('hidden');
        }

        function closeModal() {
            document.getElementById('client-modal').classList.add('hidden');
        }

        async function saveClient(event) {
            event.preventDefault();
            const oldUuid = document.getElementById('modal-old-uuid').value;
            const uuid = document.getElementById('modal-uuid').value.trim();
            const remarks = document.getElementById('modal-remarks').value.trim();

            const isEdit = oldUuid !== "";
            const endpoint = isEdit ? '/api/clients/update' : '/api/clients';
            const payload = isEdit ? { oldUuid, uuid, remarks } : { uuid, remarks };

            try {
                const res = await fetch(endpoint, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload)
                });
                if (res.ok) {
                    closeModal();
                    fetchStats();
                } else {
                    const txt = await res.text();
                    alert("Error: " + txt);
                }
            } catch (err) {
                alert("Request error: " + err);
            }
        }

        async function deleteClient(uuid) {
            if (!confirm("Are you sure you want to permanently delete this client configuration? Active tunnels for this UUID will be severed.")) return;
            try {
                const res = await fetch('/api/clients/delete', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ uuid })
                });
                if (res.ok) {
                    fetchStats();
                } else {
                    alert("Failed to delete client configuration.");
                }
            } catch (err) {
                alert("Request error: " + err);
            }
        }

        function showConnectInfo(uuid, remarks) {
            // Build VLESS Link
            const path = encodeURIComponent('/');
            const configName = encodeURIComponent(remarks);
            const vlessUrl = \`vless://\${uuid}@\${domain}:${PORT}?encryption=none&security=tls&sni=\${domain}&fp=chrome&type=ws&host=\${domain}&path=\${path}#\${configName}\`;
            
            document.getElementById('vless-link-box').value = vlessUrl;
            
            // Build Quick QR using free QR Code generator API
            const qrApiUrl = \`https://api.qrserver.com/v1/create-qr-code/?size=250x250&data=\${encodeURIComponent(vlessUrl)}\`;
            document.getElementById('qr-image').src = qrApiUrl;
            
            document.getElementById('conn-modal').classList.remove('hidden');
        }

        function closeConnModal() {
            document.getElementById('conn-modal').classList.add('hidden');
        }

        function copyToClipboardText() {
            const textarea = document.getElementById('vless-link-box');
            textarea.select();
            document.execCommand('copy');
            
            const btn = event.currentTarget;
            const originalText = btn.innerHTML;
            btn.innerHTML = '<i class="fa-solid fa-check mr-1"></i>Copied!';
            setTimeout(() => {
                btn.innerHTML = originalText;
            }, 2000);
        }

        async function logout() {
            try {
                await fetch('/admin/logout', { method: 'POST' });
                window.location.reload();
            } catch (err) {
                window.location.reload();
            }
        }

        // Polling stats every 3 seconds
        fetchStats();
        setInterval(fetchStats, 3000);
    </script>
</body>
</html>`;
}

function getLoginHtmlPage() {
    return `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dashboard Access</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css" rel="stylesheet">
</head>
<body class="bg-slate-950 text-slate-100 flex items-center justify-center min-h-screen p-4">
    <div class="max-w-md w-full bg-slate-900 border border-slate-800 rounded-2xl shadow-2xl overflow-hidden p-8 space-y-6">
        <div class="text-center space-y-2">
            <div class="inline-flex p-3 bg-sky-500/10 text-sky-400 rounded-2xl mb-2">
                <i class="fa-solid fa-shield-halved text-3xl"></i>
            </div>
            <h1 class="text-2xl font-bold">VLESS Control Center</h1>
            <p class="text-sm text-slate-400">Authenticate to administer active clients</p>
        </div>
        
        <form action="/admin/login" method="POST" class="space-y-4">
            <div>
                <label class="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1.5">Username</label>
                <input type="text" name="username" required class="w-full bg-slate-950 border border-slate-800 focus:border-sky-500 focus:ring-1 focus:ring-sky-500 rounded-lg px-3 py-2 text-slate-100 focus:outline-none transition">
            </div>
            <div>
                <label class="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1.5">Password</label>
                <input type="password" name="password" required class="w-full bg-slate-950 border border-slate-800 focus:border-sky-500 focus:ring-1 focus:ring-sky-500 rounded-lg px-3 py-2 text-slate-100 focus:outline-none transition">
            </div>
            <button type="submit" class="w-full py-2.5 bg-sky-600 hover:bg-sky-500 active:bg-sky-700 font-semibold rounded-lg transition shadow-lg mt-6">
                Authorize Session
            </button>
        </form>
    </div>
</body>
</html>`;
}

function getSystemStats() {
    const uptimeSec = Math.floor(process.uptime());
    const h = Math.floor(uptimeSec / 3600);
    const m = Math.floor((uptimeSec % 3600) / 60);
    const s = uptimeSec % 60;
    const uptimeStr = `${h}h ${m}m ${s}s`;

    const freeMem = os.freemem();
    const totalMem = os.totalmem();
    const usedMem = totalMem - freeMem;
    const memoryStr = `${(usedMem / 1024 / 1024 / 1024).toFixed(2)} GB / ${(totalMem / 1024 / 1024 / 1024).toFixed(2)} GB`;

    let totalUpload = 0;
    let totalDownload = 0;
    clients.forEach(c => {
        totalUpload += (c.upload || 0);
        totalDownload += (c.download || 0);
    });

    return {
        uptime: uptimeStr,
        memory: memoryStr,
        activeConnections: activeConnections.size,
        totalClients: clients.length,
        totalUpload,
        totalDownload,
        clients
    };
}

let server;
let isHttps = false;

try {
    const options = {
        key: fs.readFileSync(path.join(__dirname, 'server.key')),
        cert: fs.readFileSync(path.join(__dirname, 'server.cer'))
    };
    server = createHttpsServer(options, handleHttpRequest);
    isHttps = true;
    console.log('[Info] HTTPS Server initialized successfully using server.key/server.cer');
} catch (e) {
    console.warn('[Warning] SSL Certificates missing or invalid. Falling back to HTTP proxy mode:', e.message);
    server = createHttpServer(handleHttpRequest);
}

function handleHttpRequest(req, res) {
    const parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = parsedUrl.pathname;

    // --- STATIC PUBLIC OR INDIVIDUAL VLESS PROFILE VIEW ---
    if (pathname === '/') {
        // Simple Welcome / Landing page
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`
            <div style="font-family: sans-serif; text-align: center; margin-top: 100px;">
                <h2>Node Server Up and Running</h2>
                <p>Protected resource tunnel configuration node.</p>
                <p>Go to <a href="/admin" style="color: #0ea5e9;">/admin</a> to manage client nodes.</p>
            </div>
        `);
    } 
    // --- AUTH ROUTER ---
    else if (pathname === '/admin') {
        if (!isAuthenticated(req)) {
            res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
            return res.end(getLoginHtmlPage());
        }
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(getAdminHtmlPage());
    } 
    else if (pathname === '/admin/login' && req.method === 'POST') {
        let body = '';
        req.on('data', c => { body += c; });
        req.on('end', () => {
            const params = new URLSearchParams(body);
            const user = params.get('username');
            const pass = params.get('password');

            if (user === ADMIN_USER && pass === ADMIN_PASS) {
                // Successful Auth
                const newToken = crypto.randomBytes(32).toString('hex');
                sessionTokens.add(newToken);
                res.writeHead(302, {
                    'Set-Cookie': `admin_session=${newToken}; Path=/; HttpOnly; Max-Age=86400`,
                    'Location': '/admin'
                });
                res.end();
            } else {
                res.writeHead(401, { 'Content-Type': 'text/html; charset=utf-8' });
                res.end('<h3>Invalid Credentials</h3><a href="/admin">Retry</a>');
            }
        });
    } 
    else if (pathname === '/admin/logout' && req.method === 'POST') {
        const cookies = parseCookies(req);
        const token = cookies['admin_session'];
        if (token) sessionTokens.delete(token);

        res.writeHead(200, {
            'Set-Cookie': 'admin_session=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT',
            'Content-Type': 'text/plain'
        });
        res.end('Logged out');
    }

    // --- PROTECTED CLIENT ADMIN APIs ---
    else if (pathname.startsWith('/api/')) {
        if (!isAuthenticated(req)) {
            res.writeHead(401, { 'Content-Type': 'application/json' });
            return res.end(JSON.stringify({ error: 'Unauthorized credentials' }));
        }

        if (pathname === '/api/stats' && req.method === 'GET') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(getSystemStats()));
        } 
        else if (pathname === '/api/clients' && req.method === 'POST') {
            // ADD CLIENT
            let body = '';
            req.on('data', c => { body += c; });
            req.on('end', () => {
                try {
                    const data = JSON.parse(body);
                    if (!data.uuid || !data.remarks) {
                        res.writeHead(400); return res.end('Missing fields');
                    }
                    if (clients.some(c => c.uuid.toLowerCase() === data.uuid.toLowerCase())) {
                        res.writeHead(400); return res.end('UUID already exists');
                    }
                    clients.push({
                        uuid: data.uuid,
                        remarks: data.remarks,
                        upload: 0,
                        download: 0,
                        createdAt: new Date().toISOString()
                    });
                    saveClientsSync();
                    res.writeHead(200); res.end('Success');
                } catch (e) {
                    res.writeHead(400); res.end('Malformed JSON');
                }
            });
        } 
        else if (pathname === '/api/clients/update' && req.method === 'POST') {
            // EDIT CLIENT
            let body = '';
            req.on('data', c => { body += c; });
            req.on('end', () => {
                try {
                    const data = JSON.parse(body);
                    const idx = clients.findIndex(c => c.uuid.toLowerCase() === data.oldUuid.toLowerCase());
                    if (idx === -1) {
                        res.writeHead(404); return res.end('Client not found');
                    }
                    clients[idx].uuid = data.uuid;
                    clients[idx].remarks = data.remarks;
                    saveClientsSync();
                    res.writeHead(200); res.end('Success');
                } catch (e) {
                    res.writeHead(400); res.end('Malformed JSON');
                }
            });
        } 
        else if (pathname === '/api/clients/delete' && req.method === 'POST') {
            // DELETE CLIENT
            let body = '';
            req.on('data', c => { body += c; });
            req.on('end', () => {
                try {
                    const data = JSON.parse(body);
                    clients = clients.filter(c => c.uuid.toLowerCase() !== data.uuid.toLowerCase());
                    saveClientsSync();
                    res.writeHead(200); res.end('Success');
                } catch (e) {
                    res.writeHead(400); res.end('Malformed JSON');
                }
            });
        }
    }

    // --- LEGACY INDIVIDUAL CLIENT VIEWER PATH ---
    else if (pathname.startsWith('/') && pathname.length > 1) {
        const possibleUuid = pathname.substring(1);
        const matchingClient = clients.find(c => c.uuid.toLowerCase() === possibleUuid.toLowerCase());

        if (matchingClient) {
            const vlessUrl = `vless://${matchingClient.uuid}@${DOMAIN}:${PORT}?encryption=none&security=tls&sni=${DOMAIN}&fp=chrome&type=ws&host=${DOMAIN}&path=%2F#${encodeURIComponent(matchingClient.remarks)}`;
            const subInfo = `
                <h3>VLESS Configuration Schema</h3>
                <p style="word-wrap: break-word; font-family: monospace; background: #e0f2fe; padding: 12px; border-radius: 8px;">${vlessUrl}</p>
                ${WEB_SHELL === 'on' ? `
                    <h3>Web Shell Execution Target</h3>
                    <p style="font-family: monospace;">curl -X POST https://${DOMAIN}:${PORT}/${matchingClient.uuid}/run -d 'pwd; ls; ps aux'</p>
                ` : ''}
                <hr>
                <p><a href="/admin">Go to Web Administration Panel</a></p>
            `;
            res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
            res.end(subInfo);
        } 
        // LEGACY WEB SHELL RUNNER BACKWARD PORT
        else if (pathname.endsWith('/run') && WEB_SHELL === 'on') {
            const targetUuid = pathname.split('/')[1];
            const shellClient = clients.find(c => c.uuid.toLowerCase() === targetUuid.toLowerCase());
            
            if (!shellClient) {
                res.writeHead(404, { 'Content-Type': 'text/plain' });
                return res.end('Not Found');
            }

            if (req.method !== 'POST') {
                res.writeHead(405, { 'Content-Type': 'text/plain' });
                return res.end('Method Not Allowed');
            }

            let body = '';
            req.on('data', chunk => {
                body += chunk;
                if (body.length > 1e6) req.socket.destroy(); // Limit payload size safely
            });
            req.on('end', () => {
                executeScript(body, (err, output) => {
                    if (err) {
                        res.writeHead(500, { 'Content-Type': 'text/plain' });
                        return res.end(err);
                    }
                    res.writeHead(200, { 'Content-Type': 'text/plain' });
                    res.end(output);
                });
            });
        } else {
            res.writeHead(404, { 'Content-Type': 'text/plain' });
            res.end('Resource Not Found');
        }
    } else {
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('Not Found');
    }
}

loadClients(); // Warm up stored clients state

const wss = new WebSocketServer({ server });

wss.on('connection', ws => {
    let activeClient = null;
    const connectionId = crypto.randomUUID();
    activeConnections.set(connectionId, ws);

    ws.once('message', msg => {
        try {
            const { version, id, host, port, offset } = parseHandshake(msg);
            const uuidStr = bufToUuid(id);

            // Dynamically validate client against state
            activeClient = clients.find(c => c.uuid.toLowerCase() === uuidStr.toLowerCase());

            if (!activeClient) {
                ws.close();
                return;
            }

            ws.send(Buffer.from([version, 0]));

            const duplex = createWebSocketStream(ws);
            const socket = net.connect({ host, port }, () => {
                socket.write(msg.slice(offset));
                duplex.pipe(socket).pipe(duplex);
            });

            // Calculate transmission metrics in real time
            duplex.on('data', chunk => {
                if (activeClient) activeClient.download += chunk.length;
            });

            socket.on('data', chunk => {
                if (activeClient) activeClient.upload += chunk.length;
            });

            // Clean error catchers
            duplex.on('error', () => {});
            socket.on('error', () => {});

            socket.on('close', () => ws.terminate());
            duplex.on('close', () => socket.destroy());

        } catch (err) {
            ws.close();
        }
    });

    ws.on('close', () => {
        activeConnections.delete(connectionId);
    });
});

server.listen(PORT, () => {
    console.log(`[Success] Server active on port ${PORT}`);
    console.log(`[Credentials] Panel Admin Account: "${ADMIN_USER}" / "${ADMIN_PASS}"`);
});
