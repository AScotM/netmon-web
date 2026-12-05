<?php

declare(strict_types=1);

function readText(string $path): ?string
{
    $value = @file_get_contents($path);
    return $value === false ? null : trim($value);
}

function numberFile(string $path): ?int
{
    $value = readText($path);
    return $value !== null && preg_match('/^-?\d+$/D', $value)
        ? (int) $value
        : null;
}

function lines(string $path): array
{
    $value = readText($path);
    return $value === null ? [] : explode("\n", $value);
}

function collectAddresses(): array
{
    $addresses = [];
    foreach (lines('/proc/net/if_inet6') as $line) {
        $parts = preg_split('/\s+/', trim($line));
        if (count($parts) !== 6 || strlen($parts[0]) !== 32 || !ctype_xdigit($parts[0])) {
            continue;
        }
        $addresses[$parts[5]][] = inet_ntop(hex2bin($parts[0])) . '/' . hexdec($parts[2]);
    }
    return $addresses;
}

function collectQueues(string $base): array
{
    $queues = [];
    foreach (glob($base . '/queues/*') ?: [] as $queue) {
        $queues[] = [
            'name' => basename($queue),
            'rps' => readText($queue . '/rps_cpus'),
            'xps' => readText($queue . '/xps_cpus'),
            'bql_limit' => numberFile($queue . '/byte_queue_limits/limit'),
        ];
    }
    return $queues;
}

function collectInterfaces(?string $raw, array $addresses): array
{
    $interfaces = [];
    $keys = [
        'rx_bytes', 'rx_packets', 'rx_errors', 'rx_dropped',
        'rx_fifo', 'rx_frame', 'rx_compressed', 'multicast',
        'tx_bytes', 'tx_packets', 'tx_errors', 'tx_dropped',
        'tx_fifo', 'collisions', 'tx_carrier', 'tx_compressed',
    ];

    foreach ($raw === null ? [] : explode("\n", $raw) as $line) {
        if (!str_contains($line, ':')) {
            continue;
        }
        [$name, $values] = explode(':', $line, 2);
        $name = trim($name);
        $parts = preg_split('/\s+/', trim($values));
        if (count($parts) !== 16 || !preg_match('/^[^\/\x00-\x20]+$/D', $name)) {
            continue;
        }
        foreach ($parts as $value) {
            if (!ctype_digit($value)) {
                continue 2;
            }
        }
        $base = '/sys/class/net/' . $name;
        $speed = numberFile($base . '/speed');
        $interfaces[] = [
            'name' => $name,
            'index' => numberFile($base . '/ifindex'),
            'mac' => readText($base . '/address'),
            'state' => readText($base . '/operstate'),
            'carrier' => numberFile($base . '/carrier'),
            'speed' => $speed !== null && $speed > 0 ? $speed : null,
            'mtu' => numberFile($base . '/mtu'),
            'duplex' => readText($base . '/duplex'),
            'driver' => is_link($base . '/device/driver') ? basename((string) readlink($base . '/device/driver')) : null,
            'master' => is_link($base . '/master') ? basename((string) readlink($base . '/master')) : null,
            'numa' => numberFile($base . '/device/numa_node'),
            'ipv6' => $addresses[$name] ?? [],
            'queues' => collectQueues($base),
            'counters' => array_combine($keys, $parts),
        ];
    }
    return $interfaces;
}

function collectProtocols(): array
{
    $protocols = [];
    foreach (['/proc/net/snmp', '/proc/net/netstat'] as $path) {
        $rows = lines($path);
        for ($i = 0; $i + 1 < count($rows); $i += 2) {
            $names = preg_split('/\s+/', trim($rows[$i]));
            $values = preg_split('/\s+/', trim($rows[$i + 1]));
            if (count($names) !== count($values) || $names[0] !== $values[0]) {
                continue;
            }
            $group = rtrim(array_shift($names), ':');
            array_shift($values);
            $protocols[$group] = array_combine($names, $values);
        }
    }
    return $protocols;
}

function collectSoftnet(): array
{
    $softnet = [];
    foreach (lines('/proc/net/softnet_stat') as $index => $line) {
        $parts = preg_split('/\s+/', trim($line));
        if (count($parts) >= 3) {
            $softnet[] = [
                'row' => $index,
                'processed' => hexdec($parts[0]),
                'dropped' => hexdec($parts[1]),
                'time_squeeze' => hexdec($parts[2]),
            ];
        }
    }
    return $softnet;
}

function collect(): array
{
    $start = hrtime(true);
    $raw = readText('/proc/net/dev');
    return [
        'schema' => 1,
        'host' => gethostname(),
        'boot' => readText('/proc/sys/kernel/random/boot_id'),
        'namespace' => @readlink('/proc/self/ns/net') ?: null,
        'monotonic_ns' => (string) $start,
        'timestamp' => gmdate('c'),
        'available' => $raw !== null,
        'interfaces' => collectInterfaces($raw, collectAddresses()),
        'protocols' => collectProtocols(),
        'sockets' => array_merge(lines('/proc/net/sockstat'), lines('/proc/net/sockstat6')),
        'softnet' => collectSoftnet(),
        'routes_ipv4' => lines('/proc/net/route'),
        'routes_ipv6' => lines('/proc/net/ipv6_route'),
        'arp' => lines('/proc/net/arp'),
    ];
}

header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');

if (isset($_GET['api'])) {
    if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
        http_response_code(405);
        header('Allow: GET');
        exit;
    }
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(collect(), JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
    exit;
}

$nonce = base64_encode(random_bytes(18));
header("Content-Security-Policy: default-src 'none'; script-src 'nonce-$nonce'; style-src 'nonce-$nonce'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'");
?>

<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Netmon | Midnight Observatory</title>
<style nonce="<?=htmlspecialchars($nonce)?>">
:root {
    color-scheme: dark;
    --bg: #080b19;
    --panel: #11162b;
    --line: #303650;
    --muted: #a8adc9;
    --rx: #79e4d3;
    --tx: #b6a4fa;
}

* {
    box-sizing: border-box;
}

body {
    margin: 0;
    background: radial-gradient(ellipse at 12% 0%, #222044 0%, transparent 45%), radial-gradient(ellipse at 95% 35%, #102e38 0%, transparent 40%), var(--bg);
    min-height: 100vh;
    color: #e0e9eb;
    font: 14px system-ui,sans-serif;
}

main {
    max-width: 1500px;
    margin: auto;
    padding: 28px;
}

header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 16px;
    flex-wrap: wrap;
}

h1 {
    font-size: 25px;
    letter-spacing: 2px;
    margin: 0;
}

h2 {
    font-size: 15px;
    letter-spacing: 1px;
}

small,.muted {
    color: var(--muted);
}

button,select,input {
    font: inherit;
    color: inherit;
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: 5px;
    padding: 8px;
}

button {
    cursor: pointer;
}

.controls {
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
    margin: 20px 0;
}

.panel {
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: 12px;
    box-shadow: 0 8px 32px #0003;
    padding: 16px;
    margin: 14px 0;
}

.scroll {
    overflow: auto;
}

table {
    border-collapse: collapse;
    width: 100%;
    font: 13px ui-monospace,monospace;
    white-space: nowrap;
}

th,td {
    text-align: right;
    padding: 12px 10px;
    border-bottom: 1px solid var(--line);
}

th {
    color: var(--muted);
    font-weight: 500;
}

th:first-child,td:first-child,th:nth-child(2),td:nth-child(2) {
    text-align: left;
}

tbody tr {
    cursor: pointer;
}

tbody tr:hover,tbody tr:focus {
    background: #242b46;
}

.rx {
    color: var(--rx);
}

.tx {
    color: var(--tx);
}

.warn {
    color: #e6c38a;
}

.bad {
    color: #f2a0a0;
}

pre {
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    color: #b9cdd2;
    font: 12px ui-monospace,monospace;
}

canvas {
    width: 100%;
    height: 180px;
}

details {
    margin: 12px 0;
}

summary {
    cursor: pointer;
}

footer {
    color: var(--muted);
    font-size: 12px;
}

h1 { font-weight: 400; letter-spacing: 4px; }
h2 { color: #c7b9ff; font-weight: 500; }
.panel { background: linear-gradient(135deg, #171b32, #101627); }
button:hover, select:hover { border-color: var(--tx); }
:focus-visible { outline: 2px solid var(--rx); outline-offset: 3px; }
#status { font: 12px ui-monospace, monospace; color: var(--rx); }
#status[data-stale="true"] { color: #e6c38a; }
tr[aria-selected="true"] { background: #222b40; }
canvas { background: #090f20; border-radius: 8px; margin-top: 12px; }
@media(max-width:600px) {
    main {
        padding: 12px;
    }

}

</style>
</head>
<body>
<main>
<header>
<div>
<h1>NETMON <span class="rx">/ MIDNIGHT</span>
</h1>
<small>Midnight Observatory / Linux network telemetry</small>
</div>
<div id="status" role="status">Connecting</div>
</header>
<div class="controls">
<button id="pause">Pause</button>
<select id="interval" aria-label="Sampling interval">
<option value="2000">2 seconds</option>
<option value="5000">5 seconds</option>
<option value="10000">10 seconds</option>
</select>
<input id="filter" placeholder="Filter interfaces" aria-label="Filter interfaces">
<button id="export" disabled>Export JSON</button>
</div>
<section class="panel scroll" aria-label="Interface telemetry">
<h2>01 / Interface signals</h2>
<table>
<thead>
<tr>
<th>Interface</th>
<th>State</th>
<th>RX rate</th>
<th>TX rate</th>
<th>RX pps</th>
<th>TX pps</th>
<th>RX err Δ</th>
<th>TX err Δ</th>
<th>RX drop Δ</th>
<th>TX drop Δ</th>
</tr>
</thead>
<tbody id="rows">
</tbody>
</table>
</section>
<section class="panel">
<h2 id="selected">02 / Signal history</h2>
<small class="rx">Receive</small> / <small class="tx">Transmit</small>
<canvas id="graph" aria-label="Selected interface throughput history">
</canvas>
<pre id="detail">Select an interface.</pre>
</section>
<section class="panel">
<h2>03 / Kernel depths</h2>
<div id="diagnostics">
</div>
</section>
<footer>Read-only telemetry · Rates use server monotonic time · No aggregate traffic totals</footer>
</main>
<script nonce="<?=htmlspecialchars($nonce)?>">
'use strict';
const $ = id => document.getElementById(id);
let previous = null;
let current = null;
const history = new Map();
let selected = null;
let paused = false;
let timer = null;
let busy = false;
let controller = null;
let generation = 0;
let stale = true;

function setStatus(message, unavailable = false) {
    stale = unavailable;
    $('status').textContent = message;
    $('status').dataset.stale = String(unavailable);
    $('export').disabled = unavailable || !current;
}

function invalidate(message) {
    generation++;
    previous = null;
    history.clear();
    controller?.abort();
    if (current) {
        for (const row of current.interfaces) {
            row.delta = {};
        }
        render();
    }
    setStatus(message, true);
}
const keys = ['rx_bytes', 'tx_bytes', 'rx_packets', 'tx_packets', 'rx_errors', 'tx_errors', 'rx_dropped', 'tx_dropped'];
const identity = r => JSON.stringify([r.index, r.name, r.mac]);
function delta(a, b) {
    if(a == null || b == null)return null;
    try {
        const d = BigInt(a) - BigInt(b);
        return d >= 0n ? Number(d): null
    } catch {
        return null
    }
}
function rate(v) {
    if(v == null)return '—';
    let i = 0;
    const units = ['B/s', 'KiB/s', 'MiB/s', 'GiB/s', 'TiB/s'];
    while(v >= 1024 && i < 4) {
        v /= 1024;
        i++
    }
    return v.toFixed(2) + ' ' + units[i]
}
function cell(tr, value, cls = '') {
    const td = document.createElement('td');
    td.textContent = value ?? '—';
    td.className = cls;
    tr.append(td)
}
function render() {
    if(!current)return;
    const body = $('rows');
    const focused = document.activeElement?.dataset.identity;
    body.replaceChildren();
    for(const r of current.interfaces) {
        if(!r.name.toLowerCase().includes($('filter').value.toLowerCase()))continue;
        const tr = document.createElement('tr');
        tr.tabIndex = 0;
        tr.dataset.identity = identity(r);
        tr.setAttribute("aria-selected", String(selected === identity(r)));
        const d = r.delta || {
        };
        cell(tr, r.name);
        cell(tr, r.state, r.state === 'up' ? 'rx': r.state === 'down' ? 'bad': 'warn');
        cell(tr, rate(d.rx_bytes), 'rx');
        cell(tr, rate(d.tx_bytes), 'tx');
        for(const k of keys.slice(2)) {
            const v = d[k];
            cell(tr, v == null ? '—': k.endsWith('packets') ? v.toFixed(1): v, v > 0 && !k.endsWith('packets') ? 'warn': '')
        }
        tr.onclick = () => {
            selected = identity(r);
            for (const row of body.rows) {
                row.setAttribute("aria-selected", String(row.dataset.identity === selected));
            }
            draw()
        };
        tr.onkeydown = e => {
            if(e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                tr.click()
            }
        };
        body.append(tr);
        if (focused === tr.dataset.identity) tr.focus({preventScroll: true});
    }
    draw();
    const diag = $('diagnostics');
    const opened = new Set([...diag.querySelectorAll("details[open] summary")].map(node => node.textContent));
    diag.replaceChildren();
    for(const [name, value] of Object.entries( {
        Protocols: current.protocols, Sockets: current.sockets, Softnet: current.softnet, 'IPv4 routes (raw)': current.routes_ipv4, 'IPv6 routes (raw)': current.routes_ipv6, 'ARP (raw)': current.arp
    })) {
        const d = document.createElement('details'), s = document.createElement('summary'), p = document.createElement('pre');
        s.textContent = name;
        d.open = opened.has(name);
        p.textContent = JSON.stringify(value, null, 2);
        d.append(s, p);
        diag.append(d)
    }
}
function draw() {
    const r = current?.interfaces.find(r => identity(r) === selected);
    $('selected').textContent = r ? 'Interface history / ' + r.name: 'Interface history';
    $('detail').textContent = r ? JSON.stringify(r, null, 2): 'Select an interface.';
    const c = $('graph'), w = Math.max(1, c.clientWidth), h = 180, dpr = Math.min(2, devicePixelRatio || 1);
    c.width = w * dpr;
    c.height = h * dpr;
    const ctx = c.getContext('2d');
    if (!ctx) return;
    ctx.scale(dpr, dpr);
    ctx.strokeStyle = "#303650";
    ctx.lineWidth = 0.5;
    for (let y = 20; y < h; y += 40) {
        ctx.beginPath();
        ctx.moveTo(0, y);
        ctx.lineTo(w, y);
        ctx.stroke();
    }
    const points = history.get(selected) || [];
    const max = Math.max(1, ...points.flatMap(p => [p.rx ?? 0, p.tx ?? 0]));
    for(const [key, color] of [['rx', '#79e4d3'], ['tx', '#b6a4fa']]) {
        ctx.strokeStyle = color;
        ctx.lineWidth = 1.7;
        ctx.shadowColor = color;
        ctx.shadowBlur = 5;
        ctx.beginPath();
        let active = false;
        points.forEach((p, i) => {
            if(p[key] == null) {
                active = false; return
            }
            const x = i * w / Math.max(1, points.length - 1), y = h - 4 - p[key] / max * (h - 8); if(active)ctx.lineTo(x, y); else ctx.moveTo(x, y); active = true
        });
        ctx.stroke()
    }
}
function schedule() {
    clearTimeout(timer);
    if(!paused && !document.hidden)timer = setTimeout(sample, Number($('interval').value))
}
async function sample() {
    if(busy || paused || document.hidden)return;
    busy = true;
    const requestGeneration = generation;
    controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 10000);
    try {
        const url = new URL(location.href);
        url.search = '?api=1';
        const res = await fetch(url, {
            cache: 'no-store', signal: controller.signal
        });
        if(!res.ok)throw Error('HTTP ' + res.status);
        const next = await res.json();
        if (requestGeneration !== generation) return;
        if(!next.available)throw Error('Kernel counters unavailable');
        const same = previous && next.boot && next.namespace && next.boot === previous.boot && next.namespace === previous.namespace;
        if (!same) history.clear();
        const dt = same ? Number(BigInt(next.monotonic_ns) - BigInt(previous.monotonic_ns)) / 1e9: 0;
        const old = new Map((same ? previous.interfaces: []).map(r => [identity(r), r]));
        const present = new Set();
        for(const r of next.interfaces) {
            const id = identity(r), p = old.get(id);
            present.add(id);
            r.delta = {
            };
            const valid = dt > 0 && r.index != null && p && keys.every(k => delta(r.counters[k], p.counters[k]) !== null);
            for(const k of keys) {
                const d = valid ? delta(r.counters[k], p.counters[k]): null;
                r.delta[k] = d === null ? null: keys.indexOf(k) < 4 ? d / dt: d
            }
            const h = history.get(id) || [];
            h.push( {
                rx: r.delta.rx_bytes, tx: r.delta.tx_bytes
            });
            if(h.length > 120)h.shift();
            history.set(id, h)
        }
        for(const id of history.keys())if(!present.has(id))history.delete(id);
        current = next;
        previous = next;
        if(!present.has(selected))selected = next.interfaces.length ? identity(next.interfaces[0]): null;
        setStatus(next.host + ' · ' + next.timestamp + ' · ' + next.interfaces.length + ' interfaces');
        render()
    } catch(e) {
        if (requestGeneration === generation) invalidate('STALE / ' + e.message);
    } finally {
        clearTimeout(timeout);
        busy = false;
        controller = null;
        schedule()
    }
}
$('pause').onclick = () => {
    paused = !paused;
    $('pause').textContent = paused ? 'Resume': 'Pause';
    clearTimeout(timer);
    invalidate(paused ? "PAUSED / telemetry frozen" : "Reconnecting");
    if (!paused) sample()
};
$('interval').onchange = schedule;
$('filter').oninput = render;
$('export').onclick = () => {
    if(!current || stale)return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(current, null, 2)], {
        type: 'application/json'
    }));
    const a = document.createElement('a');
    a.href = url;
    a.download = 'netmon-snapshot.json';
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000)
};
document.addEventListener('visibilitychange', () => {
    clearTimeout(timer);
    invalidate(document.hidden ? "SUSPENDED / hidden tab" : "Reconnecting");
    if (!document.hidden) sample();
});
window.addEventListener('resize', draw);
sample();
</script>
</body>
</html>
