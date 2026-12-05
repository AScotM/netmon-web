# Netmon — Midnight Observatory

Read-only Linux network telemetry dashboard. PHP 8.0+ (64-bit recommended), vanilla JavaScript, no external dependencies. GPLv3.

## Run locally

```bash
php -S 127.0.0.1:8080
```

Open http://127.0.0.1:8080/. For Apache/PHP-FPM on RPM distributions, deploy index.php in an existing authenticated or access-restricted virtual host. Restore the normal SELinux file context with `restorecon` on the deployed file. Do not disable SELinux or grant root privileges. The web server's namespace and permissions determine visible telemetry. Do not expose this endpoint publicly: it reveals host, interface, routing and kernel information. No built-in authentication.

## Features

Compact interface table, monotonic server-time rate calculations, interval error/drop deltas, interface identity checks, bounded 120-sample traffic history, pause, filtering, 2/5/10 second sampling, JSON export, automatic hidden-tab suspension. Counters are transported as decimal strings and subtracted using JavaScript BigInt. The first sample and discontinuities show unavailable rates. No aggregate throughput to avoid bridge double counting.

PHP reads procfs and sysfs directly. Diagnostics include protocol counters, socket statistics, softnet rows, raw IPv4/IPv6 routes, ARP, IPv6 addresses and queue metadata. The JSON endpoint is `?api=1`.

## Limitations

This is a web adaptation, not a feature-complete port of Python Netmon 4. IPv4 interface addresses, native rtnetlink, IPv6 neighbour discovery, decoded routes, protocol deltas and persistent snapshot comparison are not implemented. Diagnostics are collected on each request. Samples are not atomic; interface reuse with identical identity is undetectable. History is per browser tab, not persistent. Multiple viewers multiply collection overhead. Browser rendering and Apache/PHP-FPM deployment have not been tested; PHP syntax and local JSON collection were tested.

## Apache deployment

```bash
sudo install -d /var/www/html/netmon
sudo install -m 0644 index.php /var/www/html/netmon/index.php
sudo restorecon -Rv /var/www/html/netmon
```

Open `http://VM-IP/netmon/`. Apache must have PHP-FPM configured and `DirectoryIndex index.php` enabled. The API is at `/netmon/?api=1`. Restrict access to trusted clients.

## Midnight edition

Midnight blue and violet styling, luminous traffic graphs, preserved diagnostic expansion and interface keyboard focus. Pausing, hiding the tab or a failed request invalidates rate baselines and clears history; stale snapshots cannot be exported. API accepts GET only. PHP 8.4 syntax, Node JavaScript syntax, local HTTP page and JSON endpoint, POST rejection and CSP nonce consistency verified. Interactive browser behavior and Apache deployment remain untested.
