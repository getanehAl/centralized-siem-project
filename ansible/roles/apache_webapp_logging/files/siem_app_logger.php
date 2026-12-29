<?php
/*
- /opt/siem-project/php/siem_app_logger.php
- SIEM application logger for DVWA, bWAPP, and acuart. Loaded with auto_prepend_file, so app code is NOT modified.
- Writes ONE JSON line per relevant request to $SIEM_APP_LOG (Splunk sourcetype siem:webapp:json).
- Never logs passwords or tokens. Syntax check on the VM:  php -l /opt/siem-project/php/siem_app_logger.php
 *
- Events:  login (success|failure) | logout | module_access (DVWA /vulnerabilities/<module>/ or bWAPP module page;
-          flagged "suspicious" when a parameter looks like SQLi / XSS / traversal / command injection)
-          | security_level_change | config_change
 */
(function (): void {
    $logFile = getenv('SIEM_APP_LOG') ?: '/var/log/dvwa/app.log';
    $appName = strtoupper(trim((string)(getenv('SIEM_APP_NAME') ?: 'DVWA')));
    $isAcuart = ($appName === 'ACUART') || (stripos($_SERVER['REQUEST_URI'] ?? '', '/acuart') !== false);
        $isBwapp = !$isAcuart && ( ($appName === 'BWAPP') || (stripos($_SERVER['REQUEST_URI'] ?? '', '/bwapp') !== false));
    if ($isBwapp) {
        $appName = 'bWAPP';
    }
    $path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
    if (preg_match('/\.(css|js|map|png|jpe?g|gif|ico|svg|woff2?)$/i', $path)) {
        return;                                    // static assets are not application events
    }
    // \x27 is an apostrophe (keeps the PHP string simple)
    $pattern = '~(union(\s|\+|%20)+select|select\s.+\sfrom|information_schema|\bor\b\s+\d+\s*=\s*\d+|\x27\s*(or|and)\s|\x27\s*--|--\s|<script|onerror\s*=|javascript:|\.\./|/etc/passwd|;\s*(cat|ls|id|whoami|uname)\b|\|\s*(cat|ls|id|whoami)\b|&&\s*(cat|ls|id|whoami)\b)~i';
    $skipParams = ['password', 'password_conf', 'password_new', 'password_current', 'pass', 'user_token', 'Login', 'form'];
    register_shutdown_function(function () use ($logFile, $appName, $isAcuart, $isBwapp, $path, $pattern, $skipParams): void {
        $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
        $status = http_response_code() ?: 200;
        $location = '';
        foreach (headers_list() as $h) {
            if (stripos($h, 'Location:') === 0) {
                $location = trim(substr($h, 9));
            }
        }
        // DVWA uses $_SESSION['dvwa']['username']; bWAPP uses $_SESSION['login']
        $user = null;
        if (isset($_SESSION) && is_array($_SESSION)) {
            $user = $_SESSION['dvwa']['username']
                ?? $_SESSION['login']
                ?? $_SESSION['username']
                ?? null;
        }
        $base = strtolower(basename($path));
        $extra = [];
        $level = 'info';
        // Helper to inspect GET/POST parameters for common injection patterns
        $inspectParams = static function () use ($skipParams, $pattern): array {
            $names = [];
            $sample = '';
            $suspicious = false;
            foreach (array_merge($_GET, $_POST) as $k => $v) {
                if (in_array((string)$k, $skipParams, true) || !is_scalar($v)) {
                    continue;
                }
                $names[] = (string)$k;
                if (preg_match($pattern, (string)$v)) {
                    $suspicious = true;
                    $sample = substr((string)preg_replace('/[\x00-\x1f]/', ' ', (string)$v), 0, 120);
                }
            }
            return [$names, $suspicious, $sample];
        };
        if ($isAcuart) {
            $acuartNonModules = ['', 'acuart', 'index.php', 'db.php', 'header.php', 'footer.php'];
            if ($base === 'login.php' && $method === 'POST') {
                $user = substr((string)($_POST['txtUser'] ?? $_POST['username'] ?? $_POST['login'] ?? ''), 0, 64);
                $ok = ($status === 302) || (stripos($location, 'userinfo.php') !== false) || (stripos($location, 'index.php') !== false);
                $action = 'login';
                $outcome = $ok ? 'success' : 'failure';
                $level = $ok ? 'info' : 'warning';
                $msg = $ok ? 'User logged in' : 'Login failed';
            } elseif ($base === 'logout.php') {
                $action = 'logout';
                $outcome = 'success';
                $msg = 'User logged out';
            } elseif (substr($base, -4) === '.php' && !in_array($base, $acuartNonModules, true)) {
                $moduleName = basename($base, '.php');
                $action = 'module_access';
                $outcome = ($status >= 500) ? 'failure' : 'success';
                $msg = 'Vulnerable module accessed: ' . $moduleName;
                [$names, $suspicious, $sample] = $inspectParams();
                $extra['module'] = $moduleName;
                $extra['param_names'] = implode(',', array_slice($names, 0, 10));
                if ($suspicious) {
                    $extra['suspicious'] = true;
                    $extra['payload_sample'] = $sample;
                    $level = 'warning';
                }
            } else {
                return;
            }
        } elseif (!$isBwapp) {
            // --- DVWA routing ---
            if ($base === 'login.php' && $method === 'POST' && isset($_POST['Login'])) {
                $user = substr((string)($_POST['username'] ?? ''), 0, 64);
                $ok = stripos($location, 'index.php') !== false;
                $action = 'login';
                $outcome = $ok ? 'success' : 'failure';
                $level = $ok ? 'info' : 'warning';
                $msg = $ok ? 'User logged in' : 'Login failed';
            } elseif ($base === 'logout.php') {
                $action = 'logout';
                $outcome = 'success';
                $msg = 'User logged out';
            } elseif ($base === 'security.php' && $method === 'POST' && isset($_POST['seclev_submit'])) {
                $action = 'security_level_change';
                $outcome = 'success';
                $level = 'notice';
                $msg = 'DVWA security level changed';
                $extra['new_level'] = substr((string)($_POST['security'] ?? ''), 0, 16);
            } elseif ($base === 'setup.php' && $method === 'POST' && isset($_POST['create_db'])) {
                $action = 'config_change';
                $outcome = 'success';
                $level = 'notice';
                $msg = 'DVWA database (re)created';
            } elseif (preg_match('~/vulnerabilities/([^/]+)~', $path, $m)) {
                $action = 'module_access';
                $outcome = ($status >= 500) ? 'failure' : 'success';
                $msg = 'Vulnerable module accessed: ' . $m[1];
                [$names, $suspicious, $sample] = $inspectParams();
                $extra['module'] = $m[1];
                $extra['security_level'] = substr((string)($_COOKIE['security'] ?? 'unknown'), 0, 16);
                $extra['param_names'] = implode(',', array_slice($names, 0, 10));
                if ($suspicious) {
                    $extra['suspicious'] = true;
                    $extra['payload_sample'] = $sample;
                    $level = 'warning';
                }
            } else {
                return;
            }
        } else {
            // --- bWAPP routing ---
            $bwappNonModules = ['', 'bwapp', 'index.php', 'portal.php', 'info.php', 'credits.php', 'user_new.php', 'password_change.php', 'secret.php'];
            $bwappSecMap = ['0' => 'low', '1' => 'medium', '2' => 'high'];
            $rawSec = (string)($_COOKIE['security_level'] ?? '');
            $secLabel = $bwappSecMap[$rawSec] ?? ($rawSec !== '' ? substr($rawSec, 0, 16) : 'unknown');
            if ($base === 'login.php' && $method === 'POST' && (isset($_POST['form']) || isset($_POST['login']))) {
                $user = substr((string)($_POST['login'] ?? ''), 0, 64);
                $ok = stripos($location, 'portal.php') !== false;
                $action = 'login';
                $outcome = $ok ? 'success' : 'failure';
                $level = $ok ? 'info' : 'warning';
                $msg = $ok ? 'User logged in' : 'Login failed';
            } elseif ($base === 'logout.php') {
                $action = 'logout';
                $outcome = 'success';
                $msg = 'User logged out';
            } elseif ($base === 'security_level_set.php' && $method === 'POST' && isset($_POST['security_level'])) {
                $newRaw = (string)$_POST['security_level'];
                $action = 'security_level_change';
                $outcome = 'success';
                $level = 'notice';
                $msg = 'bWAPP security level changed';
                $extra['new_level'] = $bwappSecMap[$newRaw] ?? substr($newRaw, 0, 16);
            } elseif ($base === 'install.php' && ($method === 'POST' || isset($_GET['install']))) {
                $action = 'config_change';
                $outcome = 'success';
                $level = 'notice';
                $msg = 'bWAPP database (re)installed';
            } elseif (substr($base, -4) === '.php' && !in_array($base, $bwappNonModules, true)) {
                $moduleName = basename($base, '.php');
                $action = 'module_access';
                $outcome = ($status >= 500) ? 'failure' : 'success';
                $msg = 'Vulnerable module accessed: ' . $moduleName;
                [$names, $suspicious, $sample] = $inspectParams();
                $extra['module'] = $moduleName;
                $extra['security_level'] = $secLabel;
                $extra['param_names'] = implode(',', array_slice($names, 0, 10));
                if ($suspicious) {
                    $extra['suspicious'] = true;
                    $extra['payload_sample'] = $sample;
                    $level = 'warning';
                }
            } else {
                return;
            }
        }
        $event = array_merge([
            'timestamp'     => date('Y-m-d\TH:i:sO'),
            'source_type'   => 'webapp',
            'app'           => $appName,
            'event_action'  => $action,
            'event_outcome' => $outcome,
            'user'          => $user === null || $user === '' ? '-' : $user,
            'srcip'         => $_SERVER['REMOTE_ADDR'] ?? '-',   // REMOTE_ADDR only: never trust X-Forwarded-For
            'host'          => gethostname(),
            'http_method'   => $method,
            'url'           => $path,
            'status'        => $status,
            'level'         => $level,
            'message'       => $msg,
        ], $extra);
        @file_put_contents($logFile, json_encode($event, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE) . "\n", FILE_APPEND | LOCK_EX);
    });
})();
