<?php
/*
 * SIEM application logger for DVWA. Loaded with auto_prepend_file, so DVWA's own code is NOT modified.
 * Writes ONE JSON line per relevant request to /var/log/dvwa/app.log (Splunk sourcetype siem:webapp:json).
 * It never logs passwords or tokens. Syntax check on the VM:  php -l /opt/siem-project/php/siem_app_logger.php
 *
 * Events:  login (success|failure) | logout | module_access (a /vulnerabilities/<module>/ page; flagged "suspicious"
 *          when a parameter looks like SQLi / XSS / traversal / command injection) | security_level_change | config_change
 */
(function (): void {
    $logFile = getenv('SIEM_APP_LOG') ?: '/var/log/dvwa/app.log';
    $path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
    if (preg_match('/\.(css|js|map|png|jpe?g|gif|ico|svg|woff2?)$/i', $path)) {
        return;                                    // static assets are not application events
    }
    // \x27 is an apostrophe (keeps the PHP string simple)
    $pattern = '~(union(\s|\+|%20)+select|select\s.+\sfrom|information_schema|\bor\b\s+\d+\s*=\s*\d+|\x27\s*(or|and)\s|\x27\s*--|--\s|<script|onerror\s*=|javascript:|\.\./|/etc/passwd|;\s*(cat|ls|id|whoami|uname)\b|\|\s*(cat|ls|id|whoami)\b|&&\s*(cat|ls|id|whoami)\b)~i';
    $skipParams = ['password', 'password_conf', 'password_new', 'password_current', 'pass', 'user_token', 'Login'];

    register_shutdown_function(function () use ($logFile, $path, $pattern, $skipParams): void {
        $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
        $status = http_response_code() ?: 200;
        $location = '';
        foreach (headers_list() as $h) {
            if (stripos($h, 'Location:') === 0) {
                $location = trim(substr($h, 9));
            }
        }
        // DVWA keeps the logged-in user in $_SESSION['dvwa']['username']
        $user = (isset($_SESSION) && is_array($_SESSION)) ? ($_SESSION['dvwa']['username'] ?? ($_SESSION['username'] ?? null)) : null;
        $base = strtolower(basename($path));
        $extra = [];
        $level = 'info';

        if ($base === 'login.php' && $method === 'POST' && isset($_POST['Login'])) {
            $user = substr((string)($_POST['username'] ?? ''), 0, 64);
            $ok = stripos($location, 'index.php') !== false;      // DVWA redirects to index.php only on success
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
            $extra['module'] = $m[1];
            $extra['security_level'] = substr((string)($_COOKIE['security'] ?? 'unknown'), 0, 16);
            $extra['param_names'] = implode(',', array_slice($names, 0, 10));
            if ($suspicious) {
                $extra['suspicious'] = true;
                $extra['payload_sample'] = $sample;
                $level = 'warning';
            }
        } else {
            return;                                // other pages are covered by the web server access log
        }

        $event = array_merge([
            'timestamp'     => date('Y-m-d\TH:i:sO'),
            'source_type'   => 'webapp',
            'app'           => 'DVWA',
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
