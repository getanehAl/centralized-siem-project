<?php
function audit_log(string $action, array $meta = [], array $allowedActions = ['create', 'delete', 'edit']): void {
    $envAllowed = getenv('AUDIT_ALLOWED_ACTIONS');
    if ($envAllowed !== false && trim($envAllowed) !== '') {
        $allowedActions = array_values(array_filter(array_map('trim', explode(',', $envAllowed))));
    }

    if (!in_array($action, $allowedActions, true)) {
        return;
    }

    $logPath = '/var/log/apache2/audit.log';
    $entry = [
        'timestamp' => date('c'),
        'action'    => $action,
        'ip'        => $_SERVER['REMOTE_ADDR'] ?? 'cli',
        'method'    => $_SERVER['REQUEST_METHOD'] ?? 'CLI',
        'uri'       => $_SERVER['REQUEST_URI'] ?? '',
        'meta'      => $meta,
    ];
    @file_put_contents($logPath, json_encode($entry, JSON_UNESCAPED_SLASHES) . PHP_EOL, FILE_APPEND | LOCK_EX);
}
