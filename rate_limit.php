<?php
declare(strict_types=1);

require_once __DIR__ . '/config.php';

/**
 * Allow at most $max attempts for ($action, ip) within last $windowSeconds seconds.
 */
function can_attempt(string $action, int $max, int $windowSeconds): bool {
    $ip = client_ip();
    $since = (new DateTimeImmutable())->modify("-{$windowSeconds} seconds")->format('Y-m-d H:i:s');

    $stmt = db()->prepare(
        "SELECT COUNT(*) AS c
         FROM auth_attempts
         WHERE ip = :ip AND action = :action AND attempted_at >= :since"
    );
    $stmt->execute([
        'ip' => $ip,
        'action' => $action,
        'since' => $since,
    ]);

    $row = $stmt->fetch();
    $count = (int)($row['c'] ?? 0);

    return $count < $max;
}

function log_attempt(string $action, bool $success, ?string $email = null): void {
    $stmt = db()->prepare(
        "INSERT INTO auth_attempts (ip, action, success, email)
         VALUES (:ip, :action, :success, :email)"
    );
    $stmt->execute([
        'ip' => client_ip(),
        'action' => $action,
        'success' => $success ? 1 : 0,
        'email' => $email,
    ]);
}