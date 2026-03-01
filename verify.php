<?php
declare(strict_types=1);

require_once __DIR__ . '/config.php';

$email = mb_strtolower(trim((string)($_GET['email'] ?? '')));
$token = trim((string)($_GET['token'] ?? ''));

if ($email === '' || $token === '') {
    http_response_code(400);
    echo 'Invalid link.';
    exit;
}

$stmt = db()->prepare("SELECT id, is_verified, verify_token_hash, verify_expires_at FROM users WHERE email = :e LIMIT 1");
$stmt->execute(['e' => $email]);
$user = $stmt->fetch();

if (!$user) {
    http_response_code(404);
    echo 'User not found.';
    exit;
}

if ((int)$user['is_verified'] === 1) {
    echo 'Already verified. You can login.';
    exit;
}

$exp = $user['verify_expires_at'] ? new DateTimeImmutable((string)$user['verify_expires_at']) : null;
if (!$exp || $exp < new DateTimeImmutable()) {
    http_response_code(410);
    echo 'Token expired. Please register again (or implement resend flow).';
    exit;
}

$hash = (string)($user['verify_token_hash'] ?? '');
if ($hash === '' || !password_verify($token, $hash)) {
    http_response_code(401);
    echo 'Invalid token.';
    exit;
}

$upd = db()->prepare("UPDATE users SET is_verified = 1, verify_token_hash = NULL, verify_expires_at = NULL WHERE id = :id");
$upd->execute(['id' => (int)$user['id']]);

echo 'Success! Email verified. You can login now.';