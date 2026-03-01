<?php
declare(strict_types=1);

require_once __DIR__ . '/config.php';
require_once __DIR__ . '/rate_limit.php';

/**
 * GET ?csrf=1 -> return CSRF token
 */
if ($_SERVER['REQUEST_METHOD'] === 'GET' && isset($_GET['csrf'])) {
    json_response(['ok' => true, 'csrf' => csrf_token()]);
}

/**
 * Only POST below
 */
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    json_response(['ok' => false, 'error' => 'Method not allowed'], 405);
}

if (!can_attempt('register', 8, 15 * 60)) {
    json_response(['ok' => false, 'error' => 'Too many attempts. Try again later.'], 429);
}

$csrf = (string)($_POST['csrf'] ?? '');
require_csrf($csrf);

$full_name = trim((string)($_POST['full_name'] ?? ''));
$username  = trim((string)($_POST['username'] ?? ''));
$email     = trim((string)($_POST['email'] ?? ''));
$phone     = trim((string)($_POST['phone'] ?? ''));
$country   = trim((string)($_POST['country'] ?? ''));
$password  = (string)($_POST['password'] ?? '');
$password2 = (string)($_POST['password2'] ?? '');
$terms     = isset($_POST['terms']) ? 1 : 0;

function fail(string $msg, int $code = 422, ?string $email = null): never {
    log_attempt('register', false, $email);
    json_response(['ok' => false, 'error' => $msg], $code);
}

if ($terms !== 1) fail('You must accept the Terms & Privacy Policy.', 422, $email);

if ($full_name === '' || mb_strlen($full_name) < 3 || mb_strlen($full_name) > 120) {
    fail('Full name must be 3–120 characters.', 422, $email);
}

if (!preg_match('/^[a-zA-Z0-9._-]{3,50}$/', $username)) {
    fail('Username invalid. Use 3–50 chars: letters/numbers and . _ -', 422, $email);
}

if (!filter_var($email, FILTER_VALIDATE_EMAIL) || mb_strlen($email) > 190) {
    fail('Email invalid.', 422, $email);
}

if ($phone !== '' && mb_strlen($phone) > 30) {
    fail('Phone too long.', 422, $email);
}

if ($country !== '' && mb_strlen($country) > 80) {
    fail('Country too long.', 422, $email);
}

if ($password !== $password2) {
    fail('Passwords do not match.', 422, $email);
}

$pw_ok =
    mb_strlen($password) >= 10 &&
    preg_match('/[A-Z]/', $password) &&
    preg_match('/[0-9]/', $password) &&
    preg_match('/[^A-Za-z0-9]/', $password);

if (!$pw_ok) {
    fail('Weak password. Min 10 chars + uppercase + number + symbol.', 422, $email);
}

$email_lc = mb_strtolower($email);
$username_lc = $username; // keep case as given, but compare exact with unique index anyway

// Check duplicates
$stmt = db()->prepare("SELECT id FROM users WHERE email = :email LIMIT 1");
$stmt->execute(['email' => $email_lc]);
if ($stmt->fetch()) fail('Email already registered.', 409, $email_lc);

$stmt = db()->prepare("SELECT id FROM users WHERE username = :u LIMIT 1");
$stmt->execute(['u' => $username_lc]);
if ($stmt->fetch()) fail('Username already taken.', 409, $email_lc);

// Create verify token
$verify_token = bin2hex(random_bytes(24));
$verify_hash  = password_hash($verify_token, PASSWORD_DEFAULT);
$expires_at   = (new DateTimeImmutable('+30 minutes'))->format('Y-m-d H:i:s');

$hash = password_hash($password, PASSWORD_DEFAULT);

$stmt = db()->prepare(
    "INSERT INTO users (username, email, password_hash, full_name, phone, country, terms_accepted, is_verified, verify_token_hash, verify_expires_at)
     VALUES (:u, :e, :ph, :fn, :p, :c, 1, 0, :vth, :ve)"
);
$stmt->execute([
    'u' => $username_lc,
    'e' => $email_lc,
    'ph' => $hash,
    'fn' => $full_name,
    'p' => ($phone === '' ? null : $phone),
    'c' => ($country === '' ? null : $country),
    'vth' => $verify_hash,
    've' => $expires_at,
]);

log_attempt('register', true, $email_lc);

// Simulate email locally (writes a file you can open)
ensure_mail_dir();
$verify_link = BASE_URL . '/verify.php?email=' . urlencode($email_lc) . '&token=' . urlencode($verify_token);
$file = MAIL_DIR . DIRECTORY_SEPARATOR . preg_replace('/[^a-z0-9._-]/i', '_', $email_lc) . '.txt';
@file_put_contents($file, "Verify link:\n" . $verify_link . "\n");

json_response([
    'ok' => true,
    'message' => 'Account created. Check the local mail file in /mails for verification link.',
    'verify_link' => $verify_link
]);