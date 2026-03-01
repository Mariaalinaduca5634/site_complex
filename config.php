<?php
declare(strict_types=1);

session_start();

/**
 * DB config (WAMP default: user root, empty password)
 */
const DB_HOST = 'localhost';
const DB_NAME = 'site_complex';
const DB_USER = 'root';
const DB_PASS = '';

/**
 * App config
 * (If folder name changes, update BASE_URL.)
 */
const APP_NAME = 'Site Complex';
const BASE_URL = 'http://localhost/site_complex';

// For local dev: we will "simulate" email by writing a file in /mails
const MAIL_DIR = __DIR__ . DIRECTORY_SEPARATOR . 'mails';

/**
 * Always return JSON for errors/exceptions (important for fetch)
 */
ini_set('display_errors', '0');
error_reporting(E_ALL);

set_exception_handler(function (Throwable $e) {
    json_response(['ok' => false, 'error' => 'Server exception: ' . $e->getMessage()], 500);
});

set_error_handler(function ($severity, $message, $file, $line) {
    json_response(['ok' => false, 'error' => "PHP error: $message (line $line)"], 500);
});

function db(): PDO {
    static $pdo = null;
    if ($pdo instanceof PDO) return $pdo;

    $dsn = 'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=utf8mb4';
    $pdo = new PDO($dsn, DB_USER, DB_PASS, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
    ]);

    return $pdo;
}

function json_response(array $data, int $code = 200): never {
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store, no-cache, must-revalidate');
    echo json_encode($data, JSON_UNESCAPED_UNICODE);
    exit;
}

function csrf_token(): string {
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
    }
    return (string)$_SESSION['csrf'];
}

function require_csrf(string $token): void {
    $expected = (string)($_SESSION['csrf'] ?? '');
    if ($expected === '' || !hash_equals($expected, $token)) {
        json_response(['ok' => false, 'error' => 'CSRF invalid. Refresh the page.'], 419);
    }
}

function client_ip(): string {
    // For local WAMP, REMOTE_ADDR is enough
    return (string)($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
}

function ensure_mail_dir(): void {
    if (!is_dir(MAIL_DIR)) {
        @mkdir(MAIL_DIR, 0777, true);
    }
}