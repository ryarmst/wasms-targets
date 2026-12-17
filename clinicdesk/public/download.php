<?php
require __DIR__ . '/../lib/bootstrap.php';
$u = require_login();
$file = $_GET['file'] ?? '';
// VULN-07: removes "../" once, so "....//" becomes "../" (path traversal). Ownership is not checked either.
$file = str_replace('../', '', $file);
$path = FILES . '/' . $file;
if (!is_file($path)) {
    http_response_code(404);
    layout('Not found', '<h1>File not found</h1>');
    exit;
}
header('Content-Type: ' . (str_ends_with($path, '.pdf') ? 'application/pdf' : 'application/octet-stream'));
header('Content-Disposition: attachment; filename="' . basename($path) . '"');
readfile($path);
