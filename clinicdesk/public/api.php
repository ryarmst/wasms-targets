<?php
// JSON-RPC 2.0 endpoint for the legacy mobile app. Auth: X-Clinic-Token (from the profile page).
require __DIR__ . '/../lib/bootstrap.php';
header('Content-Type: application/json');

function rpc_error(int $code, string $message, $id = null, int $status = 200): never {
    http_response_code($status);
    echo json_encode(['jsonrpc' => '2.0', 'error' => ['code' => $code, 'message' => $message], 'id' => $id]);
    exit;
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') rpc_error(-32600, 'POST a JSON-RPC 2.0 request', null, 405);
$req = json_decode(file_get_contents('php://input'), true);
if (!is_array($req) || ($req['jsonrpc'] ?? '') !== '2.0' || !isset($req['method'])) rpc_error(-32700, 'Parse error or not JSON-RPC 2.0', null, 400);
$id = $req['id'] ?? null;
$params = $req['params'] ?? [];

$token = $_SERVER['HTTP_X_CLINIC_TOKEN'] ?? '';
if ($token === '') rpc_error(-32001, 'Missing X-Clinic-Token', $id, 401);
$u = q('SELECT * FROM users WHERE api_token=?', [$token])[0] ?? null;
if (!$u) rpc_error(-32001, 'Invalid token', $id, 401);

$result = match ($req['method']) {
    'profile.get' => ['email' => $u['email'], 'name' => $u['name'], 'role' => $u['role']],
    'appointments.list' => $u['role'] === 'doctor'
        ? q('SELECT id, patient_id, starts_at, status FROM appointments WHERE doctor_id=?', [$u['doctor_id']])
        : ($u['role'] === 'patient' ? q('SELECT id, doctor_id, starts_at, status FROM appointments WHERE patient_id=?', [$u['patient_id']]) : rpc_error(-32003, 'Forbidden', $id)),
    // VULN-10: no ownership check (IDOR through the RPC endpoint; the web page checks).
    'appointments.get' => q('SELECT a.*, p.name AS patient, p.insurance_no FROM appointments a JOIN patients p ON p.id=a.patient_id WHERE a.id=?', [(int)($params['id'] ?? 0)])[0] ?? rpc_error(-32004, 'Not found', $id),
    'slots.available' => (function () use ($params) {
        $taken = array_column(q("SELECT starts_at FROM appointments WHERE doctor_id=? AND status='booked'", [(int)($params['doctor_id'] ?? 0)]), 'starts_at');
        $day = $params['date'] ?? '2026-12-28';
        return array_values(array_filter(["$day 09:00", "$day 10:00", "$day 11:00"], fn($s) => !in_array($s, $taken, true)));
    })(),
    default => rpc_error(-32601, 'Method not found', $id),
};
echo json_encode(['jsonrpc' => '2.0', 'result' => $result, 'id' => $id]);
