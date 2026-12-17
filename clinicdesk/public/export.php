<?php
// Legacy XML export used by the old practice-management system.
require __DIR__ . '/../lib/bootstrap.php';
$u = require_login();
require_role($u, 'doctor', 'admin');
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    header('Allow: POST');
    echo "POST an XML document: <export><patient>1</patient><format>csv</format></export>\n";
    exit;
}
$xml = file_get_contents('php://input');
libxml_use_internal_errors(true);
// VULN-08: external entities are expanded (XXE).
$doc = simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NOENT | LIBXML_DTDLOAD);
if ($doc === false) {
    http_response_code(400);
    header('Content-Type: application/xml');
    echo '<error>Malformed XML: ' . h(libxml_get_errors()[0]->message ?? '') . '</error>';
    exit;
}
$patient = (string)$doc->patient;
$allowed = patient_ids_for($u);
if ($allowed !== null && !in_array((int)$patient, $allowed, true)) {
    http_response_code(403);
    header('Content-Type: application/xml');
    echo '<error>Not your patient: ' . h($patient) . '</error>';
    exit;
}
header('Content-Type: text/csv');
echo "# export for patient: $patient\n";
echo "date,diagnosis,notes\n";
foreach (q('SELECT date, diagnosis, notes FROM records WHERE patient_id=?', [(int)$patient]) as $r) {
    echo "{$r['date']},\"{$r['diagnosis']}\",\"{$r['notes']}\"\n";
}
