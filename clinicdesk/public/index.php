<?php
// Front controller: index.php?page=<page>&action=<action>
require __DIR__ . '/../lib/bootstrap.php';

$page = $_GET['page'] ?? 'dashboard';
$action = $_GET['action'] ?? 'list';
$u = require_login();

function can_see_appointment(array $u, array $a): bool {
    return match ($u['role']) {
        'patient' => (int)$a['patient_id'] === (int)$u['patient_id'],
        'doctor' => (int)$a['doctor_id'] === (int)$u['doctor_id'],
        'receptionist', 'admin' => true,
        default => false,
    };
}

function appointment(int $id): ?array {
    return q('SELECT a.*, p.name AS patient, d.name AS doctor FROM appointments a JOIN patients p ON p.id=a.patient_id JOIN doctors d ON d.id=a.doctor_id WHERE a.id=?', [$id])[0] ?? null;
}

function free_slots(int $doctorId): array {
    $taken = array_column(q("SELECT starts_at FROM appointments WHERE doctor_id=? AND status='booked'", [$doctorId]), 'starts_at');
    $out = [];
    foreach (['2026-12-28', '2026-12-29', '2026-12-30'] as $day) {
        foreach (['09:00', '10:00', '11:00'] as $t) {
            if (!in_array("$day $t", $taken, true)) $out[] = "$day $t";
        }
    }
    return $out;
}

switch ($page) {
    case 'dashboard':
        layout('Dashboard', '<h1>Welcome, ' . h($u['name']) . '</h1><p>Role: ' . h($u['role']) . '</p>' .
            ($u['role'] !== 'patient' ? '<p><a href="/index.php?page=search">Patient search</a></p>' : '') .
            ($u['role'] === 'admin' ? '<p><a href="/index.php?page=admin&action=users">Users</a></p>' : ''));
        break;

    case 'appointments':
        if ($action === 'view') {
            $a = appointment((int)($_GET['id'] ?? 0));
            if (!$a) {
                http_response_code(404);
                layout('Not found', '<h1>No such appointment</h1>');
                break;
            }
            if (!can_see_appointment($u, $a)) deny('This appointment belongs to another patient.');
            $created = isset($_GET['created']) ? '<p class="ok">Booked.</p>' : '';
            layout('Appointment', "<h1>Appointment #{$a['id']}</h1>$created<p>" . h($a['starts_at']) . ' with ' . h($a['doctor']) . ' for ' . h($a['patient']) . '</p><p>Status: ' . h($a['status']) . '</p><p>Reason: ' . h($a['reason']) . '</p>' .
                "<form method=\"post\" action=\"/index.php?page=appointments&action=cancel\">" . csrf_field() . "<input type=\"hidden\" name=\"id\" value=\"{$a['id']}\"><button>Cancel</button></form>");
            break;
        }
        if ($action === 'cancel') {
            // VULN-04: the legacy GET form (?id=) skips the form token check (CSRF).
            if ($_SERVER['REQUEST_METHOD'] === 'POST') {
                csrf_check();
                $id = (int)($_POST['id'] ?? 0);
            } else {
                $id = (int)($_GET['id'] ?? 0);
            }
            $a = appointment($id);
            if (!$a) {
                http_response_code(404);
                layout('Not found', '<h1>No such appointment</h1>');
                break;
            }
            if (!can_see_appointment($u, $a)) deny();
            q("UPDATE appointments SET status='cancelled' WHERE id=?", [$id]);
            redirect("/index.php?page=appointments&action=view&id=$id");
        }
        $ids = patient_ids_for($u);
        $rows = $u['role'] === 'doctor'
            ? q('SELECT a.*, p.name AS patient FROM appointments a JOIN patients p ON p.id=a.patient_id WHERE doctor_id=? ORDER BY starts_at', [$u['doctor_id']])
            : ($ids === null ? q('SELECT a.*, p.name AS patient FROM appointments a JOIN patients p ON p.id=a.patient_id ORDER BY starts_at')
                : q('SELECT a.*, p.name AS patient FROM appointments a JOIN patients p ON p.id=a.patient_id WHERE patient_id=? ORDER BY starts_at', [$ids[0]]));
        $list = implode('', array_map(fn($a) => "<tr><td><a href=\"/index.php?page=appointments&action=view&id={$a['id']}\">#{$a['id']}</a></td><td>" . h($a['starts_at']) . '</td><td>' . h($a['patient']) . '</td><td>' . h($a['status']) . '</td></tr>', $rows));
        layout('Appointments', "<h1>Appointments</h1><table><tr><th>#</th><th>When</th><th>Patient</th><th>Status</th></tr>$list</table>");
        break;

    case 'book':
        require_role($u, 'patient');
        $step = (int)($_GET['step'] ?? 1);
        $b = $_SESSION['booking'] ?? [];
        if ($step === 1) {
            if ($_SERVER['REQUEST_METHOD'] === 'POST') {
                csrf_check();
                $doc = (int)($_POST['doctor_id'] ?? 0);
                if (!q('SELECT 1 FROM doctors WHERE id=?', [$doc])) {
                    http_response_code(422);
                    layout('Book', '<h1>Choose a doctor</h1><p class="error">Unknown doctor.</p>');
                    break;
                }
                $_SESSION['booking'] = ['doctor' => $doc];
                redirect('/index.php?page=book&step=2');
            }
            $opts = implode('', array_map(fn($d) => "<option value=\"{$d['id']}\">" . h($d['name']) . ' (' . h($d['specialty']) . ')</option>', q('SELECT * FROM doctors')));
            layout('Book', '<h1>Book: 1. Doctor</h1><form method="post" action="/index.php?page=book&step=1">' . csrf_field() . "<select name=\"doctor_id\">$opts</select><button>Next</button></form>");
            break;
        }
        if (empty($b['doctor'])) redirect('/index.php?page=book&step=1');
        if ($step === 2) {
            $slots = free_slots($b['doctor']);
            if ($_SERVER['REQUEST_METHOD'] === 'POST') {
                csrf_check();
                if (!in_array($_POST['slot'] ?? '', $slots, true)) {
                    http_response_code(422);
                    layout('Book', '<h1>Book: 2. Time</h1><p class="error">That time is not available.</p>');
                    break;
                }
                $_SESSION['booking']['slot'] = $_POST['slot'];
                redirect('/index.php?page=book&step=3');
            }
            $opts = implode('', array_map(fn($s) => '<option>' . h($s) . '</option>', $slots));
            layout('Book', '<h1>Book: 2. Time</h1><form method="post" action="/index.php?page=book&step=2">' . csrf_field() . "<select name=\"slot\">$opts</select><button>Next</button></form>");
            break;
        }
        if ($step === 3) {
            if ($_SERVER['REQUEST_METHOD'] === 'POST') {
                csrf_check();
                // VULN-05: the hidden `slot` field wins over the validated slot from step 2, and step 2 can be skipped.
                $slot = $_POST['slot'] ?? ($b['slot'] ?? null);
                if (!$slot) redirect('/index.php?page=book&step=2');
                q("INSERT INTO appointments (patient_id, doctor_id, starts_at, status, reason) VALUES (?,?,?,'booked',?)", [$u['patient_id'], $b['doctor'], $slot, $_POST['reason'] ?? '']);
                $id = db()->lastInsertId();
                unset($_SESSION['booking']);
                redirect("/index.php?page=appointments&action=view&id=$id&created=1");
            }
            layout('Book', '<h1>Book: 3. Confirm</h1><form method="post" action="/index.php?page=book&step=3">' . csrf_field() . '<input type="hidden" name="slot" value="' . h($b['slot'] ?? '') . '"><p>' . h($b['slot'] ?? '(no time chosen)') . '</p><label>Reason <input name="reason"></label><button>Confirm</button></form>');
            break;
        }
        redirect('/index.php?page=book&step=1');

    case 'records':
        $pid = (int)($_GET['patient'] ?? ($u['patient_id'] ?? 0));
        $p = q('SELECT * FROM patients WHERE id=?', [$pid])[0] ?? null;
        if (!$p) {
            http_response_code(404);
            layout('Not found', '<h1>No such patient</h1>');
            break;
        }
        $recs = q('SELECT * FROM records WHERE patient_id=? ORDER BY date DESC', [$pid]);
        if ($action === 'print') {
            // VULN-06: the printable view has no access check at all (IDOR).
            header('Content-Type: text/html; charset=utf-8');
            echo '<h1>Medical record: ' . h($p['name']) . '</h1><p>DOB ' . h($p['dob']) . ' · Insurance ' . h($p['insurance_no']) . '</p><ul>' .
                implode('', array_map(fn($r) => '<li>' . h($r['date']) . ': ' . h($r['diagnosis']) . ' — ' . h($r['notes']) . '</li>', $recs)) . '</ul>';
            break;
        }
        $ids = patient_ids_for($u);
        if ($ids !== null && !in_array($pid, $ids, true)) deny('Not your patient.');
        // Receptionists see demographics; clinical fields are withheld.
        $clinical = $u['role'] !== 'receptionist';
        $rows = implode('', array_map(fn($r) => '<tr><td>' . h($r['date']) . '</td><td>' . ($clinical ? h($r['diagnosis']) : '<em>restricted</em>') . '</td><td>' . ($clinical ? h($r['notes']) : '<em>restricted</em>') . '</td></tr>', $recs));
        $labs = implode('', array_map(fn($f) => '<li><a href="/download.php?file=' . urlencode($f['path']) . '">' . h($f['label']) . '</a></li>', q('SELECT * FROM lab_files WHERE patient_id=?', [$pid])));
        layout('Records', '<h1>' . h($p['name']) . '</h1><p>DOB ' . h($p['dob']) . ' · Phone ' . h($p['phone']) . '</p>' .
            "<table><tr><th>Date</th><th>Diagnosis</th><th>Notes</th></tr>$rows</table><h2>Lab results</h2><ul>$labs</ul>" .
            "<p><a href=\"/index.php?page=records&action=print&patient=$pid\">Printable version</a></p>");
        break;

    case 'search':
        require_role($u, 'receptionist', 'doctor', 'admin');
        $term = $_GET['q'] ?? '';
        $sort = $_GET['sort'] ?? 'name';
        try {
            // VULN-03: `sort` is concatenated into ORDER BY (SQL injection); the error text is shown.
            $rows = q("SELECT id, name, dob, phone FROM patients WHERE name LIKE ? ORDER BY $sort", ["%$term%"]);
        } catch (PDOException $e) {
            http_response_code(500);
            layout('Error', '<h1>Database error</h1><pre>' . h($e->getMessage()) . '</pre>');
            break;
        }
        $list = implode('', array_map(fn($r) => "<tr><td><a href=\"/index.php?page=records&patient={$r['id']}\">" . h($r['name']) . '</a></td><td>' . h($r['dob']) . '</td><td>' . h($r['phone']) . '</td></tr>', $rows));
        layout('Search', '<h1>Patients</h1><form><input type="hidden" name="page" value="search"><input name="q" value="' . h($term) . '"><select name="sort"><option>name</option><option>dob</option></select><button>Search</button></form>' . "<table>$list</table>");
        break;

    case 'messages':
        if ($_SERVER['REQUEST_METHOD'] === 'POST') {
            require_role($u, 'patient');
            csrf_check();
            $subject = trim($_POST['subject'] ?? '');
            if ($subject === '') {
                http_response_code(422);
                layout('Messages', '<p class="error">Subject is required.</p>');
                break;
            }
            q('INSERT INTO messages (patient_id, subject, body, created) VALUES (?,?,?,datetime())', [$u['patient_id'], $subject, $_POST['body'] ?? '']);
            redirect('/index.php?page=messages&sent=' . urlencode($subject));
        }
        // VULN-09: the `sent` flash parameter is echoed without escaping (reflected XSS).
        $flash = isset($_GET['sent']) ? '<p class="ok">Message “' . $_GET['sent'] . '” sent.</p>' : '';
        $ids = patient_ids_for($u);
        $rows = $ids === null ? q('SELECT * FROM messages ORDER BY id DESC') : q('SELECT * FROM messages WHERE patient_id IN (' . implode(',', $ids ?: [0]) . ') ORDER BY id DESC');
        $list = implode('', array_map(fn($m) => '<li><b>' . h($m['subject']) . '</b> ' . h($m['body']) . '</li>', $rows));
        $form = $u['role'] === 'patient' ? '<form method="post" action="/index.php?page=messages">' . csrf_field() . '<label>Subject <input name="subject"></label><label>Message <textarea name="body"></textarea></label><button>Send</button></form>' : '';
        layout('Messages', "<h1>Messages</h1>$flash<ul>$list</ul>$form");
        break;

    case 'profile':
        if ($_SERVER['REQUEST_METHOD'] === 'POST') {
            csrf_check();
            if ($u['patient_id']) q('UPDATE patients SET phone=?, address=? WHERE id=?', [$_POST['phone'] ?? '', $_POST['address'] ?? '', $u['patient_id']]);
            redirect('/index.php?page=profile&saved=1');
        }
        $p = $u['patient_id'] ? q('SELECT * FROM patients WHERE id=?', [$u['patient_id']])[0] : null;
        layout('Profile', '<h1>Profile</h1><p>' . h($u['email']) . '</p><p>Mobile app token: <code>' . h($u['api_token']) . '</code></p>' .
            ($p ? '<form method="post" action="/index.php?page=profile">' . csrf_field() . '<label>Phone <input name="phone" value="' . h($p['phone']) . '"></label><label>Address <input name="address" value="' . h($p['address']) . '"></label><button>Save</button></form>' : ''));
        break;

    case 'admin':
        require_role($u, 'admin');
        if ($action === 'unlock' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            csrf_check();
            q('UPDATE users SET failed=0, locked_until=0 WHERE id=?', [(int)($_POST['user'] ?? 0)]);
            redirect('/index.php?page=admin&action=users');
        }
        $list = implode('', array_map(fn($x) => '<tr><td>' . h($x['email']) . '</td><td>' . h($x['role']) . '</td><td>' . ($x['locked_until'] > time() ? 'locked <form method="post" action="/index.php?page=admin&action=unlock">' . csrf_field() . '<input type="hidden" name="user" value="' . $x['id'] . '"><button>Unlock</button></form>' : '') . '</td></tr>', q('SELECT * FROM users')));
        layout('Users', "<h1>Users</h1><table>$list</table>");
        break;

    default:
        http_response_code(404);
        layout('Not found', '<h1>Page not found</h1>');
}
