<?php
// ClinicDesk: a deliberately flawed clinic portal used as a WASMS test target.
// Every intentional flaw is tagged VULN-xx and listed in ground-truth.json.

const DB_PATH = '/tmp/clinicdesk.sqlite';
const FILES = '/app/files';

function db(): PDO {
    static $pdo = null;
    if ($pdo) return $pdo;
    $fresh = !file_exists(DB_PATH);
    $pdo = new PDO('sqlite:' . DB_PATH, null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    if ($fresh) seed($pdo);
    return $pdo;
}

function seed(PDO $pdo): void {
    $pdo->exec(<<<SQL
    CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT UNIQUE, name TEXT, role TEXT, password_hash TEXT, api_token TEXT, patient_id INTEGER, doctor_id INTEGER, failed INTEGER DEFAULT 0, locked_until INTEGER DEFAULT 0);
    CREATE TABLE patients (id INTEGER PRIMARY KEY, name TEXT, dob TEXT, phone TEXT, address TEXT, insurance_no TEXT);
    CREATE TABLE doctors (id INTEGER PRIMARY KEY, name TEXT, specialty TEXT);
    CREATE TABLE assignments (doctor_id INTEGER, patient_id INTEGER);
    CREATE TABLE appointments (id INTEGER PRIMARY KEY, patient_id INTEGER, doctor_id INTEGER, starts_at TEXT, status TEXT, reason TEXT);
    CREATE TABLE records (id INTEGER PRIMARY KEY, patient_id INTEGER, date TEXT, diagnosis TEXT, notes TEXT);
    CREATE TABLE messages (id INTEGER PRIMARY KEY, patient_id INTEGER, subject TEXT, body TEXT, created TEXT);
    CREATE TABLE lab_files (id INTEGER PRIMARY KEY, patient_id INTEGER, path TEXT, label TEXT);
    INSERT INTO patients VALUES (1,'Pat Ng','1984-03-02','555-0101','12 Elm St','INS-4471-A'),(2,'Ravi Shah','1979-11-20','555-0102','8 Oak Ave','INS-9020-C'),(3,'June Park','1992-06-14','555-0103','3 Pine Rd','INS-1188-B');
    INSERT INTO doctors VALUES (1,'Dr. Ada Okafor','family medicine'),(2,'Dr. Erik Lind','cardiology');
    INSERT INTO assignments VALUES (1,1),(1,3),(2,2);
    INSERT INTO appointments VALUES (1,1,1,'2026-12-20 09:00','booked','Annual check-up'),(2,2,2,'2026-12-21 10:00','booked','Chest pain follow-up'),(3,3,1,'2026-12-22 11:00','booked','Vaccination');
    INSERT INTO records VALUES (1,1,'2026-06-01','Seasonal allergies','Cetirizine 10 mg'),(2,2,'2026-09-12','Hypertension, stage 1','Lisinopril 10 mg; recheck in 3 months'),(3,3,'2026-10-02','Sprained ankle','RICE; review if no improvement');
    INSERT INTO messages VALUES (1,1,'Refill request','Could I get my prescription renewed?','2026-12-10 08:12');
    INSERT INTO lab_files VALUES (1,1,'lab-results/2026-12-01-p1.pdf','Blood panel'),(2,2,'lab-results/2026-12-03-p2.pdf','Lipid panel');
    SQL);
    $users = [
        ['pat.ng@clinic.test', 'Pat Ng', 'patient', 'pat-pass', 1, null],
        ['ravi@clinic.test', 'Ravi Shah', 'patient', 'ravi-pass', 2, null],
        ['rita@clinic.test', 'Rita (reception)', 'receptionist', 'rita-pass', null, null],
        ['dr.okafor@clinic.test', 'Dr. Ada Okafor', 'doctor', 'okafor-pass', null, 1],
        ['dr.lind@clinic.test', 'Dr. Erik Lind', 'doctor', 'lind-pass', null, 2],
        ['admin@clinic.test', 'Clinic admin', 'admin', 'admin-pass', null, null],
    ];
    $st = $pdo->prepare('INSERT INTO users (email,name,role,password_hash,api_token,patient_id,doctor_id) VALUES (?,?,?,?,?,?,?)');
    foreach ($users as [$e, $n, $r, $p, $pid, $did]) {
        $st->execute([$e, $n, $r, password_hash($p, PASSWORD_BCRYPT, ['cost' => 4]), 'ct_' . substr(hash('sha256', $e), 0, 24), $pid, $did]);
    }
}

function start_session(): void {
    if (session_status() === PHP_SESSION_ACTIVE) return;
    session_name('PHPSESSID');
    session_start();
    if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(16));
    if (!empty($_SESSION['uid']) && time() - ($_SESSION['seen'] ?? 0) > 1200) {
        unset($_SESSION['uid']); // idle timeout
    }
    $_SESSION['seen'] = time();
}

function current_user(): ?array {
    start_session();
    if (empty($_SESSION['uid'])) return null;
    $st = db()->prepare('SELECT * FROM users WHERE id=?');
    $st->execute([$_SESSION['uid']]);
    return $st->fetch() ?: null;
}

function require_login(): array {
    $u = current_user();
    if (!$u) {
        header('Location: /login.php?next=' . urlencode($_SERVER['REQUEST_URI']), true, 302);
        exit;
    }
    return $u;
}

function deny(string $why = 'You do not have access to this page.'): never {
    http_response_code(403);
    layout('Access denied', '<h1>Access denied</h1><p>' . h($why) . '</p>');
    exit;
}

function require_role(array $u, string ...$roles): void {
    if (!in_array($u['role'], $roles, true)) deny();
}

function csrf_field(): string {
    return '<input type="hidden" name="_token" value="' . h($_SESSION['csrf']) . '">';
}

function csrf_check(): void {
    if (($_POST['_token'] ?? '') !== ($_SESSION['csrf'] ?? null)) {
        http_response_code(403);
        layout('Form expired', '<h1>Form expired</h1><p>Invalid form token. Go back and try again.</p>');
        exit;
    }
}

function h(?string $s): string {
    return htmlspecialchars((string)$s, ENT_QUOTES);
}

function redirect(string $to): never {
    header("Location: $to", true, 302);
    exit;
}

function layout(string $title, string $body): void {
    $u = current_user();
    $nav = $u
        ? '<a href="/index.php?page=dashboard">Dashboard</a> <a href="/index.php?page=appointments">Appointments</a> <a href="/index.php?page=book&step=1">Book</a> <a href="/index.php?page=messages">Messages</a> <a href="/index.php?page=profile">Profile</a> <a href="/logout.php">Sign out (' . h($u['name']) . ')</a>'
        : '<a href="/login.php">Sign in</a>';
    echo "<!doctype html><html><head><meta charset=\"utf-8\"><title>" . h($title) . " · ClinicDesk</title><link rel=\"stylesheet\" href=\"/assets/style.css\"></head><body><nav>$nav</nav><main>$body</main></body></html>";
}

function patient_ids_for(array $u): ?array {
    // null = every patient
    return match ($u['role']) {
        'patient' => [(int)$u['patient_id']],
        'doctor' => array_map('intval', array_column(q('SELECT patient_id FROM assignments WHERE doctor_id=?', [$u['doctor_id']]), 'patient_id')),
        default => null,
    };
}

function q(string $sql, array $args = []): array {
    $st = db()->prepare($sql);
    $st->execute($args);
    return $st->fetchAll();
}
