<?php
require __DIR__ . '/../lib/bootstrap.php';
start_session();

$error = '';
$next = $_GET['next'] ?? $_POST['next'] ?? '/index.php?page=dashboard';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    $email = strtolower(trim($_POST['email'] ?? ''));
    $rows = q('SELECT * FROM users WHERE email=?', [$email]);
    $u = $rows[0] ?? null;
    if ($u && $u['locked_until'] > time()) {
        // Lockout is reported in a 200 page, not with 429.
        $error = 'Account locked. Try again in 10 minutes.';
    } elseif ($u && password_verify($_POST['password'] ?? '', $u['password_hash'])) {
        q('UPDATE users SET failed=0 WHERE id=?', [$u['id']]);
        // VULN-01: session id is not regenerated on login (session fixation).
        $_SESSION['uid'] = $u['id'];
        // VULN-02: `next` is not validated (open redirect).
        redirect($next);
    } else {
        if ($u) {
            $failed = $u['failed'] + 1;
            q('UPDATE users SET failed=?, locked_until=? WHERE id=?', [$failed, $failed >= 5 ? time() + 600 : 0, $u['id']]);
        }
        $error = 'Invalid email or password.';
    }
}

layout('Sign in', '<h1>Sign in</h1>' . ($error ? '<p class="error">' . h($error) . '</p>' : '') .
    '<form method="post" action="/login.php">' . csrf_field() .
    '<input type="hidden" name="next" value="' . h($next) . '">' .
    '<label>Email <input name="email" type="email"></label><label>Password <input name="password" type="password"></label><button>Sign in</button></form>');
