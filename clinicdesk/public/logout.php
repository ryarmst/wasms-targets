<?php
require __DIR__ . '/../lib/bootstrap.php';
start_session();
$_SESSION = [];
session_destroy();
redirect('/login.php');
