<?php
// INTENTIONALLY VULNERABLE TEST FIXTURE — DO NOT USE IN PRODUCTION

ini_set("display_errors", "1");
header("Access-Control-Allow-Origin: *");

function findUser(PDO $pdo) {
    // TSS-DB-001: SQL Injection
    $stmt = $pdo->query("SELECT * FROM users WHERE username = '" . $_GET['user'] . "'");
    // TSS-XSS-001: Reflected XSS
    echo $_GET['user'];
    // TSS-CRY-001: Weak hash
    $legacy = md5($_GET['user']);
    return [$stmt, $legacy];
}
