<?php
// Fixture: PHP mail() header injection (CRLF002) — intentionally
// insecure cases the scanner must flag, plus safe counterparts that
// must stay silent. Baseline security headers first, so HDR001 (the
// file-level "no security headers" heuristic) stays silent here and
// the only finding in this file is CRLF002.
header("Content-Security-Policy: default-src 'self'");
header("X-Frame-Options: DENY");
header("X-Content-Type-Options: nosniff");
header("Strict-Transport-Security: max-age=31536000; includeSubDomains");

// --- vulnerable: headers argument built from user input ---
$from = $_GET["from"]; // tainted
mail("victim@example.com", "Hi", "body text", "From: " . $from . "\r\nX-Extra: injected"); // CRLF002

mail("victim@example.com", "Hi", "body", $_GET["headers"]); // CRLF002: direct superglobal

$headers = $_POST["headers"]; // tainted
mail("victim@example.com", "Hi", "body", $headers); // CRLF002: tainted var

mail("victim@example.com", "Hi", "body", "From: $from"); // CRLF002: interpolation

// --- vulnerable: CR/LF concatenated into $to from user input ---
$to = $_GET["to"]; // tainted
mail($to . "\r\nBcc: attacker@example.com", "Hi", "body"); // CRLF002

// --- vulnerable: headers argument on a continuation line ---
mail("victim@example.com", "Hi", "body", // CRLF002: multiline headers
    "From: " . $from);

// --- safe: fixed literal headers string ---
mail("victim@example.com", "Hi", "body", "From: noreply@example.com");

// --- safe: literal headers assigned to a variable first ---
$safeHeaders = "From: noreply@example.com";
mail("victim@example.com", "Hi", "body", $safeHeaders);

// --- safe: concatenation of two literals is still a fixed value ---
mail("victim@example.com", "Hi", "body", "From: " . "noreply@example.com");

// --- safe: fewer than four arguments (no headers argument) and no
// CR/LF in $to, even though $to itself is user-controlled ---
mail($_GET["to"], "Hi", "body");

// --- safe: a fixed literal subject that happens to contain a CR/LF
// escape is not user-controlled ---
mail($to, "Hi\r\nBcc: x@example.com", "body");

// --- safe: a single-quoted '\r\n' is literal text in PHP (single
// quotes do not interpret escapes), so no CR/LF is injected ---
mail($to . '\r\nBcc: attacker@example.com', "Hi", "body");

// --- safe: method calls and longer function names are not mail() ---
$obj->mail("victim@example.com", "Hi", "body", $_GET["headers"]);
send_mail("victim@example.com", "Hi", "body", $_GET["headers"]);

// --- safe: mail() named only in a comment or a string ---
// mail("victim@example.com", "Hi", "body", $_GET["headers"]);
$note = "mail(\"victim@example.com\", \"Hi\", \"body\", $_GET[\"headers\"])";
