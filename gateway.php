<?php
/**
 * Vanguard Gateway Payload API (self-contained, no protoc classes needed)
 *
 * Actions (POST JSON to this file):
 *   { "action": "auth",       "game": "valo", "gametoken": "<JWT>", "sid": "<sid>",
 *                              "hwid": "<machine_id>", "os_version": "10.0.19045" }
 *     -> { "success": true, "data": "<base64 RG envelope (AUTH_REQUEST)>" }
 *
 *   { "action": "access" | "heartbeat", "response": "<base64 gateway response>" }
 *     -> { "success": true, "data": "<base64 envelope (ACCESS / HEARTBEAT)>" }
 *
 *   { "action": "send", "action_inner": "auth", "gametoken": "...", "sid": "...",
 *                       "xvg2": "<puuid>", "host": "eu", "port": 8443,
 *                       "hwid": "...", "os_version": "..." }
 *     -> proxies the generated envelope to https://{host}.vg.ac.pvp.net:{port}/vanguard/v1/gateway
 *        and returns the HTTP status + raw response (use "payload" to send a prebuilt b64 envelope)
 *
 *   { "action": "ping" } -> { "success": true, "v": "1.0" }
 *
 * Setup:  composer require phpseclib/phpseclib
 * Run:    php -S localhost:8000   (inside this folder)
 */

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST, GET, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type');
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') { http_response_code(204); exit; }

if (!file_exists(__DIR__ . '/vendor/autoload.php')) {
    http_response_code(500);
    die(json_encode(["success" => false, "message" => "missing deps: run 'composer require phpseclib/phpseclib' in this folder"]));
}
require __DIR__ . '/vendor/autoload.php';

use phpseclib3\Crypt\RSA;

const GAME_IDS = [
    "valo"   => "com.riotgames.valorant",
    "league" => "com.riotgames.league",
];

const SESSION_PRIVATE_KEY = <<<'PEM'
-----BEGIN RSA PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDF4TUhjNTJos4ZI0ZblpZbQTy17d8l8F/wFiKZqmb8fr1g0GXb1kJJ/Se3LLo8ypdwRcaKbk18OMnoJZr3Lr4EbX8qk1ZgF7eovDe75l2Dgt2SRUA1aJI8Bxoj8wilWydWO97vHO4eTVkCWKXeFoDavYLSYEgdfgQgmjM2haT0zg7OxEdY2YqHiJyMdMmgT7m1f8PVE2AKY+cpUZL7jRxfpxdapfQjW/x4hXaTq4f17pS3xpJVB5XTW6lrYqrVZiOwPobD1IzcL3zS0/Vxe+qOY4o6q/XYPOjyfAFWvwxu4Lzpcge1P0204UHiiAXb7nke0Iv49QZ1/RL90YztzvjpAgMBAAECggEASrHErwnspsJkXtvQarEwx3icNKZ6heUzKbsJS40lu+kRjnKMCIxb0HcVn1DsahclTBWiqM2TRTFgkddkJCtKQfydNJKSV8qMIs8NkMmYAhULk3O9lYuIK82YgfpzCIwckLIf6I24msqirz6MOgWvlSJVOBltD2jqoO3kKBARoPBfUlQz5d3CqN5PM0ArpIUAy+3BosrEdpMv5/p5XZ4LG7/8XifQhdT2AN34pCTzG1Wsv7fVh2wOLWjBLe9pAg1ydM721agOIqgmv8vEP8GSrp06mqxlFxXWxMWfNjL7g8V0AbE39Fj/mwlBxXU0mkgNyzAfGXkRAHbdPT6B7A4nkwKBgQDXMyRyog3u+YckHdo+qvPK4VgvdIMaTeyJ3upF72ly/W/uboXhxznMb1N2WmfYCy7KclUEfIRwfBqbM4SAKCnL6ratzd6TbR7Jg4dqdZHhki0pnHWvcak3YE+cET5gOW5HwKUeiXHbuSkAvvKGDpFGXYb2nd9Bq6s9Rwy+E/ThHwKBgQDrZWzXwCNe7Z5f/SbtnIc+Ak6mEntdxtwJmPakKcRrVSJicQ0/FV9Xn/mCfcjLRQY60I8vCFH+8FoWRw2OnC1WewjTlrt2XbFXo/E5cI0T1Vm63GJfDjrDKW9QCz7Eh5olPQdnGnWYJbGSTEykTPN61qBbCt/ERHTIreCIzum89wKBgQC/4fYp0J2j7BK3/XZQUpY23F+JUNZlaf3zoTQ7T5Iy2hAoBZyTCNVcmBdPfKUDWlVKZk+wRGbC9aWzpWgL7cP28z4YE2zW/4FoJUNlhZeiDnj+lWfKHArKObJCco2vtwXCLOAOLne7d4o8BAazyeF3YIWq+HHNWIjDhsqx4ZGD+QKBgElSuIqj4OCq55BCzKNrBH1+Pn1geGkHjna23OzZzcMZK7K6QEQMJjynKhNJlwgqIfykBlXCI7hjqcwSqdhoMX8kp+UwqIgAO0NvX65irq8k3+RizYmKZydveqrWNeEF1DARSIMHLOYNp7hIZ/8tsRHsVNrHEliSckYoUy6KNSiVAoGAV5ZzRU0OCI06XZlW7SQk63JAcO+OZCzfiUjjQYyIf93e70GB+LdCbLvwreP/t627bIXH5955emiDXHsHlalYZ7ChFPI2edmwYUKUvxmnO042IrTBewT9vKyAz7rLG/WPnpdS6aTwkUBnupzrLSi6Qx6o3OFmLA/lXEe87Kh+H+A=
-----END RSA PRIVATE KEY-----
PEM;

const CLIENT_PUBKEY_B64 = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxeE1IYzUyaLOGSNGW5aWW0E8te3f\nJfBf8BYimapm/H69YNBl29ZCSf0ntyy6PMqXcEXGim5NfDjJ6CWa9y6+BG1/KpNWYBe3qLw3\nu+Zdg4LdkkVANWiSPAcaI/MIpVsnVjve7xzuHk1ZAlil3haA2r2C0mBIHX4EIJozNoWk9M4O\nzsRHWNmKh4icjHTJoE+5tX/D1RNgCmPnKVGS+40cX6cXWqX0I1v8eIV2k6uH9e6Ut8aSVQeV\n01upa2Kq1WYjsD6Gw9SM3C980tP1cXvqjmOKOqv12Dzo8nwBVr8MbuC86XIHtT9NtOFB4ogF\n2+55HtCL+PUGdf0S/dGM7c746QIDAQAB\n";

const RIOT_PUBKEY_PEM = <<<'PEM'
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAz7Vh5LOgV9FxsyeXlvP6O
IfD0BFDv65A4wG6pgKO5EbJ6zSxsnU/fkFJeSjE8hJxX2CeEV9XODahl2ofF/jfTv
2GhQIJt7ePFT6s4M6ZmDiU/FC5nlJREA3FmQy7VYzPhCy0tLJOaFtZSgi3Scx2az5
AJEPP/XKyphY0hF1UFw8dUgVa/NQvXZtgTtnt+8WRcBwDcryKsQIepK4u6xBLYdhR
+U6zuQ3KcudI3/Ov4glRYem/XjtGBpGlPLdxbT60tPthcBcWDPWbza9FdrrhhRzNR
3bFxreqQW2j1o+SW55+WoDJ5ZhLsdcoUkJL7Ecex+vrzJD3eI8fiEz2TaWOJwIDAQAB
-----END PUBLIC KEY-----
PEM;

/* ---------- protobuf helpers (manual encode / decode) ---------- */

function pb_varint(int $n): string {
    $out = '';
    while (true) {
        $b = $n & 0x7F;
        $n = $n >> 7;
        if ($n) { $out .= chr($b | 0x80); } else { $out .= chr($b); break; }
    }
    return $out;
}

function pb_tag(int $field, int $wire): string { return pb_varint(($field << 3) | $wire); }

function pb_len(int $field, string $data): string {
    return pb_tag($field, 2) . pb_varint(strlen($data)) . $data;
}

function pb_varint_field(int $field, int $val): string {
    return pb_tag($field, 0) . pb_varint($val);
}

function read_varint(string $buf, int &$pos): int {
    $val = 0; $shift = 0;
    $len = strlen($buf);
    while ($pos < $len) {
        $b = ord($buf[$pos++]);
        $val |= ($b & 0x7F) << $shift;
        if (!($b & 0x80)) break;
        $shift += 7;
    }
    return $val;
}

/* ---------- message builders ---------- */

function encode_sub2(string $os_version): string {
    return pb_varint_field(1, 1) . pb_varint_field(2, 2) . pb_len(3, $os_version);
}

function encode_vg_version(int $a, int $b, int $c, int $d): string {
    return pb_varint_field(1, $a) . pb_varint_field(2, $b)
         . pb_varint_field(3, $c) . pb_varint_field(4, $d);
}

function encode_auth_request(string $machine_id, string $game_token, string $external_sid,
                             string $game_id, int $boot_state, string $client_pubkey_b64,
                             string $os_version): string {
    $vg_ver = encode_vg_version(1, 18, 3, 77);
    $buf  = pb_len(1, $machine_id);
    $buf .= pb_len(2, encode_sub2($os_version));
    $buf .= pb_len(4, $game_token);
    $buf .= pb_len(5, $client_pubkey_b64);
    $buf .= pb_len(6, $vg_ver);
    $buf .= pb_len(7, $vg_ver);
    $buf .= pb_len(8, $game_id);
    $buf .= pb_varint_field(9, $boot_state);
    $buf .= pb_len(13, $external_sid);
    return $buf;
}

function encode_access_request(string $token): string {
    return pb_len(1, $token);
}

function decode_auth_response(string $data): array {
    $resp = ['token' => '', 'expiry' => '', 'server_rsa_public_key' => '', 'session_id' => '', 'ephemeral_identifiers' => ''];
    $pos = 0; $len = strlen($data);
    while ($pos < $len) {
        $tag = read_varint($data, $pos);
        $field = $tag >> 3; $wire = $tag & 7;
        if ($wire === 0) { read_varint($data, $pos); }
        elseif ($wire === 2) {
            $slen = read_varint($data, $pos);
            if ($pos + $slen > $len) break;
            $s = substr($data, $pos, $slen); $pos += $slen;
            if ($field === 1)  $resp['token'] = $s;
            if ($field === 2)  $resp['expiry'] = $s;
            if ($field === 4)  $resp['server_rsa_public_key'] = $s;
            if ($field === 8)  $resp['session_id'] = $s;
            if ($field === 10) $resp['ephemeral_identifiers'] = $s;
        }
        elseif ($wire === 5) { $pos += 4; }
        elseif ($wire === 1) { $pos += 8; }
        else break;
    }
    return $resp;
}

/* ---------- RG envelope (encrypt / decrypt) ---------- */

function build_payload(string $data, string $pubkey_pem, string $type): string {
    $key = random_bytes(32);
    $iv  = random_bytes(12);
    $tag = '';
    $ciphertext = openssl_encrypt($data, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, '', 16);
    if ($ciphertext === false) throw new \RuntimeException('aes-gcm encrypt failed');

    $rsa = RSA::loadPublicKey($pubkey_pem)->withPadding(RSA::ENCRYPTION_OAEP)->withHash('sha512')->withMGFHash('sha512');
    $rsaEncKey = $rsa->encrypt($key);

    $rito_payload = hex2bin("52470100") . $rsaEncKey . $iv . $ciphertext . $tag;
    $outerWrapper = "\x08" . $type . "\x12" . pb_varint(strlen($rito_payload));
    return $outerWrapper . $rito_payload;
}

function decrypt_resp(string $payload): string {
    $minLength = 9 + 256 + 12 + 16;
    if (strlen($payload) < $minLength) throw new \InvalidArgumentException('payload too short');

    $offset = 9;
    $encryptedKey = substr($payload, $offset, 256); $offset += 256;
    $iv           = substr($payload, $offset, 12);  $offset += 12;
    $tag          = substr($payload, -16);
    $ciphertext   = substr($payload, $offset, strlen($payload) - $offset - 16);

    $rsa = RSA::loadPrivateKey(SESSION_PRIVATE_KEY)->withPadding(RSA::ENCRYPTION_OAEP)->withHash('sha512')->withMGFHash('sha512');
    $aesKey = $rsa->decrypt($encryptedKey);
    if ($aesKey === false || strlen($aesKey) !== 32) throw new \RuntimeException('not inso generated session');

    $plaintext = openssl_decrypt($ciphertext, 'aes-256-gcm', $aesKey, OPENSSL_RAW_DATA, $iv, $tag);
    if ($plaintext === false) throw new \RuntimeException('failed to decrypt');
    return $plaintext;
}

/* ---------- helpers ---------- */

function fail(int $code, string $message): void {
    http_response_code($code);
    die(json_encode(["success" => false, "message" => $message]));
}

function param(array $input, string $key, ?string $default = null): ?string {
    return isset($input[$key]) && is_string($input[$key]) ? $input[$key] : $default;
}

function hex_prefix(string $bytes, int $n = 16): string {
    return strtoupper(bin2hex(substr($bytes, 0, $n)));
}

/* ---------- main ---------- */

$input = json_decode(file_get_contents("php://input"), true);
if (!is_array($input)) {
    $input = [];
    if (isset($_POST['payload'])) { $input['payload'] = $_POST['payload']; }
}

$action = param($input, "action", "auth");

if ($action === "ping") {
    die(json_encode(["success" => true, "v" => "1.0"]));
}

if ($action === "auth") {
    $gameToken    = param($input, "gametoken");
    $requested    = param($input, "game", "valo");
    $sid          = param($input, "sid");
    $hwid         = param($input, "hwid", "my doc whitelisted hwid 0o0o0o0o0");
    $osVersion    = param($input, "os_version", "10.0.19045");

    if (!$gameToken) fail(400, "invalid input -- check docs for info");
    if ($requested === "valo" && !$sid) fail(400, "invalid input -- check docs for info");
    if (!isset(GAME_IDS[$requested])) fail(400, "unknown game type");

    $proto = encode_auth_request($hwid, $gameToken, $sid, GAME_IDS[$requested], 3, CLIENT_PUBKEY_B64, $osVersion);
    $payload = build_payload($proto, RIOT_PUBKEY_PEM, "\x03");
    die(json_encode(["success" => true, "data" => base64_encode($payload)]));
}

if ($action === "access" || $action === "heartbeat") {
    $responseB64 = param($input, "response");
    if (!$responseB64) fail(400, "invalid input -- check docs for info");

    $responseBytes = base64_decode($responseB64, true);
    if ($responseBytes === false || strlen($responseBytes) === 0) fail(400, "invalid response encoding");

    try {
        $decrypted = decrypt_resp($responseBytes);
    } catch (\Exception $e) {
        fail(400, "not inso generated session");
    }

    $resp = decode_auth_response($decrypted);
    if (!$resp['server_rsa_public_key']) fail(400, "broken resp / api needs update");

    $type = $action === "access" ? "\x04" : "\x07";
    $payload = build_payload(encode_access_request($resp['token']), $resp['server_rsa_public_key'], $type);
    die(json_encode(["success" => true, "data" => base64_encode($payload)]));
}

if ($action === "send") {
    $inner     = param($input, "action_inner", "auth");
    $xvg2      = param($input, "xvg2", "");
    $host      = param($input, "host", "eu");
    $port      = isset($input["port"]) ? (int)$input["port"] : 8443;
    $userAgent = param($input, "ua", "vanguard/1.18.3-74+20260623.212037");
    $xvg1      = param($input, "xvg1", "3");
    $xvg3      = param($input, "xvg3", "1");

    $payloadB64 = param($input, "payload");
    if ($payloadB64) {
        $envelope = base64_decode($payloadB64, true);
        if ($envelope === false || $envelope === '') fail(400, "invalid payload encoding");
    } else {
        if ($inner === "auth") {
            $gameToken = param($input, "gametoken");
            $sid       = param($input, "sid");
            $hwid      = param($input, "hwid", "my doc whitelisted hwid 0o0o0o0o0");
            $osVersion = param($input, "os_version", "10.0.19045");
            if (!$gameToken || !$sid) fail(400, "gametoken+sid required for send/auth");
            $proto = encode_auth_request($hwid, $gameToken, $sid, GAME_IDS["valo"], 3, CLIENT_PUBKEY_B64, $osVersion);
            $envelope = build_payload($proto, RIOT_PUBKEY_PEM, "\x03");
        } elseif ($inner === "access" || $inner === "heartbeat") {
            $responseB64 = param($input, "response");
            if (!$responseB64) fail(400, "response required for send/access|heartbeat");
            $bytes = base64_decode($responseB64, true);
            try { $decrypted = decrypt_resp($bytes); }
            catch (\Exception $e) { fail(400, "not inso generated session"); }
            $resp = decode_auth_response($decrypted);
            if (!$resp['server_rsa_public_key']) fail(400, "broken resp");
            $envelope = build_payload(encode_access_request($resp['token']), $resp['server_rsa_public_key'], $inner === "access" ? "\x04" : "\x07");
        } else {
            fail(400, "unknown action_inner");
        }
    }

    if (!function_exists('curl_init')) fail(500, "curl extension required for send action");

    $url = "https://{$host}.vg.ac.pvp.net:{$port}/vanguard/v1/gateway";
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => $envelope,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => 15,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_HTTPHEADER     => [
            "Content-Type: application/x-protobuf",
            "Accept: */*",
            "User-Agent: {$userAgent}",
            "X-VG-1: {$xvg1}",
            "X-VG-2: {$xvg2}",
            "X-VG-3: {$xvg3}",
        ],
    ]);
    $body = curl_exec($ch);
    $httpCode = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $err = curl_error($ch);
    curl_close($ch);

    if ($body === false) fail(502, "curl error: " . $err);

    die(json_encode([
        "success"    => $httpCode === 200,
        "http_status"=> $httpCode,
        "body_size"  => strlen($body),
        "first16_hex"=> hex_prefix($body),
        "body_b64"   => base64_encode($body),
    ]));
}

fail(400, "unknown action");
