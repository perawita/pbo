<?php

namespace App\Middleware;

use App\Helpers\ResponseHelper;
use Illuminate\Http\Request;
use PDO;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;
use Throwable;

class ApiGateway
{
    private array $env = [];
    private ?PDO $pdo = null;
    private string $mode;
    private string $storageDir;

    public function __construct(?array $overrideEnv = null)
    {
        $apiRoot = dirname(__DIR__, 2);
        $this->env = $overrideEnv ?? $this->loadEnvFile($apiRoot . '/.env');
        $this->mode = strtolower($this->env['GATEWAY_MODE'] ?? 'sqlite');
        $this->storageDir = $apiRoot . '/storage';

        if (!is_dir($this->storageDir)) {
            @mkdir($this->storageDir, 0775, true);
        }
    }

    public function handle(Request $request, callable $next): Response
    {
        $startTime = microtime(true);
        $requestId = bin2hex(random_bytes(8));
        $ip = $this->resolveClientIp($request);
        $rawPath = '/' . ltrim($request->getPathInfo(), '/');
        $normalizedPath = $this->normalizePath($rawPath);
        $method = strtoupper($request->getMethod());
        $msisdn = trim((string) $request->input('nomor', ''));

        $config = $this->loadConfig();
        $settings = $config['settings'] ?? [];
        $allowedOrigins = $settings['allowed_origins'] ?? '*';

        // Handle CORS Preflight
        if ($method === 'OPTIONS') {
            return $this->withGatewayHeaders(
                new Response('', 204),
                $requestId,
                $allowedOrigins
            );
        }

        // If config backend unavailable, fail open so API continues working
        if ($config === null) {
            try {
                $response = $next($request);
            } catch (HttpExceptionInterface $e) {
                $response = ResponseHelper::error($e->getStatusCode(), $e->getMessage() ?: 'Endpoint tidak ditemukan');
            } catch (Throwable $e) {
                $response = ResponseHelper::error(500, 'Internal server error: ' . $e->getMessage());
            }

            return $this->withGatewayHeaders($response, $requestId, $allowedOrigins);
        }

        $logPayloads = ($settings['log_payloads'] ?? '1') === '1';
        $apiKeyRecord = null;
        $rateLimitInfo = null;

        // 1. Global API Kill Switch
        if (($settings['api_enabled'] ?? '1') !== '1') {
            $msg = $settings['maintenance_message'] ?? 'API sedang dalam pemeliharaan.';
            $response = ResponseHelper::error(503, $msg);
            $this->recordLog($request, $requestId, $method, $rawPath, $ip, $msisdn, null, $response, 'maintenance', $msg, $startTime, $logPayloads);
            return $this->withGatewayHeaders($response, $requestId, $allowedOrigins);
        }

        // 2. IP Firewall Check
        $ipCheck = $this->checkIpRules($config['ip_rules'] ?? [], $ip);
        if ($ipCheck['blocked']) {
            $reason = $ipCheck['reason'] ?: 'IP Anda diblokir oleh administrator.';
            $response = ResponseHelper::error(403, $reason);
            $this->recordLog($request, $requestId, $method, $rawPath, $ip, $msisdn, null, $response, 'blocked_ip', $reason, $startTime, $logPayloads);
            return $this->withGatewayHeaders($response, $requestId, $allowedOrigins);
        }

        // 3. Endpoint Control Check
        $endpoint = $this->findEndpoint($config['endpoints'] ?? [], $normalizedPath);
        if ($endpoint && (int) $endpoint['is_enabled'] === 0) {
            $msg = !empty($endpoint['maintenance_message'])
                ? $endpoint['maintenance_message']
                : "Endpoint {$normalizedPath} sedang dinonaktifkan.";
            $response = ResponseHelper::error(503, $msg);
            $this->recordLog($request, $requestId, $method, $rawPath, $ip, $msisdn, null, $response, 'endpoint_disabled', $msg, $startTime, $logPayloads);
            return $this->withGatewayHeaders($response, $requestId, $allowedOrigins);
        }

        // 4. API Key Check
        $requireKey = $endpoint && $endpoint['require_api_key'] !== null
            ? (bool) $endpoint['require_api_key']
            : (($settings['require_api_key'] ?? '1') === '1');

        $providedKey = $this->extractApiKey($request);
        if ($requireKey || $providedKey !== '') {
            if ($providedKey === '') {
                $reason = 'API Key wajib disertakan pada header X-API-Key atau parameter api_key.';
                $response = ResponseHelper::error(401, $reason);
                $this->recordLog($request, $requestId, $method, $rawPath, $ip, $msisdn, null, $response, 'blocked_key', $reason, $startTime, $logPayloads);
                return $this->withGatewayHeaders($response, $requestId, $allowedOrigins);
            }

            $apiKeyCheck = $this->validateApiKey($config['api_keys'] ?? [], $providedKey, $ip);
            if ($apiKeyCheck['error'] !== null) {
                $reason = $apiKeyCheck['error'];
                $response = ResponseHelper::error(401, $reason);
                $this->recordLog($request, $requestId, $method, $rawPath, $ip, $msisdn, $apiKeyCheck['record'], $response, 'blocked_key', $reason, $startTime, $logPayloads);
                return $this->withGatewayHeaders($response, $requestId, $allowedOrigins);
            }
            $apiKeyRecord = $apiKeyCheck['record'];
        }

        // 5. Rate Limiting Check
        $rateLimitEnabled = ($settings['global_rate_limit_enabled'] ?? '1') === '1'
            || ($endpoint && !empty($endpoint['rate_limit_max']));

        if ($rateLimitEnabled) {
            $maxRequests = (int) ($apiKeyRecord['rate_limit_max']
                ?? ($endpoint['rate_limit_max'] ?? ($settings['global_rate_limit_max'] ?? 60)));
            $windowSeconds = (int) ($endpoint['rate_limit_window'] ?? ($settings['global_rate_limit_window'] ?? 60));

            if ($maxRequests > 0 && $windowSeconds > 0) {
                $currentCount = $this->countRecentRequests($ip, $apiKeyRecord['id'] ?? null, $windowSeconds);
                if ($currentCount >= $maxRequests) {
                    $reason = "Rate limit terlampaui ({$maxRequests} request per {$windowSeconds} detik).";
                    $response = ResponseHelper::error(429, $reason);
                    $response->headers->set('Retry-After', (string) $windowSeconds);
                    $this->recordLog($request, $requestId, $method, $rawPath, $ip, $msisdn, $apiKeyRecord, $response, 'rate_limited', $reason, $startTime, $logPayloads);
                    return $this->withGatewayHeaders($response, $requestId, $allowedOrigins, [
                        'limit' => $maxRequests,
                        'remaining' => 0,
                    ]);
                }

                $rateLimitInfo = [
                    'limit' => $maxRequests,
                    'remaining' => max(0, $maxRequests - $currentCount - 1),
                ];
            }
        }

        // 6. Update API Key Usage (DB modes; HTTP mode updates on log push)
        if ($apiKeyRecord && $this->mode !== 'http') {
            $this->touchApiKey((int) $apiKeyRecord['id']);
        }

        // 7. Dispatch to Router
        $decision = 'allowed';
        $errorReason = null;

        try {
            $response = $next($request);
            if ($response->getStatusCode() >= 500) {
                $decision = 'error';
            }
        } catch (HttpExceptionInterface $e) {
            $response = ResponseHelper::error($e->getStatusCode(), $e->getMessage() ?: 'Endpoint tidak ditemukan');
            $decision = 'error';
            $errorReason = $e->getMessage() ?: 'HTTP ' . $e->getStatusCode();
        } catch (Throwable $e) {
            $response = ResponseHelper::error(500, 'Internal server error: ' . $e->getMessage());
            $decision = 'error';
            $errorReason = $e->getMessage();
        }

        if ($this->mode === 'http' && $decision === 'allowed') {
            $this->recordLocalRateLimitHit($ip, $apiKeyRecord['id'] ?? null);
        }

        $this->recordLog($request, $requestId, $method, $rawPath, $ip, $msisdn, $apiKeyRecord, $response, $decision, $errorReason, $startTime, $logPayloads);

        return $this->withGatewayHeaders($response, $requestId, $allowedOrigins, $rateLimitInfo);
    }

    private function loadEnvFile(string $path): array
    {
        if (!file_exists($path)) {
            return [];
        }

        $vars = [];
        $lines = file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($lines === false) {
            return [];
        }

        foreach ($lines as $line) {
            $line = trim($line);
            if ($line === '' || str_starts_with($line, '#') || !str_contains($line, '=')) {
                continue;
            }
            [$k, $v] = explode('=', $line, 2);
            $k = trim($k);
            $v = trim($v);
            if ((str_starts_with($v, '"') && str_ends_with($v, '"')) || (str_starts_with($v, "'") && str_ends_with($v, "'"))) {
                $v = substr($v, 1, -1);
            }
            $vars[$k] = $v;
        }

        return $vars;
    }

    private function loadConfig(): ?array
    {
        if ($this->mode === 'http') {
            return $this->loadConfigFromHttp();
        }

        $pdo = $this->getConnection();
        if (!$pdo) {
            return null;
        }

        try {
            $now = gmdate('Y-m-d H:i:s');

            $settingsRows = $pdo->query('SELECT `key`, `value` FROM api_settings')->fetchAll();
            $settings = [];
            foreach ($settingsRows as $row) {
                $settings[$row['key']] = $row['value'];
            }

            $endpoints = $pdo->query('SELECT id, path, method, is_enabled, rate_limit_max, rate_limit_window, require_api_key, maintenance_message FROM api_endpoints')->fetchAll();

            $ipStmt = $pdo->prepare('SELECT ip_address, type, reason FROM api_ip_rules WHERE is_active = 1 AND (expires_at IS NULL OR expires_at > ?)');
            $ipStmt->execute([$now]);
            $ipRules = $ipStmt->fetchAll();

            $apiKeys = $pdo->query('SELECT id, name, `key`, is_active, rate_limit_max, allowed_ips, expires_at FROM api_keys')->fetchAll();

            return [
                'settings' => $settings,
                'endpoints' => $endpoints,
                'ip_rules' => $ipRules,
                'api_keys' => $apiKeys,
            ];
        } catch (Throwable) {
            return null;
        }
    }

    private function loadConfigFromHttp(): ?array
    {
        $cacheFile = $this->storageDir . '/gateway_config.json';
        $ttl = max(1, (int) ($this->env['GATEWAY_CACHE_TTL'] ?? 15));

        if (file_exists($cacheFile) && (time() - filemtime($cacheFile)) < $ttl) {
            $cached = json_decode((string) file_get_contents($cacheFile), true);
            if (is_array($cached)) {
                return $cached;
            }
        }

        $baseUrl = rtrim((string) ($this->env['WEB_ADMIN_URL'] ?? ''), '/');
        $secret = (string) ($this->env['GATEWAY_SECRET'] ?? '');
        if ($baseUrl === '' || $secret === '') {
            return file_exists($cacheFile) ? json_decode((string) file_get_contents($cacheFile), true) : null;
        }

        $ch = curl_init($baseUrl . '/gateway-sync/config');
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 3,
            CURLOPT_CONNECTTIMEOUT => 2,
            CURLOPT_HTTPHEADER => [
                'Accept: application/json',
                'X-Gateway-Secret: ' . $secret,
            ],
        ]);
        $body = curl_exec($ch);
        $httpCode = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($httpCode === 200 && is_string($body)) {
            $decoded = json_decode($body, true);
            if (is_array($decoded)) {
                @file_put_contents($cacheFile, $body, LOCK_EX);
                return $decoded;
            }
        }

        // Fallback to stale cache if web admin is temporarily unreachable
        if (file_exists($cacheFile)) {
            $stale = json_decode((string) file_get_contents($cacheFile), true);
            if (is_array($stale)) {
                return $stale;
            }
        }

        return null;
    }

    private function getConnection(): ?PDO
    {
        if ($this->pdo !== null) {
            return $this->pdo;
        }

        try {
            if ($this->mode === 'mysql') {
                $host = $this->env['DB_HOST'] ?? '127.0.0.1';
                $port = $this->env['DB_PORT'] ?? '3306';
                $db = $this->env['DB_DATABASE'] ?? 'pbo_api_admin';
                $user = $this->env['DB_USERNAME'] ?? 'root';
                $pass = $this->env['DB_PASSWORD'] ?? '';

                $dsn = "mysql:host={$host};port={$port};dbname={$db};charset=utf8mb4";
                $pdo = new PDO($dsn, $user, $pass, [
                    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                    PDO::ATTR_TIMEOUT => 3,
                ]);
                $this->pdo = $pdo;
                return $this->pdo;
            }

            // Default: sqlite
            $rawSqlitePath = $this->env['DB_SQLITE_PATH'] ?? '../web/database/database.sqlite';
            $sqlitePath = str_starts_with($rawSqlitePath, '/')
                ? $rawSqlitePath
                : dirname(__DIR__, 2) . '/' . $rawSqlitePath;

            if (!file_exists($sqlitePath)) {
                return null;
            }

            $pdo = new PDO('sqlite:' . $sqlitePath, null, null, [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            ]);
            $pdo->exec('PRAGMA busy_timeout = 3000;');
            $this->pdo = $pdo;
            return $this->pdo;
        } catch (Throwable) {
            return null;
        }
    }

    private function resolveClientIp(Request $request): string
    {
        $forwarded = $request->headers->get('X-Forwarded-For');
        if ($forwarded) {
            $parts = array_map('trim', explode(',', $forwarded));
            if (!empty($parts[0])) {
                return $parts[0];
            }
        }
        return $request->getClientIp() ?: ($_SERVER['REMOTE_ADDR'] ?? '127.0.0.1');
    }

    private function normalizePath(string $path): string
    {
        $path = '/' . trim($path, '/');
        if ($path === '/api') {
            return '/';
        }
        if (str_starts_with($path, '/api/')) {
            return substr($path, 4) ?: '/';
        }
        return $path;
    }

    private function checkIpRules(array $rules, string $ip): array
    {
        foreach ($rules as $rule) {
            if (($rule['type'] ?? '') === 'allow' && $this->ipMatches($ip, $rule['ip_address'])) {
                return ['blocked' => false, 'reason' => null];
            }
        }

        foreach ($rules as $rule) {
            if (($rule['type'] ?? '') === 'block' && $this->ipMatches($ip, $rule['ip_address'])) {
                return ['blocked' => true, 'reason' => $rule['reason'] ?? null];
            }
        }

        return ['blocked' => false, 'reason' => null];
    }

    private function ipMatches(string $ip, string $pattern): bool
    {
        $pattern = trim($pattern);
        if ($pattern === '*' || $pattern === $ip) {
            return true;
        }
        if (str_contains($pattern, '*')) {
            $regex = '/^' . str_replace('\*', '.*', preg_quote($pattern, '/')) . '$/';
            return (bool) preg_match($regex, $ip);
        }
        return false;
    }

    private function findEndpoint(array $endpoints, string $normalizedPath): ?array
    {
        foreach ($endpoints as $ep) {
            if (($ep['path'] ?? '') === $normalizedPath) {
                return $ep;
            }
        }
        return null;
    }

    private function extractApiKey(Request $request): string
    {
        $headerKey = trim((string) $request->headers->get('X-API-Key', ''));
        if ($headerKey !== '') {
            return $headerKey;
        }

        $auth = trim((string) $request->headers->get('Authorization', ''));
        if (stripos($auth, 'Bearer ') === 0) {
            return trim(substr($auth, 7));
        }

        return trim((string) $request->input('api_key', ''));
    }

    private function validateApiKey(array $apiKeys, string $key, string $ip): array
    {
        $record = null;
        foreach ($apiKeys as $k) {
            if (($k['key'] ?? '') === $key) {
                $record = $k;
                break;
            }
        }

        if (!$record) {
            return ['record' => null, 'error' => 'API Key tidak valid.'];
        }

        if ((int) ($record['is_active'] ?? 0) !== 1) {
            return ['record' => $record, 'error' => 'API Key telah dinonaktifkan.'];
        }

        if (!empty($record['expires_at']) && strtotime($record['expires_at']) <= time()) {
            return ['record' => $record, 'error' => 'API Key telah kedaluwarsa.'];
        }

        if (!empty($record['allowed_ips']) && trim($record['allowed_ips']) !== '*') {
            $allowedList = array_filter(array_map('trim', explode(',', $record['allowed_ips'])));
            $matched = false;
            foreach ($allowedList as $pattern) {
                if ($this->ipMatches($ip, $pattern)) {
                    $matched = true;
                    break;
                }
            }
            if (!$matched) {
                return ['record' => $record, 'error' => "IP {$ip} tidak diizinkan menggunakan API Key ini."];
            }
        }

        return ['record' => $record, 'error' => null];
    }

    private function countRecentRequests(string $ip, ?int $apiKeyId, int $windowSeconds): int
    {
        if ($this->mode === 'http') {
            $file = $this->getRateLimitFile($ip, $apiKeyId);
            if (!file_exists($file)) {
                return 0;
            }
            $cutoff = time() - $windowSeconds;
            $timestamps = json_decode((string) file_get_contents($file), true);
            if (!is_array($timestamps)) {
                return 0;
            }
            $valid = array_values(array_filter($timestamps, static fn($ts) => (int) $ts >= $cutoff));
            return count($valid);
        }

        $pdo = $this->getConnection();
        if (!$pdo) {
            return 0;
        }

        try {
            $since = gmdate('Y-m-d H:i:s', time() - $windowSeconds);
            if ($apiKeyId !== null) {
                $stmt = $pdo->prepare("
                    SELECT COUNT(*) FROM api_request_logs
                    WHERE api_key_id = ? AND decision = 'allowed' AND created_at >= ?
                ");
                $stmt->execute([$apiKeyId, $since]);
            } else {
                $stmt = $pdo->prepare("
                    SELECT COUNT(*) FROM api_request_logs
                    WHERE ip_address = ? AND decision = 'allowed' AND created_at >= ?
                ");
                $stmt->execute([$ip, $since]);
            }
            return (int) $stmt->fetchColumn();
        } catch (Throwable) {
            return 0;
        }
    }

    private function recordLocalRateLimitHit(string $ip, ?int $apiKeyId): void
    {
        $dir = $this->storageDir . '/ratelimits';
        if (!is_dir($dir)) {
            @mkdir($dir, 0775, true);
        }
        $file = $this->getRateLimitFile($ip, $apiKeyId);
        $cutoff = time() - 3600;
        $timestamps = file_exists($file) ? json_decode((string) file_get_contents($file), true) : [];
        if (!is_array($timestamps)) {
            $timestamps = [];
        }
        $timestamps = array_values(array_filter($timestamps, static fn($ts) => (int) $ts >= $cutoff));
        $timestamps[] = time();
        @file_put_contents($file, json_encode($timestamps), LOCK_EX);
    }

    private function getRateLimitFile(string $ip, ?int $apiKeyId): string
    {
        $key = $apiKeyId !== null ? 'key_' . $apiKeyId : 'ip_' . md5($ip);
        return $this->storageDir . '/ratelimits/' . $key . '.json';
    }

    private function touchApiKey(int $apiKeyId): void
    {
        $pdo = $this->getConnection();
        if (!$pdo) {
            return;
        }

        try {
            $stmt = $pdo->prepare('
                UPDATE api_keys
                SET request_count = request_count + 1, last_used_at = ?
                WHERE id = ?
            ');
            $stmt->execute([gmdate('Y-m-d H:i:s'), $apiKeyId]);
        } catch (Throwable) {
            // Ignore
        }
    }

    private function recordLog(
        Request $request,
        string $requestId,
        string $method,
        string $path,
        string $ip,
        string $msisdn,
        ?array $apiKeyRecord,
        Response $response,
        string $decision,
        ?string $blockReason,
        float $startTime,
        bool $logPayloads
    ): void {
        try {
            $durationMs = (int) round((microtime(true) - $startTime) * 1000);
            $now = gmdate('Y-m-d H:i:s');

            $headers = [];
            foreach ($request->headers->all() as $k => $v) {
                $val = is_array($v) ? implode(', ', $v) : (string) $v;
                if (strtolower($k) === 'x-api-key' || strtolower($k) === 'authorization') {
                    $val = substr($val, 0, 12) . '***';
                }
                $headers[$k] = $val;
            }

            $payloadStr = null;
            $responseStr = null;

            if ($logPayloads) {
                $inputs = $request->all();
                $payloadStr = !empty($inputs)
                    ? json_encode($inputs, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)
                    : ($request->getContent() ?: null);

                $content = $response->getContent();
                $responseStr = $content !== false ? mb_substr($content, 0, 16000) : null;
            }

            $row = [
                'request_id' => $requestId,
                'method' => $method,
                'path' => $path,
                'full_url' => $request->fullUrl(),
                'ip_address' => $ip,
                'user_agent' => mb_substr((string) $request->userAgent(), 0, 500),
                'api_key_id' => $apiKeyRecord['id'] ?? null,
                'api_key_name' => $apiKeyRecord['name'] ?? null,
                'msisdn' => $msisdn !== '' ? mb_substr($msisdn, 0, 32) : null,
                'request_headers' => json_encode($headers, JSON_UNESCAPED_SLASHES),
                'request_payload' => $payloadStr,
                'response_status' => $response->getStatusCode(),
                'response_body' => $responseStr,
                'decision' => $decision,
                'block_reason' => $blockReason,
                'duration_ms' => $durationMs,
                'created_at' => $now,
            ];

            if ($this->mode === 'http') {
                $this->pushLogToHttp($row);
                return;
            }

            $pdo = $this->getConnection();
            if (!$pdo) {
                return;
            }

            $stmt = $pdo->prepare('
                INSERT INTO api_request_logs (
                    request_id, method, path, full_url, ip_address, user_agent,
                    api_key_id, api_key_name, msisdn, request_headers, request_payload,
                    response_status, response_body, decision, block_reason, duration_ms, created_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?
                )
            ');

            $stmt->execute(array_values($row));
        } catch (Throwable) {
            // Never break API response if logging fails
        }
    }

    private function pushLogToHttp(array $row): void
    {
        $baseUrl = rtrim((string) ($this->env['WEB_ADMIN_URL'] ?? ''), '/');
        $secret = (string) ($this->env['GATEWAY_SECRET'] ?? '');
        if ($baseUrl === '' || $secret === '') {
            return;
        }

        $ch = curl_init($baseUrl . '/gateway-sync/log');
        curl_setopt_array($ch, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => json_encode($row, JSON_UNESCAPED_SLASHES),
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 2,
            CURLOPT_CONNECTTIMEOUT => 1,
            CURLOPT_HTTPHEADER => [
                'Content-Type: application/json',
                'Accept: application/json',
                'X-Gateway-Secret: ' . $secret,
            ],
        ]);
        curl_exec($ch);
        curl_close($ch);
    }

    private function withGatewayHeaders(
        Response $response,
        string $requestId,
        string $allowedOrigins,
        ?array $rateLimitInfo = null
    ): Response {
        $response->headers->set('X-Request-Id', $requestId);
        $response->headers->set('Access-Control-Allow-Origin', $allowedOrigins ?: '*');
        $response->headers->set('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
        $response->headers->set('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-API-Key');

        if ($rateLimitInfo !== null) {
            $response->headers->set('X-RateLimit-Limit', (string) $rateLimitInfo['limit']);
            $response->headers->set('X-RateLimit-Remaining', (string) $rateLimitInfo['remaining']);
        }

        return $response;
    }
}
