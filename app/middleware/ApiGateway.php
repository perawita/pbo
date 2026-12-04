<?php

namespace App\Middleware;

use App\Helpers\ResponseHelper;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;
use Throwable;

class ApiGateway
{
    private array $env = [];

    public function __construct(?array $overrideEnv = null)
    {
        $apiRoot = dirname(__DIR__, 2);
        $this->env = $overrideEnv ?? $this->loadEnvFile($apiRoot . '/.env');
    }

    private function getEnv(string $key, string $default = ''): string
    {
        if (array_key_exists($key, $this->env) && $this->env[$key] !== '') {
            return (string) $this->env[$key];
        }
        if (isset($_ENV[$key]) && $_ENV[$key] !== '') {
            return (string) $_ENV[$key];
        }
        if (isset($_SERVER[$key]) && $_SERVER[$key] !== '') {
            return (string) $_SERVER[$key];
        }
        $val = getenv($key);
        return ($val !== false && $val !== '') ? (string) $val : $default;
    }

    public function handle(Request $request, callable $next): Response
    {
        $requestId = bin2hex(random_bytes(8));
        $method = strtoupper($request->getMethod());
        $allowedOrigins = $this->getEnv('ALLOWED_ORIGINS', '*');

        // Handle CORS Preflight
        if ($method === 'OPTIONS') {
            return $this->withHeaders(new Response('', 204), $requestId, $allowedOrigins);
        }

        // Validasi API Key dari api/.env atau Vercel Environment Variables
        $requireKey = filter_var($this->getEnv('REQUIRE_API_KEY', 'true'), FILTER_VALIDATE_BOOLEAN);
        if ($requireKey) {
            $providedKey = $this->extractApiKey($request);
            if ($providedKey === '') {
                return $this->withHeaders(
                    ResponseHelper::error(401, 'API Key wajib disertakan pada header X-API-Key, Authorization Bearer, atau parameter api_key.'),
                    $requestId,
                    $allowedOrigins
                );
            }

            if (!$this->isValidEnvKey($providedKey)) {
                return $this->withHeaders(
                    ResponseHelper::error(401, 'API Key tidak valid.'),
                    $requestId,
                    $allowedOrigins
                );
            }
        }

        try {
            $response = $next($request);
        } catch (HttpExceptionInterface $e) {
            $response = ResponseHelper::error($e->getStatusCode(), $e->getMessage() ?: 'Endpoint tidak ditemukan');
        } catch (Throwable $e) {
            $response = ResponseHelper::error(500, 'Internal server error: ' . $e->getMessage());
        }

        return $this->withHeaders($response, $requestId, $allowedOrigins);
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

    private function isValidEnvKey(string $providedKey): bool
    {
        $rawKeys = $this->getEnv('API_KEYS', $this->getEnv('API_KEY', ''));
        $keys = array_filter(array_map('trim', explode(',', $rawKeys)));

        foreach ($keys as $validKey) {
            if ($validKey !== '' && hash_equals($validKey, $providedKey)) {
                return true;
            }
        }

        return false;
    }

    private function withHeaders(Response $response, string $requestId, string $allowedOrigins): Response
    {
        $response->headers->set('X-Request-Id', $requestId);
        $response->headers->set('Access-Control-Allow-Origin', $allowedOrigins ?: '*');
        $response->headers->set('Access-Control-Allow-Methods', 'POST, OPTIONS');
        $response->headers->set('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-API-Key');

        return $response;
    }
}
