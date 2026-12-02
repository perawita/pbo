<?php

namespace App\Helpers;

use Illuminate\Http\JsonResponse;

class ResponseHelper
{
    public static function json(array $payload, int $defaultCode = 200): JsonResponse
    {
        $httpCode = isset($payload['http_code']) && is_int($payload['http_code']) && $payload['http_code'] >= 100 && $payload['http_code'] <= 599
            ? $payload['http_code']
            : $defaultCode;

        return new JsonResponse(
            $payload,
            $httpCode,
            [],
            JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES
        );
    }

    public static function error(int $code, string $message, array $errors = []): JsonResponse
    {
        return new JsonResponse(
            [
                'status'   => 'error',
                'message'  => $message,
                'errors'   => $errors,
                'code'     => $code,
                'error_id' => bin2hex(random_bytes(8)),
            ],
            $code,
            [],
            JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES
        );
    }
}
