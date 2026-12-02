<?php

namespace App\Controllers;

use App\Helpers\ResponseHelper;
use App\Services\ClientService;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Throwable;

class ClientController
{
    public function sendNumber(Request $request): JsonResponse
    {
        $nomor = trim((string) $request->input('nomor', ''));
        if ($nomor === '') {
            return ResponseHelper::error(400, 'Parameter "nomor" wajib diisi');
        }

        try {
            $clientService = new ClientService($nomor);
            $result = $clientService->authenticate();
            return ResponseHelper::json($result);
        } catch (Throwable $e) {
            return ResponseHelper::error(500, $e->getMessage());
        }
    }

    public function sendOtp(Request $request): JsonResponse
    {
        $nomor = trim((string) $request->input('nomor', ''));
        $otp   = trim((string) $request->input('otp', ''));

        if ($nomor === '' || $otp === '') {
            return ResponseHelper::error(400, 'Parameter "nomor" dan "otp" wajib diisi');
        }

        try {
            $clientService = new ClientService($nomor);
            $result = $clientService->processValidatiOtp($otp, $nomor);
            return ResponseHelper::json($result);
        } catch (Throwable $e) {
            return ResponseHelper::error(500, $e->getMessage());
        }
    }
}
