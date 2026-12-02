<?php

namespace App\Services;

use App\Helpers\ClientHelper;
use DateTime;
use DateTimeZone;
use Exception;

class ClientService
{

    protected $number = null;
    protected $ENCRYPTION_KEY;
    protected $AXIATA_CIAM_CLIENT_ID;
    protected $AXIATA_CIAM_CLIENT_SECRET;
    protected $AXIATA_CIAM_HMAC_KEY;
    protected $AUTH_BASIC;

    public function __construct($number)
    {
        // Konfigurasi Kredensial Axiata CIAM
        $this->ENCRYPTION_KEY = '5dccbf08920a5527b99e222789c34bb7';
        $this->AXIATA_CIAM_CLIENT_ID = '9fc97ed1-6a30-48d5-9516-60c53ce3a135';
        $this->AXIATA_CIAM_CLIENT_SECRET = 'YDWmF4LJj9XIKwQnzy2e2lb0tJQb29o3';
        $this->AXIATA_CIAM_HMAC_KEY = '18b4d589826af50241177961590e6693';
        $this->AUTH_BASIC = 'Basic ' . base64_encode($this->AXIATA_CIAM_CLIENT_ID . ':' . $this->AXIATA_CIAM_CLIENT_SECRET);

        $this->number = $number;
    }

    private function convertMsisdn($msisdn)
    {
        if (substr($msisdn, 0, 1) === '0') {
            $this->number = '62' . substr($msisdn, 1);
        } else {
            $this->number = $msisdn;
        }
    }

    public function generateUUID()
    {
        return sprintf(
            '%04x%04x-%04x-%04x-%04x-%04x%04x%04x',
            mt_rand(0, 0xffff),
            mt_rand(0, 0xffff),
            mt_rand(0, 0xffff),
            mt_rand(0, 0x0fff) | 0x4000,
            mt_rand(0, 0x3fff) | 0x8000,
            mt_rand(0, 0xffff),
            mt_rand(0, 0xffff),
            mt_rand(0, 0xffff)
        );
    }

    public function formatDateTime($date)
    {
        $date = new DateTime('now', new DateTimeZone('Asia/Jakarta'));
        $year = $date->format('Y');
        $month = str_pad($date->format('n'), 2, '0', STR_PAD_LEFT);
        $day = str_pad($date->format('j'), 2, '0', STR_PAD_LEFT);
        $hours = str_pad($date->format('H'), 2, '0', STR_PAD_LEFT);
        $minutes = str_pad($date->format('i'), 2, '0', STR_PAD_LEFT);
        $seconds = str_pad($date->format('s'), 2, '0', STR_PAD_LEFT);
        $milliseconds = str_pad((int)($date->format('u') / 1000), 3, '0', STR_PAD_LEFT);
        return "$year-$month-{$day}T$hours:$minutes:$seconds.$milliseconds+0700";
    }

    public function generateXFingerprint($data)
    {
        $iv = str_repeat("\0", 16);
        $encrypted = openssl_encrypt($data, 'AES-256-CBC', $this->AXIATA_CIAM_HMAC_KEY, OPENSSL_RAW_DATA, $iv);
        if ($encrypted === false) {
            throw new Exception('Gagal menghasilkan fingerprint: ' . openssl_error_string());
        }
        return base64_encode($encrypted);
    }

    public function generateIV($xtime)
    {
        $hash = hash('sha256', (string) $xtime);
        return substr($hash, 0, 16);
    }

    public function encryptAES_CBC_256($data, $key, $xtime, $usePadding = true)
    {
        $iv = $this->generateIV($xtime);
        $encrypted = openssl_encrypt(
            $data,
            'aes-256-cbc',
            $key,
            $usePadding ? 0 : OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING,
            $iv
        );
        if ($encrypted === false) {
            throw new Exception('Encryption failed: ' . openssl_error_string());
        }
        $encrypted = str_replace(['+', '/'], ['-', '_'], $encrypted);
        return ['xdata' => $encrypted, 'xtime' => $xtime];
    }

    public function decryptAES_CBC_256($xdata, $key, $xtime, $usePadding = true)
    {
        $iv = $this->generateIV($xtime);
        $xdata = str_replace(['-', '_'], ['+', '/'], $xdata);
        $decrypted = openssl_decrypt(
            $xdata,
            'aes-256-cbc',
            $key,
            $usePadding ? 0 : OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING,
            $iv
        );
        if ($decrypted === false) {
            throw new Exception('Decryption failed: ' . openssl_error_string());
        }
        return $decrypted;
    }

    public function generateSignatureDefault($idtoken, $timestamp, $endPoint)
    {
        $stringEnc = "$idtoken;$timestamp;";
        $keyEnc = "EU4yeKpk5UPeU5R7Uwfi2q2r0gYLXAQpVp5DdAJhKNhv6me7mJTVTQkJvDgBUE4A57HwSUW9a4CTmVruqwhnWtXj8YD9XFe1TzLpaniVcRa1z1rpSzBH7p6wyZ6EEBJX;$idtoken;POST;$endPoint;$timestamp";
        return hash_hmac('sha512', $stringEnc, $keyEnc);
    }

    public function makeCurlRequest($url, $method, $headers, $postFields = null)
    {
        $ch = curl_init();
        curl_setopt($ch, CURLOPT_URL, $url);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_CUSTOMREQUEST, $method);
        curl_setopt($ch, CURLOPT_HTTPHEADER, $headers);
        curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true);
        curl_setopt($ch, CURLOPT_ENCODING, 'gzip, deflate');
        curl_setopt($ch, CURLOPT_HEADER, false);

        if ($postFields !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $postFields);
        }

        $response = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $error = curl_error($ch);
        curl_close($ch);

        if ($response === false) {
            throw new Exception('cURL error: ' . $error);
        }

        return ['response' => $response, 'http_code' => $httpCode];
    }

    private function extractIpAddresses($response)
    {
        preg_match_all('/\b(?:\d{1,3}\.){3}\d{1,3}\b/', $response, $matches);
        preg_match_all('/(?<![A-Za-z0-9_])(?:[A-Fa-f0-9]{0,4}:){2,7}[A-Fa-f0-9]{0,4}(?![A-Za-z0-9_])/', $response, $ipv6Matches);

        $ipAddresses = [];
        foreach (array_merge($matches[0], $ipv6Matches[0]) as $candidate) {
            if (filter_var($candidate, FILTER_VALIDATE_IP)) {
                $ipAddresses[] = $candidate;
            }
        }

        return array_values(array_unique($ipAddresses));
    }

    public function validateMsisdn($msisdn)
    {
        if (empty($msisdn) || !is_string($msisdn) || strpos($msisdn, '62') !== 0 || strlen($msisdn) < 10) {
            throw new Exception('Nomor tidak valid. Harus diawali 62 dan minimal 10 digit.');
        }
    }

    public function validateOtp($otp)
    {
        if (empty($otp) || !is_string($otp) || strlen($otp) !== 6 || !ctype_digit($otp)) {
            throw new Exception('OTP tidak valid. Harus 6 digit angka.');
        }
    }

    private function decodeResponseBody($rawBody)
    {
        if (!is_string($rawBody) || $rawBody === '') {
            return $rawBody;
        }

        $decoded = json_decode($rawBody, true);
        return (json_last_error() === JSON_ERROR_NONE) ? $decoded : $rawBody;
    }

    public function authenticate()
    {
        $this->convertMsisdn($this->number);

        $device_id = md5(time());
        $timepair = ClientHelper::generateTimepair();
        $timestamp = $timepair['request_at'];

        $headers = ClientHelper::getOtpHeaders($device_id, $timestamp);

        $url = "https://gede.ciam.xlaxiata.co.id/realms/xl-ciam/auth/otp?contact={$this->number}&contactType=SMS";
        $result = $this->makeCurlRequest($url, 'GET', $headers);

        return [
            'http_code' => $result['http_code'],
            'number'    => $this->number,
            'response'  => $this->decodeResponseBody($result['response']),
        ];
    }

    public function processValidatiOtp($otp, $msisdn)
    {
        // Validate and convert MSISDN
        $this->convertMsisdn($msisdn);
        $this->validateOtp($otp);

        $device_id = md5(time());
        $timepair = ClientHelper::generateTimepair();
        $requestAt = $timepair['request_at'];
        $requestAtFuture = $timepair['future_at'];

        // Generate signature and headers using AxiataHeaderHelper
        $signature = ClientHelper::generateCiamSignature($requestAtFuture, 'SMS', $this->number, $otp, 'openid');
        $headers = ClientHelper::getTokenHeaders($device_id, $requestAt, $signature);

        // Request body
        $body = "contactType=SMS&code={$otp}&grant_type=password&contact={$this->number}&scope=openid";

        // Make the API request
        $url = 'https://gede.ciam.xlaxiata.co.id/realms/xl-ciam/protocol/openid-connect/token';
        $result = $this->makeCurlRequest($url, 'POST', $headers, $body);

        $decoded = json_decode($result['response'], true);
        $tokenResponse = [
            'http_code' => $result['http_code'],
            'response'  => (json_last_error() === JSON_ERROR_NONE) ? $decoded : $result['response'],
        ];

        if ($result['http_code'] != 200 || !is_array($decoded)) {
            return [
                'http_code'      => $result['http_code'],
                'token_response' => $tokenResponse,
                'login_response' => null,
                'data'           => null,
            ];
        }

        $formattedResponse = [
            'access_token'       => $decoded['access_token'] ?? null,
            'expires_in'         => $decoded['expires_in'] ?? null,
            'refresh_expires_in' => $decoded['refresh_expires_in'] ?? null,
            'refresh_token'      => $decoded['refresh_token'] ?? null,
            'token_type'         => $decoded['token_type'] ?? null,
            'id_token'           => $decoded['id_token'] ?? null,
            'not-before-policy'  => $decoded['not-before-policy'] ?? 0,
            'session_state'      => $decoded['session_state'] ?? null,
            'scope'              => $decoded['scope'] ?? null,
            'device_id'          => $device_id,
        ];

        $id_token = $formattedResponse['id_token'] ?? null;
        $akses    = $formattedResponse['access_token'] ?? null;

        if (!$id_token || !$akses) {
            return [
                'http_code'      => $result['http_code'],
                'token_response' => $tokenResponse,
                'login_response' => null,
                'data'           => $formattedResponse,
            ];
        }

        $data_to_encrypt = [
            "lang" => "id",
            "is_enterprise" => "false",
            "access_token" => $akses,
        ];

        $xtime = time();
        $timestamp = $xtime;
        $encrypted = $this->encryptAES_CBC_256(json_encode($data_to_encrypt), $this->ENCRYPTION_KEY, $xtime);
        $xdata = $encrypted['xdata'];
        $xtime = $encrypted['xtime'];

        $endPoint = 'api/v8/auth/login';
        $signature = $this->generateSignatureDefault($id_token, $timestamp, $endPoint);

        $request_at = $this->formatDateTime(time());
        $request_id = $this->generateUUID();
        $version_app = '8.1.0';

        $curl = curl_init();
        curl_setopt_array($curl, [
            CURLOPT_URL => 'https://api.myxl.xlaxiata.co.id/api/v8/auth/login',
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_ENCODING => '',
            CURLOPT_MAXREDIRS => 10,
            CURLOPT_TIMEOUT => 30,
            CURLOPT_HTTP_VERSION => CURL_HTTP_VERSION_1_1,
            CURLOPT_CUSTOMREQUEST => 'POST',
            CURLOPT_POSTFIELDS => json_encode(['xdata' => $xdata, 'xtime' => $xtime]),
            CURLOPT_HTTPHEADER => [
                'User-Agent: myXL / 8.1.0(1147); com.android.vending; (Xiaomi; M2102J20SG; SDK 31; Android 12)',
                'Accept-Encoding: gzip',
                'x-api-key: vT8tINqHaOxXbGE7eOWAhA==',
                'authorization: Bearer ' . $id_token,
                'x-request-id: ' . $request_id,
                'ax-device-id: ' . $device_id,
                'x-request-at: ' . $request_at,
                'x-version-app: ' . $version_app,
                'x-hv: v3',
                'x-signature-time: ' . $timestamp,
                'x-signature: ' . $signature,
                'content-type: application/json; charset=utf-8',
            ],
        ]);

        $responsew = curl_exec($curl);
        $loginHttpCode = curl_getinfo($curl, CURLINFO_HTTP_CODE);
        $err = curl_error($curl);
        curl_close($curl);

        if ($err) {
            return [
                'http_code'      => $loginHttpCode ?: 502,
                'token_response' => $tokenResponse,
                'login_response' => [
                    'http_code' => $loginHttpCode,
                    'error'     => $err,
                ],
                'data'           => $formattedResponse,
            ];
        }

        $response_data = json_decode($responsew, true);
        $rawLoginBody = (json_last_error() === JSON_ERROR_NONE) ? $response_data : $responsew;
        $decrypted_data = null;
        $final_data = $formattedResponse;

        if (is_array($response_data) && isset($response_data['xdata']) && isset($response_data['xtime'])) {
            $decrypted = $this->decryptAES_CBC_256($response_data['xdata'], $this->ENCRYPTION_KEY, $response_data['xtime']);
            $decoded_decrypted = json_decode($decrypted, true);
            $decrypted_data = (json_last_error() === JSON_ERROR_NONE) ? $decoded_decrypted : $decrypted;

            if (is_array($decoded_decrypted) && isset($decoded_decrypted['data']['subscriber_id'])) {
                $subscriber_id = $decoded_decrypted['data']['subscriber_id'];
                $final_data['encrypted_subscriber_id'] = base64_encode($subscriber_id);
            }
        }

        return [
            'http_code'      => $loginHttpCode ?: $result['http_code'],
            'token_response' => $tokenResponse,
            'login_response' => [
                'http_code' => $loginHttpCode,
                'response'  => $rawLoginBody,
                'decrypted' => $decrypted_data,
            ],
            'data'           => $final_data,
        ];
    }
}