<?php

namespace App\Helpers;

use DateTime;
use DateTimeZone;

class ClientHelper
{
    public static $clientId = '9fc97ed1-6a30-48d5-9516-60c53ce3a135';
    public static $clientSecret = 'YDWmF4LJj9XIKwQnzy2e2lb0tJQb29o3';
    public static $hmacKey = '18b4d589826af50241177961590e6693';
    public static $userAgent = 'myXL / 8.1.0(1147); com.android.vending; (Xiaomi; M2102J20SG; SDK 31; Android 12)';
    public static $fingerprintData = 'Xiaomi|M2102J20SG|id|1080x2265|GMT07:00|172.20.10.2|1.0|Android 12';

    public static function getAuthBasic()
    {
        return 'Basic ' . base64_encode(self::$clientId . ':' . self::$clientSecret);
    }

    public static function generateUUID()
    {
        $data = random_bytes(16);
        $data[6] = chr(ord($data[6]) & 0x0f | 0x40);
        $data[8] = chr(ord($data[8]) & 0x3f | 0x80);
        $hex = bin2hex($data);
        return substr($hex, 0, 8) . '-' . substr($hex, 8, 4) . '-' . substr($hex, 12, 4) . '-' . substr($hex, 16, 4) . '-' . substr($hex, 20);
    }

    /**
     * Generates a request timestamp and a future timestamp (+5 mins) with identical millisecond components.
     * 
     * @return array Array containing 'request_at' and 'future_at' timestamps.
     */
    public static function generateTimepair()
    {
        $now = new DateTime('now', new DateTimeZone('Asia/Jakarta'));
        $ms = str_pad((int)($now->format('u') / 1000), 3, '0', STR_PAD_LEFT);
        
        $requestAt = $now->format('Y-m-d\TH:i:s') . '.' . $ms . '+0700';
        
        $future = clone $now;
        $future->modify('+5 minutes');
        $futureAt = $future->format('Y-m-d\TH:i:s') . '.' . $ms . '+0700';
        
        return [
            'request_at' => $requestAt,
            'future_at'  => $futureAt
        ];
    }

    public static function generateXFingerprint()
    {
        $iv = str_repeat("\0", 16);
        $encrypted = openssl_encrypt(self::$fingerprintData, 'AES-256-CBC', self::$hmacKey, OPENSSL_RAW_DATA, $iv);
        return base64_encode($encrypted);
    }

    public static function generateCiamSignature($timestamp, $contactType, $contact, $code, $scope = 'openid')
    {
        $signatureData = $timestamp . "password" . $contactType . $contact . $code . $scope;
        return base64_encode(hash_hmac('sha256', $signatureData, self::$hmacKey, true));
    }

    public static function getCiamHeaders($deviceId, $requestAt, $requestId, $fingerprint, $signature = null, $contentType = null)
    {
        $headers = [
            'User-Agent: ' . self::$userAgent,
            'Accept-Encoding: gzip',
            'authorization: ' . self::getAuthBasic(),
            'ax-device-id: ' . $deviceId,
            'ax-request-at: ' . $requestAt,
            'ax-request-id: ' . $requestId,
            'ax-fingerprint: ' . $fingerprint
        ];

        if ($signature !== null) {
            $headers[] = 'ax-api-signature: ' . $signature;
        }

        if ($contentType !== null) {
            $headers[] = 'Content-Type: ' . $contentType;
        }

        return $headers;
    }

    public static function getOtpHeaders($deviceId, $requestAt)
    {
        return self::getCiamHeaders($deviceId, $requestAt, self::generateUUID(), self::generateXFingerprint(), null, 'application/json');
    }

    public static function getTokenHeaders($deviceId, $requestAt, $signature = null)
    {
        return self::getCiamHeaders($deviceId, $requestAt, self::generateUUID(), self::generateXFingerprint(), $signature, 'application/x-www-form-urlencoded');
    }

    public static function getExtendSessionHeaders($deviceId, $requestAt)
    {
        $headers = self::getCiamHeaders($deviceId, $requestAt, self::generateUUID(), self::generateXFingerprint(), null, 'application/json');
        $headers[] = 'ax-request-device: Xiaomi';
        $headers[] = 'ax-request-device-model: M2102J20SG';
        return $headers;
    }
}
