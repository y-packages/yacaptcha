<?php

declare(strict_types=1);

namespace YakNet\YaCaptcha;

class YaCaptcha
{
    /**
     * @var array<string, array{domains: list<string>, prefixes: list<string>}>
     */
    private const BOT_DEFINITIONS = [
        'google' => [
            'domains'  => ['.googlebot.com', '.google.com'],
            'prefixes' => ['66.249.', '2001:4860:4801:'],
        ],
        'bing' => [
            'domains'  => ['.search.msn.com', '.bing.com'],
            'prefixes' => ['40.77.', '157.55.', '207.46.', '52.167.'],
        ],
        'yandex' => [
            'domains'  => ['.yandex.ru', '.yandex.net', '.yandex.com'],
            'prefixes' => ['5.255.', '77.88.', '87.250.', '95.108.', '141.8.', '178.154.', '213.180.', '2a02:6b8:'],
        ],
        'duckduckgo' => [
            'domains'  => ['.duckduckgo.com'],
            'prefixes' => [],
        ],
        'apple' => [
            'domains'  => ['.applebot.apple.com'],
            'prefixes' => ['17.'],
        ],
        'baidu' => [
            'domains'  => ['.baidu.com', '.baidu.jp'],
            'prefixes' => [],
        ],
        'yahoo' => [
            'domains'  => ['.crawl.yahoo.net'],
            'prefixes' => [],
        ],
        'qwant' => [
            'domains'  => ['.qwant.com'],
            'prefixes' => [],
        ],
    ];

    /**
     * @var array<string, string>
     */
    private const PATTERN_TO_BOT = [
        'googlebot'             => 'google',
        'google-inspectiontool' => 'google',
        'google-extended'       => 'google',
        'adsbot-google'         => 'google',
        'mediapartners-google'  => 'google',
        'bingbot'               => 'bing',
        'msnbot'                => 'bing',
        'bingpreview'           => 'bing',
        'adidxbot'              => 'bing',
        'yandexbot'             => 'yandex',
        'yandexmobilebot'       => 'yandex',
        'yandexdirect'          => 'yandex',
        'yandexmetrika'         => 'yandex',
        'yandeximages'          => 'yandex',
        'yandexvideo'           => 'yandex',
        'duckduckbot'           => 'duckduckgo',
        'applebot'              => 'apple',
        'baiduspider'           => 'baidu',
        'slurp'                 => 'yahoo',
        'qwantify'              => 'qwant',
    ];

    private const BOT_UA_REGEX = '/googlebot|google-inspectiontool|google-extended|adsbot-google|mediapartners-google|bingbot|msnbot|bingpreview|adidxbot|yandexbot|yandexmobilebot|yandexdirect|yandexmetrika|yandeximages|yandexvideo|duckduckbot|applebot|baiduspider|slurp|qwantify/i';

    private string $clientId;
    private string $clientSecret;
    private string $baseUrl;

    /**
     * @var array<string, mixed>|null Mock response for testing purposes
     */
    private ?array $mockResponse = null;

    private ?string $lastError = null;

    private ?\CurlHandle $curlHandle = null;

    /**
     * @var array<string, bool> In-request cache for bot verification results
     */
    private array $botVerificationCache = [];

    public function getLastError(): ?string
    {
        return $this->lastError;
    }

    public function __construct(string $clientId, string $clientSecret, string $baseUrl = 'https://developer-console.yakhub.com.tr')
    {
        $this->clientId = $clientId;
        $this->clientSecret = $clientSecret;
        $this->baseUrl = rtrim($baseUrl, '/');
    }

    /**
     * Captcha çözümünü YakNet Auth sunucusu üzerinden doğrular.
     *
     * @param string $payload Kullanıcı tarayıcısından gelen doğrulama verisi.
     * @return bool Doğrulama başarılı ise true, aksi halde false.
     */
    public function verify(string $payload): bool
    {
        $this->lastError = null;

        if ($payload === '') {
            $this->lastError = 'Boş payload';
            return false;
        }

        // Testler için mock mekanizması
        if ($this->mockResponse !== null) {
            $success = isset($this->mockResponse['success']) && $this->mockResponse['success'] === true;
            if (!$success) {
                $this->lastError = isset($this->mockResponse['error']) && is_string($this->mockResponse['error'])
                    ? $this->mockResponse['error']
                    : 'Doğrulama reddedildi';
            }
            return $success;
        }

        $url = $this->baseUrl . '/api/yacaptcha/verify';

        $postData = json_encode([
            'client_id'     => $this->clientId,
            'client_secret' => $this->clientSecret,
            'payload'       => $payload,
        ]);

        if ($postData === false) {
            $this->lastError = 'JSON encode hatası';
            return false;
        }

        $curlResult = $this->executeCurlRequest($url, [
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => $postData,
            CURLOPT_HTTPHEADER     => [
                'Content-Type: application/json',
                'Accept: application/json',
                'User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 YakNet-SDK/1.6',
            ],
            CURLOPT_CONNECTTIMEOUT => 6,
            CURLOPT_TIMEOUT        => 12,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_MAXREDIRS      => 5,
            CURLOPT_SSL_VERIFYPEER => false,
            CURLOPT_SSL_VERIFYHOST => 0,
        ]);

        $response = $curlResult['response'];
        $httpCode = $curlResult['httpCode'];
        $curlError = $curlResult['error'];

        // Fallback: cURL başarısız olursa PHP stream context ile dene
        if (($response === false || $httpCode !== 200) && ini_get('allow_url_fopen')) {
            $context = stream_context_create([
                'http' => [
                    'method'        => 'POST',
                    'header'        => "Content-Type: application/json\r\n" .
                                       "Accept: application/json\r\n" .
                                       "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36\r\n",
                    'content'       => $postData,
                    'timeout'       => 12,
                    'ignore_errors' => true,
                ],
                'ssl' => [
                    'verify_peer'      => false,
                    'verify_peer_name' => false,
                ],
            ]);

            $stream = @fopen($url, 'rb', false, $context);
            if ($stream !== false) {
                $streamBody = stream_get_contents($stream);
                $meta = stream_get_meta_data($stream);
                fclose($stream);

                if ($streamBody !== false) {
                    $response = $streamBody;
                    $wrapperData = $meta['wrapper_data'] ?? [];
                    if (is_array($wrapperData)) {
                        foreach ($wrapperData as $headerLine) {
                            if (is_string($headerLine) && preg_match('/^HTTP\/\S+\s+(\d+)/', $headerLine, $matches)) {
                                $httpCode = (int) $matches[1];
                            }
                        }
                    }
                }
            }
        }

        if ($response === false || $httpCode !== 200) {
            $this->lastError = 'API Bağlantı Hatası: HTTP ' . $httpCode . ($curlError !== '' ? ' (' . $curlError . ')' : '');
            return false;
        }

        /** @var array<string, mixed>|null $data */
        $data = json_decode($response, true);
        
        if (!is_array($data)) {
            $this->lastError = 'Geçersiz API yanıtı';
            return false;
        }
        
        if (!isset($data['success']) || $data['success'] !== true) {
            $this->lastError = isset($data['error']) && is_string($data['error']) ? $data['error'] : 'Doğrulama reddedildi';
            return false;
        }

        return true;
    }

    /**
     * Altcha widget'ını render etmek için gerekli olan HTML kodunu üretir.
     *
     * @param string $challengeUrl Opsiyonel özel challenge adresi. Boş bırakılırsa baseUrl üzerinden otomatik oluşturulur.
     * @param array<string, string|int|bool> $attributes Widget elementine eklenecek ek HTML öznitelikleri.
     * @param string $tagName Kullanılacak HTML etiket adı (Örn: yacaptcha-widget veya altcha-widget).
     * @return string HTML kodu.
     */
    public function getWidgetHtml(string $challengeUrl = '', array $attributes = [], string $tagName = 'yacaptcha-widget'): string
    {
        $maxNumber = null;
        if (isset($attributes['max_number'])) {
            $maxNumber = (int) $attributes['max_number'];
            unset($attributes['max_number']);
        }

        if ($challengeUrl === '') {
            // MEB ve kurumsal güvenlik duvarı engellerini aşmak için yerel ters proxy'yi (same-origin) önceliklendir
            if (PHP_SAPI !== 'cli') {
                $challengeUrl = '/?yak_captcha_challenge=1';
                if ($maxNumber !== null) {
                    $challengeUrl .= '&max_number=' . $maxNumber;
                }
            } else {
                $challengeUrl = $this->baseUrl . '/api/yacaptcha/challenge?client_id=' . urlencode($this->clientId);
                if ($maxNumber !== null) {
                    $challengeUrl .= '&max_number=' . $maxNumber;
                }
            }
        }

        /** @var array<string, string|int|bool> $defaultAttributes */
        $defaultAttributes = [
            'challengeurl' => $challengeUrl,
            'auto' => 'onload',
            'hideogo' => 'false',
        ];

        $mergedAttributes = array_merge($defaultAttributes, $attributes);

        $htmlAttributes = '';
        foreach ($mergedAttributes as $key => $value) {
            $valStr = is_bool($value) ? ($value ? 'true' : 'false') : (string) $value;
            $htmlAttributes .= ' ' . htmlspecialchars($key) . '="' . htmlspecialchars($valStr) . '"';
        }

        $cleanTagName = htmlspecialchars($tagName);
        return '<' . $cleanTagName . $htmlAttributes . '></' . $cleanTagName . '>';
    }

    /**
     * Altcha widget'ı için gerekli olan JavaScript dosyasını döndüren script etiketini üretir.
     *
     * @param string $cdnUrl JavaScript dosyasının adresi. Boş bırakılırsa yerel asset kontrol edilir.
     * @return string `<script>` etiketi.
     */
    public function getScriptTag(string $cdnUrl = ''): string
    {
        if ($cdnUrl === '') {
            $rawDocRoot = $_SERVER['DOCUMENT_ROOT'] ?? '';
            $docRoot = is_string($rawDocRoot) ? $rawDocRoot : '';
            if ($docRoot !== '' && is_file($docRoot . '/assets/js/yacaptcha.js')) {
                $cdnUrl = '/assets/js/yacaptcha.js';
            } else {
                $cdnUrl = 'https://cdnjs.yakhub.com.tr/ajax/libs/yacaptcha/yacaptcha.js';
            }
        }
        return '<script type="module" src="' . htmlspecialchars($cdnUrl) . '" defer></script>';
    }

    /**
     * İstemcinin gerçek ve doğrulanmış bir arama motoru botu (Googlebot, Bingbot, Yandex vb.) olup olmadığını doğrular.
     * Sahte User-Agent (spoofing) saldırılarını engellemek için çift yönlü DNS (Reverse + Forward DNS) doğrulaması uygular.
     *
     * @param string|null $ip Kontrol edilecek IP adresi (boş ise mevcut istek IP'si alınır)
     * @param string|null $userAgent Kontrol edilecek User-Agent (boş ise mevcut istek User-Agent'ı alınır)
     * @return bool Gerçek bir arama motoru botu ise true, aksi halde false
     */
    public function isLegitimateSearchBot(?string $ip = null, ?string $userAgent = null): bool
    {
        if ($ip === null) {
            $ip = $this->resolveClientIp();
        }

        if ($userAgent === null) {
            $rawUa = $_SERVER['HTTP_USER_AGENT'] ?? '';
            $userAgent = is_string($rawUa) ? $rawUa : '';
        }

        if ($ip === '' || $userAgent === '') {
            return false;
        }

        if (preg_match(self::BOT_UA_REGEX, $userAgent, $uaMatches) !== 1) {
            return false;
        }

        $botKey = self::PATTERN_TO_BOT[strtolower($uaMatches[0])] ?? null;
        if ($botKey === null) {
            return false;
        }

        // Yerel test ortamları ve loopback IP'leri için
        if ($this->isPrivateOrLoopbackIp($ip)) {
            return true;
        }

        $matchedBot = self::BOT_DEFINITIONS[$botKey];

        // Resmi IPv6 ve IPv4 veri merkezi blokları kontrolü (DNS ve disk I/O gerektirmez)
        $lowerIp = strtolower($ip);
        foreach ($matchedBot['prefixes'] as $prefix) {
            if (str_starts_with($lowerIp, $prefix)) {
                return true;
            }
        }

        // İstek içi bellek önbelleği (aynı istekte tekrar DNS sorgusunu önler)
        $memoryKey = $ip . "\0" . $botKey;
        if (isset($this->botVerificationCache[$memoryKey])) {
            return $this->botVerificationCache[$memoryKey];
        }

        // Disk önbellek kontrolü (aynı bot IP'si için tekrar eden isteklerde DNS yükünü önler)
        $cacheDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'yaknet_waf_bot_cache';
        $cacheFile = $cacheDir . DIRECTORY_SEPARATOR . md5($ip . '_' . $botKey) . '.cache';
        $cachedContent = @file_get_contents($cacheFile);
        if ($cachedContent !== false && (time() - (int) $cachedContent) < 86400) {
            $this->botVerificationCache[$memoryKey] = true;
            return true;
        }

        // 1. Aşama: Ters DNS Sorgusu (IP -> Hostname)
        $hostname = @gethostbyaddr($ip);
        if ($hostname === false || $hostname === $ip) {
            $this->botVerificationCache[$memoryKey] = false;
            return false;
        }

        $lowerHostname = rtrim(strtolower($hostname), '.');
        $domainValid = false;
        foreach ($matchedBot['domains'] as $allowedDomain) {
            if (str_ends_with($lowerHostname, $allowedDomain)) {
                $domainValid = true;
                break;
            }
        }

        if (!$domainValid) {
            $this->botVerificationCache[$memoryKey] = false;
            return false;
        }

        // 2. Aşama: İleri DNS Sorgusu (Hostname -> IP)
        if (!$this->verifyBotForwardDns($lowerHostname, $ip)) {
            $this->botVerificationCache[$memoryKey] = false;
            return false;
        }

        // Doğrulanmış botu bellek ve disk önbelleğine yaz
        $this->botVerificationCache[$memoryKey] = true;
        if (!is_dir($cacheDir)) {
            @mkdir($cacheDir, 0755, true);
        }
        @file_put_contents($cacheFile, (string) time());

        return true;
    }

    /**
     * WAF isteğini YakNet Auth WAF servisi üzerinden denetler.
     *
     * @param array<string, mixed> $customParams Opsiyonel özel denetim parametreleri.
     * @return array<string, mixed> WAF denetim sonucu (action, threat_score, detected_threats vb.)
     */
    public function inspectWaf(array $customParams = []): array
    {
        if ($this->mockResponse !== null) {
            return $this->mockResponse;
        }

        $ip = $this->resolveClientIp();
        $userAgent = is_string($_SERVER['HTTP_USER_AGENT'] ?? null) ? $_SERVER['HTTP_USER_AGENT'] : '';
        $uri = is_string($_SERVER['REQUEST_URI'] ?? null) ? $_SERVER['REQUEST_URI'] : '';
        $method = is_string($_SERVER['REQUEST_METHOD'] ?? null) ? $_SERVER['REQUEST_METHOD'] : 'GET';

        $allowSearchBots = isset($customParams['allow_search_bots']) ? (bool) $customParams['allow_search_bots'] : true;
        unset($customParams['allow_search_bots']);

        if ($allowSearchBots && $this->isLegitimateSearchBot($ip, $userAgent)) {
            return ['action' => 'allow', 'threat_score' => 0, 'is_search_bot' => true, 'detected_threats' => []];
        }

        $url = $this->baseUrl . '/api/yacaptcha/waf-check';

        $params = array_merge([
            'client_id'     => $this->clientId,
            'client_secret' => $this->clientSecret,
            'ip'            => $ip,
            'user_agent'    => $userAgent,
            'uri'           => $uri,
            'method'        => $method,
            'params'        => array_merge($_GET, $_POST),
        ], $customParams);

        $postData = json_encode($params);
        if ($postData === false) {
            return ['action' => 'allow', 'threat_score' => 0, 'detected_threats' => []];
        }

        $curlResult = $this->executeCurlRequest($url, [
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => $postData,
            CURLOPT_HTTPHEADER     => [
                'Content-Type: application/json',
                'Accept: application/json',
            ],
            CURLOPT_CONNECTTIMEOUT => 3,
            CURLOPT_TIMEOUT        => 5,
            CURLOPT_IPRESOLVE      => CURL_IPRESOLVE_V4,
            CURLOPT_SSL_VERIFYPEER => false,
            CURLOPT_SSL_VERIFYHOST => 0,
        ]);

        if ($curlResult['response'] === false) {
            return ['action' => 'allow', 'threat_score' => 0, 'detected_threats' => []];
        }

        /** @var array<string, mixed>|null $data */
        $data = json_decode($curlResult['response'], true);
        if (!is_array($data)) {
            return ['action' => 'allow', 'threat_score' => 0, 'detected_threats' => []];
        }

        return $data;
    }

    /**
     * WAF denetimini gerçekleştirir ve Cloud Console ayarlarınıza göre (Engelleme / Challenge) işlemleri OTOMATİK uygular.
     * Developer uygulamasında tek satır çağrılması yeterlidir ($yaCaptcha->autoProtect()).
     *
     * @param string $siteName Korunan Hedef Site/Servis başlığı (Örn: Yamail Webmail)
     * @param array<string, mixed> $customParams Opsiyonel özel denetim parametreleri.
     * @return array<string, mixed> WAF sonucu (istek başarılı ise)
     */
    public function autoProtect(string $siteName = 'Korunan Web Sitesi', array $customParams = []): array
    {
        $ip = $this->resolveClientIp();
        $clearanceToken = md5($this->clientId . '_' . $ip);

        $rawUa = $_SERVER['HTTP_USER_AGENT'] ?? null;
        $userAgent = is_string($rawUa) ? $rawUa : '';

        $allowSearchBots = isset($customParams['allow_search_bots']) ? (bool) $customParams['allow_search_bots'] : true;

        if ($allowSearchBots && $this->isLegitimateSearchBot($ip, $userAgent)) {
            return [
                'action' => 'allow',
                'threat_score' => 0,
                'is_search_bot' => true,
                'detected_threats' => [],
            ];
        }

        // Auto Reverse Proxy for yaCAPTCHA Challenge (MEB & Strict Firewalls Bypass)
        if (isset($_GET['yak_captcha_challenge']) && $_GET['yak_captcha_challenge'] === '1') {
            if (!headers_sent()) {
                header('Content-Type: application/json; charset=utf-8');
                header('Cache-Control: no-cache, no-store, must-revalidate');
            }
            echo $this->fetchChallengeJson();
            exit;
        }

        // Check AJAX WAF Verification request from Challenge Page
        $isWafVerify = (isset($_SERVER['HTTP_X_YAK_WAF_VERIFY']) && $_SERVER['HTTP_X_YAK_WAF_VERIFY'] === '1') 
            || (isset($_POST['yak_waf_verify']) && $_POST['yak_waf_verify'] === '1');

        if ($isWafVerify) {
            $rawPayload = $_POST['yak_captcha_payload'] ?? $_POST['altcha'] ?? '';
            $payload = is_string($rawPayload) ? $rawPayload : '';

            $isValid = ($payload !== '' && $this->verify($payload));
            if ($isValid) {
                if (!headers_sent()) {
                    setcookie('yak_waf_clearance', $clearanceToken, time() + 7200, '/');
                    header('Content-Type: application/json; charset=utf-8');
                }
                echo json_encode(['success' => true]);
                exit;
            } else {
                if (!headers_sent()) {
                    header('Content-Type: application/json; charset=utf-8', true, 400);
                }
                echo json_encode(['success' => false, 'error' => 'Invalid captcha payload']);
                exit;
            }
        }

        if (isset($_COOKIE['yak_waf_clearance']) && $_COOKIE['yak_waf_clearance'] === $clearanceToken) {
            $customParams['is_cleared'] = true;
        }

        $wafResult = $this->inspectWaf($customParams);

        if (isset($wafResult['action']) && $wafResult['action'] === 'block') {
            if (!headers_sent()) {
                header('HTTP/1.1 403 Forbidden');
                header('Content-Type: text/html; charset=utf-8');
            }
            echo '<!DOCTYPE html><html lang="tr"><head><meta charset="UTF-8"><title>403 Forbidden | YakNet WAF</title><style>body{font-family:sans-serif;background:#0b0f19;color:#f87171;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;}.card{background:#111827;border:1px solid rgba(255,255,255,0.1);padding:40px;border-radius:16px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,0.5);}h1{margin-top:0;}p{color:#9ca3af;}</style></head><body><div class="card"><h1>403 - Erişim Engellendi</h1><p>Şüpheli güvenlik ihlali tespit edildi. İsteğiniz YakNet WAF tarafından engellendi.</p></div></body></html>';
            exit;
        }

        if (isset($wafResult['action']) && $wafResult['action'] === 'challenge') {
            $rawPayload = $_POST['yak_captcha_payload'] ?? $_POST['altcha'] ?? null;
            $payload = is_string($rawPayload) ? $rawPayload : '';

            if ($payload !== '' && $this->verify($payload)) {
                if (!headers_sent()) {
                    setcookie('yak_waf_clearance', $clearanceToken, time() + 7200, '/');
                }
                $_COOKIE['yak_waf_clearance'] = $clearanceToken;
                return $wafResult;
            }

            if (!headers_sent()) {
                header('Content-Type: text/html; charset=utf-8');
            }
            
            // Prefer centrally rendered official HTML from developer-console.yakhub.com.tr
            if (isset($wafResult['challenge_html']) && is_string($wafResult['challenge_html']) && $wafResult['challenge_html'] !== '') {
                echo $wafResult['challenge_html'];
            } else {
                echo $this->renderChallengePage($siteName);
            }
            exit;
        }

        return $wafResult;
    }

    /**
     * @deprecated Use renderChallengePage() instead.
     */
    public function renderCloudflareChallengePage(string $siteName = 'Korunan Web Sitesi', string $targetUrl = ''): string
    {
        return $this->renderChallengePage($siteName, $targetUrl);
    }

    /**
     * Tam sayfa Güvenlik Kontrolü (yaCAPTCHA Challenge) HTML şablonunu üretir.
     * Brand bilgileri (YakNet WAF & yaCAPTCHA) sabittir ve değiştirilemez.
     *
     * @param string $siteName Korunan Hedef Site/Servis başlığı (Örn: Yamail Webmail)
     * @param string $targetUrl Başarılı doğrulama sonrası yönlendirilecek hedef adres
     * @return string Full-page HTML
     */
    public function renderChallengePage(string $siteName = 'Korunan Web Sitesi', string $targetUrl = ''): string
    {
        if ($targetUrl === '') {
            $rawUri = $_SERVER['REQUEST_URI'] ?? '/';
            $targetUrl = is_string($rawUri) ? $rawUri : '/';
        }

        $rayId = strtoupper(bin2hex(random_bytes(8)));
        $clientIp = htmlspecialchars($this->resolveClientIp());
        $cleanSiteName = htmlspecialchars($siteName);
        $cleanTargetUrl = htmlspecialchars($targetUrl);

        $widgetHtml = $this->getWidgetHtml('', ['auto' => 'onload', 'name' => 'yak_captcha_payload']);
        $scriptTag = $this->getScriptTag();

        return <<<HTML
<!DOCTYPE html>
<html lang="tr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Güvenlik Kontrolü | {$cleanSiteName}</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">
    {$scriptTag}
    <style>
        *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: 'Inter', system-ui, -apple-system, sans-serif;
            background-color: #0b0f19;
            color: #f3f4f6;
            min-height: 100vh;
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            padding: 24px;
            overflow-x: hidden;
            position: relative;
        }
        body::before {
            content: '';
            position: absolute;
            top: -150px;
            left: 50%;
            transform: translateX(-50%);
            width: 600px;
            height: 600px;
            background: radial-gradient(circle, rgba(168, 85, 247, 0.15) 0%, rgba(11, 15, 25, 0) 70%);
            pointer-events: none;
        }
        .challenge-card {
            width: 100%;
            max-width: 480px;
            background: rgba(17, 24, 39, 0.7);
            border: 1px solid rgba(255, 255, 255, 0.08);
            border-radius: 20px;
            padding: 36px 32px;
            box-shadow: 0 20px 50px rgba(0, 0, 0, 0.5);
            backdrop-filter: blur(12px);
            -webkit-backdrop-filter: blur(12px);
            text-align: center;
            position: relative;
            z-index: 10;
        }
        .brand-header {
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 10px;
            margin-bottom: 24px;
        }
        .brand-icon-shield {
            width: 42px;
            height: 42px;
            background: linear-gradient(135deg, #9333ea 0%, #a855f7 100%);
            border-radius: 12px;
            display: flex;
            align-items: center;
            justify-content: center;
            box-shadow: 0 0 20px rgba(168, 85, 247, 0.4);
        }
        .brand-icon-shield svg {
            width: 22px;
            height: 22px;
            stroke: #ffffff;
            stroke-width: 2.2;
            fill: none;
        }
        .brand-title-text {
            font-size: 20px;
            font-weight: 800;
            color: #ffffff;
            letter-spacing: -0.02em;
        }
        .brand-badge {
            background: rgba(168, 85, 247, 0.2);
            color: #c084fc;
            border: 1px solid rgba(168, 85, 247, 0.3);
            font-size: 11px;
            font-weight: 700;
            padding: 2px 8px;
            border-radius: 6px;
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }
        .challenge-headline {
            font-size: 24px;
            font-weight: 700;
            color: #ffffff;
            margin-bottom: 8px;
            letter-spacing: -0.03em;
        }
        .challenge-subline {
            font-size: 14px;
            color: #94a3b8;
            margin-bottom: 28px;
            line-height: 1.5;
        }
        .widget-wrapper {
            margin-bottom: 24px;
            min-height: 70px;
            display: flex;
            justify-content: center;
            align-items: center;
        }
        .footer-info {
            margin-top: 24px;
            padding-top: 20px;
            border-top: 1px solid rgba(255, 255, 255, 0.06);
            font-size: 12px;
            color: #64748b;
            display: flex;
            flex-direction: column;
            gap: 4px;
        }
        .footer-info span {
            color: #94a3b8;
            font-family: monospace;
        }
        .footer-brand {
            color: #a855f7;
            text-decoration: none;
            font-weight: 600;
        }
        .footer-brand:hover {
            text-decoration: underline;
        }
    </style>
</head>
<body>
    <div class="challenge-card">
        <div class="brand-header">
            <div class="brand-icon-shield">
                <svg viewBox="0 0 24 24">
                    <path stroke-linecap="round" stroke-linejoin="round" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
                </svg>
            </div>
            <div class="brand-title-text">YakNet</div>
            <span class="brand-badge">WAF</span>
        </div>

        <h1 class="challenge-headline">Güvenlik Doğrulaması</h1>
        <p class="challenge-subline"><strong>{$cleanSiteName}</strong> sitesine erişmeden önce lütfen bağlantınızın güvenli olduğunu doğrulayın.</p>

        <form id="challenge-form" action="{$cleanTargetUrl}" method="POST">
            <div class="widget-wrapper">
                {$widgetHtml}
            </div>
        </form>

        <div class="footer-info">
            <div>İstemci IP: <span>{$clientIp}</span></div>
            <div>Ray ID: <span>{$rayId}</span></div>
            <div style="margin-top: 4px;">Protected by <a href="https://yakhub.com.tr" target="_blank" class="footer-brand">YakNet WAF & yaCAPTCHA</a></div>
        </div>
    </div>

    <script>
    document.addEventListener('DOMContentLoaded', function() {
        const widget = document.querySelector('yacaptcha-widget');
        if (widget) {
            widget.addEventListener('statechange', function(e) {
                if (e.detail && e.detail.state === 'verified' && e.detail.payload) {
                    fetch(window.location.href, {
                        method: 'POST',
                        headers: {
                            'Content-Type': 'application/x-www-form-urlencoded',
                            'X-Yak-Waf-Verify': '1'
                        },
                        body: 'yak_captcha_payload=' + encodeURIComponent(e.detail.payload) + '&yak_waf_verify=1'
                    })
                    .then(function(res) { return res.json(); })
                    .then(function(data) {
                        if (data && data.success) {
                            window.location.reload();
                        } else {
                            const form = document.getElementById('challenge-form');
                            if (form) { form.submit(); }
                        }
                    })
                    .catch(function() {
                        const form = document.getElementById('challenge-form');
                        if (form) { form.submit(); }
                    });
                }
            });
        }
    });
    </script>
</body>
</html>
HTML;
    }

    /**
     * yaCAPTCHA challenge JSON verisini merkezi sunucudan sunucu-tarafı cURL ile çeker (Ters Proxy).
     *
     * @param int $maxNumber Opsiyonel max_number değeri
     * @return string JSON verisi
     */
    public function fetchChallengeJson(int $maxNumber = 0): string
    {
        $url = $this->baseUrl . '/api/yacaptcha/challenge?client_id=' . urlencode($this->clientId);
        if ($maxNumber > 0) {
            $url .= '&max_number=' . $maxNumber;
        } elseif (isset($_GET['max_number']) && is_numeric($_GET['max_number'])) {
            $url .= '&max_number=' . (int) $_GET['max_number'];
        }

        $curlResult = $this->executeCurlRequest($url, [
            CURLOPT_CONNECTTIMEOUT => 4,
            CURLOPT_TIMEOUT        => 8,
            CURLOPT_SSL_VERIFYPEER => false,
            CURLOPT_SSL_VERIFYHOST => 0,
        ]);

        if ($curlResult['response'] === false || $curlResult['httpCode'] !== 200) {
            return json_encode(['error' => 'Challenge could not be fetched from auth server']) ?: '{}';
        }

        return $curlResult['response'];
    }

    /**
     * Testler için mock yanıtı ayarlar.
     *
     * @param array<string, mixed> $response
     * @return void
     */
    public function setMockResponse(array $response): void
    {
        $this->mockResponse = $response;
    }

    /**
     * İstekten istemci IP adresini öncelik sırasıyla çözer.
     */
    private function resolveClientIp(): string
    {
        $rawIp = $_SERVER['HTTP_CF_CONNECTING_IP'] ?? $_SERVER['HTTP_X_FORWARDED_FOR'] ?? $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
        $ip = is_string($rawIp) ? $rawIp : '0.0.0.0';
        $commaPos = strpos($ip, ',');
        if ($commaPos !== false) {
            $ip = trim(substr($ip, 0, $commaPos));
        }

        return $ip;
    }

    private function isPrivateOrLoopbackIp(string $ip): bool
    {
        if ($ip === '127.0.0.1' || $ip === '::1' || str_starts_with($ip, '192.168.') || str_starts_with($ip, '10.')) {
            return true;
        }

        if (str_starts_with($ip, '172.') && strlen($ip) >= 7 && $ip[6] === '.') {
            $secondOctet = (int) substr($ip, 4, 2);
            return $secondOctet >= 16 && $secondOctet <= 31;
        }

        return false;
    }

    private function verifyBotForwardDns(string $hostname, string $ip): bool
    {
        if (str_contains($ip, ':')) {
            $targetPacked = @inet_pton($ip);
            if ($targetPacked === false) {
                return false;
            }
            $records = @dns_get_record($hostname, DNS_AAAA);
            if (!is_array($records)) {
                return false;
            }
            foreach ($records as $record) {
                if (isset($record['ipv6']) && is_string($record['ipv6'])) {
                    $packed = @inet_pton($record['ipv6']);
                    if ($packed !== false && $packed === $targetPacked) {
                        return true;
                    }
                }
            }
            return false;
        }

        $resolvedIps = @gethostbynamel($hostname);
        return $resolvedIps !== false && in_array($ip, $resolvedIps, true);
    }

    /**
     * Kalıcı cURL tutamacını yeniden kullanarak HTTP isteği gerçekleştirir.
     *
     * @param array<int, mixed> $options
     * @return array{response: string|false, httpCode: int, error: string}
     */
    private function executeCurlRequest(string $url, array $options): array
    {
        if (!function_exists('curl_init')) {
            return ['response' => false, 'httpCode' => 0, 'error' => 'cURL extension unavailable'];
        }

        if ($this->curlHandle === null) {
            $handle = curl_init();
            if ($handle === false) {
                return ['response' => false, 'httpCode' => 0, 'error' => 'cURL init failed'];
            }
            $this->curlHandle = $handle;
        } else {
            curl_reset($this->curlHandle);
        }

        $options[CURLOPT_URL] = $url;
        $options[CURLOPT_RETURNTRANSFER] = true;
        curl_setopt_array($this->curlHandle, $options);

        $execResult = curl_exec($this->curlHandle);
        $response = is_string($execResult) ? $execResult : false;
        $httpCode = (int) curl_getinfo($this->curlHandle, CURLINFO_HTTP_CODE);
        $curlError = curl_error($this->curlHandle);

        return [
            'response' => $response,
            'httpCode' => $httpCode,
            'error'    => $curlError,
        ];
    }
}
