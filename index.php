<?php

require __DIR__ . '/vendor/autoload.php';

use App\Helpers\ResponseHelper;
use App\Middleware\ApiGateway;
use Illuminate\Container\Container;
use Illuminate\Events\Dispatcher;
use Illuminate\Http\Request;
use Illuminate\Routing\CallableDispatcher;
use Illuminate\Routing\Contracts\CallableDispatcher as CallableDispatcherContract;
use Illuminate\Routing\Router;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;

// Normalize REQUEST_URI when deployed in a subdirectory (e.g. XAMPP /Website/pulsadataku.com/api/)
$requestUri = $_SERVER['REQUEST_URI'] ?? '/';
$path = parse_url($requestUri, PHP_URL_PATH) ?? '/';
$query = parse_url($requestUri, PHP_URL_QUERY);

$docRoot = !empty($_SERVER['DOCUMENT_ROOT']) ? realpath($_SERVER['DOCUMENT_ROOT']) : false;
$appDir = realpath(__DIR__);
$basePath = '';

if ($docRoot !== false && $appDir !== false) {
    $normDocRoot = rtrim(str_replace('\\', '/', $docRoot), '/');
    $normAppDir = str_replace('\\', '/', $appDir);
    if ($normDocRoot !== '' && str_starts_with($normAppDir, $normDocRoot)) {
        $basePath = substr($normAppDir, strlen($normDocRoot));
    }
}

if ($basePath === '' && !empty($_SERVER['SCRIPT_NAME'])) {
    $scriptDir = rtrim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'])), '/');
    if ($scriptDir !== '' && $scriptDir !== '/') {
        $basePath = $scriptDir;
    }
}

if ($basePath !== '' && str_starts_with($path, $basePath)) {
    $path = substr($path, strlen($basePath)) ?: '/';
}
if (str_starts_with($path, '/index.php')) {
    $path = substr($path, strlen('/index.php')) ?: '/';
}
if ($path === '') {
    $path = '/';
}

$_SERVER['REQUEST_URI'] = $path . ($query !== null && $query !== '' ? '?' . $query : '');
$_SERVER['SCRIPT_NAME'] = '/index.php';

$container = new Container();
$container->singleton(CallableDispatcherContract::class, function ($app) {
    return new CallableDispatcher($app);
});

$request = Request::capture();
$container->instance(Request::class, $request);

$events = new Dispatcher($container);
$router = new Router($events, $container);

require __DIR__ . '/routes/api.php';

$gateway = new ApiGateway();
$response = $gateway->handle($request, static function (Request $req) use ($router) {
    return $router->dispatch($req);
});
$response->send();
