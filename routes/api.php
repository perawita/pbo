<?php

use App\Controllers\ClientController;
use Illuminate\Routing\Router;

/** @var Router $router */
$registerRoutes = static function (Router $router): void {
    $router->match(['GET', 'POST'], '/send-number', [ClientController::class, 'sendNumber']);
    $router->match(['GET', 'POST'], '/send-otp', [ClientController::class, 'sendOtp']);
};

$registerRoutes($router);
$router->group(['prefix' => 'api'], $registerRoutes);
