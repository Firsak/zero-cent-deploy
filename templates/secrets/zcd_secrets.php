<?php
// zcd app secrets, bundle mode (PHP 8.1+): copy this file into your app and call
// zcd_load_secrets() first thing at startup, before anything reads its configuration.
//
// zcd passes every app secret in one environment variable, ZCD_SECRETS, a JSON object such as
// {"API_KEY": "...", "STRIPE_KEY": "..."}. This function sets each key with putenv() and in
// $_ENV and $_SERVER, replacing a value that is already set (an `ENV API_KEY=dummy` in a
// Dockerfile must not hide the secret), removes ZCD_SECRETS itself, and never prints a value.
// Invalid JSON throws an exception that does not contain the value. No dependency beyond the
// json extension, which PHP 8 always has.
//
// PHP-FPM: with `clear_env = yes` (the default of many images) the workers do not see the
// container's environment, ZCD_SECRETS included, and this function finds nothing. Set
// `clear_env = no` in the pool configuration, or pass the variable on with
// `env[ZCD_SECRETS] = $ZCD_SECRETS`.
//
// A key that is not an environment variable name zcd accepts for an app secret (upper-case
// letters, digits and '_'; not PORT, K_*, CLOUD_RUN_*, X_GOOGLE_* or ZCD_*) is skipped, and only
// its name is reported with error_log().

function zcd_secret_allowed(string $name): bool
{
    if (!preg_match('/^[A-Z_][A-Z0-9_]*$/D', $name) || $name === 'PORT') {
        return false;
    }
    foreach (['K_', 'CLOUD_RUN_', 'X_GOOGLE_', 'ZCD_'] as $prefix) {
        if (str_starts_with($name, $prefix)) {
            return false;
        }
    }
    return true;
}

function zcd_load_secrets(): void
{
    $raw = getenv('ZCD_SECRETS');
    if ($raw === false) {
        return;
    }
    putenv('ZCD_SECRETS');
    unset($_ENV['ZCD_SECRETS'], $_SERVER['ZCD_SECRETS']);
    $values = json_decode($raw, true);
    $object = is_array($values) && ($values === [] || !array_is_list($values));
    if (!$object) {
        throw new RuntimeException('ZCD_SECRETS is not a JSON object of strings; run `zcd secret ls <app>`');
    }
    foreach ($values as $name => $value) {
        if (!is_string($name) || !is_string($value)) {
            throw new RuntimeException('ZCD_SECRETS is not a JSON object of strings');
        }
        if (!zcd_secret_allowed($name)) {
            error_log('ZCD_SECRETS: skipped key ' . json_encode($name) . ': not a name zcd allows');
            continue;
        }
        putenv("$name=$value");
        $_ENV[$name] = $value;
        $_SERVER[$name] = $value;
    }
}
