// zcd app secrets, bundle mode (Go): copy this file into your main package (change the package
// name if needed) and call loadZcdSecrets() first thing in main, before anything reads its
// configuration.
//
// zcd passes every app secret in one environment variable, ZCD_SECRETS, a JSON object such as
// {"API_KEY": "...", "STRIPE_KEY": "..."}. This function sets each key as an environment variable
// of the process, replacing a value that is already set (an `ENV API_KEY=dummy` in a Dockerfile
// must not hide the secret), removes ZCD_SECRETS itself, and never prints a value. Invalid JSON
// returns an error that does not contain the value. Standard library only.
//
// A key that is not an environment variable name zcd accepts for an app secret (upper-case
// letters, digits and '_'; not PORT, K_*, CLOUD_RUN_*, X_GOOGLE_* or ZCD_*) is skipped, and only
// its name is reported on stderr.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
)

var zcdSecretName = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)

func zcdSecretAllowed(name string) bool {
	if !zcdSecretName.MatchString(name) || name == "PORT" {
		return false
	}
	for _, prefix := range []string{"K_", "CLOUD_RUN_", "X_GOOGLE_", "ZCD_"} {
		if strings.HasPrefix(name, prefix) {
			return false
		}
	}
	return true
}

func loadZcdSecrets() error {
	raw, ok := os.LookupEnv("ZCD_SECRETS")
	if !ok {
		return nil
	}
	if err := os.Unsetenv("ZCD_SECRETS"); err != nil {
		return errors.New("cannot remove ZCD_SECRETS from the environment")
	}
	var values map[string]string
	// The decoder's own error may quote the input: it is never returned.
	if err := json.Unmarshal([]byte(raw), &values); err != nil || values == nil {
		return errors.New("ZCD_SECRETS is not a JSON object of strings; run `zcd secret ls <app>`")
	}
	for name, value := range values {
		if !zcdSecretAllowed(name) {
			fmt.Fprintf(os.Stderr, "ZCD_SECRETS: skipped key %q: not a name zcd allows\n", name)
			continue
		}
		if err := os.Setenv(name, value); err != nil {
			return fmt.Errorf("ZCD_SECRETS: cannot set %s", name)
		}
	}
	return nil
}
