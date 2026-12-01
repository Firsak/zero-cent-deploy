// zcd app secrets, bundle mode (TypeScript on Node.js): copy this file into your app and call
// loadZcdSecrets() first thing at startup, before anything reads its configuration.
//
// zcd passes every app secret in one environment variable, ZCD_SECRETS, a JSON object such as
// {"API_KEY": "...", "STRIPE_KEY": "..."}. This function sets each key in process.env, replacing
// a value that is already set (an `ENV API_KEY=dummy` in a Dockerfile must not hide the secret),
// removes ZCD_SECRETS itself, and never prints a value. Invalid JSON throws an error that does
// not contain the value. No dependency (the types of process come from @types/node, which a Node
// project has).
//
// A key that is not an environment variable name zcd accepts for an app secret (upper-case
// letters, digits and '_'; not PORT, K_*, CLOUD_RUN_*, X_GOOGLE_* or ZCD_*) is skipped, and only
// its name is reported on stderr.

const NAME = /^[A-Z_][A-Z0-9_]*$/;
const RESERVED = ["PORT"];
const RESERVED_PREFIXES = ["K_", "CLOUD_RUN_", "X_GOOGLE_", "ZCD_"];

function allowed(name: string): boolean {
  return NAME.test(name) && !RESERVED.includes(name) && !RESERVED_PREFIXES.some((p) => name.startsWith(p));
}

export function loadZcdSecrets(): void {
  const raw = process.env.ZCD_SECRETS;
  if (raw === undefined) return;
  delete process.env.ZCD_SECRETS;
  let values: unknown;
  try {
    values = JSON.parse(raw);
  } catch {
    throw new Error("ZCD_SECRETS is not valid JSON; run `zcd secret ls <app>`");
  }
  if (values === null || typeof values !== "object" || Array.isArray(values)) {
    throw new Error("ZCD_SECRETS is not a JSON object of strings");
  }
  for (const [name, value] of Object.entries(values as Record<string, unknown>)) {
    if (typeof value !== "string") {
      throw new Error(`ZCD_SECRETS: ${name} is not a string`);
    }
    if (!allowed(name)) {
      console.error(`ZCD_SECRETS: skipped key ${JSON.stringify(name)}: not a name zcd allows`);
      continue;
    }
    process.env[name] = value;
  }
}
