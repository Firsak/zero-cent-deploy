// zcd app secrets, bundle mode (Java 11+): copy this file into your app (add your package line)
// and call ZcdSecrets.load() first thing in main, before anything reads its configuration.
//
// zcd passes every app secret in one environment variable, ZCD_SECRETS, a JSON object such as
// {"API_KEY": "...", "STRIPE_KEY": "..."}. Java cannot change its own environment, so load()
// returns the values as a map: pass it to your configuration (for Spring, for example, as a
// property source). It never prints a value, and its error never contains one. No dependency: a
// small parser for a JSON object of strings is included.
//
// ZCD_SECRETS stays in the environment of the JVM, so a child process inherits every value: when
// you start one, remove it with `processBuilder.environment().remove("ZCD_SECRETS")`.
//
// A key that is not an environment variable name zcd accepts for an app secret (upper-case
// letters, digits and '_'; not PORT, K_*, CLOUD_RUN_*, X_GOOGLE_* or ZCD_*) is left out of the
// map, and only its name is reported on stderr.

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

public final class ZcdSecrets {
    private static final String INVALID =
            "ZCD_SECRETS is not a JSON object of strings; run `zcd secret ls <app>`";

    private final String text;
    private int at;

    private ZcdSecrets(String text) {
        this.text = text;
    }

    /** The app secrets of ZCD_SECRETS by name; an empty map when the variable is not set. */
    public static Map<String, String> load() {
        String raw = System.getenv("ZCD_SECRETS");
        return raw == null ? Collections.emptyMap() : parse(raw);
    }

    /** Parses a JSON object whose values are all strings. */
    public static Map<String, String> parse(String raw) {
        ZcdSecrets parser = new ZcdSecrets(raw);
        Map<String, String> values = new HashMap<>();
        parser.space();
        parser.expect('{');
        parser.space();
        if (parser.peek() == '}') {
            parser.at++;
        } else {
            while (true) {
                parser.space();
                String name = parser.string();
                parser.space();
                parser.expect(':');
                parser.space();
                String value = parser.string();
                if (allowed(name)) {
                    values.put(name, value);
                } else {
                    System.err.println("ZCD_SECRETS: skipped key \"" + name + "\": not a name zcd allows");
                }
                parser.space();
                char next = parser.next();
                if (next == '}') {
                    break;
                }
                if (next != ',') {
                    throw new IllegalArgumentException(INVALID);
                }
            }
        }
        parser.space();
        if (parser.at != raw.length()) {
            throw new IllegalArgumentException(INVALID);
        }
        return Collections.unmodifiableMap(values);
    }

    /** An environment variable name zcd accepts for an app secret. */
    private static boolean allowed(String name) {
        if (!name.matches("[A-Z_][A-Z0-9_]*") || name.equals("PORT")) {
            return false;
        }
        for (String prefix : new String[] {"K_", "CLOUD_RUN_", "X_GOOGLE_", "ZCD_"}) {
            if (name.startsWith(prefix)) {
                return false;
            }
        }
        return true;
    }

    private char peek() {
        return at < text.length() ? text.charAt(at) : '\0';
    }

    private char next() {
        if (at >= text.length()) {
            throw new IllegalArgumentException(INVALID);
        }
        return text.charAt(at++);
    }

    private void expect(char wanted) {
        if (next() != wanted) {
            throw new IllegalArgumentException(INVALID);
        }
    }

    private void space() {
        while (at < text.length() && " \t\n\r".indexOf(text.charAt(at)) >= 0) {
            at++;
        }
    }

    private String string() {
        expect('"');
        StringBuilder out = new StringBuilder();
        while (true) {
            char c = next();
            if (c == '"') {
                return out.toString();
            }
            if (c < 0x20) {
                throw new IllegalArgumentException(INVALID);
            }
            if (c != '\\') {
                out.append(c);
                continue;
            }
            char escape = next();
            switch (escape) {
                case '"': out.append('"'); break;
                case '\\': out.append('\\'); break;
                case '/': out.append('/'); break;
                case 'b': out.append('\b'); break;
                case 'f': out.append('\f'); break;
                case 'n': out.append('\n'); break;
                case 'r': out.append('\r'); break;
                case 't': out.append('\t'); break;
                case 'u':
                    int code = 0;
                    for (int i = 0; i < 4; i++) {
                        int digit = Character.digit(next(), 16);
                        if (digit < 0) {
                            throw new IllegalArgumentException(INVALID);
                        }
                        code = code * 16 + digit;
                    }
                    // A surrogate pair arrives as two escapes; the two halves join in the string.
                    out.append((char) code);
                    break;
                default:
                    throw new IllegalArgumentException(INVALID);
            }
        }
    }
}
