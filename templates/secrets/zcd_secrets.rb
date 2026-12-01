# zcd app secrets, bundle mode (Ruby): copy this file into your app and call
# ZcdSecrets.load first thing at startup, before anything reads its configuration.
#
# zcd passes every app secret in one environment variable, ZCD_SECRETS, a JSON object such as
# {"API_KEY": "...", "STRIPE_KEY": "..."}. This method sets each key in ENV, replacing a value
# that is already set (an `ENV API_KEY=dummy` in a Dockerfile must not hide the secret), removes
# ZCD_SECRETS itself, and never prints a value. Invalid JSON raises an error that does not
# contain the value (the parser's own error, which may quote it, is dropped). Standard library
# only.
#
# A key that is not an environment variable name zcd accepts for an app secret (upper-case
# letters, digits and '_'; not PORT, K_*, CLOUD_RUN_*, X_GOOGLE_* or ZCD_*) is skipped, and only
# its name is reported on stderr.
require "json"

module ZcdSecrets
  NAME = /\A[A-Z_][A-Z0-9_]*\z/
  RESERVED = ["PORT"].freeze
  RESERVED_PREFIXES = ["K_", "CLOUD_RUN_", "X_GOOGLE_", "ZCD_"].freeze

  def self.allowed?(name)
    NAME.match?(name) && !RESERVED.include?(name) && RESERVED_PREFIXES.none? { |prefix| name.start_with?(prefix) }
  end

  def self.load
    raw = ENV.delete("ZCD_SECRETS")
    return if raw.nil?

    values = begin
      JSON.parse(raw)
    rescue JSON::ParserError
      nil
    end
    unless values.is_a?(Hash) && values.all? { |name, value| name.is_a?(String) && value.is_a?(String) }
      raise ArgumentError, "ZCD_SECRETS is not a JSON object of strings; run `zcd secret ls <app>`", cause: nil
    end

    values.each do |name, value|
      unless allowed?(name)
        warn "ZCD_SECRETS: skipped key #{name.inspect}: not a name zcd allows"
        next
      end
      ENV[name] = value
    end
  end
end
