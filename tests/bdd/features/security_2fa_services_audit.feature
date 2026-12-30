Feature: Security, Firewall Anti-Lockout, Host Services, 2FA TOTP, API Tokens, and Audit Log
  As a platform operator
  I want firewall anti-lockout, encrypted site rules, allowlisted services, RFC 6238 2FA, API token auth, and audit logging
  So that administrative access and host controls remain hardened and fully auditable

  Background:
    Given a panel-module application "sec-app" with a jailed root directory and an out-of-scope sibling tenant

  Scenario: Firewall CRUD works while anti-lockout protects SSH and Panel ports
    When I create an inbound firewall allow rule for TCP port "443"
    Then the firewall rule is created with HTTP 201, Cache-Control no-store, and appears in the firewall snapshot
    When I attempt inbound deny rules covering ports "22", "8443", "1:100", and "8000:9000" plus reject on port "22"
    Then every anti-lockout and invalid firewall rule is rejected with HTTP 400 and Cache-Control no-store
    And a non-admin caller requesting the firewall snapshot receives HTTP 403
    When I delete the created firewall allow rule
    Then the firewall deletion succeeds with HTTP 204 and Cache-Control no-store

  Scenario: Site IP allow/deny and Basic Auth rules mask credentials and encrypt bcrypt hashes
    When I create site security rules for ip_allow "/admin", ip_deny "/", and basic_auth "/private" with user "opsuser" and password "BddBasicSecret!2026"
    Then every site rule creation succeeds with HTTP 201, Cache-Control no-store, and omits the plaintext Basic Auth password
    And the site rules listing masks credentials and omits raw bcrypt hashes
    And the stored PostgreSQL basic_auth ciphertext decrypts to an "opsuser:$2y$" bcrypt entry
    When the out-of-scope tenant and an unauthenticated caller probe site security rules for "sec-app"
    Then every out-of-scope site security probe returns HTTP 404 and every unauthenticated probe returns HTTP 401

  Scenario: Host services lists 15 allowlisted services with no-store and blocks unlisted restarts
    When I query the primary node host services and fail2ban status
    Then the host services response returns HTTP 200, Cache-Control no-store, and exactly 15 allowlisted services
    And fail2ban status returns HTTP 200, Cache-Control no-store, available true, and jail "sshd"
    When I attempt to restart unlisted host service "evil-unlisted-svc"
    Then the unlisted host service restart is rejected with HTTP 400 and Cache-Control no-store

  Scenario: Panel 2FA TOTP enroll, verify, login enforcement, and disable lifecycle
    Given a dedicated panel user exists for 2FA enrollment
    When I enroll the user in 2FA TOTP setup
    Then 2FA setup returns HTTP 200, Cache-Control no-store, an otpauth URI, and 8 recovery codes
    When I verify 2FA with an invalid TOTP code
    Then 2FA verification fails with HTTP 400 and Cache-Control no-store
    When I verify 2FA with a valid RFC 6238 TOTP code
    Then 2FA is enabled with Cache-Control no-store and 8 recovery codes remaining
    When I attempt to login without a TOTP code and with an invalid TOTP code
    Then both incomplete 2FA logins are rejected with HTTP 401 and Cache-Control no-store
    When I login with the valid RFC 6238 TOTP code
    Then the 2FA login succeeds with HTTP 200 and Cache-Control no-store
    When I disable 2FA with a valid RFC 6238 TOTP code
    Then 2FA is disabled with Cache-Control no-store
    And the audit trail records "auth.2fa.setup", "auth.2fa.enabled", and "auth.2fa.disabled" with Cache-Control no-store

  Scenario: API token bearer authentication, revocation, and audit log trail
    When I mint a scoped API token named "bdd-ci-token" with scope "apps:read"
    Then the API token creation returns HTTP 201, Cache-Control no-store, and the token listing omits the raw token
    When I authenticate GET session using the minted API bearer token
    Then the bearer session check returns HTTP 200, Cache-Control no-store, and auth method "bearer"
    When I revoke the minted API token
    Then the revocation returns HTTP 204 and Cache-Control no-store
    And re-authenticating with the revoked bearer token returns HTTP 401 and Cache-Control no-store
    And the audit trail records "auth.api_token.created" and "auth.api_token.revoked" with Cache-Control no-store
