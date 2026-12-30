Feature: Domains, TLS Certificates, HTTP Redirects, and Nginx Studio
  As an application operator
  I want to manage HTTP redirects, custom TLS certificates, and validated Nginx settings safely
  So that domain routing and custom directives never expose private keys, allow breakouts, or leak across tenants

  Background:
    Given a panel-module application "dom-app" with a jailed root directory and an out-of-scope sibling tenant

  Scenario: Creating, listing, and deleting an HTTP redirect
    When I create a 301 redirect from "/legacy" to "/v2" with query preservation for "dom-app"
    Then the redirect appears in the redirect listing for "dom-app"
    When I delete the created redirect for "dom-app"
    Then the redirect listing for "dom-app" is empty

  Scenario: Uploading a valid TLS certificate masks private keys while mismatched cert and key are rejected
    When I upload a valid self-signed ECDSA certificate and matching private key for "dom-app"
    Then the certificate upload succeeds with HTTP 201 and Cache-Control no-store while omitting private key material
    And the certificate listing for "dom-app" records metadata without exposing private key material
    When I upload a certificate paired with a mismatched private key for "dom-app"
    Then the mismatched TLS certificate request is rejected with HTTP 400 and Cache-Control no-store
    When I delete the uploaded certificate for "dom-app"
    Then the certificate listing for "dom-app" is empty

  Scenario: Nginx Studio validates safe directives with diff preview and rejects directive breakouts
    When I validate Nginx Studio directive "add_header X-BDD \"ok\";" with client_max_body_mb 128 for "dom-app"
    Then Nginx Studio validation succeeds with Cache-Control no-store and returns a diff preview containing "128m"
    When I persist those valid Nginx Studio settings for "dom-app"
    Then reading Nginx Studio settings for "dom-app" reports client_max_body_mb 128 and directive "add_header X-BDD \"ok\";"
    When I submit Nginx directive breakout "} include /etc/shadow; server {" to both validate and persist for "dom-app"
    Then both Nginx directive breakout requests are rejected with HTTP 400 and validation emits Cache-Control no-store

  Scenario: Out-of-scope tenant and unauthenticated callers fail closed on domains, TLS, and Nginx Studio
    When the out-of-scope tenant and an unauthenticated caller probe certificates, redirects, and Nginx Studio for "dom-app"
    Then every out-of-scope domains probe returns HTTP 404 and every unauthenticated probe returns HTTP 401
