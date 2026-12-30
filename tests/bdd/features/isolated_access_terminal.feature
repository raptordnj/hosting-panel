Feature: Isolated SFTP Accounts, SSH Keys, and Authenticated Web Terminal PTY
  As an application operator
  I want per-app SFTP accounts, Ed25519 SSH keys, and a scoped WebSocket PTY terminal
  So that developers can access their application safely without credential leaks or cross-tenant access

  Background:
    Given an isolated application "access-app" with a jailed root directory and an out-of-scope sibling tenant

  Scenario: Creating an SFTP account omits password_hash and exports FileZilla XML with zero Pass tags
    When I create an SFTP account "sftp_bdd_ops" with home subpath "shared" for "access-app"
    Then the created SFTP account response and listing omit "password_hash"
    And exporting the FileZilla XML for "sftp_bdd_ops" succeeds with Cache-Control no-store and contains zero "<Pass>" tags

  Scenario: Adding an Ed25519 SSH key records its SHA256 fingerprint
    Given an SFTP account "sftp_bdd_keys" exists for "access-app"
    When I add a generated Ed25519 SSH public key labeled "bdd-deploy-key" for "sftp_bdd_keys"
    Then the SSH key response and listing record the exact "SHA256:" fingerprint with Cache-Control no-store
    And the node-agent syncs the Ed25519 public key into the app's authorized_keys file

  Scenario: Authenticated Web Terminal PTY upgrades over WebSocket and executes commands inside the app scope
    When I open an authenticated Web Terminal WebSocket session for "access-app"
    Then the WebSocket upgrade returns HTTP 101 with Cache-Control no-store
    And executing a shell command in the Web Terminal produces genuine output inside the app root directory

  Scenario: Out-of-scope tenant receives 404 on SFTP accounts and Web Terminal WebSocket
    Given an SFTP account "sftp_bdd_iso" exists for "access-app"
    When the out-of-scope tenant requests SFTP accounts, SSH keys, FileZilla XML, and the Web Terminal WebSocket for "access-app"
    Then every out-of-scope access and Web Terminal request fails closed with HTTP 404
