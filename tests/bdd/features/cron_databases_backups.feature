Feature: Cron Jobs, Managed Databases, and Encrypted Backups
  As an application operator
  I want safe argv-only cron execution, secret-masked managed databases, and encrypted backups restricted to allowed roots
  So that scheduled tasks, credentials, and snapshots cannot execute shells, leak passwords, or escape storage boundaries

  Background:
    Given a panel-module application "ops-app" with a jailed root directory and an out-of-scope sibling tenant

  Scenario: Cron rejects shell interpreters and executes a safe argv job via Run Now
    When I attempt to create cron jobs using shell interpreters, env wrappers, metacharacters, and relative binaries for "ops-app"
    Then every forbidden cron command is rejected with HTTP 400
    When I create a safe argv cron job running "/bin/echo" with argument "BDD_CRON_OK" on schedule "*/5 * * * *"
    Then the node-agent renders a systemd service unit containing ExecStart "/bin/echo" and "BDD_CRON_OK"
    When I trigger Run Now for the created cron job
    Then the cron Run Now response succeeds with HTTP 200, Cache-Control no-store, exit_code 0, and dry-run output
    And the cron runs history records the manual execution with exit_code 0 and Cache-Control no-store
    When I delete the created cron job
    Then the cron job listing for "ops-app" is empty

  Scenario: Managed database provisioning masks passwords, rotation emits no-store, and dump paths stay jailed
    When I provision a managed "postgres" database named "bdd_app_db" with user "bdd_app_user" for "ops-app"
    Then the database provisioning response succeeds with HTTP 201, Cache-Control no-store, and a masked DSN
    And the managed database listing omits the plaintext password
    When I rotate the password of the managed database
    Then password rotation succeeds with HTTP 200, Cache-Control no-store, and a new password
    When I dump the managed database using the default delegated path
    Then the database dump succeeds with HTTP 200, Cache-Control no-store, and writes a non-empty file inside the app dumps root
    When I attempt database dumps to a traversal path and an out-of-root path
    Then the traversal dump is rejected with HTTP 400 and the out-of-root dump is rejected with HTTP 403 and both emit Cache-Control no-store

  Scenario: Encrypted local backup snapshot succeeds under the allowed root while escaped paths fail closed
    Given a canary file "shared/restore-me.txt" containing "BDD_BACKUP_CANARY_2026" exists on disk for "ops-app"
    When I attempt to register a traversal local backup target "../escape"
    Then the traversal backup target request is rejected with HTTP 400 and Cache-Control no-store
    When I register an out-of-root local backup target and trigger an encrypted backup snapshot for "ops-app"
    Then the out-of-root backup attempt fails closed with HTTP 403 and Cache-Control no-store
    When I register an allowed local backup target and trigger an encrypted backup snapshot for "ops-app"
    Then the encrypted backup snapshot succeeds with HTTP 201, Cache-Control no-store, a .tar.gz.enc artifact, and zero plaintext canary bytes
    When I corrupt "shared/restore-me.txt" and restore the encrypted backup snapshot
    Then the backup restore succeeds with HTTP 200, Cache-Control no-store, and restores "BDD_BACKUP_CANARY_2026"

  Scenario: Out-of-scope tenant and unauthenticated callers fail closed on cron, databases, and backups
    When the out-of-scope tenant and an unauthenticated caller probe cron, database, and backup endpoints for "ops-app"
    Then every out-of-scope ops probe returns HTTP 404, every unauthenticated probe returns HTTP 401, and non-admin backup-targets returns HTTP 403
