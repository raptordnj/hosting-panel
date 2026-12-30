Feature: Isolated Application File Manager Containment and Operations
  As an application operator
  I want File Manager operations strictly jailed inside each application's root directory
  So that files can be safely edited, archived, and soft-deleted without path escapes or cross-tenant access

  Background:
    Given an isolated application "fm-app" with a jailed root directory and an out-of-scope sibling tenant

  Scenario: Creating, editing with atomic backup, and reading files inside the jailed app root
    When I create directory "shared" and file "shared/config.env" inside the File Manager
    And I write initial content "APP_MODE=staging" and then update "shared/config.env" to "APP_MODE=production" with atomic backup enabled
    Then reading "shared/config.env" from the File Manager returns "APP_MODE=production"
    And the atomic backup file preserves the previous content "APP_MODE=staging"

  Scenario: Blocking path traversal and symlink escapes outside the app root
    When I probe path traversal "../../etc/passwd" and absolute path "/etc/platform/secrets" via the File Manager
    Then every path traversal probe is rejected with HTTP 400 and Cache-Control no-store
    When a symlink "shared/escape-link" targeting "/etc/passwd" exists inside the app root
    And I attempt to read, stat, and download "shared/escape-link" via the File Manager
    Then every kernel-jailed symlink escape attempt is rejected with HTTP 403 and leaks zero "/etc/passwd" contents

  Scenario: Allowing 0640 chmod while rejecting setuid 4755
    Given a file "shared/app.conf" exists inside the File Manager
    When I chmod "shared/app.conf" to mode "0640" via the File Manager
    Then the File Manager reports mode "0640" for "shared/app.conf"
    When I attempt to chmod "shared/app.conf" to setuid mode "4755" via the File Manager
    Then the dangerous chmod request is rejected with HTTP 400 and Cache-Control no-store

  Scenario: Compressing, extracting, and soft-deleting files to .trash
    Given a file "shared/release-notes.txt" containing "release-v2-payload" exists inside the File Manager
    When I compress "shared/release-notes.txt" into "shared/bundle.tar.gz" as "tar.gz" and extract it to "shared/extracted"
    Then reading "shared/extracted/shared/release-notes.txt" from the File Manager returns "release-v2-payload"
    When I soft-delete "shared/release-notes.txt" via the File Manager
    Then "shared/release-notes.txt" is absent with HTTP 404 and appears in the ".trash" directory

  Scenario: Out-of-scope tenant receives 404 when probing another app's File Manager
    Given a file "shared/secret-note.txt" exists inside the File Manager
    When the out-of-scope tenant probes the File Manager list and content endpoints for "fm-app"
    Then every out-of-scope File Manager probe fails closed with HTTP 404 and Cache-Control no-store
