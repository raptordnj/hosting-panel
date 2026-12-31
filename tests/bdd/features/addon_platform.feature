Feature: Enterprise Addon Platform, Tier-2 Signed Bundles, Safe Mode, Schema Isolation, and Crash Resilience
  As a platform operator
  I want built-in Tier-1 addons and signed out-of-process Tier-2 addons to run with least-privilege capabilities, strict schema isolation, safe-mode recovery, and SIGKILL crash containment
  So that extensions can expand the panel without ever compromising the core control plane

  Scenario: All 15 built-in Tier-1 ops and runtime addons boot enabled and healthy
    When I list installed addons from the control plane with Cache-Control no-store
    Then all 15 built-in Tier-1 ops and runtime addons are enabled and healthy
    And the UI manifest endpoint returns HTTP 200 with Cache-Control no-store and all built-in addon metadata

  Scenario: Signed Tier-2 external addon bundle verification rejects tampered signatures and mounts valid bundles
    Given a compiled Tier-2 external addon "app-toolkit" signed with an Ed25519 keypair
    When I verify a tampered Tier-2 bundle manifest against the trusted key
    Then the tampered Tier-2 bundle signature is rejected
    When I boot an isolated panel-server with the valid signed Tier-2 "app-toolkit" bundle
    Then addon "app-toolkit" appears enabled and healthy with tier "out_of_process"
    And calling the Tier-2 addon route "GET /api/v1/addons/app-toolkit/status" returns HTTP 200 with Cache-Control no-store

  Scenario: Addon enable and disable lifecycle updates the UI manifest dynamically
    Given an isolated panel-server running with signed Tier-2 external addon "app-toolkit"
    When I disable addon "app-toolkit" via the addon lifecycle API
    Then addon "app-toolkit" status is "disabled" with Cache-Control no-store
    And the UI manifest excludes addon "app-toolkit" and its "site_deck.tabs" slot
    When I enable addon "app-toolkit" via the addon lifecycle API
    Then addon "app-toolkit" status is "enabled" with Cache-Control no-store
    And the UI manifest includes addon "app-toolkit" and its "site_deck.tabs" slot

  Scenario: Isolated addon PostgreSQL schema migrator rejects cross-schema escape attempts
    When I run a valid migration in isolated schema "addon_bdd_sandbox" for addon "bdd-sandbox"
    Then the isolated schema "addon_bdd_sandbox" migration succeeds and creates its table
    When I attempt an escaping migration targeting "public.core_addons" and "SET search_path = public" for addon "bdd-sandbox"
    Then the schema escape migration is rejected and core tables remain untouched

  Scenario: Safe-mode boots core Tier-1 addons healthy while suspending non-core Tier-2 external addons
    Given a signed Tier-2 external addon "docker-compose" installed in the addons directory
    When I boot an isolated panel-server in safe mode with the Tier-2 addons directory
    Then the safe-mode addons listing reports safe_mode true and all 15 core Tier-1 addons healthy
    And non-core external addon "docker-compose" is not enabled in safe mode

  Scenario: SIGKILL crash of a Tier-2 external addon isolates failure while Core and /readyz remain 200 OK
    Given an isolated panel-server running with signed Tier-2 external addon "docker-compose"
    When I send SIGKILL to the running Tier-2 "docker-compose" process
    Then the Tier-2 "docker-compose" route fails isolated without crashing panel-server
    And panel-server core API endpoints and "/readyz" remain HTTP 200 with degraded addon health summary
