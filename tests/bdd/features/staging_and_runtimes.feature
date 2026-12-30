Feature: Staging Workflows, Multi-Runtime Providers, and Runtime Reference Counting
  As a platform operator
  I want safe staging clone and promote workflows, strict provider validation, and uninstall protection for in-use runtimes
  So that production deployments remain verified and active applications cannot lose their runtime binaries

  Scenario: Cloning a production app to staging and promoting a verified staging release
    Given a production "static" application "prod-stage" bound to runtime version "1.26.3"
    When I clone "prod-stage" to a staging application "clone-stage"
    Then the staging clone succeeds with HTTP 201, Cache-Control no-store, and references "prod-stage"
    When I attempt to promote "clone-stage" before any active verified staging release exists
    Then the premature promotion fails closed with HTTP 400 and Cache-Control no-store
    When a verified active staging release exists for "clone-stage" and I promote it
    Then staging promotion succeeds with HTTP 202, Cache-Control no-store, and enqueues a "DEPLOY_APP" workflow targeting "prod-stage"

  Scenario: Python, ASP.NET Core, Static, and Reverse Proxy providers validate requirements and generate specs
    Given all 7 built-in runtime providers are registered
    When I validate requirements and generate specs for "python", "dotnet", "static", and "proxy"
    Then the Python provider accepts isolated "/opt/runtimes/python/3.12.9", rejects system Python, and requires virtualenv
    And the ASP.NET Core provider accepts SCD with zero runtime, accepts FDD with runtime only, and rejects source builds without SDK
    And the Static provider enables SPA fallback with zero background service unit
    And the Reverse Proxy provider validates pool_addresses, rejects missing upstream, enables WebSocket and gRPC, and emits zero background service unit

  Scenario: Runtime catalog discovery and blocking uninstall of an in-use runtime version
    Given a production "static" application "refcount-app" bound to runtime version "1.26.3"
    When I query available runtimes and the compatibility matrix
    Then both runtime catalog endpoints return HTTP 200 with non-empty results
    When I attempt to uninstall runtime "static" version "1.26.3" from the primary node
    Then the runtime uninstall is blocked with HTTP 409 referencing "refcount-app"
