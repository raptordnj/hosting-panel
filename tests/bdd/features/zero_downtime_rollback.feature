Feature: Zero-Downtime Blue/Green Deployments and Automatic Rollback
  As an application operator
  I want HTTP deployments to switch atomically on an alternate port after passing readiness probes
  So that upgrades incur zero HTTP 5xx errors and unhealthy releases roll back automatically

  Background:
    Given a healthy "nodejs" application named "storefront" is running release "v1" behind the live reverse proxy
    And continuous concurrent HTTP polling is active against "storefront"

  Scenario: Successful zero-downtime upgrade from v1 to v2
    When I deploy healthy release "v2" of "storefront"
    Then the deployment workflow succeeds on the alternate port
    And the reverse proxy switches atomically to release "v2"
    And zero HTTP 5xx errors are observed during the cutover
    And release "v1" is gracefully drained and stopped while release "v2" serves live traffic

  Scenario: Automatic rollback when new release fails health checks
    When I deploy broken release "v3-bad" of "storefront" whose readiness probe fails
    Then the deployment workflow is marked "ROLLED_BACK"
    And "storefront" continues serving active release "v1" with zero HTTP 5xx errors
    And failure diagnostics for the rolled-back deployment are accessible via the panel-server API
