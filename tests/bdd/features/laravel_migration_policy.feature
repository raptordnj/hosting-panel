Feature: Laravel Database Migration Safety Policy
  As a platform security engineer
  I want PHP Laravel database migrations to be blocked unless explicitly authorized
  So that deployments never mutate production schemas unexpectedly

  Scenario: Migrations are blocked unless explicitly authorized
    Given a "php" Laravel application named "billing-api" with migration policy "MANUAL_ONLY"
    When I deploy a commit containing a pending Laravel migration to "billing-api"
    Then the deployment workflow completes without executing "artisan migrate"
    And the deployment step metadata records "migrations skipped by policy"
    And the platform audit log at GET /api/v1/audit records "migrations skipped by policy"
