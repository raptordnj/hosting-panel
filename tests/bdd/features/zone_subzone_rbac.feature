Feature: Hierarchical Zone and Subzone Fail-Closed RBAC
  As a platform security architect
  I want strict four-scope hierarchical tenancy isolation across Zones and Subzones
  So that unauthorized users can never access or enumerate out-of-scope resources

  Background:
    Given a tenancy hierarchy with Zone "acme" containing Subzones "staging" and "prod" and sibling Zone "globex"
    And applications exist in direct Zone "acme", Subzone "staging", Subzone "prod", and Zone "globex"

  Scenario: Global admin sees all Zones, Subzones, and applications
    When I authenticate as a "global_admin" user
    Then I can view Zones "acme" and "globex" and Subzones "staging" and "prod"
    And I can view applications "acme-direct", "staging-api", "prod-api", and "globex-direct"

  Scenario: Zone cascade user sees assigned Zone and all child Subzones
    When I authenticate as a "zone_cascade" user for Zone "acme"
    Then my visible applications are exactly "acme-direct,staging-api,prod-api"
    And I can view Zone "acme" and its Subzones "staging" and "prod"
    And requesting out-of-scope application "globex-direct" returns HTTP 404

  Scenario: Zone-only user sees direct Zone application only and receives 404 for child Subzones
    When I authenticate as a "zone_only" user for Zone "acme"
    Then my visible applications are exactly "acme-direct"
    And requesting out-of-scope application "staging-api" returns HTTP 404
    And requesting out-of-scope application "prod-api" returns HTTP 404
    And requesting out-of-scope Subzone "staging" in Zone "acme" returns HTTP 404

  Scenario: Subzone-only user sees target Subzone application only and receives 404 for parent Zone and sibling Subzones
    When I authenticate as a "subzone_only" user for Subzone "staging" in Zone "acme"
    Then my visible applications are exactly "staging-api"
    And requesting out-of-scope application "acme-direct" returns HTTP 404
    And requesting out-of-scope application "prod-api" returns HTTP 404
    And requesting out-of-scope Zone "acme" returns HTTP 404
    And requesting out-of-scope Subzone "prod" in Zone "acme" returns HTTP 404

  Scenario: Composed zone-only and subzone-only user sees exact union and receives 404 for sibling Subzone
    When I authenticate as a composed "zone_only + subzone_only" user for Zone "acme" and Subzone "staging"
    Then my visible applications are exactly "acme-direct,staging-api"
    And requesting out-of-scope application "prod-api" returns HTTP 404
    And requesting out-of-scope Subzone "prod" in Zone "acme" returns HTTP 404
    And requesting out-of-scope application "globex-direct" returns HTTP 404
