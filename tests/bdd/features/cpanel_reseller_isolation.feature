Feature: cPanel/WHM Reseller & Hard-Isolated End-User Hosting
  As a shared hosting provider operating Hoist Panel
  I want WHM Root to delegate bounded capacity to Resellers who provision isolated cPanel accounts
  So that Resellers cannot enumerate sibling Resellers' customers, nested SSO is blocked,
  global eTLD+1 domain claims cannot be hijacked, and two-tier suspension cascades preserve reseller holds.

  Scenario: WHM Root to Reseller to End-User cPanel lifecycle
    Given WHM Root creates reseller "acme" with strict non-oversold capacity
    When reseller "acme" creates package "starter" and end-user account "alice" with primary domain "alicebrand.com"
    And end-user "alice" authenticates to cPanel via username
    And end-user "alice" creates addon domain "aliceshop.com", subdomain "blog.alicebrand.com", and PostgreSQL database "alice_app"
    Then end-user "alice" sees 3 domains and database "alice_app" in cPanel

  Scenario: Cross-reseller 404 IDOR isolation and global eTLD+1 domain claim lock
    Given WHM Root creates reseller "alpha" and reseller "beta"
    And reseller "alpha" provisions account "alix" with primary domain "brandlock.com"
    And reseller "beta" provisions account "bobby" with primary domain "bobbysite.org"
    Then reseller "beta" cannot list, inspect, suspend, or SSO into account "alix" (all fail-closed 404)
    And end-user "bobby" is rejected with HTTP 409 when attempting to claim "sub.brandlock.com"

  Scenario: Audited WHM SSO enforces non-chainable nested SSO 403 and restores operator session on exit
    Given WHM Root creates reseller "ssores" and reseller "ssores" provisions account "ssouser" with primary domain "ssouser.test"
    When WHM Root launches audited SSO into reseller "ssores"
    Then attempting nested SSO into end-user account "ssouser" is rejected with HTTP 403
    When the impersonated session exits SSO
    Then the original WHM Root session is restored cleanly

  Scenario: Two-tier suspension cascade preserves independently reseller-suspended accounts
    Given WHM Root creates reseller "cascader" with accounts "activeacct" and "heldacct"
    And reseller "cascader" manually suspends account "heldacct" for "overdue invoice"
    When WHM Root suspends reseller "cascader" with account cascade enabled
    Then account "activeacct" is suspended with suspended_by "root_reseller_cascade"
    And account "heldacct" remains suspended with suspended_by "reseller"
    When WHM Root unsuspends reseller "cascader"
    Then account "activeacct" returns to status "active"
    And account "heldacct" remains suspended with suspended_by "reseller"
