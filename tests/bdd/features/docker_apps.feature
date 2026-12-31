Feature: Tier-2 Docker Apps Addon — Hardened Deploys, Compose Security, Encrypted Secrets, Rollback & SIGKILL Isolation
  As a platform operator
  I want to deploy hardened OCI container apps and Compose stacks through the isolated Tier-2 docker-apps addon
  So that container workloads receive automatic Nginx routing, fail-closed security linting, encrypted secret masking, instant rollback, and crash isolation

  Scenario: Deploying a hardened OCI image Docker app stages an Nginx vhost and exposes live no-store diagnostics
    Given a running isolated panel-server with signed Tier-2 addon "docker-apps"
    When I create and deploy OCI image Docker app "web-demo" with image "nginx:1.27-alpine" and domain "web-demo.bdd.test"
    Then the Docker app "web-demo" reaches status "running" with a staged Nginx vhost on disk
    And live Docker app status, stats, and logs endpoints return HTTP 200 with Cache-Control no-store

  Scenario: Unsafe Docker Compose YAML is rejected before touching the container runtime
    Given a running isolated panel-server with signed Tier-2 addon "docker-apps"
    When I validate an unsafe Compose YAML containing privileged mode, host network, and docker socket mount
    Then the Compose YAML validation rejects the payload with HTTP 400 and security violations

  Scenario: Docker app secrets are encrypted at rest and masked on read with Cache-Control no-store
    Given a running isolated panel-server with signed Tier-2 addon "docker-apps"
    When I create OCI image Docker app "secret-demo" with image "nginx:1.27-alpine"
    And I store a secret env var "DB_PASSWORD" with plaintext "UltraSecretBDD!2026" on Docker app "secret-demo"
    Then reading env vars for Docker app "secret-demo" returns HTTP 200 with Cache-Control no-store and masks "DB_PASSWORD" as "********"
    And the secret value "UltraSecretBDD!2026" is encrypted in PostgreSQL schema "addon_docker_apps"

  Scenario: Rolling back a Docker app deployment cleanly restores the previous release
    Given a running isolated panel-server with signed Tier-2 addon "docker-apps"
    When I create and deploy OCI image Docker app "rollback-demo" with image "nginx:1.27-alpine" and domain "rollback.bdd.test"
    And I deploy a second release of Docker app "rollback-demo" with image "nginx:1.27.3-alpine"
    And I roll back Docker app "rollback-demo" to its first release
    Then Docker app "rollback-demo" is running image "nginx:1.27-alpine" with a recorded rollback release

  Scenario: SIGKILL crash on addon-docker-apps keeps Core and /readyz 200 OK while PostgreSQL state survives restart
    Given a running isolated panel-server with signed Tier-2 addon "docker-apps"
    When I create and deploy OCI image Docker app "chaos-demo" with image "nginx:1.27-alpine" and domain "chaos.bdd.test"
    And I send SIGKILL directly to the running "docker-apps" daemon process
    Then core panel APIs and "/readyz" remain HTTP 200 while "docker-apps" is reported degraded or isolated
    And "docker-apps" automatically restarts with a new PID and preserves Docker app "chaos-demo" in PostgreSQL
