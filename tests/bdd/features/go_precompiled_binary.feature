Feature: Precompiled Native Go Binary Hosting on Minimal Production Nodes
  As an infrastructure operator
  I want to deploy precompiled native Go binaries onto minimal Linux nodes with no Go toolchain installed
  So that production servers keep a minimal attack surface while running hardened native services

  Scenario: Hosting a native Go binary on a minimal production node
    Given a minimal production node is enrolled with zero Go toolchain entries in installed_runtimes
    And a real Linux amd64 Go HTTP server binary "edge-worker" is compiled in the workspace
    When I validate and deploy the precompiled "edge-worker" binary via BlobStore onto the minimal node
    Then the Go runtime provider validates prebuilt deployment with zero Go toolchain installed
    And a hardened systemd service unit is provisioned on the node-agent for "edge-worker"
    And executing the deployed native "edge-worker" binary responds HTTP 200 through the live reverse proxy
