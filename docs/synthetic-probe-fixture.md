# Shared synthetic MCP smoke fixture

Import run_fixture_probe from scripts/probe_fixture_runner.py in an independently source-pinned checkout. This is test-only. The caller owns a fresh private synthetic fixture, loopback HTTPS, a generated CA and synthetic bearer; this helper creates no authority and accepts no production endpoint or real credential.

Build mcp-probe from the supported locked tool revision 051f32b242953bb167a82484f26bfedf7df71775. Use the independently verified SHA-256 of the executable for this platform, not an executable found on PATH. The helper uses the existing CLI Basic profile and, where requested, its native catalog-contract option; it emits no raw child payload.

Maths uses the independently observed entitled and denied rosters in separate calls. Noosphere requires exact noosphere_context, noosphere_read and noosphere_write, Basic plus its independent discovery and catalog contract steps, and matching authenticated descriptors. Keep stock binary-export/HTTP parity and separate transport security metadata checks in Noosphere; keep all stock issuer, TLS, authorization and revocation checks in both services. A successful local synthetic test is not hosted or production acceptance.

Consumer workflows should verify one immutable helper checkout and pinned executable, expose that checkout's scripts directory to the existing synthetic fixture, and leave the probe-off branch unchanged. Unit checks: python -B tests/test_probe_fixture_runner.py. They use mock reports and a bounded native local child, not service authentication.
