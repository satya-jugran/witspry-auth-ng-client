# Changelog

All notable changes to this project will be documented in this file.

## [1.4.0] - 2026-12-06

### Added
- **Account Management Handoff (`OAuth2Service.navigateToAccountManagement(returnTo?)`):** Added `navigateToAccountManagement(returnTo?: string)` on `OAuth2Service` to submit a CSRF-protected session handoff form to `POST /auth/account/session` with optional `returnTo` (defaulting to `window.location.href` and resolving relative paths against `window.location.origin`).

### Fixed
- **Authenticated Parameterless Callback Routing (`OAuth2CallbackComponent`):** Handled parameterless returns to the callback route while already authenticated by redirecting cleanly to `config.redirectRoute || '/'` instead of throwing an error screen.
