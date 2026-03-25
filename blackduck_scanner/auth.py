"""Authentication module — handles BlackDuck access token authentication with session persistence."""

from __future__ import annotations

import json
import logging
import pathlib
from typing import Optional
from urllib.parse import urlparse

from playwright.async_api import BrowserContext, Page, Playwright, async_playwright

from blackduck_scanner.config import Config

logger = logging.getLogger("quasar.auth")


async def _wait_for_page_ready(page: Page, timeout_ms: int = 15000) -> None:
    """Wait for page to be fully loaded after redirects."""
    try:
        await page.wait_for_load_state("networkidle", timeout=timeout_ms)
    except Exception:
        pass
    try:
        await page.wait_for_load_state("domcontentloaded", timeout=5000)
    except Exception:
        pass
    await page.wait_for_timeout(3000)


async def _save_debug_screenshot(page: Page, label: str) -> None:
    """Save a screenshot for debugging auth failures."""
    try:
        debug_dir = pathlib.Path(".debug")
        debug_dir.mkdir(parents=True, exist_ok=True)
        path = debug_dir / f"auth_failure_{label}.png"
        await page.screenshot(path=str(path), full_page=True)
        logger.info("Debug screenshot saved to %s", path.resolve())
    except Exception as exc:
        logger.debug("Could not save debug screenshot: %s", exc)


async def _detect_login_failure(page: Page) -> Optional[str]:
    """Check for common login-failure indicators on the current page."""
    error_selectors = [
        '[data-testid="error-message"]',
        '[role="alert"]',
        ".o-form-error-container",
        ".error-message",
        ".login-error",
        "#login-error",
        ".alert-danger",
    ]
    for sel in error_selectors:
        try:
            loc = page.locator(sel).first
            if await loc.is_visible(timeout=2000):
                text = (await loc.text_content() or "").strip()
                if text:
                    return text
        except Exception:
            continue
    return None


def _cookies_path(config: Config) -> pathlib.Path:
    """Return the path for persisted session cookies."""
    session_dir = pathlib.Path(config.session_dir)
    session_dir.mkdir(parents=True, exist_ok=True)
    return session_dir / "cookies.json"


async def save_session(context: BrowserContext, config: Config) -> None:
    """Persist cookies to disk for session reuse."""
    cookies = await context.cookies()
    path = _cookies_path(config)
    path.write_text(json.dumps(cookies, indent=2), encoding="utf-8")
    logger.info("Session cookies saved to %s", path)


async def load_session(context: BrowserContext, config: Config) -> bool:
    """Restore cookies from disk. Returns True if cookies were loaded."""
    path = _cookies_path(config)
    if not path.exists():
        return False
    try:
        cookies = json.loads(path.read_text(encoding="utf-8"))
        await context.add_cookies(cookies)
        logger.info("Restored %d cookies from %s", len(cookies), path)
        return True
    except Exception as exc:
        logger.warning("Failed to restore cookies: %s", exc)
        return False


def _base_url(target_url: str) -> str:
    """Extract the scheme + host from a URL (e.g. https://blackduck.example.com)."""
    parsed = urlparse(target_url)
    return f"{parsed.scheme}://{parsed.netloc}"


async def _exchange_token(page: Page, base_url: str, access_token: str) -> Optional[str]:
    """Exchange a BlackDuck access token for a session bearer token via REST API.

    POSTs to /api/tokens/authenticate with the access token and returns the
    bearer token string, or None on failure.
    """
    auth_url = f"{base_url}/api/tokens/authenticate"
    logger.info("Exchanging access token at %s", auth_url)
    try:
        response = await page.request.post(
            auth_url,
            headers={
                "Authorization": f"token {access_token}",
                "Accept": "application/vnd.blackducksoftware.user-4+json",
            },
        )
        if not response.ok:
            logger.error("Token exchange failed: HTTP %d", response.status)
            return None
        data = await response.json()
        bearer_token = data.get("bearerToken")
        if not bearer_token:
            logger.error("Token exchange response missing 'bearerToken': %s", data)
            return None
        logger.info("Token exchange successful")
        return bearer_token
    except Exception as exc:
        logger.error("Token exchange request failed: %s", exc)
        return None


async def authenticate(page: Page, target_url: str, config: Config) -> bool:
    """Authenticate using a BlackDuck access token.

    Exchanges the access token for a bearer token via the BlackDuck REST API,
    injects it as a browser cookie, then navigates to the target URL.

    Returns True if authentication succeeded (or session was already valid).
    """
    base_url = _base_url(target_url)

    logger.info("Navigating to %s", target_url)
    try:
        await page.goto(target_url, wait_until="domcontentloaded", timeout=config.browser_timeout_ms)
    except Exception as exc:
        logger.error("Failed to navigate to %s: %s", target_url, exc)
        return False

    logger.debug("Waiting for redirects to settle...")
    await _wait_for_page_ready(page, timeout_ms=20000)

    current_url = page.url.lower()
    logger.debug("Settled on URL: %s", page.url)

    # --- Already authenticated? ---
    if _is_blackduck_dashboard(current_url) and not _is_login_page(current_url):
        logger.info("Already authenticated — dashboard loaded")
        return True

    # --- Exchange access token for bearer token ---
    bearer_token = await _exchange_token(page, base_url, config.access_token)
    if not bearer_token:
        await _save_debug_screenshot(page, "token_exchange_failed")
        return False

    # --- Inject bearer token cookie into browser context ---
    parsed = urlparse(target_url)
    domain = parsed.hostname
    try:
        await page.context.add_cookies([{
            "name": "AUTHORIZATION_BEARER",
            "value": bearer_token,
            "domain": domain,
            "path": "/",
            "secure": parsed.scheme == "https",
        }])
        logger.info("Bearer token cookie injected for domain '%s'", domain)
    except Exception as exc:
        logger.error("Failed to inject bearer token cookie: %s", exc)
        return False

    # --- Re-navigate to target URL with auth cookie in place ---
    logger.info("Navigating to target URL with bearer token cookie")
    try:
        await page.goto(target_url, wait_until="domcontentloaded", timeout=config.browser_timeout_ms)
    except Exception as exc:
        logger.error("Failed to navigate after token injection: %s", exc)
        return False

    await _wait_for_page_ready(page, timeout_ms=20000)

    # Final check
    await page.wait_for_timeout(2000)
    current_url = page.url.lower()
    if _is_blackduck_dashboard(current_url) or not _is_login_page(current_url):
        logger.info("Authentication successful — current URL: %s", page.url)
        return True

    err = await _detect_login_failure(page)
    if err:
        logger.error("Authentication failed: %s", err)
    else:
        logger.error("Authentication failed — still on login/unexpected page: %s", page.url)
    await _save_debug_screenshot(page, "auth_failed")
    return False


def _is_login_page(url: str) -> bool:
    """Heuristic: does the URL look like a login page?"""
    login_indicators = ["login", "signin", "sign-in", "auth", "sso", "saml", "okta"]
    return any(ind in url for ind in login_indicators)


def _is_blackduck_dashboard(url: str) -> bool:
    """Heuristic: does the URL look like a BlackDuck dashboard page?"""
    bd_indicators = ["projects", "versions", "components", "vulnerabilities", "security"]
    return any(ind in url for ind in bd_indicators)


async def create_browser_context(
    playwright: Playwright, config: Config
) -> BrowserContext:
    """Create a Playwright browser context with session persistence."""
    browser = await playwright.chromium.launch(
        headless=config.headless,
        slow_mo=config.slow_mo,
    )
    context = await browser.new_context(
        viewport={"width": 1920, "height": 1080},
        user_agent=(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/120.0.0.0 Safari/537.36"
        ),
        ignore_https_errors=True,
    )
    context.set_default_timeout(config.browser_timeout_ms)

    # Restore saved session
    await load_session(context, config)

    return context
