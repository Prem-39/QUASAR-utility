"""Authentication module — handles LDAP login + Okta redirect flow with session persistence."""

from __future__ import annotations

import json
import logging
import pathlib
from typing import Optional

from playwright.async_api import BrowserContext, Page, Playwright, async_playwright

from blackduck_scanner.config import Config

logger = logging.getLogger("quasar.auth")

# ---------------------------------------------------------------------------
# Selectors — prefer stable attributes; fall back to common patterns
# ---------------------------------------------------------------------------
LDAP_SELECTORS = {
    "username_input": [
        'input[data-testid="username"]',
        'input[name="username"]',
        'input[name="j_username"]',
        'input[id="username"]',
        'input[type="text"][autocomplete="username"]',
        'input[aria-label*="user" i]',
        'input[placeholder*="user" i]',
    ],
    "password_input": [
        'input[data-testid="password"]',
        'input[name="password"]',
        'input[name="j_password"]',
        'input[id="password"]',
        'input[type="password"]',
    ],
    "submit_button": [
        'button[data-testid="login-submit"]',
        'button[type="submit"]',
        'input[type="submit"]',
        'button:has-text("Sign In")',
        'button:has-text("Log In")',
        'button:has-text("Login")',
        'button:has-text("Submit")',
    ],
}

OKTA_SELECTORS = {
    "username_input": [
        'input[name="identifier"]',
        'input[name="username"]',
        'input[id="okta-signin-username"]',
        'input[data-se="o-form-fieldset-username"]',
        'input[autocomplete="username"]',
        'input[id="idp-discovery-username"]',
        'input[data-se="identifier"]',
        '#okta-signin-username',
        'input[placeholder*="email" i]',
        'input[placeholder*="username" i]',
        'input[type="email"]',
        'input[type="text"]',
    ],
    "password_input": [
        'input[name="credentials.passcode"]',
        'input[name="password"]',
        'input[id="okta-signin-password"]',
        'input[type="password"]',
        'input[data-se="password"]',
        'input[autocomplete="current-password"]',
        '#okta-signin-password',
    ],
    "submit_button": [
        'input[data-type="save"]',
        'button[data-type="save"]',
        'input[id="okta-signin-submit"]',
        '#okta-signin-submit',
        'button[type="submit"]',
        'input[type="submit"]',
        'button:has-text("Next")',
        'button:has-text("Sign In")',
        'button:has-text("Verify")',
        'input[value="Sign In"]',
        'input[value="Next"]',
    ],
}


async def _try_selectors(page: Page, selectors: list[str], timeout: int = 5000) -> Optional[str]:
    """Try multiple selectors and return the first one that matches a visible element."""
    for sel in selectors:
        try:
            loc = page.locator(sel).first
            if await loc.is_visible(timeout=timeout):
                logger.debug("Matched selector: %s", sel)
                return sel
        except Exception:
            continue
    return None


async def _wait_for_page_ready(page: Page, timeout_ms: int = 15000) -> None:
    """Wait for page to be fully loaded after redirects (SAML flows are slow)."""
    try:
        await page.wait_for_load_state("networkidle", timeout=timeout_ms)
    except Exception:
        pass
    try:
        await page.wait_for_load_state("domcontentloaded", timeout=5000)
    except Exception:
        pass
    # Extra settle time for SPAs / Okta widget rendering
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


# Selectors for Okta Verify / MFA pages
OKTA_VERIFY_SELECTORS = [
    'button:has-text("Open Okta Verify")',
    'a:has-text("Open Okta Verify")',
    'button:has-text("Send Push")',
    'a:has-text("Send Push")',
    '[data-se="okta_verify-push"]',
    'button:has-text("Verify")',
]

OKTA_VERIFY_PAGE_INDICATORS = [
    'text="Open Okta Verify"',
    'text="Click \"Open Okta Verify\""',
    'text="Send Push"',
    'text="Okta Verify"',
]


async def _is_okta_verify_page(page: Page) -> bool:
    """Detect if the current page is an Okta Verify / MFA push page."""
    for sel in OKTA_VERIFY_PAGE_INDICATORS:
        try:
            loc = page.locator(sel).first
            if await loc.is_visible(timeout=2000):
                return True
        except Exception:
            continue
    return False


async def _handle_okta_verify(page: Page, config: Config) -> bool:
    """Handle the Okta Verify push notification page.

    Clicks 'Open Okta Verify' if present, then waits for the user to approve
    the push notification on their device. Returns True if redirect succeeds.
    """
    logger.info("Okta Verify page detected — waiting for push approval...")
    logger.info("Please approve the Okta Verify push notification on your device.")

    # Try clicking the 'Open Okta Verify' button (triggers push)
    verify_sel = await _try_selectors(page, OKTA_VERIFY_SELECTORS, timeout=5000)
    if verify_sel:
        logger.info("Clicking '%s'", verify_sel)
        try:
            await page.locator(verify_sel).first.click()
        except Exception as exc:
            logger.debug("Click on Okta Verify button failed: %s (may be expected)", exc)

    # Wait for the user to approve on their device — the page will redirect
    # away from Okta once approved
    wait_ms = config.okta_wait_timeout_ms
    logger.info("Waiting up to %d seconds for MFA approval...", wait_ms // 1000)

    try:
        await page.wait_for_url(
            lambda url: "okta" not in url.lower(),
            timeout=wait_ms,
        )
        logger.info("MFA approved — redirected to: %s", page.url)
        return True
    except Exception:
        # Check if we're still on Okta
        if "okta" in page.url.lower():
            logger.warning(
                "MFA wait timed out after %d seconds. "
                "Please approve the notification and re-run, "
                "or increase BLACKDUCK_OKTA_WAIT_MS.",
                wait_ms // 1000,
            )
            await _save_debug_screenshot(page, "okta_verify_timeout")
            return False
        else:
            logger.info("MFA approved — redirected to: %s", page.url)
            return True


async def _fill_and_submit(
    page: Page,
    username: str,
    password: str,
    selector_map: dict[str, list[str]],
    label: str,
    timeout: int = 15000,
) -> bool:
    """Fill a login form and submit it.

    Handles three login flow variants:
    1. Single-page: username + password on same page
    2. Two-step: username first, then password on next page
    3. Passwordless (Okta Verify): username first, then MFA push (no password)

    Returns True if form was found and submitted (or MFA triggered).
    """
    # --- Step 1: Find and fill username ---
    user_sel = await _try_selectors(page, selector_map["username_input"], timeout=timeout)
    if not user_sel:
        title = await page.title()
        logger.debug("%s username field not found. Page title: '%s', URL: %s", label, title, page.url)
        await _save_debug_screenshot(page, f"{label}_no_username")
        return False

    logger.info("%s username field found — filling username", label)
    await page.locator(user_sel).first.fill(username)

    # --- Step 2: Check if password is on the same page ---
    pass_sel = await _try_selectors(page, selector_map["password_input"], timeout=3000)

    if pass_sel:
        # Single-page login: both username and password visible
        logger.info("%s single-page login — filling password", label)
        await page.locator(pass_sel).first.fill(password)

        submit_sel = await _try_selectors(page, selector_map["submit_button"], timeout=5000)
        if submit_sel:
            await page.locator(submit_sel).first.click()
        else:
            await page.locator(pass_sel).first.press("Enter")
        return True

    # --- Step 3: Two-step — submit username first ---
    logger.info("%s submitting username (two-step or passwordless flow)", label)
    submit_sel = await _try_selectors(page, selector_map["submit_button"], timeout=5000)
    if submit_sel:
        await page.locator(submit_sel).first.click()
    else:
        await page.locator(user_sel).first.press("Enter")

    # Wait for next page to load
    await _wait_for_page_ready(page, timeout_ms=15000)

    # --- Step 4: Check what came next ---

    # 4a: Password field appeared (two-step password flow)
    pass_sel = await _try_selectors(page, selector_map["password_input"], timeout=5000)
    if pass_sel:
        logger.info("%s password page loaded — filling password", label)
        await page.locator(pass_sel).first.fill(password)

        submit_sel = await _try_selectors(page, selector_map["submit_button"], timeout=5000)
        if submit_sel:
            await page.locator(submit_sel).first.click()
        else:
            await page.locator(pass_sel).first.press("Enter")
        return True

    # 4b: Okta Verify page appeared (passwordless MFA flow)
    if await _is_okta_verify_page(page):
        logger.info("%s — Okta Verify (passwordless) flow detected", label)
        return True  # Signal success — MFA will be handled by the caller

    # 4c: Unknown state
    logger.debug("%s — no password field and no Okta Verify page detected", label)
    await _save_debug_screenshot(page, f"{label}_unknown_after_username")
    return False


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


async def _wait_for_post_login(page: Page, config: Config) -> None:
    """Wait for navigation to settle after login submission."""
    try:
        await page.wait_for_load_state("networkidle", timeout=config.browser_timeout_ms)
    except Exception:
        await page.wait_for_load_state("domcontentloaded", timeout=config.browser_timeout_ms)


async def _handle_okta_mfa_push(page: Page, config: Config) -> bool:
    """Handle any post-login Okta MFA / Okta Verify page.

    Returns True if MFA was approved and page redirected.
    """
    # Check if we're on an Okta Verify page
    if await _is_okta_verify_page(page):
        return await _handle_okta_verify(page, config)

    # Check for generic push button
    push_selectors = [
        'button:has-text("Send Push")',
        '[data-se="okta_verify-push"]',
        'a:has-text("Send Push")',
    ]
    push_sel = await _try_selectors(page, push_selectors, timeout=5000)
    if push_sel:
        logger.info("Okta MFA push button detected — clicking and waiting for approval...")
        await page.locator(push_sel).first.click()
        try:
            await page.wait_for_url(
                lambda url: "okta" not in url.lower(),
                timeout=config.okta_wait_timeout_ms,
            )
            logger.info("MFA approved — redirected to application")
            return True
        except Exception:
            logger.warning("MFA wait timed out")
            return False

    # No MFA button found — just wait for possible redirect
    logger.debug("No MFA button found — waiting for possible redirect")
    try:
        await page.wait_for_url(
            lambda url: "okta" not in url.lower(),
            timeout=min(config.okta_wait_timeout_ms, 15000),
        )
        return True
    except Exception:
        return False


async def authenticate(page: Page, target_url: str, config: Config) -> bool:
    """Drive the full authentication flow: navigate → LDAP / Okta login → session.

    Returns True if authentication succeeded (or session was already valid).
    """
    logger.info("Navigating to %s", target_url)
    try:
        await page.goto(target_url, wait_until="domcontentloaded", timeout=config.browser_timeout_ms)
    except Exception as exc:
        logger.error("Failed to navigate to %s: %s", target_url, exc)
        return False

    # Wait for SAML/SSO redirects to fully settle (these can be slow)
    logger.debug("Waiting for redirects to settle...")
    await _wait_for_page_ready(page, timeout_ms=20000)

    current_url = page.url.lower()
    logger.debug("Settled on URL: %s", page.url)

    # --- Already authenticated? ---
    if _is_blackduck_dashboard(current_url):
        logger.info("Already authenticated — dashboard loaded")
        return True

    # --- Okta login page ---
    if "okta" in current_url:
        logger.info("Okta login page detected at %s", page.url)
        logger.debug("Page title: %s", await page.title())

        # Check if Okta already skipped login and went straight to MFA
        # (happens when SSO / Okta remembers the user)
        if await _is_okta_verify_page(page):
            logger.info("Okta Verify page detected immediately — SSO remembered user, skipping login form")
            mfa_ok = await _handle_okta_verify(page, config)
            if not mfa_ok:
                logger.error("Okta MFA not approved in time")
                return False
            await _wait_for_page_ready(page, timeout_ms=10000)
            err = await _detect_login_failure(page)
            if err:
                logger.error("Okta login failed: %s", err)
                return False
        else:
            # Try Okta selectors first, fall back to LDAP selectors
            submitted = await _fill_and_submit(
                page, config.username, config.password, OKTA_SELECTORS, "Okta", timeout=20000
            )
            if not submitted:
                logger.info("Okta-specific selectors failed — trying generic selectors")
                submitted = await _fill_and_submit(
                    page, config.username, config.password, LDAP_SELECTORS, "Okta-Generic", timeout=10000
                )
            if not submitted:
                logger.error("Could not locate Okta login form — see debug screenshot")
                await _save_debug_screenshot(page, "okta_form_not_found")
                return False

            # After form submission, handle MFA / Okta Verify if still on Okta
            await page.wait_for_timeout(2000)

            if "okta" in page.url.lower():
                mfa_ok = await _handle_okta_mfa_push(page, config)
                if not mfa_ok:
                    err = await _detect_login_failure(page)
                    if err:
                        logger.error("Okta login failed: %s", err)
                    else:
                        logger.error("Okta MFA not approved in time")
                    return False

            # Wait for post-MFA navigation to settle
            await _wait_for_page_ready(page, timeout_ms=10000)

            # Check for error
            err = await _detect_login_failure(page)
            if err:
                logger.error("Okta login failed: %s", err)
                return False

    # --- LDAP / generic login page ---
    elif _is_login_page(current_url):
        logger.info("LDAP / generic login page detected at %s", page.url)
        submitted = await _fill_and_submit(
            page, config.username, config.password, LDAP_SELECTORS, "LDAP", timeout=10000
        )
        if not submitted:
            logger.error("Could not locate login form")
            return False

        await _wait_for_post_login(page, config)

        # After LDAP submit, might redirect to Okta
        if "okta" in page.url.lower():
            logger.info("Redirected to Okta after LDAP — handling Okta flow")
            submitted = await _fill_and_submit(
                page, config.username, config.password, OKTA_SELECTORS, "Okta (post-LDAP)", timeout=10000
            )
            if submitted:
                await _wait_for_post_login(page, config)
                if "okta" in page.url.lower():
                    await _handle_okta_mfa_push(page, config)

        err = await _detect_login_failure(page)
        if err:
            logger.error("Login failed: %s", err)
            return False

    # --- Unknown page — try anyway ---
    else:
        logger.warning("Unexpected page at %s — attempting generic login", page.url)
        submitted = await _fill_and_submit(
            page, config.username, config.password, LDAP_SELECTORS, "Generic", timeout=10000
        )
        if submitted:
            await _wait_for_post_login(page, config)

    # Final check
    await page.wait_for_timeout(2000)
    if _is_blackduck_dashboard(page.url.lower()) or not _is_login_page(page.url.lower()):
        logger.info("Authentication successful — current URL: %s", page.url)
        return True

    logger.error("Authentication failed — still on login page: %s", page.url)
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
