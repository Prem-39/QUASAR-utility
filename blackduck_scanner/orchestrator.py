"""Orchestrator — coordinates authentication, parallel scraping, and report generation."""

from __future__ import annotations

import asyncio
import datetime
import logging
from typing import Optional

from playwright.async_api import async_playwright

from blackduck_scanner.auth import authenticate, create_browser_context, save_session
from blackduck_scanner.config import Config
from blackduck_scanner.models import ScanResult, ServiceReport, Vulnerability
from blackduck_scanner.report import generate_all_reports
from blackduck_scanner.scraper import scrape_dashboard
from blackduck_scanner.utils import derive_service_name

logger = logging.getLogger("quasar.orchestrator")


async def _scrape_single_service(
    semaphore: asyncio.Semaphore,
    playwright_instance,
    config: Config,
    url: str,
    service_name: str,
    auth_done: asyncio.Event,
    shared_cookies: list[dict],
) -> ServiceReport:
    """Scrape a single service URL within a semaphore-controlled concurrency limit."""
    async with semaphore:
        report = ServiceReport(service=service_name, url=url)
        context = None

        try:
            # Create a fresh browser context for this service
            context = await create_browser_context(playwright_instance, config)

            # Apply shared cookies from the initial auth
            if shared_cookies:
                await context.add_cookies(shared_cookies)

            page = await context.new_page()

            # Authenticate if needed (cookies should carry over, but handle redirects)
            auth_success = await authenticate(page, url, config)
            if not auth_success:
                report.error = "Authentication failed"
                logger.error("Authentication failed for %s", url)
                return report

            # Signal that auth has been completed at least once
            if not auth_done.is_set():
                shared_cookies.clear()
                shared_cookies.extend(await context.cookies())
                auth_done.set()

            # Scrape the dashboard
            vulns, project_name = await scrape_dashboard(page, url, config)

            report.vulnerabilities = vulns
            # Use project name from API if available, otherwise keep the derived name
            if project_name:
                report.service = project_name

            # Update shared cookies for subsequent requests
            if not shared_cookies:
                shared_cookies.extend(await context.cookies())

            # Save session for future reuse
            await save_session(context, config)

        except Exception as exc:
            logger.exception("Error scraping %s: %s", url, exc)
            report.error = str(exc)
        finally:
            if context:
                try:
                    await context.close()
                except Exception:
                    pass

        return report


async def run_scan(
    urls: list[str],
    config: Config,
    service_names: Optional[dict[str, str]] = None,
    output_formats: Optional[list[str]] = None,
    output_file: Optional[str] = None,
) -> ScanResult:
    """Run the full scan pipeline.

    Args:
        urls: List of BlackDuck dashboard URLs to scan.
        config: Application configuration.
        service_names: Optional mapping of URL → service name override.
        output_formats: List of output formats (json, csv, md).
        output_file: Base output file path (without extension). If provided,
                      extension is stripped and used as base name.

    Returns:
        ScanResult with all service reports.
    """
    if not urls:
        logger.error("No URLs provided")
        return ScanResult()

    # Validate config
    errors = config.validate()
    if errors:
        for e in errors:
            logger.error("Configuration error: %s", e)
        raise ValueError(f"Configuration errors: {'; '.join(errors)}")

    # Prepare service names
    if service_names is None:
        service_names = {}

    url_service_pairs: list[tuple[str, str]] = []
    for url in urls:
        name = service_names.get(url, derive_service_name(url))
        url_service_pairs.append((url, name))

    logger.info(
        "Starting scan of %d service(s) with max parallelism %d",
        len(url_service_pairs),
        config.max_parallel,
    )

    result = ScanResult(total_services=len(url_service_pairs))

    async with async_playwright() as pw:
        semaphore = asyncio.Semaphore(config.max_parallel)
        auth_done = asyncio.Event()
        shared_cookies: list[dict] = []

        # For the first URL, run sequentially to establish auth
        if url_service_pairs:
            first_url, first_name = url_service_pairs[0]
            logger.info("Processing first service sequentially for auth: %s", first_name)

            first_report = await _scrape_single_service(
                semaphore=semaphore,
                playwright_instance=pw,
                config=config,
                url=first_url,
                service_name=first_name,
                auth_done=auth_done,
                shared_cookies=shared_cookies,
            )
            result.services.append(first_report)

        # Process remaining URLs in parallel
        remaining = url_service_pairs[1:]
        if remaining:
            logger.info("Processing %d remaining service(s) in parallel", len(remaining))
            tasks = [
                _scrape_single_service(
                    semaphore=semaphore,
                    playwright_instance=pw,
                    config=config,
                    url=url,
                    service_name=name,
                    auth_done=auth_done,
                    shared_cookies=shared_cookies,
                )
                for url, name in remaining
            ]
            reports = await asyncio.gather(*tasks, return_exceptions=True)

            for i, report in enumerate(reports):
                if isinstance(report, Exception):
                    url, name = remaining[i]
                    logger.error("Task for %s raised exception: %s", name, report)
                    result.services.append(
                        ServiceReport(service=name, url=url, error=str(report))
                    )
                else:
                    result.services.append(report)

    # Compute totals
    result.total_vulnerabilities = sum(
        len(svc.vulnerabilities) for svc in result.services
    )
    result.generated_at = datetime.datetime.now(datetime.timezone.utc).isoformat()

    # Generate reports
    if output_formats is None:
        output_formats = ["json", "csv", "md"]

    import pathlib

    if output_file:
        out_path = pathlib.Path(output_file)
        output_dir = str(out_path.parent) if out_path.parent != pathlib.Path(".") else config.output_dir
        base_name = out_path.stem
    else:
        output_dir = config.output_dir
        base_name = "report"

    report_paths = generate_all_reports(result, output_dir, base_name, output_formats)
    for fmt, path in report_paths.items():
        logger.info("Generated %s report: %s", fmt.upper(), path)

    return result
