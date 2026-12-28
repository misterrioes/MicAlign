#!/usr/bin/env python3
"""Download and clean Play Store privacy policies without annotation or an LLM.

Requires requests and beautifulsoup4. Selenium/Firefox are optional (JS fallback).
The stage runner supplies its input and work paths; the standalone CLI also
accepts explicit paths.
"""
import argparse
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import html
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time
import traceback
from urllib.parse import parse_qs, urlencode, urljoin, urlparse

import requests
from bs4 import BeautifulSoup, Comment, Doctype, Tag

POLICY_WORDS = re.compile(
    r'privacy|datenschutz|datenschutzerklärung|confidentialit[ée]|privacidad|'
    r'privacidade|riservatezza|隐私|隱私|プライバシー|개인정보|конфиденциальност|'
    r'kebijakan\s+privasi|gizlilik|الخصوصية', re.I)
ERROR_TITLE = re.compile(
    r'^(?:404|403|500|502|503)\b|page not found|access denied|just a moment|'
    r'security verification|attention required|checking your browser|'
    r'website (?:is )?(?:unavailable|expired)|domain (?:is )?for sale', re.I)
# Match UI components, not arbitrary substrings like "consent" in a policy section.
CHROME = re.compile(
    r'^(?:cookie[-_](?:banner|notice|popup)|consent[-_](?:banner|popup)|'
    r'onetrust-banner-sdk|onetrust-consent-sdk|cookiebotwidget|'
    r'site[-_](?:header|footer|nav)|navbar|navigation|toolbar|comment-form|share-buttons|post-share-buttons|post-timestamp)$', re.I)


class CrawlError(Exception):
    pass


def normalize_url(value, base=''):
    value = html.unescape(value.strip())
    url = urljoin(base, value)
    parsed = urlparse(url)
    if parsed.hostname in {'www.google.com', 'google.com'} and parsed.path == '/url':
        query = parse_qs(parsed.query)
        return normalize_url((query.get('q') or query.get('url') or [''])[0])
    if parsed.scheme not in {'http', 'https'} or not parsed.hostname:
        raise CrawlError(f'Invalid HTTP URL: {value!r}')
    return url


def is_unrelated_cloudflare_policy(listed_url, fetched_url):
    """Cloudflare's own policy cannot satisfy another site's Play Store link."""
    listed_host = (urlparse(listed_url).hostname or '').lower().removeprefix('www.')
    fetched = urlparse(fetched_url)
    fetched_host = (fetched.hostname or '').lower().removeprefix('www.')
    return (listed_host != 'cloudflare.com' and fetched_host == 'cloudflare.com'
            and fetched.path.rstrip('/').lower() == '/privacypolicy')


def clean_html(source):
    """Keep policy text, headings, lists and tables; remove scripts and page UI."""
    soup = BeautifulSoup(source, 'html.parser')
    for comment in soup.find_all(string=lambda node: isinstance(node, (Comment, Doctype))):
        comment.extract()
    for node in list(soup.find_all(True)):
        # find_all() was snapshotted before parents such as <head> are removed.
        # BeautifulSoup can leave their former children with attrs=None.
        if node.name is None or node.attrs is None:
            continue
        tokens = [node.get('id', ''), *node.get('class', [])]
        if (node.name in {'head', 'script', 'style', 'noscript', 'template', 'nav',
                          'footer', 'iframe', 'object', 'svg', 'img', 'form', 'button'}
                or (node.get('id') == 'comments' and 'comments' in node.get('class', []))
                or node.get('role') in {'navigation', 'banner', 'contentinfo'}
                or any(CHROME.fullmatch(token) for token in tokens)):
            node.decompose()
    # Prefer the largest substantive content container, avoiding empty SPA shells.
    containers = soup.select('main, [role="main"]')
    articles = soup.find_all('article')
    if not containers and len(articles) == 1:
        containers = articles
    if containers:
        main = max(containers, key=lambda node: len(node.get_text(' ', strip=True)))
        if len(main.get_text(' ', strip=True)) >= 120:
            soup = BeautifulSoup(str(main), 'html.parser')
    for node in soup.find_all('pre'):
        for index, paragraph in enumerate(re.split(r'\n\s*\n', node.get_text())):
            is_title = index == 0 and len(paragraph.strip()) < 100 and POLICY_WORDS.search(paragraph)
            p = soup.new_tag('h1' if is_title else 'p')
            p.string = paragraph.strip()
            node.insert_before(p)
        node.decompose()
    allowed = {'p', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'ul', 'ol', 'li',
               'table', 'thead', 'tbody', 'tfoot', 'tr', 'th', 'td', 'br',
               'blockquote', 'dl', 'dt', 'dd', 'div'}
    for node in list(soup.find_all(True)):
        if node.name not in allowed:
            node.unwrap()
        else:
            node.attrs = {key: value for key, value in node.attrs.items()
                          if node.name in {'td', 'th'} and key in {'colspan', 'rowspan'}}
    # Inline markup must not create separate passages. Preserve BR paragraph boundaries.
    block_tags = allowed - {'br'}
    for parent in reversed(list(soup.find_all(True))):
        if not parent.find('br', recursive=False):
            continue
        if parent.name in {'h1', 'h2', 'h3', 'h4', 'h5', 'h6'}:
            for br in parent.find_all('br', recursive=False):
                br.replace_with(' ')
            continue
        children = list(parent.contents)
        parent.clear()
        chunk = []
        def flush():
            if chunk:
                paragraph = soup.new_tag('p')
                for child in chunk:
                    paragraph.append(child)
                parent.append(paragraph)
                chunk.clear()
        for child in children:
            if isinstance(child, Tag) and child.name == 'br':
                flush()
            elif isinstance(child, Tag) and child.name in block_tags:
                flush()
                parent.append(child)
            else:
                chunk.append(child)
        flush()
        if parent.name == 'p':
            parent.unwrap()
    soup.smooth()
    for node in list(soup.find_all(string=True)):
        node.replace_with(re.sub(r'\s+', ' ', str(node).replace('\u200b', '')))
    for node in reversed(list(soup.find_all(True))):
        if node.name != 'br' and not node.get_text(strip=True):
            node.decompose()
        elif node.name == 'div':
            if not node.find(list(allowed - {'br', 'div'})) and not node.find('div'):
                node.name = 'p'
            else:
                node.unwrap()
    # Plain text documents and text directly in a body also need a block wrapper.
    for node in list(soup.contents):
        if isinstance(node, str) and node.strip():
            p = soup.new_tag('p')
            p.string = str(node).strip()
            node.replace_with(p)
    soup.smooth()
    return soup.prettify()


def validate_policy(source, cleaned):
    soup = BeautifulSoup(source, 'html.parser')
    title = soup.title.get_text(' ', strip=True) if soup.title else ''
    if ERROR_TITLE.search(title):
        raise CrawlError(f'Error/challenge page: {title}')
    text = BeautifulSoup(cleaned, 'html.parser').get_text(' ', strip=True)
    if len(text) < 120:
        raise CrawlError(f'Empty or incomplete policy ({len(text)} characters)')
    if ERROR_TITLE.match(text[:150]):
        raise CrawlError('Error/challenge page instead of policy')
    policy_links = [a for a in soup.find_all('a', href=True)
                    if POLICY_WORDS.search(a.get_text(' ', strip=True))
                    and not a['href'].startswith('#')]
    if len(text) < 1000 and len(policy_links) >= 2 and re.search(
            r'click.*link|clique.*link|choose.*language|select.*(?:country|language)', text, re.I):
        raise CrawlError('Policy selection page; follow the linked policy document')
    content = BeautifulSoup(cleaned, 'html.parser')
    blocks = content.find_all(['h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'p', 'li', 'td', 'blockquote'])
    if not any(POLICY_WORDS.search(block.get_text(' ', strip=True)) and
               (block.name.startswith('h') or len(block.get_text(' ', strip=True)) >= 120)
               for block in blocks):
        raise CrawlError('Page has no recognizable privacy policy text')
    return cleaned


def atomic_write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + '.tmp')
    temp.write_text(text, encoding='utf-8')
    temp.replace(path)


@dataclass
class Page:
    url: str
    source: str
    method: str = 'http'


class Crawler:
    def __init__(self, timeout=25, retries=2, browser=True, countries=('US', 'DE')):
        self.timeout = timeout
        self.retries = retries
        self.browser = browser
        self.countries = countries
        self.driver = None
        self.browser_error = None
        self.cache = {}
        self.metadata_enricher = None
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0',
            'Accept-Language': 'en-US,en;q=0.9',
        })

    def close(self):
        self.session.close()
        self.close_browser()

    def close_browser(self):
        if self.driver is not None:
            try:
                self.driver.quit()
            except Exception:
                pass
            self.driver = None

    def http(self, url):
        for attempt in range(self.retries + 1):
            try:
                response = self.session.get(url, timeout=(min(10, self.timeout), self.timeout))
                response.raise_for_status()
                if response.content.startswith(b'%PDF-'):
                    if not shutil.which('pdftotext'):
                        raise CrawlError('PDF policy requires the pdftotext utility (poppler-utils)')
                    result = subprocess.run(['pdftotext', '-layout', '-', '-'], input=response.content,
                                            capture_output=True, timeout=self.timeout, check=True)
                    source = '<pre>' + html.escape(result.stdout.decode('utf-8')) + '</pre>'
                else:
                    # Parse bytes so HTML charset declarations are honored (requests defaults
                    # to Latin-1 for text/html without a charset, corrupting UTF-8 punctuation).
                    content_type = response.headers.get('Content-Type', '')
                    encoding = response.encoding if 'charset=' in content_type.lower() else None
                    if content_type.lower().startswith('text/plain'):
                        source = '<pre>' + html.escape(response.text.lstrip('\ufeff')) + '</pre>'
                    else:
                        source = str(BeautifulSoup(response.content, 'html.parser', from_encoding=encoding))
                return Page(response.url, source)
            except requests.RequestException as exc:
                status = exc.response.status_code if exc.response is not None else None
                if attempt == self.retries or (status and status not in {408, 429, 500, 502, 503, 504}):
                    raise CrawlError(f'HTTP fetch failed for {url}: {exc}') from exc
                time.sleep(min(2 ** attempt, 8))

    def render(self, url, ready):
        if not self.browser:
            raise CrawlError('Browser fallback disabled')
        if self.browser_error:
            raise CrawlError(self.browser_error)
        from selenium import webdriver
        from selenium.common.exceptions import TimeoutException
        from selenium.webdriver.firefox.options import Options
        from selenium.webdriver.firefox.service import Service
        from selenium.webdriver.support.ui import WebDriverWait
        if self.driver is None:
            options = Options()
            options.add_argument('-headless')
            # Avoid cached locations pointing at a removed snap installation.
            binary = os.environ.get('FIREFOX_BINARY') or shutil.which('firefox')
            if binary:
                options.binary_location = str(Path(binary).resolve())
            options.page_load_strategy = 'eager'
            options.set_preference('intl.accept_languages', 'en-US,en')
            options.set_preference('permissions.default.image', 2)
            try:
                service = Service(executable_path=os.environ['GECKODRIVER']) if os.environ.get('GECKODRIVER') else Service()
                self.driver = webdriver.Firefox(options=options, service=service)
                self.driver.set_page_load_timeout(self.timeout)
            except Exception as exc:
                self.browser_error = f'Firefox unavailable: {str(exc).splitlines()[0]}'
                raise CrawlError(self.browser_error) from exc
        try:
            try:
                self.driver.get(url)
            except TimeoutException:
                # A slow resource must not discard an already loaded policy.
                self.driver.execute_script('window.stop();')
            try:
                WebDriverWait(self.driver, min(self.timeout, 15), poll_frequency=1).until(
                    lambda driver: ready(driver.page_source))
            except TimeoutException:
                pass
            return Page(self.driver.current_url, self.driver.page_source, 'browser')
        except Exception:
            self.close_browser()
            raise

    @staticmethod
    def metadata_from(page, pkg):
        soup = BeautifulSoup(page.source, 'html.parser')
        candidates = []
        for link in soup.find_all('a', href=True):
            label = link.get_text(' ', strip=True) + ' ' + link.get('aria-label', '')
            if not POLICY_WORDS.search(label):
                continue
            try:
                url = normalize_url(link['href'], page.url)
            except CrawlError:
                continue
            if urlparse(url).hostname in {'policies.google.com', 'support.google.com', 'play.google.com'}:
                continue
            candidates.append(url)
        if not candidates:
            raise CrawlError('No developer privacy policy link in Play Store listing')
        heading = soup.find('h1')
        return {'package_id': pkg, 'app_name': heading.get_text(' ', strip=True) if heading else pkg,
                'privacy_policy_url': candidates[0], 'playstore_url': page.url}

    def enriched_metadata(self, page, pkg):
        metadata = self.metadata_from(page, pkg)
        if self.metadata_enricher:
            try:
                metadata = {**self.metadata_enricher(page.source), **metadata}
            except Exception as exc:
                print(f'Optional Play Store fields unavailable for {pkg}: {exc}')
        return metadata

    def metadata(self, pkg):
        errors = []
        for country in self.countries:
            url = 'https://play.google.com/store/apps/details?' + urlencode({'id': pkg, 'hl': 'en', 'gl': country})
            try:
                page = self.http(url)
            except CrawlError as exc:
                errors.append(str(exc))
                # A missing listing is not fixed by rendering the same 404 in Firefox.
                if '404 Client Error' in str(exc):
                    continue
            else:
                try:
                    return self.enriched_metadata(page, pkg)
                except CrawlError as exc:
                    errors.append(str(exc))
            if self.browser:
                try:
                    def ready(source):
                        try:
                            self.metadata_from(Page(url, source), pkg)
                            return True
                        except CrawlError:
                            return False
                    return self.enriched_metadata(self.render(url, ready), pkg)
                except Exception as exc:
                    errors.append(str(exc))
        raise CrawlError('Metadata unavailable: ' + '; '.join(dict.fromkeys(errors)))

    @staticmethod
    def policy_ready(source):
        try:
            validate_policy(source, clean_html(source))
            return True
        except CrawlError:
            return False

    @staticmethod
    def linked_documents(page):
        soup = BeautifulSoup(page.source, 'html.parser')
        title = soup.title.get_text(' ', strip=True) if soup.title else ''
        if ERROR_TITLE.search(title):
            return
        base_tag = soup.find('base', href=True)
        base = urljoin(page.url, base_tag['href']) if base_tag else page.url
        links = [node.get('src') for node in soup.find_all('iframe', src=True)]
        for meta in soup.find_all('meta', attrs={'http-equiv': re.compile('^refresh$', re.I)}):
            match = re.search(r'url\s*=\s*[\'\"]?([^\'\"]+)', meta.get('content', ''), re.I)
            if match:
                links.append(match.group(1))
        links += [a['href'] for a in soup.find_all('a', href=True)
                  if POLICY_WORDS.search(a.get_text(' ', strip=True))]
        for link in links:
            try:
                url = normalize_url(link, base)
                if urlparse(url).hostname not in {'policies.google.com', 'support.google.com'}:
                    yield url
            except CrawlError:
                continue

    def policy(self, url):
        url = normalize_url(url)
        if url in self.cache:
            return self.cache[url]
        pending, seen, errors, attempts = [url], set(), [], []
        def record_failure(stage, candidate, exc):
            message = f'{type(exc).__name__}: {exc}'
            errors.append(f'{stage} {candidate}: {message}')
            attempts.append({'stage': stage, 'url': candidate, 'error': message,
                             'traceback': traceback.format_exc() if sys.exc_info()[0] else None})
        # Google Docs renders its editor on a canvas; use the public text export.
        parsed = urlparse(url)
        document = re.match(r'/document/d/([A-Za-z0-9_-]+)(?:/|$)', parsed.path)
        if parsed.hostname == 'docs.google.com' and document:
            query = parse_qs(parsed.query)
            export_query = {'format': 'txt'}
            if query.get('resourcekey'):
                export_query['resourcekey'] = query['resourcekey'][0]
            pending.insert(0, f'https://docs.google.com/document/d/{document[1]}/export?' + urlencode(export_query))
        while pending and len(seen) < 6:
            candidate = pending.pop(0)
            if candidate in seen:
                continue
            seen.add(candidate)
            if is_unrelated_cloudflare_policy(url, candidate):
                record_failure('url_check', candidate, CrawlError('Unrelated Cloudflare privacy policy'))
                continue
            page = None
            stage = 'http_fetch'
            try:
                page = self.http(candidate)
                stage = 'http_clean_validate'
                if is_unrelated_cloudflare_policy(url, page.url):
                    raise CrawlError(f'Unrelated Cloudflare privacy policy: {page.url}')
                cleaned = validate_policy(page.source, clean_html(page.source))
                self.cache[url] = (page, cleaned)
                return page, cleaned
            except Exception as exc:
                record_failure(stage, candidate, exc)
            if page:
                pending.extend(link for link in self.linked_documents(page) if link not in seen)
            if self.browser:
                stage = 'browser_render'
                try:
                    page = self.render(candidate, self.policy_ready)
                    stage = 'browser_clean_validate'
                    if is_unrelated_cloudflare_policy(url, page.url):
                        raise CrawlError(f'Unrelated Cloudflare privacy policy: {page.url}')
                    cleaned = validate_policy(page.source, clean_html(page.source))
                    self.cache[url] = (page, cleaned)
                    return page, cleaned
                except Exception as exc:
                    record_failure(stage, candidate, exc)
            if page:
                pending.extend(link for link in self.linked_documents(page) if link not in seen)
        failure = CrawlError('Policy unavailable: ' + '; '.join(dict.fromkeys(errors)))
        failure.attempts = attempts
        raise failure


BASE = Path(__file__).resolve().parent
DEFAULT_INPUT = BASE.parent / 'data/expectation.jsonl'
PACKAGE_ID = re.compile(r'[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+\Z')


class RowTimeout(BaseException):
    """Escape HTTP and browser fallback handlers when a package exceeds its budget."""


@contextmanager
def row_deadline(seconds):
    previous_handler = signal.getsignal(signal.SIGALRM)

    def timeout_handler(_signum, _frame):
        raise RowTimeout(f'Package exceeded {seconds:g} seconds')

    signal.signal(signal.SIGALRM, timeout_handler)
    previous_timer = signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous_handler)
        if previous_timer[0] > 0:
            signal.setitimer(signal.ITIMER_REAL, *previous_timer)


def read_records(source):
    """Validate all input before starting network requests or writing outputs."""
    records, seen = [], set()
    with Path(source).open(encoding='utf-8-sig') as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f'{source}:{number}: invalid JSON: {exc}') from exc
            if not isinstance(row, dict):
                raise ValueError(f'{source}:{number}: expected a JSON object')
            pkg = row.get('pkg')
            if not isinstance(pkg, str) or not PACKAGE_ID.fullmatch(pkg):
                raise ValueError(f'{source}:{number}: invalid pkg: {pkg!r}')
            if pkg in seen:
                raise ValueError(f'{source}:{number}: duplicate pkg: {pkg}')
            seen.add(pkg)
            records.append(row)
    if not records:
        raise ValueError(f'{source}: no records found')
    return records


def crawl_record(crawler, row, output_dir, force=False):
    pkg = row['pkg']
    policies = Path(output_dir) / 'policies'
    raw_path = policies / 'html' / f'{pkg}.html'
    cleaned_path = policies / 'cleaned' / f'{pkg}.html'
    metadata_path = policies / 'metadata' / f'{pkg}.json'
    result = {'package_id': pkg, 'timestamp': datetime.now(timezone.utc).isoformat(),
              'link_source': 'play_store',
              'input_privacy_policy_url': row.get('privacyPolicy')}
    stage = 'metadata'
    try:
        saved_metadata = None
        if metadata_path.exists():
            try:
                saved_metadata = json.loads(metadata_path.read_text(encoding='utf-8'))
            except (OSError, ValueError):
                pass
        reusable_saved = (not force and isinstance(saved_metadata, dict) and
                          saved_metadata.get('link_source') == 'play_store' and
                          isinstance(saved_metadata.get('privacy_policy_url'), str))
        if reusable_saved:
            try:
                normalize_url(saved_metadata['privacy_policy_url'])
            except CrawlError:
                reusable_saved = False
        metadata = saved_metadata if reusable_saved else crawler.metadata(pkg)
        if not isinstance(metadata, dict) or not isinstance(metadata.get('privacy_policy_url'), str):
            raise CrawlError('Play Store metadata has no developer privacy policy URL')
        source_url = normalize_url(metadata['privacy_policy_url'])
        result['source_url'] = source_url
        result['playstore_url'] = metadata.get('playstore_url')
        metadata = {**metadata, 'link_source': 'play_store'}
        if not reusable_saved:
            atomic_write(metadata_path, json.dumps(metadata, ensure_ascii=False) + '\n')
        saved_policy = (reusable_saved and
                        isinstance(metadata.get('resolved_url'), str) and
                        isinstance(metadata.get('method'), str) and
                        not is_unrelated_cloudflare_policy(source_url, metadata['resolved_url']))
        stage = 'policy'
        if saved_policy and cleaned_path.exists():
            try:
                cleaned = cleaned_path.read_text(encoding='utf-8')
                validate_policy(cleaned, cleaned)
                return {**result, 'status': 'skipped', 'url': metadata['resolved_url'],
                        'method': metadata['method'], 'output': str(cleaned_path)}
            except (OSError, CrawlError):
                pass
        page = None
        if saved_policy and raw_path.exists():
            try:
                source = raw_path.read_text(encoding='utf-8')
                cleaned = validate_policy(source, clean_html(source))
                page = Page(metadata['resolved_url'], source, metadata['method'])
            except (OSError, CrawlError):
                pass
        if page is None:
            page, cleaned = crawler.policy(source_url)
        stage = 'write'
        atomic_write(raw_path, page.source)
        atomic_write(cleaned_path, cleaned)
        atomic_write(metadata_path, json.dumps({**metadata, 'resolved_url': page.url,
                                                'method': page.method}, ensure_ascii=False) + '\n')
        return {**result, 'status': 'success', 'url': page.url,
                'method': page.method, 'output': str(cleaned_path)}
    except Exception as exc:
        return {**result, 'status': 'failed', 'stage': stage,
                'error': f'{type(exc).__name__}: {exc}',
                'attempts': getattr(exc, 'attempts', []),
                'traceback': traceback.format_exc()}


def read_latest_results(path):
    """Read the last recorded outcome per package before appending this run."""
    latest = {}
    failure_stages = {}
    if not path.exists():
        return latest
    with path.open(encoding='utf-8') as stream:
        for line in stream:
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                # A stopped process may leave a partial final line.
                continue
            if isinstance(entry, dict) and isinstance(entry.get('package_id'), str):
                pkg = entry['package_id']
                if entry.get('status') in {'failed', 'skipped_failed'}:
                    if entry.get('stage'):
                        failure_stages[pkg] = entry['stage']
                    elif entry.get('status') == 'skipped_failed' and pkg in failure_stages:
                        entry['stage'] = failure_stages[pkg]
                latest[entry['package_id']] = entry
    return latest


def run(input_jsonl=DEFAULT_INPUT, output_dir=BASE / 'policy_crawl', success_output=None,
        *, timeout=20, row_timeout=20, retries=2, countries=('US', 'DE'),
        browser=True, force=False, retry_failed=False, crawler=None):
    source = Path(input_jsonl).resolve()
    output_dir = Path(output_dir).resolve()
    success_output = (Path(success_output) if success_output is not None else
                      source.with_name(f'{source.stem}_successfully_crawled.jsonl')).resolve()
    if source == success_output:
        raise ValueError('Success output must differ from input')
    if timeout <= 0 or row_timeout <= 0 or isinstance(retries, bool) or retries < 0:
        raise ValueError('timeouts must be positive and retries nonnegative')
    records = read_records(source)
    log_dir = output_dir / 'log'
    log_dir.mkdir(parents=True, exist_ok=True)
    previous_results = read_latest_results(log_dir / 'results.jsonl')
    own_crawler = crawler is None
    if own_crawler:
        crawler = Crawler(timeout=timeout, retries=retries, browser=browser,
                          countries=countries)
    counts = {'success': 0, 'skipped': 0, 'skipped_failed': 0, 'failed': 0}
    successful = []
    try:
        with (log_dir / 'results.jsonl').open('a', encoding='utf-8') as result_log, \
             (log_dir / 'failed_packages.txt').open('w', encoding='utf-8') as failed_log, \
             (log_dir / 'failed_details.jsonl').open('w', encoding='utf-8') as details_log:
            for index, row in enumerate(records, 1):
                previous = previous_results.get(row['pkg'])
                if (not force and not retry_failed and previous and
                    previous.get('link_source') == 'play_store' and
                    previous.get('status') in {'failed', 'skipped_failed'}):
                    result = {
                        'package_id': row['pkg'],
                        'timestamp': datetime.now(timezone.utc).isoformat(),
                        'link_source': 'play_store',
                        'input_privacy_policy_url': row.get('privacyPolicy'),
                        'source_url': previous.get('source_url'),
                        'playstore_url': previous.get('playstore_url'),
                        'status': 'skipped_failed',
                        'stage': previous.get('stage'),
                        'error': previous.get('error', 'Previous crawl failed'),
                        'previous_failure_timestamp': previous.get(
                            'previous_failure_timestamp', previous.get('timestamp')),
                        'attempts': previous.get('attempts', []),
                        'traceback': previous.get('traceback'),
                    }
                else:
                    try:
                        with row_deadline(row_timeout):
                            result = crawl_record(crawler, row, output_dir, force=force)
                    except RowTimeout as exc:
                        result = {
                            'package_id': row['pkg'],
                            'timestamp': datetime.now(timezone.utc).isoformat(),
                            'link_source': 'play_store',
                            'input_privacy_policy_url': row.get('privacyPolicy'),
                            'status': 'failed', 'stage': 'row_timeout',
                            'error': f'RowTimeout: {exc}',
                            'attempts': [], 'traceback': traceback.format_exc(),
                        }
                        close_browser = getattr(crawler, 'close_browser', None)
                        if close_browser is not None:
                            close_browser()
                counts[result['status']] += 1
                result_log.write(json.dumps(result, ensure_ascii=False) + '\n')
                result_log.flush()
                if result['status'] in {'failed', 'skipped_failed'}:
                    failed_log.write(row['pkg'] + '\n')
                    failed_log.flush()
                    details_log.write(json.dumps(result, ensure_ascii=False) + '\n')
                    details_log.flush()
                else:
                    successful.append({**row, 'crawled_policy_url': result['url'],
                                       'store_privacy_policy_url': result['source_url'],
                                       'crawl_method': result['method']})
                message = f'[{index}/{len(records)}] {row["pkg"]}: {result["status"]}'
                if result['status'] == 'failed':
                    message += f' — {result["error"]}'
                elif result['status'] == 'skipped_failed':
                    message += ' (previous failure; use --retry-failed to try again)'
                print(message, flush=True)
    finally:
        if own_crawler:
            crawler.close()
    atomic_write(success_output, ''.join(json.dumps(row, ensure_ascii=False, allow_nan=False) + '\n'
                                         for row in successful))
    atomic_write(log_dir / 'summary.json', json.dumps(counts, indent=2) + '\n')
    print(f'Saved {len(successful)} crawled rows to {success_output}; '
          f'{counts["failed"]} failed, {counts["skipped_failed"]} prior failures skipped')
    return counts


def main(argv=None):
    parser = argparse.ArgumentParser(description='Find developer policies on Google Play and crawl them for JSONL package IDs.')
    parser.add_argument('input', nargs='?', type=Path, default=DEFAULT_INPUT)
    parser.add_argument('--output-dir', type=Path, default=BASE / 'policy_crawl')
    parser.add_argument('--success-output', type=Path)
    parser.add_argument('--timeout', type=float, default=20,
                        help='Timeout for each individual HTTP or browser operation')
    parser.add_argument('--row-timeout', type=float, default=20,
                        help='Maximum seconds for one package including Play Store lookup (default: 20)')
    parser.add_argument('--retries', type=int, default=2)
    parser.add_argument('--countries', nargs='+', default=['US', 'DE'],
                        help='Play Store regions to try (default: US DE)')
    parser.add_argument('--no-browser', action='store_true')
    parser.add_argument('--retry-failed', action='store_true',
                        help='Retry packages that failed on an earlier run')
    parser.add_argument('--force', action='store_true')
    args = parser.parse_args(argv)
    try:
        counts = run(args.input, args.output_dir, args.success_output,
                     timeout=args.timeout, row_timeout=args.row_timeout,
                     retries=args.retries, countries=args.countries,
                     browser=not args.no_browser, force=args.force,
                     retry_failed=args.retry_failed)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    return 1 if counts['failed'] or counts['skipped_failed'] else 0


if __name__ == '__main__':
    sys.exit(main())

