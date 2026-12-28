"""Offline tests for the MicAlign crawl and policy analysis handoff."""

import json
import io
import sys
from pathlib import Path
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from unittest.mock import MagicMock, patch

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "Declaration"))

import minimal_policy_crawler as crawl
import privacy_policy_analysis as analysis


POLICY = '<html><h1>Privacy Policy</h1><p>We collect audio recordings and voice messages ' + 'for this service. ' * 12 + '</p></html>'


def write_jsonl(path, rows):
    path.write_text(''.join(json.dumps(row) + '\n' for row in rows), encoding='utf-8')


class FakeCrawler:
    def __init__(self, fail=None):
        self.calls = []
        self.metadata_calls = []
        self.fail = fail

    def metadata(self, pkg):
        self.metadata_calls.append(pkg)
        return {'package_id': pkg,
                'privacy_policy_url': f'https://store.example.test/{pkg}',
                'playstore_url': f'https://play.google.com/store/apps/details?id={pkg}'}

    def policy(self, url):
        self.calls.append(url)
        if url == self.fail:
            raise crawl.CrawlError('offline failure')
        page = crawl.Page(url + '?resolved=1', POLICY, 'http')
        return page, crawl.validate_policy(POLICY, crawl.clean_html(POLICY))


class CrawlerTests(unittest.TestCase):
    def test_cleaning_nested_removed_head_does_not_touch_decomposed_children(self):
        source = ('<html><head><title>Example</title><meta name="viewport" content="width=device-width">'
                  '<script>ignored()</script></head><body>' + POLICY + '</body></html>')
        cleaned = crawl.clean_html(source)
        self.assertIn('audio recordings', crawl.validate_policy(source, cleaned))
        self.assertNotIn('ignored()', cleaned)

    def test_jsonl_validation_before_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'input.jsonl'
            for rows in ([{'pkg': 'a.b'}, {'pkg': 'a.b'}],
                         [{'pkg': '../bad', 'privacyPolicy': 'https://example.test/p'}],
                         ['not an object']):
                write_jsonl(source, rows)
                with self.assertRaises(ValueError):
                    crawl.run(source, root / 'crawl', crawler=FakeCrawler())
                self.assertFalse((root / 'crawl').exists())

    def test_store_links_success_manifest_failure_and_resume(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'input.jsonl'
            rows = [{'pkg': 'a.good', 'privacyPolicy': 'https://example.test/good',
                     'explanation': 'expectation reason'},
                    {'pkg': 'a.bad', 'privacyPolicy': 'https://example.test/bad'}]
            write_jsonl(source, rows)
            fake = FakeCrawler(fail='https://store.example.test/a.bad')
            terminal = io.StringIO()
            with redirect_stdout(terminal):
                self.assertEqual(crawl.run(source, root / 'crawl', crawler=fake),
                                 {'success': 1, 'skipped': 0, 'skipped_failed': 0, 'failed': 1})
            self.assertIn('a.bad: failed — CrawlError: offline failure', terminal.getvalue())
            self.assertEqual(fake.metadata_calls, ['a.good', 'a.bad'])
            self.assertEqual(fake.calls, ['https://store.example.test/a.good',
                                          'https://store.example.test/a.bad'])
            success = root / 'input_successfully_crawled.jsonl'
            result = json.loads(success.read_text().strip())
            self.assertEqual(result['explanation'], 'expectation reason')
            self.assertEqual(result['crawled_policy_url'], 'https://store.example.test/a.good?resolved=1')
            self.assertEqual(result['store_privacy_policy_url'], 'https://store.example.test/a.good')
            self.assertEqual(result['privacyPolicy'], 'https://example.test/good')
            self.assertEqual((root / 'crawl/log/failed_packages.txt').read_text(), 'a.bad\n')
            details = json.loads((root / 'crawl/log/failed_details.jsonl').read_text().strip())
            self.assertEqual(details['package_id'], 'a.bad')
            self.assertEqual(details['stage'], 'policy')
            self.assertIn('offline failure', details['error'])
            self.assertIn("raise crawl.CrawlError('offline failure')", details['traceback'])
            self.assertTrue((root / 'crawl/policies/cleaned/a.good.html').exists())
            retry = FakeCrawler()
            self.assertEqual(crawl.run(source, root / 'crawl', crawler=retry),
                             {'success': 0, 'skipped': 1, 'skipped_failed': 1, 'failed': 0})
            self.assertEqual(retry.calls, [])
            self.assertEqual(len(success.read_text().splitlines()), 1)
            self.assertEqual((root / 'crawl/log/failed_packages.txt').read_text(), 'a.bad\n')
            skipped_detail = json.loads((root / 'crawl/log/failed_details.jsonl').read_text().strip())
            self.assertEqual(skipped_detail['status'], 'skipped_failed')
            self.assertEqual(skipped_detail['stage'], 'policy')
            self.assertIn('offline failure', skipped_detail['error'])
            self.assertEqual(crawl.run(source, root / 'crawl', crawler=retry, retry_failed=True),
                             {'success': 1, 'skipped': 1, 'skipped_failed': 0, 'failed': 0})
            self.assertEqual(retry.calls, ['https://store.example.test/a.bad'])
            self.assertEqual(len(success.read_text().splitlines()), 2)
            self.assertEqual((root / 'crawl/log/failed_packages.txt').read_text(), '')
            self.assertEqual((root / 'crawl/log/failed_details.jsonl').read_text(), '')

    def test_changed_input_url_does_not_retry_prior_store_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'input.jsonl'
            write_jsonl(source, [{'pkg': 'a.bad', 'privacyPolicy': 'https://example.test/old'}])
            crawl.run(source, root / 'crawl', crawler=FakeCrawler(fail='https://store.example.test/a.bad'))
            write_jsonl(source, [{'pkg': 'a.bad', 'privacyPolicy': 'https://example.test/new'}])
            retry = FakeCrawler()
            self.assertEqual(crawl.run(source, root / 'crawl', crawler=retry),
                             {'success': 0, 'skipped': 0, 'skipped_failed': 1, 'failed': 0})
            self.assertEqual(retry.calls, [])

    def test_old_direct_url_failure_is_retried_with_play_store_lookup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'input.jsonl'
            write_jsonl(source, [{'pkg': 'a.good', 'privacyPolicy': 'https://old.example/policy'}])
            log = root / 'crawl' / 'log'
            log.mkdir(parents=True)
            write_jsonl(log / 'results.jsonl', [{'package_id': 'a.good', 'status': 'failed',
                                                  'source_url': 'https://old.example/policy'}])
            fake = FakeCrawler()
            self.assertEqual(crawl.run(source, root / 'crawl', crawler=fake)['success'], 1)
            self.assertEqual(fake.metadata_calls, ['a.good'])

    def test_play_store_metadata_selects_developer_policy(self):
        crawler = crawl.Crawler(browser=False)
        try:
            html = ('<h1>Example</h1><a href="https://developer.example/privacy">'
                    'Privacy Policy</a><a href="https://policies.google.com/privacy">Privacy</a>')
            with patch.object(crawler, 'http', return_value=crawl.Page('https://play.google.com/store/apps/details?id=a.good', html)) as fetch:
                metadata = crawler.metadata('a.good')
            self.assertEqual(metadata['privacy_policy_url'], 'https://developer.example/privacy')
            self.assertIn('gl=US', fetch.call_args.args[0])
        finally:
            crawler.close()

    def test_row_timeout_is_recorded_and_next_package_continues(self):
        class SlowCrawler(FakeCrawler):
            def metadata(self, pkg):
                if pkg == 'a.slow':
                    time.sleep(0.1)
                return super().metadata(pkg)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'input.jsonl'
            write_jsonl(source, [{'pkg': 'a.slow'}, {'pkg': 'a.good'}])
            counts = crawl.run(source, root / 'crawl', crawler=SlowCrawler(), row_timeout=0.02)
            self.assertEqual(counts['failed'], 1)
            self.assertEqual(counts['success'], 1)
            failure = json.loads((root / 'crawl/log/failed_details.jsonl').read_text())
            self.assertEqual(failure['stage'], 'row_timeout')
            self.assertIn('exceeded', failure['error'])

    def test_browser_fallback(self):
        crawler = crawl.Crawler(browser=True, retries=0)
        try:
            with patch.object(crawler, 'http', side_effect=crawl.CrawlError('HTTP unavailable')), \
                 patch.object(crawler, 'render', return_value=crawl.Page('https://example.test/p', POLICY, 'browser')) as render:
                page, cleaned = crawler.policy('https://example.test/p')
            self.assertEqual(page.method, 'browser')
            self.assertIn('audio recordings', cleaned)
            render.assert_called_once()
        finally:
            crawler.close()

    def test_failure_records_http_and_browser_stages(self):
        crawler = crawl.Crawler(browser=True, retries=0)
        try:
            with patch.object(crawler, 'http', return_value=crawl.Page('https://example.test/p', '<html></html>')), \
                 patch.object(crawler, 'render', side_effect=RuntimeError('Firefox unavailable')):
                with self.assertRaises(crawl.CrawlError) as caught:
                    crawler.policy('https://example.test/p')
            attempts = caught.exception.attempts
            self.assertEqual([item['stage'] for item in attempts],
                             ['http_clean_validate', 'browser_render'])
            self.assertIn('Empty or incomplete policy', attempts[0]['error'])
            self.assertIn('Firefox unavailable', attempts[1]['error'])
            self.assertIn('validate_policy', attempts[0]['traceback'])
        finally:
            crawler.close()


class AnalysisTests(unittest.TestCase):
    def test_stream_reassembles_response_and_logs_live_progress(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'input.jsonl'
            write_jsonl(source, [{'pkg': 'a.good'}])
            (root / 'a.good.html').write_text(POLICY, encoding='utf-8')
            answer = json.dumps({'explanation': 'Audio is collected',
                                 'evidence_quote': 'audio recordings',
                                 analysis.LABEL_KEY: 'declared',
                                 analysis.RANGE_KEY: '0.8-1.0'})
            progress_path = root / 'output_server_calls_stream_progress.jsonl'

            def frames():
                yield json.dumps({'message': {'content': answer[:40]}, 'done': False}).encode()
                live = [json.loads(line) for line in progress_path.read_text().splitlines()]
                self.assertEqual([event['kind'] for event in live],
                                 ['request_started', 'response_headers', 'first_frame',
                                  'content_received'])
                yield json.dumps({'message': {'content': answer[40:]}, 'done': False}).encode()
                yield json.dumps({'message': {'content': ''}, 'done': True,
                                  'done_reason': 'stop', 'eval_count': 17}).encode()

            response = MagicMock(status_code=200)
            response.iter_lines.side_effect = frames
            session = MagicMock(headers={})
            session.post.return_value = response
            output = root / 'output.jsonl'
            self.assertEqual(analysis.run(source, root, output, api_key='test-token',
                                          session=session, stream=True, retries=0),
                             {'classified': 1, 'failed': 0})
            self.assertTrue(session.post.call_args.kwargs['json']['stream'])
            self.assertTrue(session.post.call_args.kwargs['stream'])
            self.assertEqual(json.loads(output.read_text())[analysis.LABEL_KEY], 'declared')
            events = [json.loads(line) for line in progress_path.read_text().splitlines()]
            self.assertEqual(events[-1]['kind'], 'stream_complete')
            self.assertEqual(events[-1]['characters'], len(answer))
            self.assertNotIn('Audio is collected', progress_path.read_text())

    def test_stream_parallel_workers_write_live_progress(self):
        response = MagicMock(status_code=200)
        response.iter_lines.side_effect = lambda: iter([
            json.dumps({'message': {'content': json.dumps({
                'explanation': 'No audio data', 'evidence_quote': None,
                analysis.LABEL_KEY: 'undeclared', analysis.RANGE_KEY: '0.0-0.2',
            })}, 'done': False}).encode(),
            json.dumps({'message': {'content': ''}, 'done': True}).encode(),
        ])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'input.jsonl'
            write_jsonl(source, [{'pkg': 'a.one'}, {'pkg': 'a.two'}])
            for pkg in ('a.one', 'a.two'):
                (root / f'{pkg}.html').write_text(POLICY, encoding='utf-8')
            output = root / 'output.jsonl'
            with patch.object(requests.Session, 'post', return_value=response):
                self.assertEqual(analysis.run(source, root, output, api_key='test-token',
                                              processes=2, stream=True, retries=0),
                                 {'classified': 2, 'failed': 0})
            progress_path = root / 'output_server_calls_stream_progress.jsonl'
            events = [json.loads(line) for line in progress_path.read_text().splitlines()]
            self.assertEqual({event['pkg'] for event in events}, {'a.one', 'a.two'})
            self.assertEqual(sum(event['kind'] == 'first_frame' for event in events), 2)
            self.assertEqual(sum(event['kind'] == 'stream_complete' for event in events), 2)

    def test_stream_timeout_retry_records_error_then_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'input.jsonl'
            write_jsonl(source, [{'pkg': 'a.good'}])
            (root / 'a.good.html').write_text(POLICY, encoding='utf-8')
            answer = json.dumps({'explanation': 'No audio data', 'evidence_quote': None,
                                 analysis.LABEL_KEY: 'undeclared',
                                 analysis.RANGE_KEY: '0.0-0.2'})
            response = MagicMock(status_code=200)
            response.iter_lines.return_value = iter([
                json.dumps({'message': {'content': answer}, 'done': True}).encode()])
            session = MagicMock(headers={})
            session.post.side_effect = [requests.Timeout('offline timeout'), response]
            output = root / 'output.jsonl'
            self.assertEqual(analysis.run(source, root, output, api_key='test-token',
                                          session=session, stream=True, retries=1,
                                          retry_delay=0, sleep=lambda _: None),
                             {'classified': 1, 'failed': 0})
            path = root / 'output_server_calls_stream_progress.jsonl'
            events = [json.loads(line) for line in path.read_text().splitlines()]
            self.assertEqual(sum(event['kind'] == 'request_started' for event in events), 2)
            self.assertEqual(sum(event['kind'] == 'request_error' for event in events), 1)
            self.assertEqual(events[-1]['kind'], 'stream_complete')

    def test_invalid_bucket_gets_temperature_correction(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'input.jsonl'
            write_jsonl(source, [{'pkg': 'a.good'}])
            (root / 'a.good.html').write_text(POLICY, encoding='utf-8')

            def response(bucket_range, quote='audio recordings'):
                result = {'explanation': 'Audio collection', 'evidence_quote': quote,
                          analysis.LABEL_KEY: 'declared', analysis.RANGE_KEY: bucket_range}
                mock = MagicMock(status_code=200)
                mock.json.return_value = {'message': {'content': json.dumps(result)}}
                return mock

            session = MagicMock(headers={})
            session.post.side_effect = [response('0.2-0.8'),
                                        response('0.8-1.0', 'audio recordings ' * 25),
                                        response('0.8-1.0')]
            counts = analysis.run(source, root, root / 'output.jsonl', api_key='test-token',
                                  session=session, retries=0)
            self.assertEqual(counts, {'classified': 1, 'failed': 0})
            calls = session.post.call_args_list
            self.assertEqual([call.kwargs['json']['options']['temperature'] for call in calls],
                             [0, 0.2, 0.2])
            self.assertIn('invalid', calls[1].kwargs['json']['messages'][-1]['content'])
            self.assertIn('exceeds 300 characters',
                          calls[2].kwargs['json']['messages'][-1]['content'])
            self.assertEqual(json.loads((root / 'output.jsonl').read_text())[analysis.LABEL_KEY],
                             'declared')

    def test_parallel_classification_and_resume(self):
        response_body = {'message': {'content': json.dumps({
            'explanation': 'Audio collection', 'evidence_quote': 'audio recordings',
            analysis.LABEL_KEY: 'declared', analysis.RANGE_KEY: '0.8-1.0',
        })}}
        response = MagicMock(status_code=200)
        response.json.return_value = response_body
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'input.jsonl'
            rows = [{'pkg': f'a.app{i}'} for i in range(4)]
            write_jsonl(source, rows)
            for row in rows:
                (root / f'{row["pkg"]}.html').write_text(POLICY, encoding='utf-8')
            output = root / 'output.jsonl'
            options = {'api_key': 'test-token', 'processes': 2, 'retries': 0}
            with patch.object(requests.Session, 'post', return_value=response):
                self.assertEqual(analysis.run(source, root, output, **options),
                                 {'classified': 4, 'failed': 0})
                self.assertEqual([json.loads(line)['pkg'] for line in output.read_text().splitlines()],
                                 [row['pkg'] for row in rows])
                log_path = root / 'output_server_calls.jsonl'
                self.assertEqual(sum(json.loads(line)['kind'] == 'chat'
                                     for line in log_path.read_text().splitlines()), 4)
                self.assertEqual(analysis.run(source, root, output, **options),
                                 {'classified': 4, 'failed': 0})
                self.assertEqual(sum(json.loads(line)['kind'] == 'chat'
                                     for line in log_path.read_text().splitlines()), 4)
                saved = [json.loads(line) for line in output.read_text().splitlines()]
                saved[0].update({analysis.LABEL_KEY: None, analysis.RANGE_KEY: None,
                                 analysis.EXPLANATION_KEY: 'ERROR: ValueError: invalid bucket',
                                 analysis.EVIDENCE_KEY: None})
                write_jsonl(output, saved)
                self.assertEqual(analysis.run(source, root, output, retry_failed=True, **options),
                                 {'classified': 4, 'failed': 0})
                self.assertEqual(sum(json.loads(line)['kind'] == 'chat'
                                     for line in log_path.read_text().splitlines()), 5)
                saved = [json.loads(line) for line in output.read_text().splitlines()]
                for index, error in ((0, 'ERROR: ValueError: invalid bucket'),
                                     (1, 'ERROR: Timeout: offline')):
                    saved[index].update({analysis.LABEL_KEY: None, analysis.RANGE_KEY: None,
                                         analysis.EXPLANATION_KEY: error,
                                         analysis.EVIDENCE_KEY: None})
                write_jsonl(output, saved)
                self.assertEqual(analysis.run(source, root, output, retry_failed=True,
                                              retry_model='alternate:model', **options),
                                 {'classified': 4, 'failed': 0})
                new_calls = [json.loads(line) for line in log_path.read_text().splitlines()
                             if json.loads(line)['kind'] == 'chat'][-2:]
                self.assertEqual([call['pkg'] for call in new_calls], ['a.app0', 'a.app1'])
                self.assertEqual([call['model'] for call in new_calls],
                                 ['gemma4:31b', 'gemma4:31b'])

    def test_parallel_workers_use_configured_chunk_size(self):
        response = MagicMock(status_code=200)
        response.json.return_value = {'message': {'content': json.dumps({
            'explanation': 'No audio data', 'evidence_quote': None,
            analysis.LABEL_KEY: 'undeclared', analysis.RANGE_KEY: '0.0-0.2',
        })}}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'input.jsonl'
            write_jsonl(source, [{'pkg': 'a.one'}, {'pkg': 'a.two'}])
            for pkg in ('a.one', 'a.two'):
                (root / f'{pkg}.html').write_text('<p>' + 'x' * 201 + '</p>', encoding='utf-8')
            output = root / 'output.jsonl'
            with patch.object(requests.Session, 'post', return_value=response):
                self.assertEqual(analysis.run(source, root, output, api_key='test-token',
                                              processes=2, retries=0, chunk_size=100),
                                 {'classified': 2, 'failed': 0})
            events = [json.loads(line) for line in
                      (root / 'output_server_calls.jsonl').read_text().splitlines()]
            chats = [event for event in events if event['kind'] == 'chat']
            self.assertEqual(len(chats), 6)
            self.assertEqual({event['chunk_count'] for event in chats}, {3})

    def test_split_policy_text_respects_limit_and_boundaries(self):
        text = 'a' * 19_990 + '\n' + 'voice messages ' + 'b' * 20_001
        chunks = analysis.split_policy_text(text)
        self.assertGreaterEqual(len(chunks), 3)
        self.assertTrue(all(0 < len(chunk) <= 20_000 for chunk in chunks))
        self.assertEqual(''.join(chunks).replace(' ', ''), text.replace(' ', '').replace('\n', ''))
        self.assertEqual(analysis.split_policy_text('a' * 20_000), ['a' * 20_000])

    def test_bucket_validation(self):
        good = {'explanation': 'mentions "audio"', analysis.LABEL_KEY: 'uncertain',
                analysis.RANGE_KEY: '0.2-0.8', 'evidence_quote': 'audio recordings'}
        self.assertEqual(analysis.parse_bucket(json.dumps(good), 'We collect audio\n recordings.'),
                         ('uncertain', '0.2-0.8', 'mentions "audio"', 'audio recordings'))
        for bad in ({**good, analysis.RANGE_KEY: '0.8-1.0'},
                    {**good, 'explanation': ''},
                    {**good, analysis.LABEL_KEY: 'other'},
                    {**good, 'evidence_quote': 'we collect microphone data'},
                    {**good, 'evidence_quote': None},
                    {key: value for key, value in good.items() if key != 'evidence_quote'}):
            with self.assertRaises(ValueError):
                analysis.parse_bucket(json.dumps(bad), 'We collect audio recordings.')
        no_mention = {**good, analysis.LABEL_KEY: 'undeclared',
                      analysis.RANGE_KEY: '0.0-0.2', 'evidence_quote': None}
        self.assertIsNone(analysis.parse_bucket(json.dumps(no_mention), 'No audio mention.')[3])

    def test_preserves_expectation_and_logs_retries_and_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'success.jsonl'
            write_jsonl(source, [
                {'pkg': 'a.good', 'explanation': 'expectation reason', 'ai_label': 'very unlikely'},
                {'pkg': 'a.missing', 'explanation': 'another expectation reason'},
            ])
            (root / 'a.good.html').write_text(POLICY, encoding='utf-8')
            response = MagicMock()
            response.status_code = 200
            response.json.return_value = {'message': {'content': json.dumps({
                'explanation': 'Policy says "audio recordings".',
                'evidence_quote': 'audio recordings',
                analysis.LABEL_KEY: 'declared', analysis.RANGE_KEY: '0.8-1.0'})},
                'prompt_eval_count': 31, 'eval_count': 9}
            session = MagicMock()
            session.headers = {}
            session.post.side_effect = [requests.Timeout('offline timeout'), response]
            output = root / 'analysis.jsonl'
            counts = analysis.run(source, root, output, api_key='test-token',
                                  session=session, retries=1, retry_delay=0, sleep=lambda _: None)
            self.assertEqual(counts, {'classified': 1, 'failed': 1})
            rows = [json.loads(line) for line in output.read_text().splitlines()]
            self.assertEqual(rows[0]['explanation'], 'expectation reason')
            self.assertEqual(rows[0][analysis.LABEL_KEY], 'declared')
            self.assertEqual(rows[0][analysis.EXPLANATION_KEY], 'Policy says "audio recordings".')
            self.assertEqual(rows[0][analysis.EVIDENCE_KEY], 'audio recordings')
            self.assertIsNone(rows[1][analysis.LABEL_KEY])
            self.assertTrue(rows[1][analysis.EXPLANATION_KEY].startswith('ERROR:'))
            self.assertEqual(session.post.call_count, 2)
            payload = session.post.call_args.kwargs['json']
            self.assertEqual(list(json.loads(payload['messages'][1]['content'])), ['privacy policy'])
            log_text = (root / 'analysis_server_calls.jsonl').read_text()
            self.assertNotIn('test-token', log_text)
            self.assertNotIn('audio recordings and voice messages', log_text)
            self.assertEqual(len([json.loads(x) for x in log_text.splitlines()
                                  if json.loads(x)['kind'] == 'chat']), 2)

    def test_default_resume_skips_saved_failure_and_retries_legacy_row(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'input.jsonl'
            rows = [{'pkg': pkg} for pkg in ('a.done', 'a.failed', 'a.legacy')]
            write_jsonl(source, rows)
            for row in rows:
                (root / f'{row["pkg"]}.html').write_text(POLICY, encoding='utf-8')
            result_path = root / 'analysis.jsonl'
            write_jsonl(result_path, [
                {**rows[0], analysis.LABEL_KEY: 'declared', analysis.RANGE_KEY: '0.8-1.0',
                 analysis.EXPLANATION_KEY: 'Prior result', analysis.EVIDENCE_KEY: 'audio recordings'},
                {**rows[1], analysis.LABEL_KEY: None, analysis.RANGE_KEY: None,
                 analysis.EXPLANATION_KEY: 'ERROR: timeout'},
                {**rows[2], analysis.LABEL_KEY: 'uncertain', analysis.RANGE_KEY: '0.2-0.8',
                 analysis.EXPLANATION_KEY: 'Old result'},
            ])
            log_path = root / 'analysis_server_calls.jsonl'
            write_jsonl(log_path, [{'kind': 'chat', 'call_number': 5, 'pkg': 'a.done'}])
            response = MagicMock(status_code=200)
            response.json.return_value = {'message': {'content': json.dumps({
                'explanation': 'Verified collection', 'evidence_quote': 'audio recordings',
                analysis.LABEL_KEY: 'declared', analysis.RANGE_KEY: '0.8-1.0'})}}
            session = MagicMock(headers={})
            session.post.return_value = response
            counts = analysis.run(source, root, result_path, api_key='test-token', session=session)
            self.assertEqual(counts, {'classified': 2, 'failed': 1})
            self.assertEqual(session.post.call_count, 1)
            final = [json.loads(line) for line in result_path.read_text().splitlines()]
            self.assertEqual([row['pkg'] for row in final], ['a.done', 'a.failed', 'a.legacy'])
            self.assertEqual(final[0][analysis.EXPLANATION_KEY], 'Prior result')
            self.assertEqual(final[1][analysis.EXPLANATION_KEY], 'ERROR: timeout')
            self.assertIn(analysis.EVIDENCE_KEY, final[2])
            calls = [json.loads(line) for line in log_path.read_text().splitlines()
                     if json.loads(line).get('kind') == 'chat']
            self.assertEqual([call['call_number'] for call in calls], [5, 6])
            self.assertEqual(analysis.run(source, root, result_path, api_key='test-token',
                                          session=session), {'classified': 2, 'failed': 1})
            self.assertEqual(session.post.call_count, 1)
            self.assertEqual(analysis.run(source, root, result_path, api_key='test-token',
                                          session=session, retry_failed=True),
                             {'classified': 3, 'failed': 0})
            self.assertEqual(session.post.call_count, 2)

    def test_resume_recovers_incomplete_tail_and_rejects_bad_complete_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'input.jsonl'
            write_jsonl(source, [{'pkg': 'a.good'}])
            (root / 'a.good.html').write_text(POLICY, encoding='utf-8')
            output = root / 'analysis.jsonl'
            output.write_text('{"pkg":"a.good","AiPrivacy-policyBucketLabel":', encoding='utf-8')
            response = MagicMock(status_code=200)
            response.json.return_value = {'message': {'content': json.dumps({
                'explanation': 'Verified collection', 'evidence_quote': 'audio recordings',
                analysis.LABEL_KEY: 'declared', analysis.RANGE_KEY: '0.8-1.0'})}}
            session = MagicMock(headers={})
            session.post.return_value = response
            analysis.run(source, root, output, api_key='test-token', session=session)
            self.assertEqual(len(output.read_text().splitlines()), 1)
            output.write_text('{"pkg":\n', encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'malformed complete JSONL line'):
                analysis.run(source, root, output, api_key='test-token', session=session)
            write_jsonl(output, [{'pkg': 'a.good', 'changed': True,
                                  analysis.LABEL_KEY: None, analysis.RANGE_KEY: None,
                                  analysis.EXPLANATION_KEY: 'ERROR: old'}])
            with self.assertRaisesRegex(ValueError, 'saved input fields differ'):
                analysis.run(source, root, output, api_key='test-token', session=session)

    def test_latest_saved_row_wins_and_unverified_quote_is_retried(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'input.jsonl'
            write_jsonl(source, [{'pkg': 'a.good'}])
            (root / 'a.good.html').write_text(POLICY, encoding='utf-8')
            output = root / 'analysis.jsonl'
            write_jsonl(output, [
                {'pkg': 'a.good', analysis.LABEL_KEY: 'declared',
                 analysis.RANGE_KEY: '0.8-1.0', analysis.EXPLANATION_KEY: 'Old success',
                 analysis.EVIDENCE_KEY: 'audio recordings'},
                {'pkg': 'a.good', analysis.LABEL_KEY: None,
                 analysis.RANGE_KEY: None, analysis.EXPLANATION_KEY: 'ERROR: interrupted',
                 analysis.EVIDENCE_KEY: None},
            ])
            response = MagicMock(status_code=200)
            session = MagicMock(headers={})
            session.post.return_value = response
            model_result = {'explanation': 'Audio evidence',
                            'evidence_quote': 'invented microphone statement',
                            analysis.LABEL_KEY: 'declared', analysis.RANGE_KEY: '0.8-1.0'}
            response.json.return_value = {'message': {'content': json.dumps(model_result)}}
            self.assertEqual(analysis.run(source, root, output, api_key='test-token',
                                          session=session, retry_failed=True, retries=0),
                             {'classified': 0, 'failed': 1})
            failed = json.loads(output.read_text())
            self.assertIn('does not occur in the policy', failed[analysis.EXPLANATION_KEY])
            model_result['evidence_quote'] = 'audio recordings'
            response.json.return_value = {'message': {'content': json.dumps(model_result)}}
            self.assertEqual(analysis.run(source, root, output, api_key='test-token',
                                          session=session, retry_failed=True, retries=0),
                             {'classified': 1, 'failed': 0})
            self.assertEqual(len(output.read_text().splitlines()), 1)
            self.assertEqual(json.loads(output.read_text())[analysis.EVIDENCE_KEY],
                             'audio recordings')
            self.assertEqual(session.post.call_count, 4)

    def test_retry_failed_retries_validation_errors_and_replaces_saved_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'input.jsonl'
            write_jsonl(source, [{'pkg': 'a.good'}])
            (root / 'a.good.html').write_text(POLICY, encoding='utf-8')
            output = root / 'analysis.jsonl'
            write_jsonl(output, [{
                'pkg': 'a.good', analysis.LABEL_KEY: None, analysis.RANGE_KEY: None,
                analysis.EXPLANATION_KEY: 'ERROR: previous validation failure',
                analysis.EVIDENCE_KEY: None,
            }])

            def response(label, bucket_range, quote):
                model_result = {
                    'explanation': 'Audio evidence', 'evidence_quote': quote,
                    analysis.LABEL_KEY: label, analysis.RANGE_KEY: bucket_range,
                }
                mock = MagicMock(status_code=200)
                mock.json.return_value = {'message': {'content': json.dumps(model_result)}}
                return mock

            session = MagicMock(headers={})
            session.post.side_effect = [
                response('declared', '0.2-0.8', 'audio recordings'),
                response('declared', '0.8-1.0', 'invented microphone statement'),
                response('declared', '0.8-1.0', 'audio recordings'),
            ]
            self.assertEqual(analysis.run(source, root, output, api_key='test-token',
                                          session=session, retry_failed=True, retries=2,
                                          retry_delay=0, sleep=lambda _: None),
                             {'classified': 1, 'failed': 0})
            self.assertEqual(session.post.call_count, 3)
            saved = [json.loads(line) for line in output.read_text().splitlines()]
            self.assertEqual(len(saved), 1)
            self.assertEqual(saved[0][analysis.LABEL_KEY], 'declared')
            self.assertEqual(saved[0][analysis.EVIDENCE_KEY], 'audio recordings')
            calls = [json.loads(line) for line in
                     (root / 'analysis_server_calls.jsonl').read_text().splitlines()
                     if json.loads(line)['kind'] == 'chat']
            self.assertEqual([call['attempt'] for call in calls], [1, 2, 3])
            self.assertEqual([call['ok'] for call in calls], [False, False, True])

    def test_retry_model_follows_primary_corrections_only_for_value_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'input.jsonl'
            rows = [{'pkg': pkg} for pkg in ('a.validation', 'a.timeout', 'a.new')]
            write_jsonl(source, rows)
            for row in rows:
                (root / f'{row["pkg"]}.html').write_text(POLICY, encoding='utf-8')
            output = root / 'analysis.jsonl'
            write_jsonl(output, [
                {**rows[0], analysis.LABEL_KEY: None, analysis.RANGE_KEY: None,
                 analysis.EXPLANATION_KEY: 'ERROR: Chunk 2/2: ValueError: invalid bucket',
                 analysis.EVIDENCE_KEY: None},
                {**rows[1], analysis.LABEL_KEY: None, analysis.RANGE_KEY: None,
                 analysis.EXPLANATION_KEY: 'ERROR: ReadTimeout: offline',
                 analysis.EVIDENCE_KEY: None},
            ])

            def response(bucket_range):
                result = {'explanation': 'Audio collection',
                          'evidence_quote': 'audio recordings',
                          analysis.LABEL_KEY: 'declared', analysis.RANGE_KEY: bucket_range}
                mock = MagicMock(status_code=200)
                mock.json.return_value = {'message': {'content': json.dumps(result)}}
                return mock

            session = MagicMock(headers={})
            session.post.side_effect = [response('0.2-0.8'), response('0.2-0.8'),
                                        response('0.2-0.8'), response('0.8-1.0'),
                                        requests.Timeout('offline'),
                                        response('0.2-0.8'), response('0.8-1.0')]
            counts = analysis.run(source, root, output, api_key='test-token', session=session,
                                  model='base:model', retry_model='alternate:model',
                                  retry_failed=True, retries=0, validation_retries=1)
            self.assertEqual(counts, {'classified': 2, 'failed': 1})
            self.assertEqual([call.kwargs['json']['model'] for call in session.post.call_args_list],
                             ['base:model', 'base:model', 'alternate:model', 'alternate:model',
                              'base:model', 'base:model', 'base:model'])
            self.assertEqual([call.kwargs['json']['options']['temperature']
                              for call in session.post.call_args_list],
                             [0, 0.2, 0, 0.2, 0, 0, 0.2])
            saved = [json.loads(line) for line in output.read_text().splitlines()]
            self.assertEqual([row[analysis.LABEL_KEY] for row in saved],
                             ['declared', None, 'declared'])
            calls = [json.loads(line) for line in
                     (root / 'analysis_server_calls.jsonl').read_text().splitlines()
                     if json.loads(line)['kind'] == 'chat']
            self.assertEqual([call['model'] for call in calls],
                             ['base:model', 'base:model', 'alternate:model', 'alternate:model',
                              'base:model', 'base:model', 'base:model'])
            self.assertEqual([call['ok'] for call in calls],
                             [False, False, False, True, False, False, True])

    def test_retry_model_is_not_used_for_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'input.jsonl'
            write_jsonl(source, [{'pkg': 'a.timeout'}])
            (root / 'a.timeout.html').write_text(POLICY, encoding='utf-8')
            session = MagicMock(headers={})
            session.post.side_effect = requests.Timeout('offline')
            self.assertEqual(analysis.run(source, root, root / 'analysis.jsonl',
                                          api_key='test-token', session=session,
                                          model='base:model', retry_model='alternate:model',
                                          retries=0),
                             {'classified': 0, 'failed': 1})
            self.assertEqual(session.post.call_count, 1)
            self.assertEqual(session.post.call_args.kwargs['json']['model'], 'base:model')

    def test_long_policy_uses_highest_bucket_and_winning_chunk_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'input.jsonl'
            write_jsonl(source, [{'pkg': 'a.long'}])
            (root / 'a.long.html').write_text(
                '<p>' + 'ordinary text ' * 1200 + '</p>'
                '<p>We collect audio recordings. ' + 'other text ' * 1200 + '</p>'
                '<p>' + 'voice messages ' * 1000 + '</p>',
                encoding='utf-8')
            output = root / 'analysis.jsonl'

            def response(label, quote):
                result = {'explanation': f'{label} chunk', 'evidence_quote': quote,
                          analysis.LABEL_KEY: label, analysis.RANGE_KEY: analysis.BUCKETS[label]}
                mock = MagicMock(status_code=200)
                mock.json.return_value = {'message': {'content': json.dumps(result)}}
                return mock

            session = MagicMock(headers={})
            session.post.side_effect = [response('undeclared', None),
                                        response('declared', 'We collect audio recordings.'),
                                        response('uncertain', 'voice messages')]
            self.assertEqual(analysis.run(source, root, output, api_key='test-token',
                                          session=session, retries=0),
                             {'classified': 1, 'failed': 0})
            self.assertEqual(session.post.call_count, 3)
            chunks = [json.loads(call.kwargs['json']['messages'][1]['content'])['privacy policy']
                      for call in session.post.call_args_list]
            self.assertTrue(all(len(chunk) <= 20_000 for chunk in chunks))
            saved = json.loads(output.read_text())
            self.assertEqual(saved[analysis.LABEL_KEY], 'declared')
            self.assertEqual(saved[analysis.EXPLANATION_KEY], 'declared chunk')
            self.assertEqual(saved[analysis.EVIDENCE_KEY], 'We collect audio recordings.')
            calls = [json.loads(line) for line in
                     (root / 'analysis_server_calls.jsonl').read_text().splitlines()
                     if json.loads(line)['kind'] == 'chat']
            self.assertEqual([(call['chunk_index'], call['chunk_count']) for call in calls],
                             [(1, 3), (2, 3), (3, 3)])

    def test_oversized_unbroken_line_is_split_for_requests(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'input.jsonl'
            write_jsonl(source, [{'pkg': 'a.long'}])
            (root / 'a.long.html').write_text('<p>' + 'x' * 20_001 + '</p>', encoding='utf-8')
            result = {'explanation': 'No audio data', 'evidence_quote': None,
                      analysis.LABEL_KEY: 'undeclared', analysis.RANGE_KEY: '0.0-0.2'}
            response = MagicMock(status_code=200)
            response.json.return_value = {'message': {'content': json.dumps(result)}}
            session = MagicMock(headers={})
            session.post.return_value = response
            self.assertEqual(analysis.run(source, root, root / 'analysis.jsonl',
                                          api_key='test-token', session=session, retries=0,
                                          chunk_size=8_000),
                             {'classified': 1, 'failed': 0})
            chunks = [json.loads(call.kwargs['json']['messages'][1]['content'])['privacy policy']
                      for call in session.post.call_args_list]
            self.assertEqual([len(chunk) for chunk in chunks], [8_000, 8_000, 4_001])
            self.assertEqual(''.join(chunks), 'x' * 20_001)

    def test_failed_chunk_fails_policy_and_retry_replaces_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'input.jsonl'
            write_jsonl(source, [{'pkg': 'a.long'}])
            (root / 'a.long.html').write_text(
                '<p>' + 'ordinary text ' * 1600 + '</p>'
                '<p>We collect audio recordings.</p>', encoding='utf-8')
            output = root / 'analysis.jsonl'

            def response(label, quote):
                result = {'explanation': f'{label} chunk', 'evidence_quote': quote,
                          analysis.LABEL_KEY: label, analysis.RANGE_KEY: analysis.BUCKETS[label]}
                mock = MagicMock(status_code=200)
                mock.json.return_value = {'message': {'content': json.dumps(result)}}
                return mock

            session = MagicMock(headers={})
            session.post.side_effect = [response('undeclared', None), requests.Timeout('offline')]
            self.assertEqual(analysis.run(source, root, output, api_key='test-token',
                                          session=session, retries=0),
                             {'classified': 0, 'failed': 1})
            failed = json.loads(output.read_text())
            self.assertIsNone(failed[analysis.LABEL_KEY])
            self.assertIn('Chunk 2/2:', failed[analysis.EXPLANATION_KEY])

            session.post.side_effect = [response('undeclared', None),
                                        response('declared', 'We collect audio recordings.')]
            self.assertEqual(analysis.run(source, root, output, api_key='test-token',
                                          session=session, retries=0, retry_failed=True),
                             {'classified': 1, 'failed': 0})
            saved = [json.loads(line) for line in output.read_text().splitlines()]
            self.assertEqual(len(saved), 1)
            self.assertEqual(saved[0][analysis.LABEL_KEY], 'declared')
            self.assertEqual(saved[0][analysis.EVIDENCE_KEY], 'We collect audio recordings.')


if __name__ == '__main__':
    unittest.main()
