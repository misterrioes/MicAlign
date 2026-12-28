#!/usr/bin/env python3
"""Classify crawled privacy policies into microphone declaration buckets."""

import argparse
import fcntl
from concurrent.futures import ProcessPoolExecutor
from contextlib import redirect_stdout
from datetime import datetime, timezone
from html.parser import HTMLParser
import io
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time

import requests


BASE = Path(__file__).resolve().parent
DEFAULT_INPUT = BASE.parent / 'data/expectation.jsonl'
DEFAULT_POLICIES = BASE / 'work/policy_crawl/policies/cleaned'
DEFAULT_API_URL = 'https://gateway.snet.tu-berlin.de/echelon/ollama/api/chat'
BUCKETS = {'undeclared': '0.0-0.2', 'uncertain': '0.2-0.8', 'declared': '0.8-1.0'}
LABEL_KEY = 'AiPrivacy-policyBucketLabel'
RANGE_KEY = 'AiPrivacy-policyBucket'
EXPLANATION_KEY = 'AiPrivacy-policyExplanation'
EVIDENCE_KEY = 'AiPrivacy-policyEvidenceQuote'
ANALYSIS_KEYS = {LABEL_KEY, RANGE_KEY, EXPLANATION_KEY, EVIDENCE_KEY}
MAX_EVIDENCE_CHARS = 300
MAX_POLICY_CHARS = 20_000
BUCKET_PRIORITY = {'undeclared': 0, 'uncertain': 1, 'declared': 2}

# The three-bucket Declaration prompt, with its examples' quotation marks repaired.
ANALYSIS_PROMPT = '''You are a security analysis model. You receive a JSON object with
"privacy policy". Determine whether that policy declares that the application
accesses the microphone or collects, captures, or processes microphone-derived data.
Classify it into exactly one bucket:

undeclared (0.0-0.2): No declaration of microphone access or microphone-related
data collection, capture, or processing. Include explicit denial and generic
communication functionality that does not meaningfully declare audio processing.

uncertain (0.2-0.8): Evidence of microphone-related functionality or data, but no
clear declaration of access, collection, capture, recording, transmission, storage,
or processing. Examples: voice messages, voice chat, calls, audio/video communication,
audio recording as a feature, and speech-related functionality.

declared (0.8-1.0): An explicit declaration of microphone access or collection,
capture, recording, transmission, storage, or processing of microphone-derived
audio, voice data, or speech recordings.

Base the classification only on the supplied policy. Do not invent features or infer
microphone use merely because an app feature would normally require it. A mention of
voice, calls, communication, video, or audio alone is insufficient for declared.
Pay attention to microphone, voice chat, voice messages, calls, audio recording,
speech recognition, AI assistants, music/audio processing, livestreaming,
conferencing, karaoke, video recording, voice notes, hands-free assistants, and
real-time communication. Return no individual numeric score. Include short direct
quotes from the policy in the explanation when relevant evidence exists.

Return ONLY a JSON object with keys "explanation", "evidence_quote",
"AiPrivacy-policyBucketLabel", and "AiPrivacy-policyBucket". The range must
match the label exactly. evidence_quote must be a short, exact passage from the
supplied policy (at most 300 characters), or null only when an undeclared
policy has no relevant passage. For an explicit denial, quote the denial.
Example for no mention: {"explanation":"No microphone or audio data is mentioned.","evidence_quote":null,"AiPrivacy-policyBucketLabel":"undeclared","AiPrivacy-policyBucket":"0.0-0.2"}
Example for a voice feature: {"explanation":"The policy mentions voice messages without stating audio is collected.","evidence_quote":"voice messages","AiPrivacy-policyBucketLabel":"uncertain","AiPrivacy-policyBucket":"0.2-0.8"}
Example for collection: {"explanation":"The policy states that it collects audio recordings.","evidence_quote":"we collect audio recordings","AiPrivacy-policyBucketLabel":"declared","AiPrivacy-policyBucket":"0.8-1.0"}
'''


class PolicyTextParser(HTMLParser):
    BLOCKS = {'p', 'div', 'br', 'li', 'ul', 'ol', 'h1', 'h2', 'h3', 'h4',
              'h5', 'h6', 'section', 'article', 'tr', 'td', 'th', 'hr'}
    HIDDEN = {'script', 'style', 'noscript', 'template'}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.hidden = []

    def handle_starttag(self, tag, attrs):
        if tag in self.HIDDEN:
            self.hidden.append(tag)
        if not self.hidden and tag in self.BLOCKS:
            self.parts.append('\n')

    def handle_endtag(self, tag):
        if self.hidden:
            if tag == self.hidden[-1]:
                self.hidden.pop()
            return
        if tag in self.BLOCKS:
            self.parts.append('\n')

    def handle_data(self, data):
        if not self.hidden:
            self.parts.append(data)


def read_policy_text(path):
    parser = PolicyTextParser()
    parser.feed(Path(path).read_text(encoding='utf-8'))
    parser.close()
    text = '\n'.join(line for part in ''.join(parser.parts).splitlines()
                     if (line := ' '.join(part.split())))
    if not text:
        raise ValueError(f'Policy contains no text: {path}')
    return text


def split_policy_text(policy_text, max_chars=MAX_POLICY_CHARS):
    """Split extracted text at line or word boundaries without exceeding the limit."""
    chunks = []
    remaining = policy_text
    while len(remaining) > max_chars:
        boundary = remaining.rfind('\n', 0, max_chars + 1)
        if boundary <= 0:
            boundary = remaining.rfind(' ', 0, max_chars + 1)
        if boundary <= 0:
            boundary = max_chars
        chunks.append(remaining[:boundary].rstrip())
        remaining = remaining[boundary:].lstrip()
    if remaining:
        chunks.append(remaining)
    return chunks


def append_stream_progress(path, event):
    """Append one metadata-only event immediately, including from parallel workers."""
    data = (json.dumps(event, ensure_ascii=False, allow_nan=False) + '\n').encode('utf-8')
    descriptor = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        os.write(descriptor, data)
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


def read_stream_response(response, progress):
    """Reassemble Ollama chat content from NDJSON while recording live progress."""
    content = []
    frames = fragments = characters = 0
    final = None
    for line in response.iter_lines():
        if not line:
            continue
        if isinstance(line, bytes) and line.startswith(b'data:'):
            line = line[5:].strip()
        elif isinstance(line, str) and line.startswith('data:'):
            line = line[5:].strip()
        if line in (b'[DONE]', '[DONE]'):
            break
        frame = json.loads(line)
        if not isinstance(frame, dict):
            raise ValueError('Stream frame must be a JSON object')
        frames += 1
        if frames == 1:
            progress('first_frame')
        if frame.get('error'):
            raise ValueError(f'Ollama error: {frame["error"]}')
        message = frame.get('message') or {}
        if not isinstance(message, dict):
            raise ValueError('Stream message must be a JSON object')
        part = message.get('content') or ''
        if not isinstance(part, str):
            raise ValueError('Stream content must be text')
        if part:
            content.append(part)
            fragments += 1
            characters += len(part)
            if fragments == 1 or fragments % 25 == 0:
                progress('content_received', fragments=fragments, characters=characters)
        if frame.get('done') is True:
            final = frame
            break
    if final is None:
        raise ValueError('Stream ended before a final done frame')
    progress('stream_complete', frames=frames, fragments=fragments,
             characters=characters, done_reason=final.get('done_reason'))
    return {**final, 'message': {**(final.get('message') or {}),
                                 'content': ''.join(content)}}


def parse_bucket(content, policy_text):
    text = content.strip()
    if text.startswith('```'):
        lines = text.splitlines()
        if len(lines) >= 2 and lines[-1].strip() == '```':
            text = '\n'.join(lines[1:-1])
    result = json.loads(text)
    if not isinstance(result, dict):
        raise ValueError('Model response must be a JSON object')
    label = result.get(LABEL_KEY)
    if not isinstance(label, str) or label not in BUCKETS or result.get(RANGE_KEY) != BUCKETS[label]:
        raise ValueError('Model bucket label and range must match one of the three buckets')
    explanation = result.get('explanation')
    if not isinstance(explanation, str) or not explanation.strip():
        raise ValueError('Model explanation must be nonempty')
    if 'evidence_quote' not in result:
        raise ValueError('Model response is missing evidence_quote')
    quote = result['evidence_quote']
    if quote is None:
        if label != 'undeclared':
            raise ValueError(f'{label} requires an evidence quote')
    elif not isinstance(quote, str) or not quote.strip():
        raise ValueError('Evidence quote must be a nonempty string or null')
    else:
        quote = quote.strip()
        if len(quote) > MAX_EVIDENCE_CHARS:
            raise ValueError(f'Evidence quote exceeds {MAX_EVIDENCE_CHARS} characters')
        if ' '.join(quote.split()) not in ' '.join(policy_text.split()):
            raise ValueError('Evidence quote does not occur in the policy')
    return label, BUCKETS[label], explanation.strip(), quote


def read_records(path):
    rows, seen = [], set()
    with Path(path).open(encoding='utf-8-sig') as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f'{path}:{number}: invalid JSON: {exc}') from exc
            if not isinstance(row, dict) or not isinstance(row.get('pkg'), str) or not row['pkg']:
                raise ValueError(f'{path}:{number}: expected object with nonempty pkg')
            if row['pkg'] in seen:
                raise ValueError(f'{path}:{number}: duplicate pkg: {row["pkg"]}')
            if any(key in row for key in ANALYSIS_KEYS):
                raise ValueError(f'{path}:{number}: already contains policy analysis fields')
            seen.add(row['pkg'])
            rows.append(row)
    return rows


def read_history(path):
    """Read complete JSONL records and identify an interrupted final write."""
    if not path.exists():
        return [], None, False
    raw = path.read_bytes()
    complete, separator, tail = raw.rpartition(b'\n')
    lines = complete.split(b'\n') if separator else []
    records = []
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            records.append(json.loads(line.decode('utf-8')))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f'{path}:{number}: malformed complete JSONL line: {exc}') from exc
    if not separator:
        tail = raw
    if not tail:
        return records, None, False
    try:
        records.append(json.loads(tail.decode('utf-8')))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return records, len(raw) - len(tail), False
    return records, None, True


def prepare_append(path, truncate_at, needs_newline):
    if truncate_at is not None:
        with path.open('r+b') as stream:
            stream.truncate(truncate_at)
    if needs_newline:
        with path.open('ab') as stream:
            stream.write(b'\n')


def load_results(path, input_rows):
    history, truncate_at, needs_newline = read_history(path)
    expected = {row['pkg']: row for row in input_rows}
    latest = {}
    for number, result in enumerate(history, 1):
        pkg = result.get('pkg') if isinstance(result, dict) else None
        if not isinstance(pkg, str) or pkg not in expected:
            raise ValueError(f'{path}:{number}: unknown or missing pkg: {pkg!r}')
        base = {key: value for key, value in result.items() if key not in ANALYSIS_KEYS}
        if base != expected[pkg]:
            raise ValueError(f'{path}:{number}: saved input fields differ for {pkg}')
        if not all(key in result for key in (LABEL_KEY, RANGE_KEY, EXPLANATION_KEY)):
            raise ValueError(f'{path}:{number}: missing analysis fields for {pkg}')
        label = result[LABEL_KEY]
        if label is not None and (label not in BUCKETS or result[RANGE_KEY] != BUCKETS[label]):
            raise ValueError(f'{path}:{number}: invalid saved bucket for {pkg}')
        if label is None and result[RANGE_KEY] is not None:
            raise ValueError(f'{path}:{number}: invalid failed bucket for {pkg}')
        latest[pkg] = result
    return latest, truncate_at, needs_newline


def compact_results(path, rows, latest):
    """Replace the append journal with one current result per input package."""
    with tempfile.NamedTemporaryFile('w', encoding='utf-8', dir=path.parent,
                                     prefix=f'.{path.name}.', suffix='.tmp',
                                     delete=False) as stream:
        temp_path = Path(stream.name)
        try:
            for row in rows:
                stream.write(json.dumps(latest[row['pkg']], ensure_ascii=False,
                                        allow_nan=False) + '\n')
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException:
            temp_path.unlink(missing_ok=True)
            raise
    try:
        temp_path.replace(path)
    except BaseException:
        temp_path.unlink(missing_ok=True)
        raise


def _parallel_worker(task):
    (row, previous, policies, token, model, retry_model, api_url, timeout,
     retries, retry_delay, validation_retries, validation_temperature,
     chunk_size, stream, progress_path) = task
    with tempfile.TemporaryDirectory(prefix='declaration-policy-') as directory:
        root = Path(directory)
        source = root / 'input.jsonl'
        output = root / 'result.jsonl'
        log_path = root / 'calls.jsonl'
        source.write_text(json.dumps(row, ensure_ascii=False, allow_nan=False) + '\n', encoding='utf-8')
        if previous is not None:
            output.write_text(json.dumps(previous, ensure_ascii=False, allow_nan=False) + '\n',
                              encoding='utf-8')
        with redirect_stdout(io.StringIO()):
            run(source, policies, output, model=model, retry_model=retry_model,
                api_url=api_url, api_key=token, timeout=timeout, retries=retries,
                retry_delay=retry_delay, retry_failed=previous is not None,
                log_path_override=log_path, validation_retries=validation_retries,
                validation_temperature=validation_temperature,
                chunk_size=chunk_size, stream=stream,
                progress_log_path_override=progress_path)
        result = json.loads(output.read_text(encoding='utf-8').strip())
        events = [json.loads(line) for line in log_path.read_text(encoding='utf-8').splitlines()]
        return result, events


def _run_parallel(rows, policies, output, log_path, latest, log_history, *, token,
                  model, retry_model, api_url, timeout, retries, retry_delay,
                  retry_failed, validation_retries, validation_temperature,
                  chunk_size, stream, progress_path, overwrite, processes=1):
    call_number = max((event.get('call_number', 0) for event in log_history
                       if event.get('kind') == 'chat' and
                       isinstance(event.get('call_number'), int)), default=0)
    counts = {'classified': 0, 'failed': 0}
    tasks = []
    for index, row in enumerate(rows, 1):
        previous = latest.get(row['pkg'])
        if previous is not None and previous[LABEL_KEY] is not None and EVIDENCE_KEY in previous:
            counts['classified'] += 1
            print(f'[{index}/{len(rows)}] {row["pkg"]}: skipped (already classified)', flush=True)
            continue
        if previous is not None and previous[LABEL_KEY] is None and not retry_failed:
            counts['failed'] += 1
            print(f'[{index}/{len(rows)}] {row["pkg"]}: skipped (previous error; use --retry-failed)',
                  flush=True)
            continue
        tasks.append((index, row, previous))
    arguments = ((row, previous, policies, token, model, retry_model, api_url,
                  timeout, retries, retry_delay, validation_retries,
                  validation_temperature, chunk_size, stream, progress_path)
                 for _, row, previous in tasks)
    with output.open('w' if overwrite else 'a', encoding='utf-8') as out, \
         log_path.open('w' if overwrite else 'a', encoding='utf-8') as log, \
         ProcessPoolExecutor(max_workers=processes) as executor:
        for (index, row, _), (result, events) in zip(tasks, executor.map(_parallel_worker, arguments)):
            for event in events:
                if event.get('kind') == 'chat':
                    call_number += 1
                    event['call_number'] = call_number
                log.write(json.dumps(event, ensure_ascii=False, allow_nan=False) + '\n')
                log.flush()
            out.write(json.dumps(result, ensure_ascii=False, allow_nan=False) + '\n')
            out.flush()
            latest[row['pkg']] = result
            label = result[LABEL_KEY]
            counts['classified' if label is not None else 'failed'] += 1
            print(f'[{index}/{len(rows)}] {row["pkg"]}: '
                  f'{label or result[EXPLANATION_KEY]}', flush=True)
    compact_results(output, rows, latest)
    print(f'Saved analysis to {output}; log to {log_path}')
    return counts


def run(input_jsonl=DEFAULT_INPUT, policies_dir=DEFAULT_POLICIES, output=None,
        *, model='gemma4:31b', retry_model=None, api_url=DEFAULT_API_URL, api_key=None,
        timeout=120, retries=3, retry_delay=120, overwrite=False,
        retry_failed=False, log_path_override=None, processes=1,
        validation_retries=2, validation_temperature=0.2,
        chunk_size=MAX_POLICY_CHARS, stream=False,
        progress_log_path_override=None,
        session=None, sleep=time.sleep):
    source = Path(input_jsonl).resolve()
    policies = Path(policies_dir).resolve(strict=True)
    safe_model = re.sub(r'[^A-Za-z0-9_.-]', '_', model)
    output = (Path(output) if output is not None else
              source.with_name(f'{source.stem}_policy_analysis_{safe_model}.jsonl')).resolve()
    log_path = (Path(log_path_override).resolve() if log_path_override is not None else
                output.with_name(f'{output.stem}_server_calls.jsonl'))
    progress_path = (Path(progress_log_path_override).resolve()
                     if progress_log_path_override is not None else
                     log_path.with_name(f'{log_path.stem}_stream_progress.jsonl'))
    if len({source, output, log_path, progress_path}) != 4:
        raise ValueError('Input, output, call log, and progress log paths must differ')
    if timeout <= 0 or retries < 0 or retry_delay < 0:
        raise ValueError('timeout must be positive; retries and retry delay nonnegative')
    if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or chunk_size <= 0:
        raise ValueError('chunk_size must be a positive integer number of characters')
    if not isinstance(stream, bool):
        raise ValueError('stream must be a boolean')
    if isinstance(processes, bool) or processes < 1:
        raise ValueError('processes must be a positive integer')
    if isinstance(validation_retries, bool) or validation_retries < 0:
        raise ValueError('validation_retries must be a nonnegative integer')
    if not 0 <= validation_temperature <= 2:
        raise ValueError('validation_temperature must be between 0 and 2')
    if processes > 1 and session is not None:
        raise ValueError('An injected session cannot be shared across processes')
    if not model.strip():
        raise ValueError('model must be nonempty')
    if retry_model is not None and (not retry_model.strip() or retry_model == model):
        raise ValueError('retry_model must be nonempty and differ from model')
    token = (api_key or os.environ.get('OLLAMA_REMOTE_TOKEN_NO_BEAR')
             or os.environ.get('OLLAMA_REMOTE_TOKEN'))
    if not token:
        raise ValueError('Set OLLAMA_REMOTE_TOKEN_NO_BEAR or OLLAMA_REMOTE_TOKEN, or pass api_key')
    rows = read_records(source)
    if overwrite:
        latest, output_truncate, output_newline = {}, None, False
        log_history, log_truncate, log_newline = [], None, False
    else:
        latest, output_truncate, output_newline = load_results(output, rows)
        log_history, log_truncate, log_newline = read_history(log_path)
        if any(not isinstance(event, dict) for event in log_history):
            raise ValueError(f'{log_path}: log events must be JSON objects')
    call_number = max((event.get('call_number', 0) for event in log_history
                       if event.get('kind') == 'chat' and
                       isinstance(event.get('call_number'), int)), default=0)
    output.parent.mkdir(parents=True, exist_ok=True)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    if stream:
        progress_path.parent.mkdir(parents=True, exist_ok=True)
    if not overwrite:
        prepare_append(output, output_truncate, output_newline)
        prepare_append(log_path, log_truncate, log_newline)
    if stream:
        print(f'Live stream progress: {progress_path}', flush=True)
    if processes > 1:
        return _run_parallel(rows, policies, output, log_path, latest, log_history,
                             token=token, model=model, retry_model=retry_model,
                             api_url=api_url, timeout=timeout, retries=retries,
                             retry_delay=retry_delay, retry_failed=retry_failed,
                             validation_retries=validation_retries,
                             validation_temperature=validation_temperature,
                             chunk_size=chunk_size,
                             stream=stream, progress_path=progress_path,
                             overwrite=overwrite, processes=processes)
    own_session = session is None
    if own_session:
        session = requests.Session()
    authorization = token if token.lower().startswith('bearer ') else f'Bearer {token}'
    session.headers.update({'Authorization': authorization, 'Content-Type': 'application/json'})
    counts = {'classified': 0, 'failed': 0}
    try:
        with output.open('w' if overwrite else 'a', encoding='utf-8') as out, \
             log_path.open('w' if overwrite else 'a', encoding='utf-8') as log:
            def log_event(kind, *, event_model=None, **fields):
                log.write(json.dumps({'timestamp_utc': datetime.now(timezone.utc).isoformat(),
                                      'kind': kind, 'model': event_model or model, **fields},
                                     ensure_ascii=False, allow_nan=False) + '\n')
                log.flush()

            for index, row in enumerate(rows, 1):
                pkg = row['pkg']
                previous = latest.get(pkg)
                if previous is not None and previous[LABEL_KEY] is not None and EVIDENCE_KEY in previous:
                    counts['classified'] += 1
                    print(f'[{index}/{len(rows)}] {pkg}: skipped (already classified)', flush=True)
                    continue
                if (previous is not None and previous[LABEL_KEY] is None
                        and not retry_failed):
                    counts['failed'] += 1
                    print(f'[{index}/{len(rows)}] {pkg}: skipped (previous error; use --retry-failed)',
                          flush=True)
                    continue
                started_analysis = time.perf_counter()
                label = bucket_range = explanation = quote = None
                policy_chars = None
                try:
                    policy_path = (policies / f'{pkg}.html').resolve()
                    if policy_path.parent != policies:
                        raise ValueError('Package ID must identify a file inside policies_dir')
                    policy = read_policy_text(policy_path)
                    policy_chars = len(policy)
                    chunks = split_policy_text(policy, max_chars=chunk_size)
                    best = None
                    for chunk_index, chunk in enumerate(chunks, 1):
                        candidate_models = [model, retry_model] if retry_model else [model]
                        payload = {
                            'model': candidate_models[0], 'stream': stream, 'format': 'json',
                            'options': {'temperature': 0},
                            'messages': [
                                {'role': 'system', 'content': ANALYSIS_PROMPT},
                                {'role': 'user', 'content': json.dumps({'privacy policy': chunk}, ensure_ascii=False)},
                            ],
                        }
                        for active_model in candidate_models:
                            active_payload = {**payload, 'model': active_model}
                            validation_limit = validation_retries
                            for attempt in range(1, max(retries, validation_limit) + 2):
                                call_number += 1
                                started_call = time.perf_counter()
                                response = body = error = None
                                retryable = validation_error = False
                                def progress(kind, **fields):
                                    append_stream_progress(progress_path, {
                                        'timestamp_utc': datetime.now(timezone.utc).isoformat(),
                                        'kind': kind, 'model': active_model, 'pkg': pkg,
                                        'attempt': attempt, 'chunk_index': chunk_index,
                                        'chunk_count': len(chunks),
                                        'elapsed_seconds': round(time.perf_counter() - started_call, 6),
                                        **fields,
                                    })
                                try:
                                    if stream:
                                        progress('request_started', timeout_seconds=timeout,
                                                 chunk_characters=len(chunk),
                                                 temperature=active_payload['options']['temperature'])
                                    response = session.post(api_url, json=active_payload,
                                                            timeout=timeout, stream=stream)
                                    retryable = response.status_code == 429 or response.status_code >= 500
                                    response.raise_for_status()
                                    if stream:
                                        progress('response_headers', status_code=response.status_code)
                                        body = read_stream_response(response, progress)
                                    else:
                                        body = response.json()
                                    if not isinstance(body, dict):
                                        raise ValueError('Server response must be a JSON object')
                                    if body.get('error'):
                                        raise ValueError(f'Ollama error: {body["error"]}')
                                    if body.get('done_reason') == 'length':
                                        raise ValueError('Model output was cut short')
                                    chunk_result = parse_bucket(body['message']['content'], chunk)
                                except (requests.RequestException, ValueError, KeyError, TypeError, AttributeError) as exc:
                                    error = f'{type(exc).__name__}: {exc}'
                                    if stream:
                                        progress('request_error', error=error)
                                    validation_error = isinstance(exc, ValueError)
                                    if isinstance(exc, (requests.ConnectionError, requests.Timeout)):
                                        retryable = True
                                    if validation_error and attempt <= validation_limit:
                                        retryable = True
                                finally:
                                    if stream and response is not None:
                                        response.close()
                                usage = body.get('usage', {}) if isinstance(body, dict) else {}
                                usage = usage if isinstance(usage, dict) else {}
                                meta = body if isinstance(body, dict) else {}
                                log_event('chat', event_model=active_model,
                                          call_number=call_number, pkg=pkg, attempt=attempt,
                                          chunk_index=chunk_index, chunk_count=len(chunks),
                                          temperature=active_payload['options']['temperature'],
                                          stream=stream,
                                          status_code=response.status_code if response is not None else None,
                                          ok=error is None, error=error,
                                          elapsed_seconds=round(time.perf_counter() - started_call, 6),
                                          token_input=meta.get('prompt_eval_count', usage.get('prompt_tokens', usage.get('input_tokens'))),
                                          token_output=meta.get('eval_count', usage.get('completion_tokens', usage.get('output_tokens'))),
                                          **{key: meta[key] for key in ('total_duration', 'load_duration', 'prompt_eval_duration', 'eval_duration', 'done_reason') if key in meta})
                                if error is None:
                                    break
                                if retryable and attempt <= (validation_limit if validation_error else retries):
                                    if validation_error:
                                        previous_content = (body.get('message', {}).get('content', '')
                                                            if isinstance(body, dict) and
                                                            isinstance(body.get('message'), dict) else '')
                                        active_payload = {
                                            **active_payload,
                                            'options': {'temperature': validation_temperature},
                                            'messages': payload['messages'] + [
                                                {'role': 'assistant', 'content': previous_content},
                                                {'role': 'user', 'content':
                                                 f'Your previous answer was invalid ({error}). '
                                                 'Return a corrected JSON object with a valid bucket, '
                                                 'matching range, and an exact evidence quote from the policy.'},
                                            ],
                                        }
                                    else:
                                        sleep(retry_delay)
                                    continue
                                if validation_error and active_model == model and retry_model:
                                    break
                                prefix = f'Chunk {chunk_index}/{len(chunks)}: ' if len(chunks) > 1 else ''
                                raise RuntimeError(f'{prefix}{error}')
                            if error is None:
                                break
                        if best is None or BUCKET_PRIORITY[chunk_result[0]] > BUCKET_PRIORITY[best[0]]:
                            best = chunk_result
                    label, bucket_range, explanation, quote = best
                except (OSError, ValueError, RuntimeError) as exc:
                    label = bucket_range = None
                    quote = None
                    explanation = f'ERROR: {exc}'
                result = {**row, LABEL_KEY: label, RANGE_KEY: bucket_range,
                          EXPLANATION_KEY: explanation, EVIDENCE_KEY: quote}
                out.write(json.dumps(result, ensure_ascii=False, allow_nan=False) + '\n')
                out.flush()
                latest[pkg] = result
                counts['classified' if label is not None else 'failed'] += 1
                log_event('analysis', pkg=pkg, ok=label is not None, policy_chars=policy_chars,
                          elapsed_seconds=round(time.perf_counter() - started_analysis, 6),
                          error=explanation if label is None else None)
                print(f'[{index}/{len(rows)}] {pkg}: {label or explanation}', flush=True)
    finally:
        if own_session:
            session.close()
    compact_results(output, rows, latest)
    print(f'Saved analysis to {output}; log to {log_path}')
    return counts


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', nargs='?', type=Path, default=DEFAULT_INPUT)
    parser.add_argument('--policies-dir', type=Path, default=DEFAULT_POLICIES)
    parser.add_argument('-o', '--output', type=Path)
    parser.add_argument('--model', default='gemma4:31b')
    parser.add_argument('--retry-model',
                        help='Use this model after the primary model exhausts ValueError corrections')
    parser.add_argument('--api-url', default=DEFAULT_API_URL)
    parser.add_argument('--timeout', type=float, default=120)
    parser.add_argument('--chunk-size', '--ChunkSize', type=int, default=MAX_POLICY_CHARS,
                        help='Maximum policy text characters per model request (default: 20000)')
    parser.add_argument('--stream', action='store_true',
                        help='Stream model output and log live progress without response text')
    parser.add_argument('--retries', type=int, default=3)
    parser.add_argument('--retry-delay', type=float, default=120)
    parser.add_argument('--overwrite', action='store_true',
                        help='Discard existing analysis and call log; otherwise resume by default')
    parser.add_argument('--retry-failed', action='store_true',
                        help='Retry saved analysis errors')
    parser.add_argument('--processes', type=int, default=1,
                        help='Parallel processes for independent policy ratings (default: 1)')
    parser.add_argument('--validation-retries', type=int, default=2,
                        help='Correction attempts after invalid model responses (default: 2)')
    parser.add_argument('--validation-temperature', type=float, default=0.2,
                        help='Temperature for correction attempts (default: 0.2)')
    args = parser.parse_args(argv)
    try:
        counts = run(args.input, args.policies_dir, args.output, model=args.model,
                     retry_model=args.retry_model,
                     api_url=args.api_url, timeout=args.timeout, retries=args.retries,
                     retry_delay=args.retry_delay, overwrite=args.overwrite,
                     retry_failed=args.retry_failed, processes=args.processes,
                     chunk_size=args.chunk_size,
                     stream=args.stream,
                     validation_retries=args.validation_retries,
                     validation_temperature=args.validation_temperature)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    return 1 if counts['failed'] else 0


if __name__ == '__main__':
    sys.exit(main())
