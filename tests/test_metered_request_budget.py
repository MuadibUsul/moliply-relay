import asyncio
import json
import sys
from decimal import Decimal

import httpx
import pytest

from app.engine import adapters, pricing


@pytest.mark.parametrize(
    ('protocol', 'path', 'body', 'max_output'),
    [
        ('openai', '/v1/chat/completions', b'{ "max_tokens": 9000, "n": 2 }', 18000),
        ('openai', '/v1/chat/completions', b'{ "max_completion_tokens": 8192 }', 8192),
        ('openai', '/v1/responses', b'{ "max_output_tokens": 4096 }', 4096),
        ('anthropic', '/v1/messages', b'{ "max_tokens": 8000 }', 8000),
        ('gemini', '/v1beta/models/gemini:generateContent',
         b'{ "generationConfig": { "maxOutputTokens": 5000, "candidateCount": 2 } }', 10000),
        ('gemini', '/v1beta/models/gemini:streamGenerateContent',
         b'{ "generation_config": { "max_output_tokens": 4096, "candidate_count": 2 } }', 8192),
        ('gemini', '/v1beta/models/gemini:batchEmbedContents', b'{ "requests": [] }', 0),
        ('gemini', '/v1beta/models/gemini:embedContent', b'{ "content": {} }', 0),
        ('gemini', '/v1beta/models/gemini:countTokens', b'{ "contents": [] }', 0),
        ('anthropic', '/v1/messages/count_tokens', b'{ "messages": [] }', 0),
        ('openai', '/v1/embeddings', b'{ "input": "hello" }', 0),
    ],
)
def test_metered_request_reserves_explicit_limits_without_rewriting_body(protocol, path, body, max_output):
    assert adapters.prepare_metered_request(body, protocol=protocol, path=path) == (body, max_output)


@pytest.mark.parametrize(
    ('protocol', 'path', 'original', 'expected'),
    [
        ('openai', '/v1/chat/completions', {'model': 'gpt-6.2-sol'}, {'max_completion_tokens': 1024}),
        ('openai', '/v1/chat/completions', {'model': 'deepseek-chat', 'n': 2}, {'max_tokens': 1024}),
        ('openai', '/v1/responses', {'metadata': {'max_output_tokens': 1}}, {'max_output_tokens': 1024}),
        ('anthropic', '/v1/messages', {'max_tokens': None}, {'max_tokens': 1024}),
        ('gemini', '/v1beta/models/gemini:generateContent', {'generationConfig': {'temperature': 0}},
         {'generationConfig': {'temperature': 0, 'maxOutputTokens': 1024}}),
    ],
)
def test_metered_request_forwards_the_same_default_it_reserves(protocol, path, original, expected):
    body, max_output = adapters.prepare_metered_request(json.dumps(original).encode(), protocol=protocol, path=path)
    assert json.loads(body) == {**original, **expected}
    assert max_output == 1024 * original.get('n', 1)


@pytest.mark.parametrize(
    ('protocol', 'path', 'body'),
    [
        ('openai', '/v1/chat/completions', b'{"max_tokens": 1, "max_completion_tokens": 10000}'),
        ('openai', '/v1/chat/completions', b'{"max_tokens": 1, "max_tokens": 10000}'),
        ('openai', '/v1/chat/completions', b'{"max_tokens": 1, "n": true}'),
        ('openai', '/v1/responses', b'{"max_output_tokens": -10}'),
        ('anthropic', '/v1/messages', b'{"max_tokens": "1000"}'),
        ('gemini', '/v1beta/models/gemini:generateContent', b'{"generationConfig": []}'),
        ('gemini', '/v1beta/models/gemini:generateContent', b'{"generationConfig": {}, "generation_config": {}}'),
        ('gemini', '/v1beta/models/gemini:batchGenerateContent', b'{"batch": {}}'),
    ],
)
def test_metered_request_rejects_invalid_or_unbounded_generation(protocol, path, body):
    with pytest.raises(ValueError):
        adapters.prepare_metered_request(body, protocol=protocol, path=path)


def test_preauth_reserve_counts_full_output_and_hour_long_prompt_cache():
    # Fallback prices: 10,000 input at 2 × $3/M and 8192 output at $15/M.
    assert pricing.estimate_preauth_reserve_usd(
        model='unlisted-anthropic-model', protocol='anthropic', est_input_tokens=10000, max_output_tokens=8192,
    ) == Decimal('0.182880')


def test_preauth_reserve_allows_zero_output():
    assert pricing.estimate_preauth_reserve_usd(
        model='gpt-4.1', protocol='openai', est_input_tokens=10000, max_output_tokens=0,
    ) == Decimal('0.020000')


def test_body_inspection_tolerates_excessively_nested_json():
    depth = sys.getrecursionlimit() + 1
    body = b'[' * depth + b'0' + b']' * depth
    assert adapters.maybe_remap_model(body, None) == (body, '', False)


def test_chat_body_inspection_leaves_invalid_stream_options_for_upstream_validation():
    body = b'{"model":"gpt-4.1","stream":true,"stream_options":42}'
    assert adapters.maybe_remap_model(
        body, None, protocol='openai', path='/v1/chat/completions',
    ) == (body, 'gpt-4.1', True)


def test_upstream_headers_keep_vendor_options_and_replace_caller_credentials():
    headers = adapters.build_upstream_headers(
        {
            'Authorization': 'Bearer caller-key', 'X-API-Key': 'caller-key',
            'Api-Key': 'caller-key', 'X-Auth-Token': 'caller-key', 'Cookie': 'session=caller-session',
            'Origin': 'https://client.invalid', 'Referer': 'https://client.invalid/?key=caller-key',
            'Accept-Encoding': 'gzip, br, zstd',
            'anthropic-version': '2023-06-01', 'anthropic-beta': 'prompt-caching-2024-07-31',
        },
        adapters.ResolvedCredential(secret='upstream-key', auth_scheme='x-api-key'),
    )
    assert headers == {
        'anthropic-version': '2023-06-01', 'anthropic-beta': 'prompt-caching-2024-07-31',
        'x-api-key': 'upstream-key',
    }


def test_shared_upstream_client_does_not_reuse_provider_cookies(monkeypatch):
    seen_cookies = []

    def upstream(request):
        seen_cookies.append(request.headers.get('cookie'))
        return httpx.Response(200, headers={'Set-Cookie': 'provider_session=private; Path=/'})

    async def send_requests():
        client = adapters.get_upstream_client(1, None)
        mock_transport = httpx.MockTransport(upstream)
        monkeypatch.setattr(client, '_transport_for_url', lambda _: mock_transport)
        try:
            for _ in range(2):
                await client.post('https://upstream.invalid/v1/messages')
        finally:
            await adapters.close_all_clients()

    monkeypatch.setattr(adapters, '_CLIENTS', {})
    asyncio.run(send_requests())
    assert seen_cookies == [None, None]
