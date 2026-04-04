export interface Env {
	API_KEYS: string;
}

export default {
	async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
		// ✅ Handle CORS preflight
		if (request.method === 'OPTIONS') {
			return new Response(null, { headers: corsHeaders() });
		}

		// 🔑 Validate API key
		const apiKey = request.headers.get('x-api-key');

		const API_KEYS = (env.API_KEYS || '')
			.split(',')
			.map((k) => k.trim())
			.filter(Boolean);

		if (!apiKey || !API_KEYS.includes(apiKey)) {
			return jsonResponse({ error: 'Unauthorized' }, 401);
		}

		const url = new URL(request.url);
		const target = url.searchParams.get('url');

		if (!target) {
			return jsonResponse({ error: 'Missing ?url=' }, 400);
		}

		// 🚫 Strict validation (prevents abuse)
		let targetUrl: URL;
		try {
			targetUrl = new URL(target);
		} catch {
			return jsonResponse({ error: 'Invalid URL' }, 400);
		}

		if (!['http:', 'https:'].includes(targetUrl.protocol)) {
			return jsonResponse({ error: 'Invalid protocol' }, 400);
		}

		try {
			const response = await fetch(targetUrl.toString(), {
				method: request.method,
				headers: filterHeaders(request.headers),
				body: ['GET', 'HEAD'].includes(request.method) ? undefined : request.body,
				redirect: 'follow',
			});

			const newHeaders = new Headers(response.headers);

			// ✅ Clean problematic headers
			newHeaders.delete('content-encoding');
			newHeaders.delete('content-length');
			newHeaders.delete('transfer-encoding');

			addCorsHeaders(newHeaders);

			return new Response(response.body, {
				status: response.status,
				headers: newHeaders,
			});
		} catch (err: any) {
			return jsonResponse({ error: 'Proxy error', message: err.message }, 500);
		}
	},
} satisfies ExportedHandler<Env>;

// ✅ Filter sensitive headers
function filterHeaders(headers: Headers): Headers {
	const newHeaders = new Headers();

	const blocked = ['host', 'cf-connecting-ip', 'cf-ipcountry', 'cf-ray', 'cookie', 'authorization', 'content-length'];

	for (const [key, value] of headers.entries()) {
		if (!blocked.includes(key.toLowerCase())) {
			newHeaders.set(key, value);
		}
	}

	return newHeaders;
}

// ✅ JSON helper (clean responses)
function jsonResponse(data: unknown, status = 200): Response {
	return new Response(JSON.stringify(data), {
		status,
		headers: {
			'Content-Type': 'application/json',
			...corsHeaders(),
		},
	});
}

// ✅ CORS helpers
function corsHeaders(): Record<string, string> {
	return {
		'Access-Control-Allow-Origin': '*',
		'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
		'Access-Control-Allow-Headers': '*',
	};
}

function addCorsHeaders(headers: Headers): void {
	headers.set('Access-Control-Allow-Origin', '*');
	headers.set('Access-Control-Allow-Methods', '*');
	headers.set('Access-Control-Allow-Headers', '*');
}
