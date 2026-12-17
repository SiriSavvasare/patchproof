import { createServer } from 'node:http';
import { spawn } from 'node:child_process';

const PORT = Number(process.env.PATCHPROOF_PORT ?? 8787);
const OLLAMA_URL = process.env.OLLAMA_URL ?? 'http://127.0.0.1:11434';
const MAX_SOURCE_BYTES = 512_000;
const MODEL_PATTERN = /^[a-zA-Z0-9._:-]{1,80}$/;

const allowedOrigins = new Set(['http://localhost:5173', 'http://127.0.0.1:5173']);
const corsHeaders = {
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
};

function headersFor(request) {
  const origin = request.headers.origin;
  return allowedOrigins.has(origin) ? { ...corsHeaders, 'Access-Control-Allow-Origin': origin } : corsHeaders;
}

function sendJson(request, response, status, payload) {
  response.writeHead(status, { ...headersFor(request), 'Content-Type': 'application/json; charset=utf-8' });
  response.end(JSON.stringify(payload));
}

function readJson(request) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    request.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_SOURCE_BYTES + 20_000) {
        reject(new Error('Request too large'));
        request.destroy();
        return;
      }
      chunks.push(chunk);
    });
    request.on('end', () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(new Error('Invalid request'));
      }
    });
    request.on('error', reject);
  });
}

function runCommand(command, args, input) {
  return new Promise((resolve) => {
    const child = spawn(command, args, { stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => { stdout += chunk.toString(); });
    child.stderr.on('data', (chunk) => { stderr += chunk.toString(); });
    child.on('error', () => resolve({ available: false, stdout: '', stderr: '' }));
    child.on('close', () => resolve({ available: true, stdout, stderr }));
    child.stdin.end(input);
  });
}

async function runBandit(source) {
  const result = await runCommand(process.env.BANDIT_BIN ?? 'bandit', ['-f', 'json', '-'], source);
  if (!result.available) return { available: false, count: 0, results: [] };

  try {
    const report = JSON.parse(result.stdout || '{}');
    return {
      available: true,
      count: Array.isArray(report.results) ? report.results.length : 0,
      results: Array.isArray(report.results) ? report.results.slice(0, 100) : [],
    };
  } catch {
    return { available: true, count: 0, results: [], parseWarning: true };
  }
}

async function runOllama(source, model) {
  try {
    const response = await fetch(`${OLLAMA_URL}/api/generate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model,
        stream: false,
        format: 'json',
        prompt: [
          'You are a local defensive code review assistant.',
          'Analyze the provided Python source without executing it.',
          'Return JSON with a findings array. Each finding must include type, line, severity, explanation, and remediation.',
          'Do not invent runtime results and do not include instructions for attacking systems outside this source.',
          `SOURCE:\n${source}`,
        ].join('\n\n'),
      }),
      signal: AbortSignal.timeout(45_000),
    });
    if (!response.ok) return { available: false, model, analysis: null };
    const body = await response.json();
    let analysis = body.response ?? null;
    if (typeof analysis === 'string') {
      try { analysis = JSON.parse(analysis); } catch { analysis = { findings: [], raw: analysis }; }
    }
    return { available: true, model, analysis };
  } catch {
    return { available: false, model, analysis: null };
  }
}

async function handleScan(request, response) {
  try {
    const body = await readJson(request);
    const source = typeof body.source === 'string' ? body.source : '';
    const filename = typeof body.filename === 'string' ? body.filename : '';
    const model = typeof body.model === 'string' ? body.model : '';

    if (!filename.endsWith('.py') || !source || Buffer.byteLength(source, 'utf8') > MAX_SOURCE_BYTES || !MODEL_PATTERN.test(model)) {
      sendJson(request, response, 400, { error: 'Provide a Python source file, a supported size, and a valid local model name.' });
      return;
    }

    const [bandit, ollama] = await Promise.all([runBandit(source), runOllama(source, model)]);
    sendJson(request, response, 200, { filename, bandit, ollama, executed: false });
  } catch (error) {
    console.error('PatchProof scan request failed', error);
    sendJson(request, response, 400, { error: 'The local scan request could not be processed.' });
  }
}

const server = createServer(async (request, response) => {
  if (request.method === 'OPTIONS') {
    response.writeHead(204, headersFor(request));
    response.end();
    return;
  }

  const url = new URL(request.url ?? '/', `http://${request.headers.host ?? '127.0.0.1'}`);
  if (request.method === 'GET' && url.pathname === '/api/health') {
    const bandit = await runCommand(process.env.BANDIT_BIN ?? 'bandit', ['--version'], '');
    let ollama = false;
    try { ollama = (await fetch(`${OLLAMA_URL}/api/tags`, { signal: AbortSignal.timeout(2_000) })).ok; } catch { ollama = false; }
    sendJson(request, response, 200, { bandit: bandit.available, ollama });
    return;
  }

  if (request.method === 'POST' && url.pathname === '/api/scan') {
    await handleScan(request, response);
    return;
  }

  sendJson(request, response, 404, { error: 'Not found' });
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`PatchProof local API listening on http://127.0.0.1:${PORT}`);
});
