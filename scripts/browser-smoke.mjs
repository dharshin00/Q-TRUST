import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout } from 'node:timers/promises';

const { QTRUST_CHROME, QTRUST_ADMIN_PASSWORD, QTRUST_SCREENSHOTS, QTRUST_URL = 'http://127.0.0.1:8080' } = process.env;
if (!QTRUST_CHROME || !QTRUST_ADMIN_PASSWORD) throw new Error('Set browser executable and operator password.');
const directory = await mkdtemp(join(tmpdir(), 'qtrust-browser-'));
const browser = spawn(QTRUST_CHROME, [
  '--headless', '--disable-gpu', '--no-first-run', '--no-default-browser-check',
  '--remote-debugging-port=0', '--user-data-dir=' + directory, 'about:blank'
], { stdio: 'ignore', windowsHide: true });

async function waitFor(tryWork, description) {
  for (let count = 0; count < 150; count++) {
    try { const result = await tryWork(); if (result) return result; } catch {}
    await setTimeout(100);
  }
  throw new Error('Timed out waiting for ' + description);
}

let socket;
try {
  const config = await waitFor(() => readFile(join(directory, 'DevToolsActivePort'), 'utf8'), 'browser debugger');
  const tabs = await (await fetch('http://127.0.0.1:' + config.split('\n')[0] + '/json/list')).json();
  socket = new WebSocket(tabs.find(tab => tab.type === 'page').webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    socket.addEventListener('open', resolve, { once: true });
    socket.addEventListener('error', reject, { once: true });
  });
  let id = 0;
  function send(method, params) {
    return new Promise((resolve, reject) => {
      const call = ++id;
      const receive = message => {
        const answer = JSON.parse(message.data);
        if (answer.id !== call) return;
        socket.removeEventListener('message', receive);
        if (answer.error) reject(new Error(answer.error.message));
        else resolve(answer.result);
      };
      socket.addEventListener('message', receive);
      socket.send(JSON.stringify({ id: call, method, params }));
    });
  }
  async function js(expression) {
    const response = await send('Runtime.evaluate', { expression, returnByValue: true });
    if (response.exceptionDetails) throw new Error('Browser expression failed');
    return response.result.value;
  }
  async function capture(name) {
    if (!QTRUST_SCREENSHOTS) return;
    await mkdir(QTRUST_SCREENSHOTS, { recursive: true });
    await js('window.scrollTo(0, 0)');
    const screenshot = await send('Page.captureScreenshot', { format: 'png', fromSurface: true });
    await writeFile(join(QTRUST_SCREENSHOTS, name + '.png'), Buffer.from(screenshot.data, 'base64'));
  }
  await send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
  await send('Page.navigate', { url: QTRUST_URL + '/' });
  await waitFor(() => js("document.querySelector('.sim-verdict')?.textContent === 'ACCESS DENIED'"), 'default policy preview');
  await js("const select = document.querySelector('.sim-grid select'); select.value = 'finance'; select.dispatchEvent(new Event('change'))");
  await waitFor(() => js("document.querySelector('.sim-verdict')?.textContent === 'ACCESS ALLOWED'"), 'permitted policy preview');
  await js("document.querySelectorAll('.sim-grid input')[1].click()");
  await waitFor(() => js("document.querySelector('.sim-verdict')?.textContent === 'ACCESS DENIED'"), 'content indicator preview');
  await js("location.hash = 'login'");
  await waitFor(() => js("document.querySelector('form input') !== null"), 'login form');
  await js("document.querySelector('form input').value = " + JSON.stringify(QTRUST_ADMIN_PASSWORD) +
    "; document.querySelector('form').requestSubmit();");
  await waitFor(() => js("document.querySelector('h1')?.textContent === 'Security overview' && !!document.querySelector('.metric')"), 'overview');
  await js("[...document.querySelectorAll('button')].find(button => button.textContent === 'Run five-agent workflow').click()");
  await waitFor(() => js("!!document.querySelector('svg a') && document.body.innerText.includes('ALLOW')"), 'gateway decisions and network');
  await waitFor(() => js("document.querySelector('button:not([disabled])') && ![...document.querySelectorAll('button')].some(button => button.textContent === 'Run five-agent workflow' && button.disabled)"), 'workflow completion');
  await capture('overview');
  await js("document.querySelector('svg a').dispatchEvent(new MouseEvent('click', { bubbles: true }));" +
    "location.hash = document.querySelector('svg a').getAttribute('href');");
  await waitFor(() => js("document.body.innerText.includes('Agent security activity')"), 'agent details');
  await js("location.hash = 'agents'");
  await waitFor(() => js("document.querySelectorAll('tbody tr').length >= 5"), 'agent registry');
  await capture('agent-registry');
  await js("location.hash = 'requests'");
  await waitFor(() => js("document.querySelector('select[name=agent]') !== null"), 'live signed request form');
  await js("document.querySelector('select[name=agent]').value = [...document.querySelector('select[name=agent]').options].find(option => option.textContent.includes('Finance')).value; document.querySelector('select[name=agent]').dispatchEvent(new Event('change', {bubbles:true})); document.querySelector('main form').requestSubmit()");
  await waitFor(() => js("[...document.querySelectorAll('h2')].some(node => node.textContent === 'Live gateway decision') && !!document.querySelector('section > strong.good')"), 'live allowed decision');
  await capture('live-gateway');
  await js("document.querySelector('select[name=scenario]').value = 'permission-check'; document.querySelector('select[name=scenario]').dispatchEvent(new Event('change', {bubbles:true})); document.querySelector('main form').requestSubmit()");
  await waitFor(() => js("document.querySelector('section > strong.bad')?.textContent === 'DENY'"), 'live denied decision');
  await capture('denied-request');
  await js("location.hash = 'policy'");
  await waitFor(() => js("document.body.innerText.includes('Active policy')"), 'policy management');
  await js("[...document.querySelectorAll('tbody tr')].find(row => row.firstChild.textContent === 'financials').querySelector('button').click()");
  await waitFor(() => js("[...document.querySelectorAll('tbody tr')].find(row => row.firstChild.textContent === 'financials')?.querySelector('button').textContent === 'Enable'"), 'disabled policy');
  await js("[...document.querySelectorAll('tbody tr')].find(row => row.firstChild.textContent === 'financials').querySelector('button').click()");
  await waitFor(() => js("[...document.querySelectorAll('tbody tr')].find(row => row.firstChild.textContent === 'financials')?.querySelector('button').textContent === 'Disable'"), 'restored policy');
  await js("location.hash = 'lab'");
  await waitFor(() => js("document.querySelector('h1')?.textContent === 'Controlled laboratory' && document.body.innerText.includes('Run gateway checks')"), 'lab controls');
  await setTimeout(1600);
  await js("[...document.querySelectorAll('button')].find(button => button.textContent === 'Run gateway checks').click()");
  await waitFor(() => js("document.querySelectorAll('tbody tr').length === 15"), 'lab results');
  assert.equal(await js("[...document.querySelectorAll('tbody tr')].every(row => row.lastElementChild.textContent === 'Pass')"), true);
  await capture('controlled-lab');
  await js("location.hash = 'crypto'");
  await waitFor(() => js("document.querySelector('h1')?.textContent === 'Cryptographic laboratory' && document.body.innerText.includes('ML-KEM-768')"), 'cryptographic laboratory');
  await capture('cryptographic-lab');
  await js("location.hash = 'research'");
  await waitFor(() => js("document.body.innerText.includes('Held-out detection by configuration') && document.body.innerText.includes('Ablation')"), 'research results');
  await capture('research-evaluation');
  await js("location.hash = 'audit'");
  await waitFor(() => js("document.body.innerText.includes('audit entries verified')"), 'audit verification');
  await send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: false });
  await js("location.hash = 'overview'");
  await waitFor(() => js("document.querySelectorAll('.metric').length === 10"), 'narrow overview content');
  const width = await js("[window.innerWidth, document.documentElement.scrollWidth]");
  assert.ok(width[1] <= width[0], 'Narrow overview overflow: viewport ' + width[0] + ', content ' + width[1]);
  await js("document.querySelector('#collapse').click()");
  assert.equal(await js("document.querySelector('#collapse').getAttribute('aria-expanded')"), 'false');
  console.log('Browser check passed: sign-in, workflow, network, registry, live allow and deny, policy updates, all lab rows, crypto, research, audit and narrow navigation.');
} finally {
  socket?.close();
  if (browser.pid && browser.exitCode === null) await new Promise(resolve => { browser.once('exit', resolve); browser.kill(); });
  await rm(directory, { recursive: true, force: true, maxRetries: 4, retryDelay: 250 });
}
