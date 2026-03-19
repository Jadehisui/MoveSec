import * as vscode from 'vscode';
import * as path from 'path';
import * as cp from 'child_process';
import * as http from 'http';
import * as fs from 'fs';

// ─── State ────────────────────────────────────────────────────────────────────
let pythonProcess: cp.ChildProcess | undefined;
let diagnosticCollection: vscode.DiagnosticCollection;
let statusBarItem: vscode.StatusBarItem;
let serverPort = 7890;
let lastAnalysisResult: AnalysisResult | null = null;
let extensionContext: vscode.ExtensionContext;

// ─── Types ────────────────────────────────────────────────────────────────────
interface Vulnerability {
    severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
    type: string;
    description: string;
    line: number | null;
    column: number | null;
    code_snippet: string;
    recommendation: string;
    cwe_id: string | null;
    source?: 'static' | 'ai';
    rule_id?: string;
}

interface LspError {
    message: string;
    severity: number;   // vscode.DiagnosticSeverity (0=Error,1=Warn,2=Info,3=Hint)
    line: number;       // 1-based
    code: string | number | undefined;
    source: string;
}

interface AnalysisResult {
    file_path: string;
    language: string;
    vulnerabilities: Vulnerability[];
    summary: string;
    detailed_analysis?: string;
    risk_score: number;
    statistics: {
        total: number;
        critical: number;
        high: number;
        medium: number;
        low: number;
        info: number;
    };
    lsp_errors?: LspError[];
}

// ─── Activation ───────────────────────────────────────────────────────────────
export async function activate(context: vscode.ExtensionContext) {
    extensionContext = context;
    console.log('MoveSec activated');

    diagnosticCollection = vscode.languages.createDiagnosticCollection('movesec');
    context.subscriptions.push(diagnosticCollection);

    statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
    statusBarItem.command = 'movesec.analyzeFile';
    statusBarItem.tooltip = 'MoveSec: Click to analyze current Move file';
    setStatus('idle');
    statusBarItem.show();
    context.subscriptions.push(statusBarItem);

    // Register commands
    context.subscriptions.push(
        vscode.commands.registerCommand('movesec.analyzeFile',      () => analyzeCurrentFile()),
        vscode.commands.registerCommand('movesec.analyzeWorkspace',  () => analyzeWorkspace()),
        vscode.commands.registerCommand('movesec.generateReport',    () => generateReport()),
        vscode.commands.registerCommand('movesec.setApiKey',         () => setApiKey()),
        vscode.commands.registerCommand('movesec.setupPython',       () => setupPython()),
        vscode.commands.registerCommand('movesec.startServer',       () => startServer()),
        vscode.commands.registerCommand('movesec.stopServer',        () => stopServer()),
        vscode.commands.registerCommand('movesec.manageSkills',      () => manageSkills()),
    );

    // Auto-analyze on save when enabled
    context.subscriptions.push(
        vscode.workspace.onDidSaveTextDocument(async (doc) => {
            const cfg = vscode.workspace.getConfiguration('movesec');
            if (cfg.get<boolean>('autoAnalyze') && doc.fileName.endsWith('.move')) {
                await analyzeDocument(doc);
            }
        })
    );

    // Auto-start server
    const apiKey = await context.secrets.get('movesec.claudeApiKey');
    if (apiKey) {
        startServer().catch(() => { /* surfaced via status bar */ });
    } else {
        vscode.window.showInformationMessage(
            'MoveSec: Set your Claude API key to get started.',
            'Set API Key'
        ).then(a => { if (a) vscode.commands.executeCommand('movesec.setApiKey'); });
    }
}

export function deactivate() {
    killServer();
    diagnosticCollection?.dispose();
    statusBarItem?.dispose();
}

// ─── Status bar helpers ───────────────────────────────────────────────────────
function setStatus(state: 'idle' | 'starting' | 'ready' | 'analyzing' | 'error' | 'stopped', extra = '') {
    const labels: Record<string, string> = {
        idle:      '$(shield) MoveSec',
        starting:  '$(sync~spin) MoveSec: Starting…',
        ready:     '$(shield) MoveSec: Ready',
        analyzing: '$(sync~spin) MoveSec: Analyzing…',
        error:     '$(warning) MoveSec: Error',
        stopped:   '$(shield) MoveSec: Stopped',
    };
    statusBarItem.text = extra ? `${labels[state]} — ${extra}` : labels[state];
}

// ─── Server lifecycle ─────────────────────────────────────────────────────────
async function startServer(): Promise<void> {
    if (pythonProcess) { return; }

    const cfg = vscode.workspace.getConfiguration('movesec');
    serverPort = cfg.get<number>('serverPort', 7890);
    const venvPython = path.join(extensionContext.extensionPath, '.venv', 'bin', 'python3');
    const pythonPath = cfg.get<string>('pythonPath') ||
        (fs.existsSync(venvPython) ? venvPython : 'python3');

    const apiKey = await extensionContext.secrets.get('movesec.claudeApiKey');
    if (!apiKey) {
        vscode.window.showWarningMessage(
            'MoveSec: No Claude API key configured.',
            'Set API Key'
        ).then(a => { if (a) vscode.commands.executeCommand('movesec.setApiKey'); });
        return;
    }

    const serverScript = path.join(extensionContext.extensionPath, 'python', 'server.py');
    if (!fs.existsSync(serverScript)) {
        vscode.window.showErrorMessage(`MoveSec: server.py not found at ${serverScript}`);
        return;
    }

    setStatus('starting');

    pythonProcess = cp.spawn(pythonPath, [serverScript, '--port', String(serverPort)], {
        env: { ...process.env, ANTHROPIC_API_KEY: apiKey },
    });

    pythonProcess.stdout?.on('data', (data: Buffer) => {
        const msg = data.toString();
        console.log('[MoveSec server]', msg);
        if (msg.includes('Running on')) { setStatus('ready'); }
    });

    pythonProcess.stderr?.on('data', (data: Buffer) => {
        console.error('[MoveSec server stderr]', data.toString());
    });

    pythonProcess.on('exit', (code) => {
        console.log(`[MoveSec server] exited with code ${code}`);
        pythonProcess = undefined;
        setStatus('stopped');
    });

    // Wait for server to be ready (max 15 s)
    await waitUntilReady(15_000);
}

function killServer() {
    if (pythonProcess) {
        pythonProcess.kill();
        pythonProcess = undefined;
    }
}

async function stopServer() {
    killServer();
    setStatus('stopped');
    vscode.window.showInformationMessage('MoveSec: Analysis server stopped.');
}

async function waitUntilReady(timeoutMs: number): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        try {
            await httpGet(`http://127.0.0.1:${serverPort}/health`, 1000);
            setStatus('ready');
            return;
        } catch {
            await sleep(500);
        }
    }
    setStatus('error');
    vscode.window.showErrorMessage('MoveSec: Analysis server failed to start.');
}

// ─── API key management ───────────────────────────────────────────────────────
async function setApiKey() {
    const key = await vscode.window.showInputBox({
        prompt:      'Enter your Anthropic Claude API key (stored securely in VS Code secret storage)',
        password:    true,
        placeHolder: 'sk-ant-…',
        validateInput(v) {
            if (!v?.startsWith('sk-ant-')) { return 'Key must start with sk-ant-'; }
            return null;
        },
    });

    if (!key) { return; }
    await extensionContext.secrets.store('movesec.claudeApiKey', key);
    vscode.window.showInformationMessage('MoveSec: API key saved securely.');
    // Restart server with new key
    killServer();
    startServer().catch(console.error);
}

// ─── Python setup ─────────────────────────────────────────────────────────────
async function setupPython() {
    const cfg = vscode.workspace.getConfiguration('movesec');
    const pythonPath = cfg.get<string>('pythonPath', 'python3');
    const requirementsPath = path.join(extensionContext.extensionPath, 'python', 'requirements.txt');

    await vscode.window.withProgress(
        { location: vscode.ProgressLocation.Notification, title: 'MoveSec: Installing Python dependencies…' },
        () => new Promise<void>((resolve, reject) => {
            const proc = cp.spawn(pythonPath, ['-m', 'pip', 'install', '-r', requirementsPath]);
            proc.on('exit', (code) => {
                if (code === 0) {
                    vscode.window.showInformationMessage('MoveSec: Python dependencies installed.');
                    resolve();
                } else {
                    vscode.window.showErrorMessage(`MoveSec: pip install failed (exit ${code}). Check the terminal output.`);
                    reject();
                }
            });
        })
    );
}

// ─── Analysis ─────────────────────────────────────────────────────────────────
async function analyzeCurrentFile() {
    const editor = vscode.window.activeTextEditor;
    if (!editor) {
        vscode.window.showWarningMessage('MoveSec: No active editor.');
        return;
    }
    if (!editor.document.fileName.endsWith('.move')) {
        vscode.window.showWarningMessage('MoveSec: Active file is not a .move file.');
        return;
    }
    await analyzeDocument(editor.document);
}

async function analyzeDocument(doc: vscode.TextDocument) {
    if (!pythonProcess) {
        await startServer();
        if (!pythonProcess) { return; }
    }

    const cfg = vscode.workspace.getConfiguration('movesec');
    const language = cfg.get<string>('language', 'auto');
    const model    = cfg.get<string>('claudeModel', 'claude-opus-4-5');

    // Collect move-analyzer LSP diagnostics for this file
    const lspErrors: LspError[] = vscode.languages.getDiagnostics(doc.uri)
        .filter(d => d.source === 'move-analyzer' || d.source === 'move' || d.source === 'move-lsp')
        .map(d => ({
            message:  d.message,
            severity: d.severity,
            line:     d.range.start.line + 1,
            code:     typeof d.code === 'object' ? d.code.value : d.code,
            source:   d.source ?? 'move-analyzer',
        }));

    if (lspErrors.length > 0) {
        console.log(`[MoveSec] Forwarding ${lspErrors.length} move-analyzer diagnostic(s) to Claude`);
    }

    setStatus('analyzing');

    try {
        const result = await httpPost<AnalysisResult>(
            `http://127.0.0.1:${serverPort}/analyze`,
            { file_path: doc.fileName, content: doc.getText(), language, model, lsp_errors: lspErrors },
            120_000
        );

        lastAnalysisResult = result;
        applyDiagnostics(doc.uri, result);

        const vulns = result.vulnerabilities?.length ?? 0;
        setStatus('ready', `${vulns} issue${vulns !== 1 ? 's' : ''} (risk ${result.risk_score}/10)`);

        if (vulns > 0) {
            const action = await vscode.window.showWarningMessage(
                `MoveSec found ${vulns} issue(s). Risk score: ${result.risk_score}/10`,
                'View Report', 'Dismiss'
            );
            if (action === 'View Report') { await generateReport(); }
        } else {
            vscode.window.showInformationMessage('MoveSec: No security issues found ✓');
        }
    } catch (err: unknown) {
        setStatus('error');
        const msg = err instanceof Error ? err.message : String(err);
        if (msg.includes('ECONNREFUSED')) {
            vscode.window.showErrorMessage('MoveSec: Server not reachable. Try restarting it.');
        } else {
            vscode.window.showErrorMessage(`MoveSec: Analysis failed — ${msg}`);
        }
    }
}

async function analyzeWorkspace() {
    const folders = vscode.workspace.workspaceFolders;
    if (!folders) {
        vscode.window.showWarningMessage('MoveSec: No workspace folder open.');
        return;
    }

    const moveFiles = await vscode.workspace.findFiles('**/*.move', '{**/node_modules/**,**/.git/**}');
    if (moveFiles.length === 0) {
        vscode.window.showInformationMessage('MoveSec: No .move files found in workspace.');
        return;
    }

    await vscode.window.withProgress(
        { location: vscode.ProgressLocation.Notification, title: 'MoveSec: Workspace audit', cancellable: true },
        async (progress, token) => {
            let done = 0;
            for (const uri of moveFiles) {
                if (token.isCancellationRequested) { break; }
                progress.report({
                    increment: 100 / moveFiles.length,
                    message: `${path.basename(uri.fsPath)} (${++done}/${moveFiles.length})`,
                });
                try {
                    const doc = await vscode.workspace.openTextDocument(uri);
                    await analyzeDocument(doc);
                } catch (e) {
                    console.error(`MoveSec: failed to analyze ${uri.fsPath}`, e);
                }
            }
            vscode.window.showInformationMessage(`MoveSec: Workspace audit complete — ${done} file(s) analyzed.`);
        }
    );
}

// ─── Diagnostics ─────────────────────────────────────────────────────────────
function applyDiagnostics(uri: vscode.Uri, result: AnalysisResult) {
    const severityMap: Record<string, vscode.DiagnosticSeverity> = {
        critical: vscode.DiagnosticSeverity.Error,
        high:     vscode.DiagnosticSeverity.Error,
        medium:   vscode.DiagnosticSeverity.Warning,
        low:      vscode.DiagnosticSeverity.Information,
        info:     vscode.DiagnosticSeverity.Hint,
    };

    const diagnostics: vscode.Diagnostic[] = (result.vulnerabilities ?? []).map((v) => {
        const line = Math.max(0, (v.line ?? 1) - 1);
        const col  = Math.max(0, (v.column ?? 1) - 1);
        const range = new vscode.Range(line, col, line, Number.MAX_SAFE_INTEGER);
        const sev = severityMap[v.severity?.toLowerCase() ?? 'info'] ?? vscode.DiagnosticSeverity.Information;
        const diag = new vscode.Diagnostic(
            range,
            `[${v.severity?.toUpperCase()}] ${v.type}: ${v.description}`,
            sev
        );
        diag.source = 'MoveSec';
        diag.code   = v.cwe_id ?? v.rule_id ?? v.type;
        return diag;
    });

    diagnosticCollection.set(uri, diagnostics);
}

// ─── Report generation ────────────────────────────────────────────────────────
async function generateReport() {
    if (!lastAnalysisResult) {
        vscode.window.showWarningMessage('MoveSec: No analysis results yet. Run analysis first.');
        return;
    }

    try {
        const data = await httpPost<{ html: string }>(
            `http://127.0.0.1:${serverPort}/report`,
            { results: lastAnalysisResult, format: 'html' },
            30_000
        );

        const panel = vscode.window.createWebviewPanel(
            'moveSecReport',
            'MoveSec Security Report',
            vscode.ViewColumn.Beside,
            { enableScripts: false }
        );
        panel.webview.html = data.html;

        const choice = await vscode.window.showInformationMessage(
            'MoveSec: Report ready. Save a copy?',
            'Save HTML', 'Save Markdown', 'No Thanks'
        );

        if (choice === 'Save HTML')     { await saveReport('html'); }
        if (choice === 'Save Markdown') { await saveReport('markdown'); }
    } catch (e: unknown) {
        vscode.window.showErrorMessage(`MoveSec: Report generation failed — ${e instanceof Error ? e.message : e}`);
    }
}

async function saveReport(format: 'html' | 'markdown') {
    if (!lastAnalysisResult) { return; }

    const ext = format === 'html' ? 'html' : 'md';
    const ts  = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
    const def = path.join(
        vscode.workspace.workspaceFolders?.[0]?.uri.fsPath ?? '',
        `movesec-report-${ts}.${ext}`
    );

    const uri = await vscode.window.showSaveDialog({
        defaultUri: vscode.Uri.file(def),
        filters: format === 'html'
            ? { 'HTML Report': ['html'] }
            : { 'Markdown Report': ['md'] },
    });

    if (!uri) { return; }

    try {
        const data = await httpPost<{ html?: string; markdown?: string }>(
            `http://127.0.0.1:${serverPort}/report`,
            { results: lastAnalysisResult, format },
            30_000
        );
        const content = format === 'html' ? data.html ?? '' : data.markdown ?? '';
        await vscode.workspace.fs.writeFile(uri, Buffer.from(content, 'utf-8'));
        vscode.window.showInformationMessage(`MoveSec: Report saved → ${uri.fsPath}`);
    } catch (e: unknown) {
        vscode.window.showErrorMessage(`MoveSec: Failed to save report — ${e instanceof Error ? e.message : e}`);
    }
}

// ─── HTTP helpers ─────────────────────────────────────────────────────────────
function httpGet(url: string, timeoutMs = 5000): Promise<string> {
    return new Promise((resolve, reject) => {
        const req = http.get(url, { timeout: timeoutMs }, (res) => {
            let body = '';
            res.on('data', (c) => { body += c; });
            res.on('end', () => resolve(body));
        });
        req.on('error', reject);
        req.on('timeout', () => { req.destroy(); reject(new Error('timeout')); });
    });
}

function httpPost<T>(url: string, payload: unknown, timeoutMs = 30000): Promise<T> {
    return new Promise((resolve, reject) => {
        const body    = JSON.stringify(payload);
        const parsed  = new URL(url);
        const options: http.RequestOptions = {
            hostname: parsed.hostname,
            port:     parseInt(parsed.port, 10),
            path:     parsed.pathname,
            method:   'POST',
            headers: {
                'Content-Type':   'application/json',
                'Content-Length': Buffer.byteLength(body),
            },
            timeout: timeoutMs,
        };

        const req = http.request(options, (res) => {
            let data = '';
            res.on('data', (c) => { data += c; });
            res.on('end', () => {
                try   { resolve(JSON.parse(data) as T); }
                catch { reject(new Error(`MoveSec server returned non-JSON: ${data.slice(0, 200)}`)); }
            });
        });

        req.on('error',   reject);
        req.on('timeout', () => { req.destroy(); reject(new Error('Request timed out')); });
        req.write(body);
        req.end();
    });
}

function sleep(ms: number): Promise<void> {
    return new Promise(r => setTimeout(r, ms));
}

// ─── Skills Manager webview ───────────────────────────────────────────────────
async function manageSkills() {
    const nonce = generateNonce();
    const panel = vscode.window.createWebviewPanel(
        'moveSecSkills',
        'MoveSec — Skills Manager',
        vscode.ViewColumn.One,
        { enableScripts: true }
    );
    panel.webview.html = getSkillsWebviewHtml(nonce);

    panel.webview.onDidReceiveMessage(async (msg: { command: string; name?: string; enabled?: boolean; skill?: unknown }) => {
        switch (msg.command) {
            case 'getSkills': {
                try {
                    const body = await httpGet(`http://127.0.0.1:${serverPort}/skills`, 5000);
                    const data = JSON.parse(body) as { skills: unknown[] };
                    panel.webview.postMessage({ command: 'skillsData', skills: data.skills });
                } catch {
                    panel.webview.postMessage({ command: 'serverDown' });
                }
                break;
            }
            case 'toggle': {
                try {
                    await httpPost(`http://127.0.0.1:${serverPort}/skills/toggle`,
                        { name: msg.name, enabled: msg.enabled }, 5000);
                    panel.webview.postMessage({ command: 'toggled', name: msg.name, enabled: msg.enabled });
                } catch {
                    panel.webview.postMessage({ command: 'error', message: 'Failed to toggle skill — is the server running?' });
                }
                break;
            }
            case 'save': {
                try {
                    await httpPost(`http://127.0.0.1:${serverPort}/skills/custom`, msg.skill, 5000);
                    panel.webview.postMessage({ command: 'saved' });
                } catch {
                    panel.webview.postMessage({ command: 'error', message: 'Failed to save skill — is the server running?' });
                }
                break;
            }
            case 'delete': {
                try {
                    await httpPost(`http://127.0.0.1:${serverPort}/skills/custom/delete`, { name: msg.name }, 5000);
                    panel.webview.postMessage({ command: 'deleted' });
                } catch {
                    panel.webview.postMessage({ command: 'error', message: 'Failed to delete skill.' });
                }
                break;
            }
        }
    });
}

function generateNonce(): string {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
    let nonce = '';
    for (let i = 0; i < 32; i++) { nonce += chars[Math.floor(Math.random() * chars.length)]; }
    return nonce;
}

function getSkillsWebviewHtml(nonce: string): string {
    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}';"/>
<title>MoveSec Skills Manager</title>
<style>
  :root{--bg:#0d1117;--surface:#161b22;--border:#30363d;--text:#c9d1d9;--muted:#8b949e;--blue:#58a6ff;--green:#2ea043;--red:#f85149}
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:var(--bg);color:var(--text);font-family:'Segoe UI',system-ui,sans-serif;padding:1.5rem;line-height:1.5}
  h1{color:#e6edf3;font-size:1.2rem}
  .subtitle{font-size:.8rem;color:var(--muted);margin-top:.2rem}
  .header{display:flex;align-items:flex-start;justify-content:space-between;margin-bottom:1.25rem;gap:1rem}
  .btn{padding:.45rem .9rem;border-radius:6px;border:1px solid var(--border);cursor:pointer;font-size:.84rem;background:var(--surface);color:var(--text)}
  .btn-primary{background:#1f6feb;border-color:#388bfd;color:#fff}.btn:hover{opacity:.85}
  .info-banner{background:rgba(88,166,255,.08);border:1px solid rgba(88,166,255,.2);border-radius:6px;padding:.75rem 1rem;margin-bottom:1.5rem;font-size:.82rem;color:var(--muted)}
  .info-banner strong{color:var(--blue)}
  .warn-banner{background:rgba(248,81,73,.08);border:1px solid rgba(248,81,73,.25);border-radius:6px;padding:.75rem 1rem;margin-bottom:1.5rem;font-size:.82rem;color:#f85149;display:none}
  .section-title{font-size:.7rem;text-transform:uppercase;letter-spacing:1px;color:var(--muted);margin-bottom:.75rem;padding-bottom:.4rem;border-bottom:1px solid var(--border)}
  .skill-card{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:1rem 1.25rem;margin-bottom:.75rem;display:flex;align-items:flex-start;gap:1rem}
  .skill-info{flex:1;min-width:0}
  .skill-name-row{display:flex;align-items:center;gap:.5rem;flex-wrap:wrap}
  .skill-name{font-weight:600;color:#e6edf3;font-size:.95rem}
  .skill-desc{font-size:.8rem;color:var(--muted);margin-top:.25rem}
  .skill-keywords{margin-top:.4rem;display:flex;flex-wrap:wrap;gap:.3rem}
  .kw-tag{font-size:.7rem;background:var(--bg);border:1px solid var(--border);border-radius:3px;padding:.1rem .4rem;color:var(--muted);font-family:monospace}
  .builtin-badge{font-size:.65rem;background:#1f2937;border:1px solid #374151;border-radius:3px;padding:.1rem .4rem;color:#6b7280;text-transform:uppercase;letter-spacing:.5px}
  .skill-actions{display:flex;align-items:center;gap:.5rem;flex-shrink:0}
  .icon-btn{background:none;border:none;cursor:pointer;font-size:.82rem;padding:.25rem .5rem;border-radius:4px;color:var(--muted)}
  .icon-btn.edit:hover{color:var(--blue);background:rgba(88,166,255,.1)}
  .icon-btn.del:hover{color:var(--red);background:rgba(248,81,73,.1)}
  .toggle{position:relative;display:inline-block;width:40px;height:22px;flex-shrink:0}
  .toggle input{opacity:0;width:0;height:0}
  .slider{position:absolute;cursor:pointer;inset:0;background:#30363d;border-radius:22px;transition:.2s}
  .slider:before{position:absolute;content:"";height:16px;width:16px;left:3px;bottom:3px;background:#fff;border-radius:50%;transition:.2s}
  input:checked+.slider{background:var(--green)}
  input:checked+.slider:before{transform:translateX(18px)}
  .empty-state{text-align:center;padding:2rem;color:var(--muted);font-size:.9rem;border:1px dashed var(--border);border-radius:8px}
  .overlay{display:none;position:fixed;inset:0;background:rgba(0,0,0,.75);z-index:100;overflow-y:auto;padding:2rem 1rem}
  .overlay.open{display:flex;align-items:flex-start;justify-content:center}
  .form-card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:1.75rem;width:100%;max-width:580px}
  .form-header{display:flex;align-items:center;justify-content:space-between;margin-bottom:1.5rem}
  .form-header h2{font-size:1.05rem;color:#e6edf3}
  .close-x{background:none;border:none;color:var(--muted);cursor:pointer;font-size:1.2rem;line-height:1}
  .form-group{margin-bottom:1rem}
  .form-group label{display:block;font-size:.82rem;color:var(--muted);margin-bottom:.35rem;font-weight:500}
  .req{color:var(--red)}
  .form-group input,.form-group textarea{width:100%;background:var(--bg);border:1px solid var(--border);border-radius:6px;padding:.6rem .8rem;color:var(--text);font-size:.88rem;outline:none;font-family:inherit;transition:border-color .15s}
  .form-group input:focus,.form-group textarea:focus{border-color:var(--blue)}
  .form-group textarea{min-height:110px;resize:vertical;line-height:1.5}
  .hint{font-size:.74rem;color:var(--muted);margin-top:.3rem}
  .mono-ta{font-family:'Cascadia Code','Fira Code',monospace;font-size:.78rem;min-height:80px}
  .form-actions{display:flex;gap:.75rem;justify-content:flex-end;margin-top:1.5rem}
  .toast{position:fixed;bottom:1.5rem;right:1.5rem;background:#161b22;border:1px solid #30363d;border-radius:8px;padding:.7rem 1.2rem;font-size:.84rem;opacity:0;transition:opacity .3s;z-index:200;pointer-events:none}
  .toast.show{opacity:1}.toast.success{border-color:#2ea043;color:#3fb950}.toast.error{border-color:var(--red);color:var(--red)}
</style>
</head>
<body>

<div class="header">
  <div>
    <h1>🛡️ MoveSec — Skills Manager</h1>
    <div class="subtitle">Toggle built-in audit skills &nbsp;·&nbsp; Create your own custom checks</div>
  </div>
  <button class="btn btn-primary" onclick="openForm()">+ Add Skill</button>
</div>

<div class="warn-banner" id="warn-banner">
  ⚠️ Analysis server is not running — start it via <strong>MoveSec: Start Analysis Server</strong> to manage skills.
</div>

<div class="info-banner">
  <strong>How skills work:</strong> When you analyze a Move file, skills whose trigger keywords
  appear in the source activate automatically. Each skill adds a focused Claude prompt and fast
  regex rules for its vulnerability domain. Toggle skills off to exclude them from all future analyses.
</div>

<div style="margin-bottom:2rem">
  <div class="section-title">Built-in Skills</div>
  <div id="builtin-list"><div class="empty-state">Loading…</div></div>
</div>

<div>
  <div class="section-title">Custom Skills</div>
  <div id="custom-list"><div class="empty-state">Loading…</div></div>
</div>

<!-- Add / Edit form overlay -->
<div class="overlay" id="overlay">
  <div class="form-card">
    <div class="form-header">
      <h2 id="form-title">Add Custom Skill</h2>
      <button class="close-x" onclick="closeForm()">✕</button>
    </div>
    <div class="form-group">
      <label>Skill Name <span class="req">*</span></label>
      <input id="f-name" type="text" placeholder="e.g. Cross-Chain Bridge Security" maxlength="60">
    </div>
    <div class="form-group">
      <label>Description</label>
      <input id="f-desc" type="text" placeholder="Brief description of what this skill audits" maxlength="140">
    </div>
    <div class="form-group">
      <label>Trigger Keywords <span class="req">*</span></label>
      <input id="f-keywords" type="text" placeholder="bridge, cross_chain, relay, validator">
      <div class="hint">Comma-separated. Skill activates if ANY keyword appears in the contract (case-insensitive).</div>
    </div>
    <div class="form-group">
      <label>Claude Audit Prompt <span class="req">*</span></label>
      <textarea id="f-prompt" placeholder="Describe what Claude should specifically check for.

Example:
- Verify all cross-chain message authenticity proofs
- Check for replay attack prevention (nonces / msg hashes)
- Ensure validator set changes require supermajority approval
- Cite official Sui docs when recommending fixes"></textarea>
      <div class="hint">Injected into Claude's system prompt when this skill activates. Be specific for best results.</div>
    </div>
    <div class="form-group">
      <label>Static Regex Rules <span style="color:var(--muted);font-weight:400">(optional JSON)</span></label>
      <textarea id="f-rules" class="mono-ta" placeholder='[{"id":"MY-001","severity":"high","pattern":"unsafe_fn\\(","message":"Unsafe call detected","recommendation":"Use safe equivalent"}]'></textarea>
      <div class="hint">Fast offline checks run before Claude — no API cost. Leave empty to use the prompt only.</div>
    </div>
    <div class="form-actions">
      <button class="btn" onclick="closeForm()">Cancel</button>
      <button class="btn btn-primary" onclick="saveSkill()">Save Skill</button>
    </div>
  </div>
</div>

<div class="toast" id="toast"></div>

<script nonce="${nonce}">
var vscode = acquireVsCodeApi();
var skillsData = [];
var editingName = null;

vscode.postMessage({ command: 'getSkills' });

window.addEventListener('message', function(e) {
  var msg = e.data;
  if (msg.command === 'skillsData') {
    skillsData = msg.skills || [];
    render();
  } else if (msg.command === 'saved') {
    vscode.postMessage({ command: 'getSkills' });
    closeForm();
    showToast('Skill saved!', 'success');
  } else if (msg.command === 'deleted') {
    vscode.postMessage({ command: 'getSkills' });
    showToast('Skill removed', 'success');
  } else if (msg.command === 'toggled') {
    var s = findSkill(msg.name);
    if (s) { s.enabled = msg.enabled; }
    showToast(msg.enabled ? 'Skill enabled' : 'Skill disabled', 'success');
  } else if (msg.command === 'serverDown') {
    document.getElementById('warn-banner').style.display = 'block';
    document.getElementById('builtin-list').innerHTML = '<div class="empty-state">Start the server to load skills.</div>';
    document.getElementById('custom-list').innerHTML = '';
  } else if (msg.command === 'error') {
    showToast(msg.message || 'Error', 'error');
  }
});

function findSkill(name) {
  for (var i = 0; i < skillsData.length; i++) { if (skillsData[i].name === name) return skillsData[i]; }
  return null;
}

function esc(s) {
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function skillCard(s) {
  var kwHtml = '';
  if (s.keywords && s.keywords.length) {
    for (var i = 0; i < s.keywords.length; i++) {
      kwHtml += '<span class="kw-tag">' + esc(s.keywords[i]) + '</span>';
    }
    kwHtml = '<div class="skill-keywords">' + kwHtml + '</div>';
  }
  var badge = s.is_custom ? '' : '<span class="builtin-badge">built-in</span>';
  var nj = JSON.stringify(s.name);
  var actions = s.is_custom
    ? '<button class="icon-btn edit" onclick="editSkill(' + nj + ')">&#9998; Edit</button>' +
      '<button class="icon-btn del" onclick="deleteSkill(' + nj + ')">&#128465; Delete</button>'
    : '';
  var chk = s.enabled ? 'checked' : '';
  return '<div class="skill-card">' +
    '<div class="skill-info">' +
      '<div class="skill-name-row"><span class="skill-name">' + esc(s.name) + '</span>' + badge + '</div>' +
      (s.description ? '<div class="skill-desc">' + esc(s.description) + '</div>' : '') +
      kwHtml +
    '</div>' +
    '<div class="skill-actions">' + actions +
      '<label class="toggle" title="' + (s.enabled ? 'Disable' : 'Enable') + ' skill">' +
        '<input type="checkbox" ' + chk + ' onchange="toggleSkill(' + nj + ',this.checked)">' +
        '<span class="slider"></span>' +
      '</label>' +
    '</div></div>';
}

function render() {
  var builtin = [], custom = [];
  for (var i = 0; i < skillsData.length; i++) {
    if (skillsData[i].is_custom) custom.push(skillsData[i]); else builtin.push(skillsData[i]);
  }
  document.getElementById('builtin-list').innerHTML =
    builtin.length ? builtin.map(skillCard).join('') : '<div class="empty-state">No built-in skills loaded.</div>';
  document.getElementById('custom-list').innerHTML =
    custom.length ? custom.map(skillCard).join('')
    : '<div class="empty-state">No custom skills yet. Click <strong>+ Add Skill</strong> to build your own domain check.</div>';
}

function openForm(prefill) {
  document.getElementById('overlay').classList.add('open');
  if (!prefill) {
    editingName = null;
    document.getElementById('form-title').textContent = 'Add Custom Skill';
    document.getElementById('f-name').value = '';
    document.getElementById('f-desc').value = '';
    document.getElementById('f-keywords').value = '';
    document.getElementById('f-prompt').value = '';
    document.getElementById('f-rules').value = '';
  }
}
function closeForm() { editingName = null; document.getElementById('overlay').classList.remove('open'); }

function editSkill(name) {
  var s = findSkill(name);
  if (!s) return;
  editingName = name;
  document.getElementById('form-title').textContent = 'Edit Skill';
  document.getElementById('f-name').value = s.name;
  document.getElementById('f-desc').value = s.description || '';
  document.getElementById('f-keywords').value = (s.keywords || []).join(', ');
  document.getElementById('f-prompt').value = s.prompt || '';
  document.getElementById('f-rules').value = (s.rules && s.rules.length) ? JSON.stringify(s.rules, null, 2) : '';
  openForm(true);
}

function deleteSkill(name) {
  if (!confirm('Delete "' + name + '"? This cannot be undone.')) return;
  vscode.postMessage({ command: 'delete', name: name });
}

function toggleSkill(name, enabled) {
  vscode.postMessage({ command: 'toggle', name: name, enabled: enabled });
}

function saveSkill() {
  var name   = document.getElementById('f-name').value.trim();
  var desc   = document.getElementById('f-desc').value.trim();
  var kws    = document.getElementById('f-keywords').value.split(',').map(function(k){ return k.trim(); }).filter(Boolean);
  var prompt = document.getElementById('f-prompt').value.trim();
  var rRaw   = document.getElementById('f-rules').value.trim();
  if (!name)       { showToast('Name is required', 'error'); return; }
  if (!kws.length) { showToast('At least one trigger keyword is required', 'error'); return; }
  if (!prompt)     { showToast('Claude prompt is required', 'error'); return; }
  var rules = [];
  if (rRaw) {
    try { rules = JSON.parse(rRaw); } catch(ex) { showToast('Invalid JSON in Static Rules', 'error'); return; }
    if (!Array.isArray(rules)) { showToast('Static Rules must be a JSON array', 'error'); return; }
  }
  vscode.postMessage({ command: 'save', skill: { name: name, description: desc, keywords: kws, prompt: prompt, rules: rules } });
}

function showToast(msg, type) {
  var t = document.getElementById('toast');
  t.textContent = msg;
  t.className = 'toast show' + (type ? ' ' + type : '');
  setTimeout(function() { t.className = 'toast'; }, 3000);
}
</script>
</body>
</html>`;
}
