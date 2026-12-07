import { useEffect, useMemo, useRef, useState, type ChangeEvent } from 'react';
import {
  AlertCircle,
  Check,
  ChevronLeft,
  ChevronRight,
  Copy,
  Download,
  FileCode2,
  FileSpreadsheet,
  FileText,
  Layers,
  ListPlus,
  Plus,
  QrCode,
  Trash2,
  Upload,
} from 'lucide-react';
import {
  buildCsvExport,
  buildJsonExport,
  buildUriListExport,
  generateBatchAccounts,
  parseBatchImportText,
  triggerFileDownload,
  type BatchAccountItem,
  type BatchParseError,
} from '../lib/batch';
import { buildMigrationChunks, generateBatchId } from '../lib/migration';
import {
  generateQrPngDataUrl,
  QR_MIN_QUIET_ZONE_MODULES,
  QR_STRICT_DARK,
  QR_STRICT_LIGHT,
  renderQrToCanvas,
  type QrErrorCorrectionLevel,
} from '../lib/qr';
import {
  buildOtpAuthUri,
  generateTotp,
  getTotpWindowInfo,
  TOTP_PERIOD,
  type SecretLength,
} from '../lib/totp';

interface BatchWorkspaceProps {
  items: BatchAccountItem[];
  onChangeItems: (next: BatchAccountItem[]) => void;
  onCopyText: (text: string) => Promise<boolean>;
}

function formatCode(code: string | undefined): string {
  if (!code || code.length !== 6) return '--- ---';
  return `${code.slice(0, 3)} ${code.slice(3)}`;
}

export function BatchWorkspace({ items, onChangeItems, onCopyText }: BatchWorkspaceProps) {
  // Input tab: generate by pattern vs paste/import
  const [inputMode, setInputMode] = useState<'generate' | 'paste'>('generate');

  // Pattern generator state
  const [issuer, setIssuer] = useState('MyApp');
  const [accountPattern, setAccountPattern] = useState('user@example.com');
  const [startNumber, setStartNumber] = useState(1);
  const [count, setCount] = useState(10);
  const [secretLength, setSecretLength] = useState<SecretLength>(32);
  const [genError, setGenError] = useState<string | null>(null);

  // Paste/import state
  const [pasteText, setPasteText] = useState('');
  const [defaultImportIssuer, setDefaultImportIssuer] = useState('MyApp');
  const [importErrors, setImportErrors] = useState<BatchParseError[]>([]);
  const [importSummary, setImportSummary] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // Migration QR state
  const [maxPerQr, setMaxPerQr] = useState<5 | 10>(10);
  const [ecLevel, setEcLevel] = useState<QrErrorCorrectionLevel>('M');
  const [pageIndex, setPageIndex] = useState(0);
  const [batchId, setBatchId] = useState(() => generateBatchId());
  const [qrRenderError, setQrRenderError] = useState<string | null>(null);
  const [downloadingAll, setDownloadingAll] = useState(false);
  const qrCanvasRef = useRef<HTMLCanvasElement | null>(null);

  // Copy feedback state
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Shared 30s live TOTP calculation for all rows in table
  const [windowInfo, setWindowInfo] = useState(() => getTotpWindowInfo());
  const [liveCodes, setLiveCodes] = useState<Record<string, string>>({});

  useEffect(() => {
    const tick = () => setWindowInfo(getTotpWindowInfo(Date.now(), TOTP_PERIOD));
    tick();
    const timer = window.setInterval(tick, 200);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    let cancelled = false;
    if (items.length === 0) {
      setLiveCodes({});
      return;
    }

    const baseMs = windowInfo.counter * TOTP_PERIOD * 1000;
    Promise.all(
      items.map(async (item) => {
        try {
          const code = await generateTotp(item.secret, baseMs);
          return [item.id, code] as const;
        } catch {
          return [item.id, '------'] as const;
        }
      }),
    ).then((entries) => {
      if (!cancelled) {
        setLiveCodes(Object.fromEntries(entries));
      }
    });

    return () => {
      cancelled = true;
    };
  }, [items, windowInfo.counter]);

  // Build Google Authenticator migration chunks whenever items or chunk size change
  const chunks = useMemo(
    () => buildMigrationChunks(items, maxPerQr, batchId),
    [items, maxPerQr, batchId],
  );

  // Keep pageIndex clamped when chunk count shrinks
  const safePageIndex = chunks.length > 0 ? Math.min(pageIndex, chunks.length - 1) : 0;
  const activeChunk = chunks[safePageIndex] ?? null;

  useEffect(() => {
    if (pageIndex !== safePageIndex) {
      setPageIndex(safePageIndex);
    }
  }, [pageIndex, safePageIndex]);

  // Render active migration QR code strictly with ISO/IEC 18004 pure black on white
  useEffect(() => {
    let cancelled = false;
    if (!activeChunk || !qrCanvasRef.current) {
      setQrRenderError(null);
      return;
    }

    renderQrToCanvas(qrCanvasRef.current, activeChunk.uri, {
      errorCorrectionLevel: ecLevel,
      width: 280,
      margin: QR_MIN_QUIET_ZONE_MODULES,
    })
      .then(() => {
        if (!cancelled) setQrRenderError(null);
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setQrRenderError(err instanceof Error ? err.message : '批量二维码渲染失败');
        }
      });

    return () => {
      cancelled = true;
    };
  }, [activeChunk, ecLevel]);

  const markCopied = async (key: string, text: string) => {
    const ok = await onCopyText(text);
    if (ok) {
      setCopiedKey(key);
      window.setTimeout(() => {
        setCopiedKey((prev) => (prev === key ? null : prev));
      }, 1800);
    }
  };

  const handleBatchGenerate = (replaceExisting: boolean) => {
    try {
      setGenError(null);
      const generated = generateBatchAccounts({
        issuer,
        accountPattern,
        startNumber,
        count,
        secretLength,
      });
      setBatchId(generateBatchId());
      onChangeItems(replaceExisting ? generated : [...items, ...generated]);
      if (replaceExisting) {
        setPageIndex(0);
      }
    } catch (err: unknown) {
      setGenError(err instanceof Error ? err.message : '批量生成失败');
    }
  };

  const handleParsePaste = (replaceExisting: boolean) => {
    const result = parseBatchImportText(pasteText, defaultImportIssuer, secretLength);
    setImportErrors(result.errors);
    if (result.items.length > 0) {
      setBatchId(generateBatchId());
      onChangeItems(replaceExisting ? result.items : [...items, ...result.items]);
      setImportSummary(`成功导入 ${result.items.length} 条账号${result.errors.length > 0 ? `，另有 ${result.errors.length} 行格式异常` : ''}`);
      if (result.errors.length === 0) {
        setPasteText('');
      }
      if (replaceExisting) {
        setPageIndex(0);
      }
    } else if (result.errors.length === 0) {
      setImportSummary('未检测到可导入内容，请先输入或粘贴账号列表');
    } else {
      setImportSummary(null);
    }
  };

  const handleFileUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setPasteText(text);
    setImportSummary(`已读取文件「${file.name}」，点击下方按钮导入列表`);
    setImportErrors([]);
    e.target.value = '';
  };

  const handleRemoveItem = (id: string) => {
    setBatchId(generateBatchId());
    onChangeItems(items.filter((item) => item.id !== id));
  };

  const handleClearAll = () => {
    setBatchId(generateBatchId());
    onChangeItems([]);
    setPageIndex(0);
  };

  const handleDownloadCurrentQr = async () => {
    if (!activeChunk) return;
    const dataUrl = await generateQrPngDataUrl(activeChunk.uri, {
      errorCorrectionLevel: ecLevel,
      width: 640,
      margin: QR_MIN_QUIET_ZONE_MODULES,
    });
    const link = document.createElement('a');
    link.href = dataUrl;
    link.download = `google-auth-batch-${activeChunk.index + 1}-of-${activeChunk.total}.png`;
    link.click();
  };

  const handleDownloadAllQrs = async () => {
    if (chunks.length === 0) return;
    setDownloadingAll(true);
    try {
      for (const chunk of chunks) {
        const dataUrl = await generateQrPngDataUrl(chunk.uri, {
          errorCorrectionLevel: ecLevel,
          width: 640,
          margin: QR_MIN_QUIET_ZONE_MODULES,
        });
        const link = document.createElement('a');
        link.href = dataUrl;
        link.download = `google-auth-batch-${chunk.index + 1}-of-${chunk.total}.png`;
        link.click();
        await new Promise((resolve) => window.setTimeout(resolve, 180));
      }
    } finally {
      setDownloadingAll(false);
    }
  };

  const handleExportCsv = () => {
    if (items.length === 0) return;
    const timestamp = new Date().toISOString().slice(0, 10);
    triggerFileDownload(
      `totp-2fa-batch-${items.length}-${timestamp}.csv`,
      buildCsvExport(items),
      'text/csv;charset=utf-8',
    );
  };

  const handleExportJson = () => {
    if (items.length === 0) return;
    const timestamp = new Date().toISOString().slice(0, 10);
    triggerFileDownload(
      `totp-2fa-batch-${items.length}-${timestamp}.json`,
      buildJsonExport(items, chunks),
      'application/json;charset=utf-8',
    );
  };

  const handleExportTxt = () => {
    if (items.length === 0) return;
    const timestamp = new Date().toISOString().slice(0, 10);
    triggerFileDownload(
      `totp-2fa-uris-${items.length}-${timestamp}.txt`,
      buildUriListExport(items),
      'text/plain;charset=utf-8',
    );
  };

  const isExpiring = windowInfo.remainingSeconds <= 5;

  return (
    <main className="workbench-grid batch-grid">
      <div className="column-stack">
        {/* Batch Create / Import Panel */}
        <section className="panel" aria-label="批量生成或导入账号">
          <div className="panel-header">
            <h2 className="panel-title">
              <ListPlus
                size={17}
                strokeWidth={1.85}
                className="panel-title-icon"
                aria-hidden="true"
              />
              批量添加账号
            </h2>

            <div className="segmented" role="tablist" aria-label="添加方式">
              <button
                type="button"
                role="tab"
                aria-selected={inputMode === 'generate'}
                className={`segmented-btn ${inputMode === 'generate' ? 'is-active' : ''}`}
                onClick={() => setInputMode('generate')}
              >
                按规则批量生成
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={inputMode === 'paste'}
                className={`segmented-btn ${inputMode === 'paste' ? 'is-active' : ''}`}
                onClick={() => setInputMode('paste')}
              >
                批量粘贴 / 导入
              </button>
            </div>
          </div>

          {inputMode === 'generate' ? (
            <div className="batch-form-body">
              <div className="form-grid">
                <div className="field">
                  <label htmlFor="batch-issuer" className="field-label">
                    <span>统一 Issuer（发行方）</span>
                    <span className="field-hint">禁止冒号</span>
                  </label>
                  <input
                    id="batch-issuer"
                    type="text"
                    className="text-input"
                    value={issuer}
                    onChange={(e) => setIssuer(e.target.value)}
                    placeholder="例如：MyApp"
                    spellCheck={false}
                  />
                </div>

                <div className="field">
                  <label htmlFor="batch-pattern" className="field-label">
                    <span>账号命名模板</span>
                    <span className="field-hint">自动编号或用 {'{n}'}</span>
                  </label>
                  <input
                    id="batch-pattern"
                    type="text"
                    className="text-input"
                    value={accountPattern}
                    onChange={(e) => setAccountPattern(e.target.value)}
                    placeholder="user@example.com 或 dev-{n}"
                    spellCheck={false}
                  />
                </div>
              </div>

              <div className="batch-controls-row">
                <div className="field field-compact">
                  <label htmlFor="batch-count" className="field-label">
                    <span>生成数量</span>
                  </label>
                  <div className="count-picker">
                    <input
                      id="batch-count"
                      type="number"
                      min={1}
                      max={200}
                      className="text-input number-input"
                      value={count}
                      onChange={(e) =>
                        setCount(Math.max(1, Math.min(200, Number(e.target.value) || 1)))
                      }
                    />
                    <div className="quick-counts" role="group" aria-label="快捷数量">
                      {[5, 10, 20, 50].map((preset) => (
                        <button
                          key={preset}
                          type="button"
                          className={`quick-chip ${count === preset ? 'is-active' : ''}`}
                          onClick={() => setCount(preset)}
                        >
                          {preset}
                        </button>
                      ))}
                    </div>
                  </div>
                </div>

                <div className="field field-compact">
                  <label htmlFor="batch-start" className="field-label">
                    <span>起始编号</span>
                  </label>
                  <input
                    id="batch-start"
                    type="number"
                    min={0}
                    max={9999}
                    className="text-input number-input"
                    value={startNumber}
                    onChange={(e) => setStartNumber(Math.max(0, Number(e.target.value) || 0))}
                  />
                </div>

                <div className="field field-compact">
                  <span className="field-label">密钥长度</span>
                  <div className="segmented" role="group" aria-label="批量密钥长度">
                    <button
                      type="button"
                      className={`segmented-btn ${secretLength === 16 ? 'is-active' : ''}`}
                      onClick={() => setSecretLength(16)}
                    >
                      16 位
                    </button>
                    <button
                      type="button"
                      className={`segmented-btn ${secretLength === 32 ? 'is-active' : ''}`}
                      onClick={() => setSecretLength(32)}
                    >
                      32 位
                    </button>
                  </div>
                </div>
              </div>

              {genError && (
                <p className="field-error" role="alert">
                  <AlertCircle size={13} strokeWidth={2} aria-hidden="true" />
                  {genError}
                </p>
              )}

              <div className="batch-action-bar">
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => handleBatchGenerate(false)}
                >
                  <Plus size={15} strokeWidth={2} aria-hidden="true" />
                  追加生成 {count} 条密钥
                </button>
                {items.length > 0 && (
                  <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={() => handleBatchGenerate(true)}
                  >
                    清空并重新生成
                  </button>
                )}
              </div>
            </div>
          ) : (
            <div className="batch-form-body">
              <div className="paste-top-row">
                <div className="field" style={{ flex: 1 }}>
                  <label htmlFor="default-import-issuer" className="field-label">
                    <span>默认 Issuer（仅当粘贴行未指定发行方时使用）</span>
                  </label>
                  <input
                    id="default-import-issuer"
                    type="text"
                    className="text-input"
                    value={defaultImportIssuer}
                    onChange={(e) => setDefaultImportIssuer(e.target.value)}
                    placeholder="MyApp"
                    spellCheck={false}
                  />
                </div>
                <div className="field field-compact">
                  <span className="field-label">上传文件</span>
                  <input
                    ref={fileInputRef}
                    type="file"
                    accept=".txt,.csv,text/plain,text/csv"
                    style={{ display: 'none' }}
                    onChange={handleFileUpload}
                  />
                  <button
                    type="button"
                    className="btn btn-secondary"
                    style={{ height: 38 }}
                    onClick={() => fileInputRef.current?.click()}
                  >
                    <Upload size={14} strokeWidth={1.85} aria-hidden="true" />
                    选择 CSV / TXT
                  </button>
                </div>
              </div>

              <div className="field">
                <label htmlFor="batch-paste-textarea" className="field-label">
                  <span>每行一条，支持账号 / CSV / otpauth:// / otpauth-migration://</span>
                </label>
                <textarea
                  id="batch-paste-textarea"
                  className="text-area"
                  rows={5}
                  value={pasteText}
                  onChange={(e) => setPasteText(e.target.value)}
                  placeholder={[
                    'alice@example.com',
                    'GitHub,octocat@github.com',
                    'AWS,admin@aws.com,JBSWY3DPEHPK3PXP',
                    'otpauth://totp/MyApp:bob%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=MyApp&algorithm=SHA1&digits=6&period=30',
                  ].join('\n')}
                  spellCheck={false}
                />
              </div>

              {importSummary && (
                <p className="import-summary" role="status">
                  {importSummary}
                </p>
              )}

              {importErrors.length > 0 && (
                <div className="import-errors" role="alert">
                  {importErrors.slice(0, 5).map((err) => (
                    <p key={err.line} className="field-error">
                      <AlertCircle size={13} strokeWidth={2} aria-hidden="true" />
                      第 {err.line} 行：{err.reason}
                    </p>
                  ))}
                  {importErrors.length > 5 && (
                    <p className="field-hint">还有 {importErrors.length - 5} 行错误未展开</p>
                  )}
                </div>
              )}

              <div className="batch-action-bar">
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => handleParsePaste(false)}
                  disabled={!pasteText.trim()}
                >
                  <Plus size={15} strokeWidth={2} aria-hidden="true" />
                  解析并追加到列表
                </button>
                {items.length > 0 && (
                  <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={() => handleParsePaste(true)}
                    disabled={!pasteText.trim()}
                  >
                    替换当前列表
                  </button>
                )}
              </div>
            </div>
          )}
        </section>

        {/* Batch Account Table */}
        <section className="panel" aria-label="批量账号明细与实时验证码">
          <div className="panel-header">
            <h2 className="panel-title">
              <Layers
                size={17}
                strokeWidth={1.85}
                className="panel-title-icon"
                aria-hidden="true"
              />
              批量账号列表（{items.length} 条）
            </h2>

            <div className="table-header-actions">
              {items.length > 0 && (
                <>
                  <span className={`live-pill ${isExpiring ? 'is-expiring' : ''}`}>
                    实时码剩余 {windowInfo.remainingSeconds}s
                  </span>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={handleClearAll}
                  >
                    <Trash2 size={13} strokeWidth={1.85} aria-hidden="true" />
                    清空
                  </button>
                </>
              )}
            </div>
          </div>

          {items.length === 0 ? (
            <div className="table-empty-state">
              <p>列表暂无账号。请在上方批量生成新密钥，或粘贴已有账号 / otpauth:// 链接。</p>
            </div>
          ) : (
            <div className="table-scroll">
              <table className="batch-table">
                <thead>
                  <tr>
                    <th style={{ width: 38 }}>#</th>
                    <th>Issuer / Account</th>
                    <th>Base32 Secret</th>
                    <th style={{ width: 98 }}>实时码</th>
                    <th style={{ width: 72, textAlign: 'right' }}>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((item, idx) => {
                    const uri = buildOtpAuthUri(item);
                    const isCopied = copiedKey === `row-${item.id}`;
                    return (
                      <tr key={item.id}>
                        <td className="col-index">{idx + 1}</td>
                        <td>
                          <div className="cell-issuer">{item.issuer}</div>
                          <div className="cell-account">{item.account}</div>
                        </td>
                        <td className="col-secret">
                          <code>{item.secret}</code>
                        </td>
                        <td className="col-otp">{formatCode(liveCodes[item.id])}</td>
                        <td className="col-actions">
                          <button
                            type="button"
                            className={`icon-btn ${isCopied ? 'is-copied' : ''}`}
                            title="复制单条 otpauth:// URI"
                            aria-label={`复制 ${item.account} 的 URI`}
                            onClick={() => markCopied(`row-${item.id}`, uri)}
                          >
                            {isCopied ? <Check size={14} /> : <Copy size={14} />}
                          </button>
                          <button
                            type="button"
                            className="icon-btn is-danger"
                            title="删除此条"
                            aria-label={`删除 ${item.account}`}
                            onClick={() => handleRemoveItem(item.id)}
                          >
                            <Trash2 size={14} />
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>

      {/* Right Column: Google Authenticator Batch Migration QR + File Exports */}
      <div className="column-stack">
        <section className="panel" aria-label="Google Authenticator 批量导入二维码">
          <div className="panel-header">
            <h2 className="panel-title">
              <QrCode
                size={17}
                strokeWidth={1.85}
                className="panel-title-icon"
                aria-hidden="true"
              />
              Google OTP 批量导入码
            </h2>

            <div className="qr-controls-inline">
              <div className="segmented" role="group" aria-label="每张二维码包含账号数">
                <button
                  type="button"
                  className={`segmented-btn ${maxPerQr === 5 ? 'is-active' : ''}`}
                  onClick={() => setMaxPerQr(5)}
                >
                  5 条/码
                </button>
                <button
                  type="button"
                  className={`segmented-btn ${maxPerQr === 10 ? 'is-active' : ''}`}
                  onClick={() => setMaxPerQr(10)}
                >
                  10 条/码
                </button>
              </div>
              <div className="segmented" role="group" aria-label="纠错级别">
                <button
                  type="button"
                  className={`segmented-btn ${ecLevel === 'M' ? 'is-active' : ''}`}
                  onClick={() => setEcLevel('M')}
                >
                  M
                </button>
                <button
                  type="button"
                  className={`segmented-btn ${ecLevel === 'H' ? 'is-active' : ''}`}
                  onClick={() => setEcLevel('H')}
                >
                  H
                </button>
              </div>
            </div>
          </div>

          <div className="qr-stage qr-stage-batch">
            {activeChunk && !qrRenderError ? (
              <canvas
                ref={qrCanvasRef}
                className="qr-canvas qr-canvas-batch"
                aria-label={`Google Authenticator 批量导入二维码第 ${activeChunk.index + 1} 张，共 ${activeChunk.total} 张`}
              />
            ) : (
              <div className="qr-empty-state">
                <QrCode size={28} strokeWidth={1.6} color="#94a3b8" aria-hidden="true" />
                <p>
                  {qrRenderError ??
                    '添加账号后，将自动生成 Google Authenticator 原生批量导入二维码（支持自动分页）'}
                </p>
              </div>
            )}
          </div>

          {activeChunk && (
            <>
              {chunks.length > 1 ? (
                <div className="qr-pager">
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    disabled={safePageIndex === 0}
                    onClick={() => setPageIndex((p) => Math.max(0, p - 1))}
                  >
                    <ChevronLeft size={14} aria-hidden="true" />
                    上一张
                  </button>
                  <span className="qr-pager-info">
                    第 <strong>{activeChunk.index + 1}</strong> / {activeChunk.total} 张 · 包含第{' '}
                    {activeChunk.startItem}–{activeChunk.endItem} 条
                  </span>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    disabled={safePageIndex >= chunks.length - 1}
                    onClick={() => setPageIndex((p) => Math.min(chunks.length - 1, p + 1))}
                  >
                    下一张
                    <ChevronRight size={14} aria-hidden="true" />
                  </button>
                </div>
              ) : (
                <div className="qr-single-summary">
                  单张二维码包含全部 <strong>{activeChunk.items.length}</strong> 条账号（一次扫码即可全部导入）
                </div>
              )}

              <p className="migration-guide">
                手机端操作：打开 Google Authenticator → 左上角菜单「转移账号」→「导入账号」→
                {chunks.length > 1
                  ? ` 依次扫描这 ${chunks.length} 张二维码即可一次性导入全部 ${items.length} 个账号。`
                  : ' 扫描上方二维码即可一次性导入全部账号。'}
              </p>

              <div className="qr-toolbar">
                <button
                  type="button"
                  className={`btn btn-secondary btn-sm ${copiedKey === 'migration-uri' ? 'btn-copied' : ''}`}
                  onClick={() => markCopied('migration-uri', activeChunk.uri)}
                >
                  {copiedKey === 'migration-uri' ? (
                    <>
                      <Check size={14} strokeWidth={2} aria-hidden="true" />
                      已复制 URI
                    </>
                  ) : (
                    <>
                      <Copy size={14} strokeWidth={1.85} aria-hidden="true" />
                      复制 Migration URI
                    </>
                  )}
                </button>

                <div className="qr-download-group">
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={handleDownloadCurrentQr}
                  >
                    <Download size={14} strokeWidth={1.85} aria-hidden="true" />
                    下载当前 PNG
                  </button>
                  {chunks.length > 1 && (
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      onClick={handleDownloadAllQrs}
                      disabled={downloadingAll}
                    >
                      <Download size={14} strokeWidth={1.85} aria-hidden="true" />
                      {downloadingAll ? '导出中...' : `下载全部 ${chunks.length} 张`}
                    </button>
                  )}
                </div>
              </div>
            </>
          )}

          <div className="qr-spec-note">
            <span>协议 otpauth-migration://offline</span>
            <span>前景 {QR_STRICT_DARK}</span>
            <span>背景 {QR_STRICT_LIGHT}</span>
            <span>静区 {QR_MIN_QUIET_ZONE_MODULES} 模块</span>
          </div>
        </section>

        {/* File Export Panel */}
        <section className="panel" aria-label="批量文件导出">
          <div className="panel-header">
            <h2 className="panel-title">
              <Download
                size={17}
                strokeWidth={1.85}
                className="panel-title-icon"
                aria-hidden="true"
              />
              批量文件导出
            </h2>
            <span className="field-hint">兼容 Excel / Aegis / 2FAS / 后端落库</span>
          </div>

          <div className="export-grid">
            <button
              type="button"
              className="btn btn-secondary export-btn"
              disabled={items.length === 0}
              onClick={handleExportCsv}
            >
              <FileSpreadsheet size={15} strokeWidth={1.85} aria-hidden="true" />
              导出 CSV 表格
            </button>

            <button
              type="button"
              className="btn btn-secondary export-btn"
              disabled={items.length === 0}
              onClick={handleExportJson}
            >
              <FileCode2 size={15} strokeWidth={1.85} aria-hidden="true" />
              导出 JSON 数据
            </button>

            <button
              type="button"
              className="btn btn-secondary export-btn"
              disabled={items.length === 0}
              onClick={handleExportTxt}
            >
              <FileText size={15} strokeWidth={1.85} aria-hidden="true" />
              导出 TXT (URI 列表)
            </button>

            <button
              type="button"
              className={`btn btn-secondary export-btn ${copiedKey === 'all-uris' ? 'btn-copied' : ''}`}
              disabled={items.length === 0}
              onClick={() => markCopied('all-uris', buildUriListExport(items).trim())}
            >
              {copiedKey === 'all-uris' ? (
                <>
                  <Check size={15} strokeWidth={2} aria-hidden="true" />
                  已复制全部 URI
                </>
              ) : (
                <>
                  <Copy size={15} strokeWidth={1.85} aria-hidden="true" />
                  复制全部 URI
                </>
              )}
            </button>
          </div>
        </section>
      </div>
    </main>
  );
}
