import { useMemo, useState } from 'react';
import {
  AlertCircle,
  Check,
  CheckCircle2,
  Copy,
  KeyRound,
  Layers,
  Link2,
  ListPlus,
  RefreshCw,
  SlidersHorizontal,
} from 'lucide-react';
import {
  buildOtpAuthUri,
  generateBase32Secret,
  TOTP_ALGORITHM,
  TOTP_DIGITS,
  TOTP_PERIOD,
  validateOtpAuthParams,
  type SecretLength,
} from './lib/totp';
import type { BatchAccountItem } from './lib/batch';
import { QrCodePanel } from './components/QrCodePanel';
import { LiveTotpPanel } from './components/LiveTotpPanel';
import { BatchWorkspace } from './components/BatchWorkspace';

async function copyToClipboard(text: string): Promise<boolean> {
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fallback below
    }
  }

  try {
    const textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.style.position = 'fixed';
    textarea.style.opacity = '0';
    document.body.appendChild(textarea);
    textarea.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(textarea);
    return ok;
  } catch {
    return false;
  }
}

export function App() {
  const [activeMode, setActiveMode] = useState<'single' | 'batch'>(() => {
    const params = new URLSearchParams(window.location.search);
    return params.get('mode') === 'batch' ? 'batch' : 'single';
  });

  const [secretLength, setSecretLength] = useState<SecretLength>(32);
  const [secret, setSecret] = useState<string>(() => generateBase32Secret(32));
  const [issuer, setIssuer] = useState<string>('MyApp');
  const [account, setAccount] = useState<string>('user@example.com');
  const [copiedField, setCopiedField] = useState<'secret' | 'uri' | null>(null);
  const [addedFeedback, setAddedFeedback] = useState(false);

  const [batchItems, setBatchItems] = useState<BatchAccountItem[]>([]);

  const validation = useMemo(
    () => validateOtpAuthParams({ issuer, account, secret }),
    [issuer, account, secret],
  );

  const otpAuthUri = useMemo(() => {
    if (!validation.valid) return null;
    return buildOtpAuthUri({ issuer, account, secret });
  }, [issuer, account, secret, validation.valid]);

  const handleRegenerate = (nextLength: SecretLength = secretLength) => {
    setSecret(generateBase32Secret(nextLength));
    if (copiedField === 'secret' || copiedField === 'uri') {
      setCopiedField(null);
    }
  };

  const handleSwitchLength = (nextLength: SecretLength) => {
    if (nextLength === secretLength) return;
    setSecretLength(nextLength);
    handleRegenerate(nextLength);
  };

  const handleCopy = async (field: 'secret' | 'uri', value: string | null) => {
    if (!value) return;
    const ok = await copyToClipboard(value);
    if (ok) {
      setCopiedField(field);
      window.setTimeout(() => {
        setCopiedField((prev) => (prev === field ? null : prev));
      }, 1800);
    }
  };

  const handleAddCurrentToBatch = () => {
    if (!validation.valid) return;
    const id =
      typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
        ? crypto.randomUUID()
        : `${Date.now()}-${Math.random().toString(16).slice(2)}`;
    setBatchItems((prev) => [
      ...prev,
      { id, issuer: issuer.trim(), account: account.trim(), secret },
    ]);
    setAddedFeedback(true);
    window.setTimeout(() => setAddedFeedback(false), 1600);
  };

  const firstError = validation.issuerError ?? validation.accountError ?? validation.secretError;

  return (
    <div className="app-shell">
      <header className="app-header">
        <div className="app-title-group">
          <h1 className="app-title">TOTP 2FA 密钥与二维码生成器</h1>
          <p className="app-subtitle">
            <span>RFC 4648 Base32</span>
            <span className="spec-dot" aria-hidden="true">·</span>
            <span>RFC 6238 HMAC-SHA1</span>
            <span className="spec-dot" aria-hidden="true">·</span>
            <span>Google Authenticator 单条 / 批量兼容</span>
          </p>
        </div>

        <div className="header-actions">
          <div className="mode-tabs" role="tablist" aria-label="工作模式切换">
            <button
              type="button"
              role="tab"
              aria-selected={activeMode === 'single'}
              className={`mode-tab ${activeMode === 'single' ? 'is-active' : ''}`}
              onClick={() => setActiveMode('single')}
            >
              单个生成
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeMode === 'batch'}
              className={`mode-tab ${activeMode === 'batch' ? 'is-active' : ''}`}
              onClick={() => setActiveMode('batch')}
            >
              <Layers size={14} strokeWidth={1.85} aria-hidden="true" />
              批量生成与导出
              {batchItems.length > 0 && <span className="tab-badge">{batchItems.length}</span>}
            </button>
          </div>

          {activeMode === 'single' && (
            <div className="single-header-btns">
              <button
                type="button"
                className={`btn btn-secondary ${addedFeedback ? 'btn-copied' : ''}`}
                onClick={handleAddCurrentToBatch}
                disabled={!validation.valid}
              >
                {addedFeedback ? (
                  <>
                    <Check size={15} strokeWidth={2} aria-hidden="true" />
                    已加入批量
                  </>
                ) : (
                  <>
                    <ListPlus size={15} strokeWidth={1.85} aria-hidden="true" />
                    加入批量列表
                  </>
                )}
              </button>
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => handleRegenerate(secretLength)}
              >
                <RefreshCw size={15} strokeWidth={2} aria-hidden="true" />
                随机生成新密钥
              </button>
            </div>
          )}
        </div>
      </header>

      {activeMode === 'single' ? (
        <main className="workbench-grid">
          <div className="column-stack">
            {/* Issuer & Account Inputs */}
            <section className="panel" aria-label="发行方与账号配置">
              <div className="panel-header">
                <h2 className="panel-title">
                  <SlidersHorizontal
                    size={17}
                    strokeWidth={1.85}
                    className="panel-title-icon"
                    aria-hidden="true"
                  />
                  账户标识配置
                </h2>
              </div>

              <div className="form-grid">
                <div className="field">
                  <label htmlFor="issuer-input" className="field-label">
                    <span>Issuer（发行方）</span>
                    <span className="field-hint">必填，禁止冒号</span>
                  </label>
                  <input
                    id="issuer-input"
                    type="text"
                    className={`text-input ${validation.issuerError ? 'is-error' : ''}`}
                    value={issuer}
                    onChange={(e) => setIssuer(e.target.value)}
                    placeholder="例如：MyApp"
                    autoComplete="off"
                    spellCheck={false}
                  />
                  {validation.issuerError && (
                    <p className="field-error" role="alert">
                      <AlertCircle size={13} strokeWidth={2} aria-hidden="true" />
                      {validation.issuerError}
                    </p>
                  )}
                </div>

                <div className="field">
                  <label htmlFor="account-input" className="field-label">
                    <span>Account（用户账号）</span>
                    <span className="field-hint">必填，禁止冒号</span>
                  </label>
                  <input
                    id="account-input"
                    type="text"
                    className={`text-input ${validation.accountError ? 'is-error' : ''}`}
                    value={account}
                    onChange={(e) => setAccount(e.target.value)}
                    placeholder="例如：user@example.com"
                    autoComplete="off"
                    spellCheck={false}
                  />
                  {validation.accountError && (
                    <p className="field-error" role="alert">
                      <AlertCircle size={13} strokeWidth={2} aria-hidden="true" />
                      {validation.accountError}
                    </p>
                  )}
                </div>
              </div>

              <p className="form-note">
                输入内容变化时将自动进行标准 URL 编码，并保持路径与查询参数中的 Issuer 完全一致。
              </p>
            </section>

            {/* Base32 Secret Display */}
            <section className="panel" aria-label="Base32 Secret 密钥">
              <div className="panel-header">
                <h2 className="panel-title">
                  <KeyRound
                    size={17}
                    strokeWidth={1.85}
                    className="panel-title-icon"
                    aria-hidden="true"
                  />
                  Base32 Secret 密钥
                </h2>

                <div className="segmented" role="group" aria-label="密钥长度选择">
                  <button
                    type="button"
                    className={`segmented-btn ${secretLength === 16 ? 'is-active' : ''}`}
                    onClick={() => handleSwitchLength(16)}
                    aria-pressed={secretLength === 16}
                  >
                    16 位 (10B)
                  </button>
                  <button
                    type="button"
                    className={`segmented-btn ${secretLength === 32 ? 'is-active' : ''}`}
                    onClick={() => handleSwitchLength(32)}
                    aria-pressed={secretLength === 32}
                  >
                    32 位 (20B)
                  </button>
                </div>
              </div>

              <div className="mono-box">
                <code className="mono-value secret-value" data-testid="secret-output">
                  {secret}
                </code>
                <button
                  type="button"
                  className={`btn btn-secondary btn-sm ${copiedField === 'secret' ? 'btn-copied' : ''}`}
                  onClick={() => handleCopy('secret', secret)}
                >
                  {copiedField === 'secret' ? (
                    <>
                      <Check size={14} strokeWidth={2} aria-hidden="true" />
                      已复制
                    </>
                  ) : (
                    <>
                      <Copy size={14} strokeWidth={1.85} aria-hidden="true" />
                      复制密钥
                    </>
                  )}
                </button>
              </div>

              <div className="meta-strip">
                <span className="meta-item">
                  字符集 <strong>A-Z, 2-7</strong>
                </span>
                <span className="meta-item">
                  长度 <strong>{secret.length} 位</strong> ({secretLength === 16 ? '80' : '160'} bit)
                </span>
                <span className="meta-item">
                  随机源 <strong>crypto.getRandomValues</strong>
                </span>
                <span className="meta-item">
                  无空格 / 无填充符 <strong>=</strong>
                </span>
              </div>
            </section>

            {/* Full otpauth URI Display */}
            <section className="panel" aria-label="otpauth 协议 URI">
              <div className="panel-header">
                <h2 className="panel-title">
                  <Link2
                    size={17}
                    strokeWidth={1.85}
                    className="panel-title-icon"
                    aria-hidden="true"
                  />
                  otpauth:// 协议 URI
                </h2>

                <button
                  type="button"
                  className={`btn btn-secondary btn-sm ${copiedField === 'uri' ? 'btn-copied' : ''}`}
                  onClick={() => handleCopy('uri', otpAuthUri)}
                  disabled={!otpAuthUri}
                >
                  {copiedField === 'uri' ? (
                    <>
                      <Check size={14} strokeWidth={2} aria-hidden="true" />
                      已复制
                    </>
                  ) : (
                    <>
                      <Copy size={14} strokeWidth={1.85} aria-hidden="true" />
                      复制 URI
                    </>
                  )}
                </button>
              </div>

              <div className="mono-box">
                <code className="mono-value uri-value" data-testid="uri-output">
                  {otpAuthUri ?? '当前输入未通过校验，请修正 Issuer 或 Account 后自动生成 URI'}
                </code>
              </div>

              <div className="meta-strip">
                <span className="meta-item meta-kv">
                  algorithm=<strong>{TOTP_ALGORITHM}</strong>
                </span>
                <span className="meta-item meta-kv">
                  digits=<strong>{TOTP_DIGITS}</strong>
                </span>
                <span className="meta-item meta-kv">
                  period=<strong>{TOTP_PERIOD}</strong>
                </span>
                {validation.valid ? (
                  <span className="meta-item status-ok">
                    <CheckCircle2 size={13} strokeWidth={2} aria-hidden="true" />
                    路径与参数 Issuer 一致
                  </span>
                ) : (
                  <span className="meta-item status-err">
                    <AlertCircle size={13} strokeWidth={2} aria-hidden="true" />
                    {firstError}
                  </span>
                )}
              </div>
            </section>
          </div>

          <div className="column-stack">
            <QrCodePanel
              uri={otpAuthUri}
              issuer={issuer}
              account={account}
              errorMessage={firstError}
            />
            <LiveTotpPanel secret={secret} />
          </div>
        </main>
      ) : (
        <BatchWorkspace
          items={batchItems}
          onChangeItems={setBatchItems}
          onCopyText={copyToClipboard}
        />
      )}
    </div>
  );
}

export default App;
