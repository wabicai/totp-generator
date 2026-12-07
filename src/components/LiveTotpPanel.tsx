import { useEffect, useState } from 'react';
import { Check, CheckCircle2, Copy, ShieldCheck, XCircle, Clock } from 'lucide-react';
import { generateTotp, getTotpWindowInfo, TOTP_PERIOD } from '../lib/totp';

interface LiveTotpPanelProps {
  secret: string;
}

function formatCodeDisplay(code: string): string {
  if (code.length !== 6) return code;
  return `${code.slice(0, 3)} ${code.slice(3)}`;
}

export function LiveTotpPanel({ secret }: LiveTotpPanelProps) {
  const [windowInfo, setWindowInfo] = useState(() => getTotpWindowInfo());
  const [code, setCode] = useState<string>('------');
  const [adjacentCodes, setAdjacentCodes] = useState<{ prev: string; next: string }>({
    prev: '',
    next: '',
  });
  const [copied, setCopied] = useState(false);
  const [verifyInput, setVerifyInput] = useState('');

  // High-frequency tick (120ms) so 30s epoch rollover happens immediately without 1s lag
  useEffect(() => {
    const updateTick = () => {
      setWindowInfo(getTotpWindowInfo(Date.now(), TOTP_PERIOD));
    };

    updateTick();
    const timer = window.setInterval(updateTick, 120);
    return () => window.clearInterval(timer);
  }, []);

  // Recompute TOTP whenever secret or 30-second counter changes
  useEffect(() => {
    let cancelled = false;
    const baseMs = windowInfo.counter * TOTP_PERIOD * 1000;

    Promise.all([
      generateTotp(secret, baseMs),
      generateTotp(secret, baseMs - TOTP_PERIOD * 1000),
      generateTotp(secret, baseMs + TOTP_PERIOD * 1000),
    ])
      .then(([current, prev, next]) => {
        if (!cancelled) {
          setCode(current);
          setAdjacentCodes({ prev, next });
        }
      })
      .catch(() => {
        if (!cancelled) {
          setCode('------');
          setAdjacentCodes({ prev: '', next: '' });
        }
      });

    return () => {
      cancelled = true;
    };
  }, [secret, windowInfo.counter]);

  const handleCopyCode = async () => {
    if (!/^\d{6}$/.test(code)) return;
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Fallback ignored if clipboard blocked
    }
  };

  const isExpiring = windowInfo.remainingSeconds <= 5;
  const normalizedVerify = verifyInput.replace(/\D/g, '').slice(0, 6);

  let verifyStatus: 'idle' | 'match' | 'drift' | 'mismatch' = 'idle';
  if (normalizedVerify.length === 6 && /^\d{6}$/.test(code)) {
    if (normalizedVerify === code) {
      verifyStatus = 'match';
    } else if (
      normalizedVerify === adjacentCodes.prev ||
      normalizedVerify === adjacentCodes.next
    ) {
      verifyStatus = 'drift';
    } else {
      verifyStatus = 'mismatch';
    }
  }

  return (
    <section className="panel" aria-label="实时 6 位 TOTP 验证码预览">
      <div className="panel-header">
        <h2 className="panel-title">
          <ShieldCheck size={17} strokeWidth={1.85} className="panel-title-icon" aria-hidden="true" />
          实时 6 位验证码预览
        </h2>
        <button
          type="button"
          className={`btn btn-secondary btn-sm ${copied ? 'btn-copied' : ''}`}
          onClick={handleCopyCode}
          aria-label="复制当前 6 位验证码"
        >
          {copied ? (
            <>
              <Check size={14} strokeWidth={2} aria-hidden="true" />
              已复制
            </>
          ) : (
            <>
              <Copy size={14} strokeWidth={1.85} aria-hidden="true" />
              复制验证码
            </>
          )}
        </button>
      </div>

      <div className="totp-display-row">
        <button
          type="button"
          className="totp-code-btn"
          onClick={handleCopyCode}
          title="点击复制 6 位验证码"
        >
          <span className="totp-digits" aria-live="polite">
            {formatCodeDisplay(code)}
          </span>
        </button>

        <div className="totp-countdown-block">
          <span className={`totp-seconds ${isExpiring ? 'is-expiring' : ''}`}>
            {windowInfo.remainingSeconds}s
          </span>
          <span className="totp-period-label">30 秒周期刷新</span>
        </div>
      </div>

      <div
        className="progress-track"
        role="progressbar"
        aria-label="当前验证码剩余有效时间"
        aria-valuemin={0}
        aria-valuemax={TOTP_PERIOD}
        aria-valuenow={windowInfo.remainingSeconds}
      >
        <div
          className={`progress-fill ${isExpiring ? 'is-expiring' : ''}`}
          style={{ width: `${Math.max(0, Math.min(100, windowInfo.progress * 100))}%` }}
        />
      </div>

      <div className="verify-section">
        <label htmlFor="verify-totp-input" className="field-label">
          <span>扫码结果核对</span>
          <span className="field-hint">输入手机端 6 位数字比对</span>
        </label>
        <div className="verify-row">
          <input
            id="verify-totp-input"
            type="text"
            inputMode="numeric"
            autoComplete="one-time-code"
            placeholder="000000"
            maxLength={6}
            className="text-input verify-input"
            value={normalizedVerify}
            onChange={(e) => setVerifyInput(e.target.value.replace(/\D/g, '').slice(0, 6))}
          />

          {verifyStatus === 'match' && (
            <span className="verify-result is-match" role="status">
              <CheckCircle2 size={14} strokeWidth={2} aria-hidden="true" />
              完全一致
            </span>
          )}

          {verifyStatus === 'drift' && (
            <span className="verify-result is-drift" role="status">
              <Clock size={14} strokeWidth={2} aria-hidden="true" />
              相邻周期匹配（存在轻微时钟偏差）
            </span>
          )}

          {verifyStatus === 'mismatch' && (
            <span className="verify-result is-mismatch" role="status">
              <XCircle size={14} strokeWidth={2} aria-hidden="true" />
              验证码不匹配
            </span>
          )}
        </div>
      </div>
    </section>
  );
}
