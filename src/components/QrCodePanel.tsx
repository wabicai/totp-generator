import { useEffect, useRef, useState } from 'react';
import { AlertCircle, Download, QrCode } from 'lucide-react';
import {
  generateQrPngDataUrl,
  QR_MIN_QUIET_ZONE_MODULES,
  QR_STRICT_DARK,
  QR_STRICT_LIGHT,
  renderQrToCanvas,
  type QrErrorCorrectionLevel,
} from '../lib/qr';

interface QrCodePanelProps {
  uri: string | null;
  issuer: string;
  account: string;
  errorMessage?: string;
}

export function QrCodePanel({ uri, issuer, account, errorMessage }: QrCodePanelProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [ecLevel, setEcLevel] = useState<QrErrorCorrectionLevel>('M');
  const [renderError, setRenderError] = useState<string | null>(null);
  const [downloading, setDownloading] = useState(false);

  useEffect(() => {
    let cancelled = false;

    if (!uri || !canvasRef.current) {
      setRenderError(null);
      return;
    }

    renderQrToCanvas(canvasRef.current, uri, {
      errorCorrectionLevel: ecLevel,
      width: 248,
      margin: QR_MIN_QUIET_ZONE_MODULES,
    })
      .then(() => {
        if (!cancelled) {
          setRenderError(null);
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setRenderError(err instanceof Error ? err.message : '二维码渲染失败');
        }
      });

    return () => {
      cancelled = true;
    };
  }, [uri, ecLevel]);

  const handleDownloadPng = async () => {
    if (!uri) return;
    setDownloading(true);
    try {
      const dataUrl = await generateQrPngDataUrl(uri, {
        errorCorrectionLevel: ecLevel,
        width: 512,
        margin: QR_MIN_QUIET_ZONE_MODULES,
      });
      const safeIssuer = issuer.trim().replace(/[^\w.-]+/g, '_') || 'totp';
      const safeAccount = account.trim().replace(/[^\w.-]+/g, '_') || 'account';
      const link = document.createElement('a');
      link.href = dataUrl;
      link.download = `2fa-${safeIssuer}-${safeAccount}.png`;
      link.click();
    } finally {
      setDownloading(false);
    }
  };

  return (
    <section className="panel" aria-label="Google Authenticator 扫码二维码">
      <div className="panel-header">
        <h2 className="panel-title">
          <QrCode size={17} strokeWidth={1.85} className="panel-title-icon" aria-hidden="true" />
          Google Authenticator 扫码
        </h2>
        <div className="segmented" role="group" aria-label="二维码纠错级别">
          <button
            type="button"
            className={`segmented-btn ${ecLevel === 'M' ? 'is-active' : ''}`}
            onClick={() => setEcLevel('M')}
            aria-pressed={ecLevel === 'M'}
          >
            纠错 M
          </button>
          <button
            type="button"
            className={`segmented-btn ${ecLevel === 'H' ? 'is-active' : ''}`}
            onClick={() => setEcLevel('H')}
            aria-pressed={ecLevel === 'H'}
          >
            纠错 H
          </button>
        </div>
      </div>

      <div className="qr-stage">
        {uri && !renderError ? (
          <canvas
            ref={canvasRef}
            className="qr-canvas"
            aria-label={`TOTP 2FA 二维码，发行方 ${issuer}，账号 ${account}`}
          />
        ) : (
          <div className="qr-empty-state" role="alert">
            <AlertCircle size={26} strokeWidth={1.75} color="#b91c1c" aria-hidden="true" />
            <p>{renderError ?? errorMessage ?? '请补全合法的 Issuer 与 Account 以生成二维码'}</p>
          </div>
        )}
      </div>

      <div className="qr-toolbar">
        <span className="field-hint">使用 Google OTP 扫描上方二维码</span>
        <button
          type="button"
          className="btn btn-secondary btn-sm"
          onClick={handleDownloadPng}
          disabled={!uri || Boolean(renderError) || downloading}
        >
          <Download size={14} strokeWidth={1.85} aria-hidden="true" />
          {downloading ? '导出中...' : '下载 PNG'}
        </button>
      </div>

      <div className="qr-spec-note">
        <span>ISO/IEC 18004</span>
        <span>前景 {QR_STRICT_DARK}</span>
        <span>背景 {QR_STRICT_LIGHT}</span>
        <span>静区 {QR_MIN_QUIET_ZONE_MODULES} 模块</span>
        <span>纠错级别 {ecLevel}</span>
      </div>
    </section>
  );
}
