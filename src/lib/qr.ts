import QRCode from 'qrcode';

export type QrErrorCorrectionLevel = 'M' | 'H';

export const QR_STRICT_DARK = '#000000' as const;
export const QR_STRICT_LIGHT = '#FFFFFF' as const;
export const QR_MIN_QUIET_ZONE_MODULES = 4 as const;

export interface QrRenderOptions {
  errorCorrectionLevel: QrErrorCorrectionLevel;
  width?: number;
  margin?: number;
}

function buildStrictQrOptions(options: QrRenderOptions) {
  const margin = Math.max(QR_MIN_QUIET_ZONE_MODULES, options.margin ?? QR_MIN_QUIET_ZONE_MODULES);

  return {
    errorCorrectionLevel: options.errorCorrectionLevel,
    margin,
    width: options.width ?? 260,
    color: {
      dark: QR_STRICT_DARK,
      light: QR_STRICT_LIGHT,
    },
  };
}

/**
 * Renders an ISO/IEC 18004 compliant QR code onto a <canvas> element.
 * Enforces pure #000000 foreground, pure #FFFFFF background, M/H error correction,
 * and at least 4 modules of white quiet zone.
 */
export async function renderQrToCanvas(
  canvas: HTMLCanvasElement,
  text: string,
  options: QrRenderOptions,
): Promise<void> {
  await QRCode.toCanvas(canvas, text, buildStrictQrOptions(options));
}

/**
 * Generates a high-resolution PNG Data URL with strict #000000 on #FFFFFF rendering.
 */
export async function generateQrPngDataUrl(
  text: string,
  options: QrRenderOptions,
): Promise<string> {
  return QRCode.toDataURL(text, {
    ...buildStrictQrOptions(options),
    type: 'image/png',
    width: options.width ?? 512,
  });
}
