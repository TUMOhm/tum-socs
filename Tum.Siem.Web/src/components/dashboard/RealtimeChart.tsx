// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useEffect, useRef, useState } from 'react';
import { translations, type Language } from '../../i18n/translations';
import { cssVar, useAppliedTheme, withAlpha } from '../../theme/applyTheme';

interface RealtimeChartProps {
  dataPoints: number[];
  lang?: Language;
}

export const RealtimeChart: React.FC<RealtimeChartProps> = ({ dataPoints, lang = 'th' }) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [containerWidth, setContainerWidth] = useState<number>(0);
  const t = translations[lang];

  const hasData = dataPoints.length > 0;
  const currentScore = hasData ? dataPoints[dataPoints.length - 1] : null;
  const isHighRisk = currentScore !== null && currentScore >= 70;
  const isMediumRisk = currentScore !== null && currentScore >= 40 && currentScore < 70;

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const updateWidth = () => {
      const nextWidth = Math.floor(el.getBoundingClientRect().width);
      if (nextWidth > 0) setContainerWidth(nextWidth);
    };

    updateWidth();

    if (typeof ResizeObserver !== 'undefined') {
      const observer = new ResizeObserver(() => updateWidth());
      observer.observe(el);
      return () => observer.disconnect();
    }

    window.addEventListener('resize', updateWidth);
    return () => window.removeEventListener('resize', updateWidth);
  }, []);

  const appliedTheme = useAppliedTheme();   // redraw with the new tokens when the theme changes

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas || containerWidth <= 0) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const dpr = window.devicePixelRatio || 1;
    const cssWidth = containerWidth;
    const cssHeight = 168;
    canvas.width = Math.floor(cssWidth * dpr);
    canvas.height = Math.floor(cssHeight * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    ctx.clearRect(0, 0, cssWidth, cssHeight);

    // Canvas cannot use var(): read the current theme's tokens (the effect re-runs when the theme changes).
    const critical = cssVar('--state-critical', '#f0685c');
    const accent = cssVar('--accent-dispatch', '#d99b26');
    const ink = cssVar('--ink-primary', '#edeae2');

    const padTop = 14;
    const padBottom = 18;
    const plotHeight = cssHeight - padTop - padBottom;

    // Horizontal reference lines (0, 50, 100)
    ctx.strokeStyle = withAlpha(ink, 0.1);
    ctx.lineWidth = 1;
    [0, 50, 100].forEach((val) => {
      const y = Math.round(padTop + plotHeight * (1 - val / 100)) + 0.5;
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(cssWidth, y);
      ctx.stroke();
    });

    // Critical threshold at 70
    const thresholdY = Math.round(padTop + plotHeight * (1 - 70 / 100)) + 0.5;
    ctx.beginPath();
    ctx.setLineDash([4, 4]);
    ctx.strokeStyle = withAlpha(critical, 0.55);
    ctx.moveTo(0, thresholdY);
    ctx.lineTo(cssWidth, thresholdY);
    ctx.stroke();
    ctx.setLineDash([]);

    ctx.fillStyle = critical;
    ctx.font = '10px JetBrains Mono, monospace';
    ctx.textAlign = 'right';
    ctx.fillText('Threshold 70', cssWidth - 4, thresholdY - 5);
    ctx.textAlign = 'left';

    if (dataPoints.length < 2) return;

    const step = cssWidth / (dataPoints.length - 1);
    const strokeHex = isHighRisk ? critical : accent;
    const fillTop = withAlpha(strokeHex, 0.16);

    const yFor = (v: number) =>
      padTop + plotHeight * (1 - Math.min(100, Math.max(0, v)) / 100);

    const gradient = ctx.createLinearGradient(0, padTop, 0, cssHeight - padBottom);
    gradient.addColorStop(0, fillTop);
    gradient.addColorStop(1, withAlpha(strokeHex, 0));

    ctx.beginPath();
    ctx.moveTo(0, cssHeight - padBottom);
    dataPoints.forEach((val, idx) => {
      ctx.lineTo(idx * step, yFor(val));
    });
    ctx.lineTo((dataPoints.length - 1) * step, cssHeight - padBottom);
    ctx.closePath();
    ctx.fillStyle = gradient;
    ctx.fill();

    ctx.beginPath();
    dataPoints.forEach((val, idx) => {
      const x = idx * step;
      const y = yFor(val);
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = strokeHex;
    ctx.lineWidth = 1.75;
    ctx.stroke();

    const lastIdx = dataPoints.length - 1;
    ctx.beginPath();
    ctx.arc(lastIdx * step, yFor(dataPoints[lastIdx]), 3, 0, Math.PI * 2);
    ctx.fillStyle = strokeHex;
    ctx.fill();
  }, [dataPoints, isHighRisk, containerWidth, appliedTheme]);

  return (
    <section aria-label={t.chartTitle} className="dispatch-surface overflow-hidden">
      <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
          {t.chartTitle}
        </h2>
        <div className="flex items-center gap-2 shrink-0">
          <span
            role="status"
            aria-live="polite"
            className={`stamp ${
              currentScore === null
                ? ''
                : isHighRisk
                ? 'stamp-critical'
                : isMediumRisk
                ? 'stamp-warning'
                : 'stamp-verified'
            }`}
          >
            {currentScore === null
              ? 'NO DATA'
              : isHighRisk
              ? 'CRITICAL'
              : isMediumRisk
              ? 'ELEVATED'
              : 'NOMINAL'}
          </span>
          <span className="font-tabular text-xs font-semibold text-[var(--ink-primary)]">
            {currentScore !== null ? `${currentScore.toFixed(0)}/100` : 'N/A'}
          </span>
        </div>
      </div>

      <div className="p-4">
        <div ref={containerRef} className="relative w-full h-[168px] overflow-hidden">
          <canvas
            ref={canvasRef}
            role="img"
            aria-label={
              hasData
                ? `${t.chartTitle}: ${currentScore?.toFixed(0)}/100`
                : lang === 'th'
                ? 'รอข้อมูลชุดแรกจากระบบ'
                : 'Awaiting first telemetry sample'
            }
            className="block w-full h-full"
          />
          {!hasData && (
            <div className="absolute inset-0 flex items-center justify-center text-xs text-[var(--ink-muted)] font-tabular text-center px-2">
              {lang === 'th' ? 'รอข้อมูลชุดแรกจากระบบ...' : 'Awaiting first telemetry sample...'}
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
