import { useState } from "react";

import type { UsageBucket, UsageResponse } from "../../../types";

const CHART_COLORS = ["#087f7b", "#1f5fbf", "#a36100", "#7a3db8", "#b42318", "#157347"];

type HoveredChartValue = {
  bucket: string;
  label: string;
  value: number;
  x: number;
  y: number;
};

function bucketLabel(bucket: string, type: UsageBucket): string {
  if (type === "minute" || type === "hour") {
    return bucket.slice(11, 16) || bucket;
  }
  if (type === "day") {
    return bucket.slice(5) || bucket;
  }
  return bucket;
}

function bucketMinute(bucket: string): number | null {
  const value = Number(bucket.slice(-2));
  return Number.isNaN(value) ? null : value;
}

function showBucketLabel(bucket: string, index: number, buckets: string[], type: UsageBucket): boolean {
  if (buckets.length <= 6 || index === 0 || index === buckets.length - 1) {
    return true;
  }
  if (type === "minute") {
    const minute = bucketMinute(bucket);
    return minute !== null && minute % 10 === 0;
  }
  const step = Math.ceil(buckets.length / 6);
  return index % step === 0;
}

function padNumber(value: number): string {
  return String(value).padStart(2, "0");
}

function formatDateBucket(value: Date, type: UsageBucket): string {
  const year = value.getFullYear();
  const month = padNumber(value.getMonth() + 1);
  const day = padNumber(value.getDate());
  const hour = padNumber(value.getHours());
  const minute = padNumber(value.getMinutes());
  if (type === "month") {
    return `${year}-${month}`;
  }
  if (type === "day") {
    return `${year}-${month}-${day}`;
  }
  if (type === "hour") {
    return `${year}-${month}-${day} ${hour}:00`;
  }
  return `${year}-${month}-${day} ${hour}:${minute}`;
}

function fallbackBuckets(type: UsageBucket): string[] {
  const now = new Date();
  if (type === "month") {
    const base = new Date(now.getFullYear(), now.getMonth(), 1);
    return Array.from({ length: 12 }, (_, index) => {
      const nextDate = new Date(base);
      nextDate.setMonth(base.getMonth() - 11 + index);
      return formatDateBucket(nextDate, type);
    });
  }
  if (type === "day") {
    const base = new Date(now.getFullYear(), now.getMonth(), now.getDate());
    return Array.from({ length: 30 }, (_, index) => {
      const nextDate = new Date(base);
      nextDate.setDate(base.getDate() - 29 + index);
      return formatDateBucket(nextDate, type);
    });
  }
  if (type === "hour") {
    const base = new Date(now);
    base.setMinutes(0, 0, 0);
    return Array.from({ length: 25 }, (_, index) => {
      const nextDate = new Date(base);
      nextDate.setHours(base.getHours() - 24 + index);
      return formatDateBucket(nextDate, type);
    });
  }
  const base = new Date(now);
  base.setSeconds(0, 0);
  return Array.from({ length: 61 }, (_, index) => {
    const nextDate = new Date(base);
    nextDate.setMinutes(base.getMinutes() - 60 + index);
    return formatDateBucket(nextDate, type);
  });
}

export function UsageChart({ usage }: { usage: UsageResponse }) {
  const [hoveredValue, setHoveredValue] = useState<HoveredChartValue | null>(null);
  const rankedItems = [...usage.items].sort((a, b) => b.total - a.total || a.name.localeCompare(b.name));
  const positiveItems = rankedItems.filter((item) => item.total > 0);
  const chartItems = (positiveItems.length ? positiveItems : rankedItems).slice(0, 6);
  const buckets = Array.from(
    new Set(chartItems.flatMap((item) => item.points.map((point) => point.bucket))),
  ).sort();
  const chartBuckets = buckets.length ? buckets : fallbackBuckets(usage.bucket);
  const displayItems = chartItems.length
    ? chartItems
    : [
        {
          app_uid: 0,
          name: "Usage",
          total: 0,
          points: chartBuckets.map((bucket) => ({ bucket, count: 0 })),
        },
      ];

  const width = 760;
  const height = 320;
  const paddingX = 46;
  const lineTop = 18;
  const lineBottom = 205;
  const barTop = 226;
  const barBottom = 286;
  const labelY = 310;
  const plotWidth = width - paddingX * 2;
  const maxLineCount = Math.max(
    1,
    ...displayItems.flatMap((item) => item.points.map((point) => point.count)),
  );
  const bucketTotals = chartBuckets.map((bucket) =>
    displayItems.reduce((sum, item) => {
      const point = item.points.find((currentPoint) => currentPoint.bucket === bucket);
      return sum + (point?.count ?? 0);
    }, 0),
  );
  const maxBarCount = Math.max(1, ...bucketTotals);
  const barWidth = Math.max(2, Math.min(14, (plotWidth / Math.max(1, chartBuckets.length)) * 0.58));
  const xFor = (index: number) =>
    chartBuckets.length === 1
      ? width / 2
      : paddingX + (index * plotWidth) / (chartBuckets.length - 1);
  const lineYFor = (count: number) =>
    lineBottom - (count / maxLineCount) * (lineBottom - lineTop);
  const barHeightFor = (count: number) =>
    count === 0 ? 1.5 : (count / maxBarCount) * (barBottom - barTop);

  return (
    <div className="chart-wrap">
      <svg
        aria-label="Usage chart"
        className="usage-chart"
        preserveAspectRatio="xMidYMid meet"
        viewBox={`0 0 ${width} ${height}`}
      >
        {[0, 0.25, 0.5, 0.75, 1].map((ratio) => {
          const y = lineBottom - ratio * (lineBottom - lineTop);
          return (
            <g key={ratio}>
              <line className="chart-grid-line" x1={paddingX} x2={width - paddingX} y1={y} y2={y} />
              <text className="chart-axis-text" x={8} y={y + 4}>
                {Math.round(maxLineCount * ratio)}
              </text>
            </g>
          );
        })}
        <line
          className="chart-grid-line"
          x1={paddingX}
          x2={width - paddingX}
          y1={lineBottom}
          y2={lineBottom}
        />
        <line
          className="chart-grid-line"
          x1={paddingX}
          x2={width - paddingX}
          y1={barBottom}
          y2={barBottom}
        />
        {bucketTotals.map((count, index) => {
          const barHeight = barHeightFor(count);
          const x = xFor(index);
          const y = barBottom - barHeight;
          return (
            <g key={`${chartBuckets[index]}-bar`}>
              <rect
                className="chart-volume-bar"
                height={barHeight}
                rx="1"
                width={barWidth}
                x={x - barWidth / 2}
                y={y}
              />
              <rect
                className="chart-hit-area"
                height={barBottom - barTop}
                onMouseEnter={() =>
                  setHoveredValue({
                    bucket: chartBuckets[index],
                    label: "Total",
                    value: count,
                    x,
                    y,
                  })
                }
                onMouseLeave={() => setHoveredValue(null)}
                width={Math.max(barWidth, 10)}
                x={x - Math.max(barWidth, 10) / 2}
                y={barTop}
              />
            </g>
          );
        })}
        {chartBuckets.map((bucket, index) =>
          showBucketLabel(bucket, index, chartBuckets, usage.bucket) ? (
            <text
              className="chart-axis-text"
              key={bucket}
              textAnchor={index === 0 ? "start" : index === chartBuckets.length - 1 ? "end" : "middle"}
              x={xFor(index)}
              y={labelY}
            >
              {bucketLabel(bucket, usage.bucket)}
            </text>
          ) : null,
        )}
        {displayItems.map((item, itemIndex) => {
          const pointMap = new Map(item.points.map((point) => [point.bucket, point.count]));
          const points = chartBuckets
            .map((bucket, bucketIndex) => `${xFor(bucketIndex)},${lineYFor(pointMap.get(bucket) ?? 0)}`)
            .join(" ");
          return (
            <g key={item.app_uid}>
              <polyline
                fill="none"
                points={points}
                stroke={CHART_COLORS[itemIndex % CHART_COLORS.length]}
                strokeLinecap="round"
                strokeLinejoin="round"
                strokeWidth="3"
              />
              {chartBuckets.map((bucket, bucketIndex) => {
                const value = pointMap.get(bucket) ?? 0;
                const x = xFor(bucketIndex);
                const y = lineYFor(value);
                return (
                  <g key={`${item.app_uid}-${bucket}`}>
                    <circle
                      cx={x}
                      cy={y}
                      fill={CHART_COLORS[itemIndex % CHART_COLORS.length]}
                      r="3.5"
                    />
                    <circle
                      className="chart-hit-area"
                      cx={x}
                      cy={y}
                      onMouseEnter={() =>
                        setHoveredValue({
                          bucket,
                          label: item.name,
                          value,
                          x,
                          y,
                        })
                      }
                      onMouseLeave={() => setHoveredValue(null)}
                      r="9"
                    />
                  </g>
                );
              })}
            </g>
          );
        })}
        {hoveredValue && (() => {
          const title = bucketLabel(hoveredValue.bucket, usage.bucket);
          const valueLabel = `${hoveredValue.label}: ${hoveredValue.value}`;
          const tooltipWidth = Math.min(
            220,
            Math.max(96, Math.max(title.length, valueLabel.length) * 7 + 18),
          );
          const tooltipHeight = 42;
          const tooltipX = Math.min(
            Math.max(hoveredValue.x + 10, 8),
            width - tooltipWidth - 8,
          );
          const tooltipY = Math.min(
            Math.max(hoveredValue.y - tooltipHeight - 10, 8),
            height - tooltipHeight - 8,
          );
          return (
            <g className="chart-tooltip" pointerEvents="none">
              <rect
                height={tooltipHeight}
                rx="5"
                width={tooltipWidth}
                x={tooltipX}
                y={tooltipY}
              />
              <text x={tooltipX + 9} y={tooltipY + 16}>
                {title}
              </text>
              <text className="chart-tooltip-value" x={tooltipX + 9} y={tooltipY + 32}>
                {valueLabel}
              </text>
            </g>
          );
        })()}
      </svg>
      <div className="chart-legend">
        {displayItems.map((item, index) => (
          <span key={item.app_uid}>
            <i style={{ background: CHART_COLORS[index % CHART_COLORS.length] }} />
            {item.name}
            <b>{item.total} total</b>
          </span>
        ))}
      </div>
    </div>
  );
}
