import type { UsageResponse } from "../../../types";

const CHART_COLORS = ["#087f7b", "#1f5fbf", "#a36100", "#7a3db8", "#b42318", "#157347"];

export function UsageChart({ usage }: { usage: UsageResponse }) {
  const topItems = [...usage.items]
    .filter((item) => item.total > 0)
    .sort((a, b) => b.total - a.total || a.name.localeCompare(b.name))
    .slice(0, 6);
  const buckets = Array.from(
    new Set(topItems.flatMap((item) => item.points.map((point) => point.bucket))),
  )
    .sort()
    .slice(-5);

  if (!topItems.length || !buckets.length) {
    return <div className="empty compact">No usage data</div>;
  }

  const width = 760;
  const height = 270;
  const padding = 38;
  const maxCount = Math.max(
    1,
    ...topItems.flatMap((item) => item.points.map((point) => point.count)),
  );
  const xFor = (index: number) =>
    buckets.length === 1
      ? width / 2
      : padding + (index * (width - padding * 2)) / (buckets.length - 1);
  const yFor = (count: number) =>
    height - padding - (count / maxCount) * (height - padding * 2);

  return (
    <div className="chart-wrap">
      <svg
        aria-label="Usage chart"
        className="usage-chart"
        preserveAspectRatio="xMidYMid meet"
        viewBox={`0 0 ${width} ${height}`}
      >
        {[0, 0.25, 0.5, 0.75, 1].map((ratio) => {
          const y = height - padding - ratio * (height - padding * 2);
          return (
            <g key={ratio}>
              <line className="chart-grid-line" x1={padding} x2={width - padding} y1={y} y2={y} />
              <text className="chart-axis-text" x={8} y={y + 4}>
                {Math.round(maxCount * ratio)}
              </text>
            </g>
          );
        })}
        {buckets.map((bucket, index) => (
          <text
            className="chart-axis-text"
            key={bucket}
            textAnchor={index === 0 ? "start" : index === buckets.length - 1 ? "end" : "middle"}
            x={xFor(index)}
            y={height - 10}
          >
            {bucket}
          </text>
        ))}
        {topItems.map((item, itemIndex) => {
          const pointMap = new Map(item.points.map((point) => [point.bucket, point.count]));
          const points = buckets
            .map((bucket, bucketIndex) => `${xFor(bucketIndex)},${yFor(pointMap.get(bucket) ?? 0)}`)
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
              {buckets.map((bucket, bucketIndex) => (
                <circle
                  cx={xFor(bucketIndex)}
                  cy={yFor(pointMap.get(bucket) ?? 0)}
                  fill={CHART_COLORS[itemIndex % CHART_COLORS.length]}
                  key={`${item.app_uid}-${bucket}`}
                  r="3.5"
                />
              ))}
            </g>
          );
        })}
      </svg>
      <div className="chart-legend">
        {topItems.map((item, index) => (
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
