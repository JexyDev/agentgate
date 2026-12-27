export interface TimelineBucket {
  label: string;
  allowed: number;
  blocked: number;
  approval: number;
}

export function TrafficTimelineChart({ data }: { data: TimelineBucket[] }) {
  const maxTotal = Math.max(1, ...data.map((d) => d.allowed + d.blocked + d.approval));
  const height = 160;
  const barWidth = 36;
  const gap = 22;
  const totalWidth = data.length * (barWidth + gap) + gap;

  return (
    <div className="w-full overflow-x-auto">
      <svg
        viewBox={`0 0 ${totalWidth} ${height + 34}`}
        className="h-52 w-full min-w-[440px]"
        role="img"
        aria-label="MCP invocation decision timeline"
      >
        {[0, 0.5, 1].map((step) => {
          const y = height - step * (height - 16);
          return (
            <line
              key={step}
              x1={0}
              x2={totalWidth}
              y1={y}
              y2={y}
              stroke="#27272a"
              strokeDasharray={step === 0 ? undefined : "4 4"}
            />
          );
        })}
        {data.map((bucket, idx) => {
          const x = gap + idx * (barWidth + gap);
          const scale = (height - 18) / maxTotal;
          const allowH = bucket.allowed * scale;
          const appH = bucket.approval * scale;
          const blockH = bucket.blocked * scale;
          const allowY = height - allowH;
          const appY = allowY - appH;
          const blockY = appY - blockH;

          return (
            <g key={bucket.label}>
              {allowH > 0 ? (
                <rect
                  x={x}
                  y={allowY}
                  width={barWidth}
                  height={allowH}
                  rx={3}
                  fill="#10b981"
                  fillOpacity={0.85}
                />
              ) : null}
              {appH > 0 ? (
                <rect
                  x={x}
                  y={appY}
                  width={barWidth}
                  height={appH}
                  rx={3}
                  fill="#f59e0b"
                  fillOpacity={0.9}
                />
              ) : null}
              {blockH > 0 ? (
                <rect
                  x={x}
                  y={blockY}
                  width={barWidth}
                  height={blockH}
                  rx={3}
                  fill="#f43f5e"
                  fillOpacity={0.9}
                />
              ) : null}
              <text
                x={x + barWidth / 2}
                y={height + 20}
                textAnchor="middle"
                fill="#71717a"
                fontSize="11"
                fontFamily="ui-monospace, monospace"
              >
                {bucket.label}
              </text>
            </g>
          );
        })}
      </svg>
      <div className="mt-2 flex flex-wrap gap-4 text-xs text-zinc-400">
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-sm bg-emerald-500" /> Allowed / Redacted
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-sm bg-amber-500" /> HITL Approval
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-sm bg-rose-500" /> Blocked / Quarantined
        </span>
      </div>
    </div>
  );
}

export function RiskDistributionBars({
  buckets,
}: {
  buckets: Array<{ label: string; count: number; color: string }>;
}) {
  const total = Math.max(
    1,
    buckets.reduce((sum, b) => sum + b.count, 0),
  );
  return (
    <div className="space-y-3">
      {buckets.map((bucket) => {
        const pct = Math.round((bucket.count / total) * 100);
        return (
          <div key={bucket.label}>
            <div className="mb-1 flex items-center justify-between text-xs">
              <span className="text-zinc-300">{bucket.label}</span>
              <span className="font-mono text-zinc-400">
                {bucket.count} ({pct}%)
              </span>
            </div>
            <div className="h-2 w-full overflow-hidden rounded-full bg-zinc-800">
              <div
                className="h-full rounded-full transition-all"
                style={{ width: `${pct}%`, backgroundColor: bucket.color }}
              />
            </div>
          </div>
        );
      })}
    </div>
  );
}
