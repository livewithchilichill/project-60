// Chartroom Orbit 品牌标记（原创内联 SVG）：以「点阵海图 + 航线 + 信标」为意象——
// 圆图廓内排布点阵（dotmap），一条航线掠过点阵指向信标（beacon），呼应公演地图的
// 坐标与航迹概念。颜色全部走 CSS 变量/currentColor，随 Chartroom Orbit 三色板自适应；
// 不引用任何外部资源，不复制 docs/brand/vi 资产字节。

const DOTS: readonly (readonly [number, number])[] = [
  [18, 12], [24, 12], [30, 12],
  [12, 18], [18, 18], [24, 18], [30, 18], [36, 18],
  [12, 24], [18, 24], [30, 24], [36, 24],
  [12, 30], [18, 30], [24, 30], [30, 30], [36, 30],
  [18, 36], [24, 36], [30, 36], [36, 36],
];

export function BrandMark({ size = 38, className, title }: { size?: number; className?: string; title?: string }) {
  return <svg className={className} width={size} height={size} viewBox="0 0 48 48"
    role={title ? 'img' : undefined} aria-hidden={title ? undefined : true} focusable="false">
    {title ? <title>{title}</title> : null}
    <circle cx="24" cy="24" r="22" fill="none" stroke="currentColor" strokeOpacity=".38" strokeWidth="1.5" />
    <circle cx="24" cy="24" r="16.5" fill="none" stroke="currentColor" strokeOpacity=".16" strokeWidth="1" strokeDasharray="2 4" />
    {DOTS.map(([x, y]) => <circle key={`${x}-${y}`} cx={x} cy={y} r="1.6" fill="currentColor" fillOpacity=".55" />)}
    <circle cx="24" cy="24" r="2.2" fill="currentColor" fillOpacity=".9" />
    <path d="M10 32 Q 21 10 38 16" fill="none" stroke="var(--route)" strokeWidth="1.8" strokeLinecap="round" />
    <circle cx="38" cy="16" r="5.4" fill="none" stroke="var(--beacon)" strokeOpacity=".4" strokeWidth="1" />
    <circle cx="38" cy="16" r="3" fill="var(--beacon)" />
  </svg>;
}
