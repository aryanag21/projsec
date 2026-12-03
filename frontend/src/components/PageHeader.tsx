import type { ReactNode } from "react";

interface PageHeaderProps {
  title: string;
  subtitle: string;
  actions?: ReactNode;
}

export function PageHeader({ title, subtitle, actions }: PageHeaderProps) {
  return (
    <div className="head">
      <div>
        <h1>{title}</h1>
        <p className="lede">{subtitle}</p>
      </div>
      {actions && <div className="acts">{actions}</div>}
    </div>
  );
}
