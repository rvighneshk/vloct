import React from "react";

interface KpiCardProps {
  label: string;
  value: React.ReactNode;
  tone?: "default" | "danger" | "warning" | "success" | "accent";
  tinted?: boolean;
}

const VALUE_TONES: Record<NonNullable<KpiCardProps["tone"]>, string> = {
  default: "text-[#F8FAFC]",
  danger: "text-red-400",
  warning: "text-amber-400",
  success: "text-emerald-400",
  accent: "text-blue-400",
};

const TINTED_CARD_CLASSES: Record<NonNullable<KpiCardProps["tone"]>, string> = {
  default: "border-white/[0.08] bg-[#0B0F19]",
  danger: "border-red-500/25 bg-red-500/[0.07]",
  warning: "border-amber-500/25 bg-amber-500/[0.07]",
  success: "border-emerald-500/25 bg-emerald-500/[0.07]",
  accent: "border-blue-500/25 bg-blue-500/[0.07]",
};

const TINTED_LABEL_CLASSES: Record<NonNullable<KpiCardProps["tone"]>, string> = {
  default: "text-slate-300",
  danger: "text-red-300",
  warning: "text-amber-300",
  success: "text-emerald-300",
  accent: "text-blue-300",
};

export const KpiCard: React.FC<KpiCardProps> = ({
  label,
  value,
  tone = "default",
  tinted = false,
}) => {
  const cardClasses = tinted
    ? TINTED_CARD_CLASSES[tone]
    : "border-white/[0.08] bg-[#0B0F19]";
  const labelClasses = tinted ? TINTED_LABEL_CLASSES[tone] : "text-slate-300";

  return (
    <div className={`rounded-xl border px-4 py-3.5 text-left ${cardClasses}`}>
      <div className={`text-xs font-semibold uppercase tracking-wider ${labelClasses}`}>
        {label}
      </div>
      <div
        className={`mt-1.5 font-display text-2xl font-bold tabular-nums ${VALUE_TONES[tone]}`}
      >
        {value}
      </div>
    </div>
  );
};
