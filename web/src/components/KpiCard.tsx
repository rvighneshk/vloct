import React from "react";

interface KpiCardProps {
  label: string;
  value: React.ReactNode;
  tone?: "default" | "danger" | "warning" | "success" | "accent";
  tinted?: boolean;
}

const VALUE_TONES: Record<NonNullable<KpiCardProps["tone"]>, string> = {
  default: "text-[#0F172A]",
  danger: "text-[#991B1B]",
  warning: "text-[#92400E]",
  success: "text-[#065F46]",
  accent: "text-[#1E3A8A]",
};

const TINTED_CARD_CLASSES: Record<NonNullable<KpiCardProps["tone"]>, string> = {
  default: "border-[#E2E8F0] bg-white",
  danger: "border-[#FECACA] bg-[#FEF2F2]/70",
  warning: "border-[#FDE68A] bg-[#FFFBEB]/70",
  success: "border-[#A7F3D0] bg-[#ECFDF5]/60",
  accent: "border-[#BFDBFE] bg-[#EFF6FF]/60",
};

const TINTED_LABEL_CLASSES: Record<NonNullable<KpiCardProps["tone"]>, string> = {
  default: "text-[#64748B]",
  danger: "text-[#991B1B]",
  warning: "text-[#92400E]",
  success: "text-[#065F46]",
  accent: "text-[#1E3A8A]",
};

export const KpiCard: React.FC<KpiCardProps> = ({
  label,
  value,
  tone = "default",
  tinted = false,
}) => {
  const cardClasses = tinted ? TINTED_CARD_CLASSES[tone] : "border-[#E2E8F0] bg-white";
  const labelClasses = tinted ? TINTED_LABEL_CLASSES[tone] : "text-[#64748B]";

  return (
    <div className={`rounded-lg border px-4 py-3 text-left ${cardClasses}`}>
      <div className={`text-[11px] font-semibold uppercase tracking-wider ${labelClasses}`}>
        {label}
      </div>
      <div
        className={`mt-1 font-display text-2xl font-bold tabular-nums ${VALUE_TONES[tone]}`}
      >
        {value}
      </div>
    </div>
  );
};
