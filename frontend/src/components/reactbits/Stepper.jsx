import { AnimatePresence, motion, useReducedMotion } from "motion/react";

export default function Stepper({
  steps,
  currentStep,
  onStepChange,
  canAdvance = false,
  children,
}) {
  const reducedMotion = useReducedMotion();

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-5 space-y-5">
      <ol className="flex flex-wrap items-center justify-between gap-2" aria-label="Scan pipeline steps">
        {steps.map((label, idx) => {
          const stepNum = idx + 1;
          const isComplete = stepNum < currentStep;
          const isActive = stepNum === currentStep;
          const clickable = stepNum < currentStep || (stepNum === currentStep + 1 && canAdvance);

          return (
            <li key={label} className="flex items-center gap-2 flex-1 min-w-[110px]">
              <button
                type="button"
                disabled={!clickable}
                onClick={() => clickable && onStepChange?.(stepNum)}
                className={`flex items-center gap-2 rounded-lg px-2.5 py-1.5 text-xs font-semibold transition-colors ${
                  isActive
                    ? "bg-sky-500/20 text-sky-300 border border-sky-500/50"
                    : isComplete
                      ? "bg-emerald-500/15 text-emerald-300 border border-emerald-600/40 hover:bg-emerald-500/25"
                      : "bg-slate-950/70 text-slate-400 border border-slate-800"
                } disabled:cursor-default`}
                aria-current={isActive ? "step" : undefined}
              >
                <span
                  className={`flex h-5 w-5 items-center justify-center rounded-full text-[11px] font-bold ${
                    isActive
                      ? "bg-sky-500 text-slate-950"
                      : isComplete
                        ? "bg-emerald-500 text-slate-950"
                        : "bg-slate-800 text-slate-400"
                  }`}
                >
                  {isComplete ? "✓" : stepNum}
                </span>
                <span>{label}</span>
              </button>
              {idx < steps.length - 1 && (
                <div
                  className={`hidden sm:block h-0.5 flex-1 rounded ${
                    isComplete ? "bg-emerald-500/60" : "bg-slate-800"
                  }`}
                />
              )}
            </li>
          );
        })}
      </ol>

      <AnimatePresence mode="wait">
        <motion.div
          key={currentStep}
          initial={reducedMotion ? false : { opacity: 0, y: 6 }}
          animate={{ opacity: 1, y: 0 }}
          exit={reducedMotion ? undefined : { opacity: 0, y: -6 }}
          transition={{ duration: reducedMotion ? 0 : 0.18 }}
        >
          {children}
        </motion.div>
      </AnimatePresence>
    </div>
  );
}
