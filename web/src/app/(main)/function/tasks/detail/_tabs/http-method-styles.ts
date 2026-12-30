// Shared HTTP method pill styles — used by the Canonical Attack-Surface route
// rows and the Role & Authorization Matrix queued-check rows so both cards
// render the same method badges.
export const METHOD_STYLES: Record<string, string> = {
  GET: "bg-emerald-500/15 text-emerald-700 shadow-[0_0_10px_-2px_rgb(0_255_163/0.5)] dark:text-emerald-300 border-emerald-400/40",
  POST: "bg-blue-500/15 text-blue-700 shadow-[0_0_10px_-2px_rgb(59_130_246/0.55)] dark:text-blue-300 border-blue-400/40",
  PUT: "bg-amber-500/15 text-amber-700 shadow-[0_0_10px_-2px_rgb(255_154_61/0.55)] dark:text-amber-300 border-amber-400/40",
  PATCH:
    "bg-violet-500/15 text-violet-700 shadow-[0_0_10px_-2px_rgb(168_85_247/0.55)] dark:text-violet-300 border-violet-400/40",
  DELETE:
    "bg-rose-500/15 text-rose-700 shadow-[0_0_10px_-2px_rgb(255_56_96/0.6)] dark:text-rose-300 border-rose-400/40",
  OPTIONS: "bg-slate-500/15 text-slate-700 dark:text-slate-300 border-slate-500/30",
};
