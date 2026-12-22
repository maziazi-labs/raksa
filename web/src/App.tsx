const PANELS = [
  { title: "Target", hint: "Pick a fixture or paste a FastAPI file." },
  { title: "Trace", hint: "The five pipeline stages appear here during a scan." },
  { title: "Verdict", hint: "The verdict, impact card and diff appear here." },
] as const;

export function App() {
  return (
    <div className="min-h-screen bg-white text-zinc-900 dark:bg-zinc-950 dark:text-zinc-100">
      <header className="border-b border-zinc-200 px-6 py-4 dark:border-zinc-800">
        <h1 className="text-lg font-semibold">Raksa</h1>
        <p className="text-sm text-zinc-600 dark:text-zinc-400">
          Early scaffold. Scans are not available yet.
        </p>
      </header>
      <main className="grid gap-4 p-6 lg:grid-cols-3">
        {PANELS.map(({ title, hint }) => (
          <section
            key={title}
            aria-label={title}
            className="rounded-lg border border-zinc-200 p-4 dark:border-zinc-800"
          >
            <h2 className="font-medium">{title}</h2>
            <p className="mt-1 text-sm text-zinc-600 dark:text-zinc-400">{hint}</p>
          </section>
        ))}
      </main>
    </div>
  );
}
