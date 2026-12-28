import React, { useEffect } from 'react';
import { ChevronRight, X } from 'lucide-react';

export interface NestedDrawerItem {
  id: string;
  title: string;
  subtitle?: string;
  widthClass?: string;
  content: React.ReactNode;
}

interface DrawerStackProps {
  stack: NestedDrawerItem[];
  onPopTo: (index: number) => void;
  onCloseTop: () => void;
  onCloseAll: () => void;
  closeLabel?: string;
}

/**
 * Minimalist OS Nested App-Drawer Stack
 * Layers slide over the workspace canvas with cascading depth offsets and interactive
 * breadcrumb trails so sub-drawers live cleanly inside parent drawers.
 */
export function DrawerStack({
  stack,
  onPopTo,
  onCloseTop,
  onCloseAll,
  closeLabel = 'Close',
}: DrawerStackProps) {
  useEffect(() => {
    if (stack.length === 0) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onCloseTop();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [stack.length, onCloseTop]);

  if (stack.length === 0) return null;

  return (
    <div className="fixed inset-0 z-50 overflow-hidden" role="presentation">
      {/* Backdrop */}
      <button
        type="button"
        aria-label="Close all open drawers"
        onClick={onCloseAll}
        className="fixed inset-0 bg-slate-950/55 backdrop-blur-[2px] transition-opacity duration-200 cursor-default"
      />

      {/* Stacked OS Drawers */}
      {stack.map((drawer, index) => {
        const depthFromTop = stack.length - 1 - index;
        const isTop = depthFromTop === 0;
        const offsetPx = depthFromTop * 28;
        const scale = Math.max(0.94, 1 - depthFromTop * 0.02);

        return (
          <section
            key={drawer.id}
            role="dialog"
            aria-modal={isTop}
            aria-label={drawer.title}
            style={{
              transform: `translateX(-${offsetPx}px) scale(${scale})`,
              zIndex: 55 + index,
            }}
            className={`fixed top-0 right-0 bottom-0 w-full ${
              drawer.widthClass ?? 'max-w-3xl'
            } bg-white dark:bg-[#0F1521] border-l border-slate-200 dark:border-slate-800 shadow-2xl flex flex-col transition-transform duration-200 ease-out ${
              !isTop ? 'opacity-90 pointer-events-none select-none' : 'opacity-100'
            }`}
          >
            {/* Nested OS Breadcrumb Header */}
            <header className="flex items-center justify-between gap-4 px-6 py-4 border-b border-slate-200 dark:border-slate-800 shrink-0">
              <div className="min-w-0">
                <nav aria-label="Drawer breadcrumb" className="flex items-center gap-1.5 text-xs text-slate-500 dark:text-slate-400 mb-1 overflow-x-auto">
                  <button
                    type="button"
                    onClick={onCloseAll}
                    className="hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    Diode OS
                  </button>
                  {stack.slice(0, index + 1).map((crumb, cIdx) => (
                    <React.Fragment key={crumb.id}>
                      <ChevronRight className="w-3 h-3 shrink-0 opacity-60" aria-hidden="true" />
                      <button
                        type="button"
                        onClick={() => onPopTo(cIdx)}
                        className={`whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                          cIdx === index
                            ? 'text-slate-900 dark:text-slate-100 font-medium'
                            : 'hover:text-slate-900 dark:hover:text-slate-100'
                        }`}
                      >
                        {crumb.title}
                      </button>
                    </React.Fragment>
                  ))}
                </nav>
                <div className="flex items-baseline gap-3">
                  <h2 className="text-lg font-semibold tracking-tight text-slate-900 dark:text-slate-50 truncate">
                    {drawer.title}
                  </h2>
                  {drawer.subtitle && (
                    <span className="text-xs text-slate-500 dark:text-slate-400 truncate hidden sm:inline">
                      {drawer.subtitle}
                    </span>
                  )}
                </div>
              </div>

              <button
                type="button"
                onClick={onCloseTop}
                aria-label={`${closeLabel} ${drawer.title}`}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <X className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{closeLabel}</span>
              </button>
            </header>

            {/* Drawer Body */}
            <div className="flex-1 overflow-y-auto px-6 py-6">{drawer.content}</div>
          </section>
        );
      })}
    </div>
  );
}
