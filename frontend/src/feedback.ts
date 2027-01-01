import { ApiError, NetworkError } from './api';
import type { Lang } from './i18n';

/**
 * Module-level stores for confirmation dialogs and operator notices, so any handler can ask or
 * report without threading callbacks through every panel. Rendered once by <DialogHost> and
 * <NoticeList>.
 */
type Listener = () => void;

function createStore<T>(initial: T) {
  let value = initial;
  const listeners = new Set<Listener>();
  return {
    get: () => value,
    set: (next: T) => {
      value = next;
      listeners.forEach((l) => l());
    },
    subscribe: (l: Listener) => {
      listeners.add(l);
      return () => {
        listeners.delete(l);
      };
    },
  };
}

// --- Dialogs ---------------------------------------------------------------

export interface DialogRequest {
  title: string;
  body?: string;
  /** Untrusted text (process command lines, server replies): shown verbatim in a scroll box. */
  detail?: string;
  confirmLabel: string;
  danger?: boolean;
  /** When set, the dialog collects a free-text value. */
  inputLabel?: string;
}

export interface PendingDialog extends DialogRequest {
  id: number;
  settle: (value: string | null) => void;
}

export const dialogQueue = createStore<readonly PendingDialog[]>([]);
let nextId = 1;

function openDialog(req: DialogRequest): Promise<string | null> {
  return new Promise((resolve) => {
    const id = nextId++;
    const settle = (value: string | null) => {
      dialogQueue.set(dialogQueue.get().filter((d) => d.id !== id));
      resolve(value);
    };
    dialogQueue.set([...dialogQueue.get(), { ...req, id, settle }]);
  });
}

export const askConfirm = async (req: Omit<DialogRequest, 'inputLabel'>): Promise<boolean> =>
  (await openDialog(req)) !== null;

/** Resolves to the entered text ('' is a valid answer), or null when the operator cancelled. */
export const askText = (req: DialogRequest & { inputLabel: string }): Promise<string | null> => openDialog(req);

// --- Notices ---------------------------------------------------------------

export interface Notice {
  id: number;
  kind: 'error' | 'warn' | 'info';
  title: string;
  detail?: string;
}

export const notices = createStore<readonly Notice[]>([]);

/** Notices stay until dismissed. A new one replaces an older one with the same title. */
export function pushNotice(n: Omit<Notice, 'id'>): void {
  notices.set([{ ...n, id: nextId++ }, ...notices.get().filter((x) => x.title !== n.title)]);
}

export function dismissNotice(id: number): void {
  notices.set(notices.get().filter((n) => n.id !== id));
}

export function describeError(err: unknown, lang: Lang): string {
  if (err instanceof ApiError) return `HTTP ${err.status}: ${err.detail}`;
  if (err instanceof NetworkError) {
    return lang === 'zh' ? `無法連線到 AegisAgent 伺服器（${err.message}）` : `Cannot reach the AegisAgent server (${err.message})`;
  }
  return err instanceof Error ? err.message : String(err);
}

/** Runs an operator action. Returns false, and leaves a persistent error notice, if it failed. */
export async function runAction(lang: Lang, label: string, fn: () => Promise<unknown>): Promise<boolean> {
  const title = lang === 'zh' ? `「${label}」失敗` : `${label} failed`;
  try {
    await fn();
    notices.set(notices.get().filter((n) => n.title !== title));
    return true;
  } catch (err) {
    pushNotice({ kind: 'error', title, detail: describeError(err, lang) });
    return false;
  }
}
