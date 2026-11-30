import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from 'react';

export type Theme = 'dark' | 'light';

interface ModalContent {
  title: string;
  body: ReactNode;
  actions?: ReactNode;
}

interface UiContextValue {
  theme: Theme;
  setTheme: (t: Theme) => void;
  toggleTheme: () => void;
  notify: (msg: string) => void;
  openModal: (content: ModalContent) => void;
  closeModal: () => void;
}

const UiContext = createContext<UiContextValue | null>(null);

const readTheme = (): Theme => {
  try {
    return localStorage.getItem('cyberxpt-theme') === 'light' ? 'light' : 'dark';
  } catch {
    return 'dark';
  }
};

export function UiProvider({ children }: { children: ReactNode }) {
  const [theme, setThemeState] = useState<Theme>(readTheme);
  const [toast, setToast] = useState<string | null>(null);
  const [modal, setModal] = useState<ModalContent | null>(null);
  const toastTimer = useRef<number>();

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem('cyberxpt-theme', theme);
    } catch {
      /* storage unavailable – theme still applies for this session */
    }
  }, [theme]);

  const notify = useCallback((msg: string) => {
    setToast(msg);
    window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToast(null), 3300);
  }, []);

  const closeModal = useCallback(() => setModal(null), []);

  useEffect(() => {
    if (!modal) return;
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && closeModal();
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [modal, closeModal]);

  const value: UiContextValue = {
    theme,
    setTheme: setThemeState,
    toggleTheme: () => setThemeState((t) => (t === 'dark' ? 'light' : 'dark')),
    notify,
    openModal: setModal,
    closeModal,
  };

  return (
    <UiContext.Provider value={value}>
      {children}
      {modal && (
        <div className="modalShade show" onClick={(e) => e.target === e.currentTarget && closeModal()}>
          <div className="modal" role="dialog" aria-modal="true" aria-label={modal.title}>
            <div className="cardhead">
              <h3>{modal.title}</h3>
              <button className="iconbtn" onClick={closeModal} aria-label="Close dialog">✕</button>
            </div>
            {modal.body}
            <div className="hintline" />
            <div className="modal-actions">
              {modal.actions}
              <button className="btn secondary" onClick={closeModal}>Close</button>
            </div>
          </div>
        </div>
      )}
      {toast && <div className="toast" role="status">{toast}</div>}
    </UiContext.Provider>
  );
}

export function useUi() {
  const ctx = useContext(UiContext);
  if (!ctx) throw new Error('useUi must be used inside UiProvider');
  return ctx;
}
